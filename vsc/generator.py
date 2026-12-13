"""Render both labels through the same synthetic fixture renderer."""
import csv
from dataclasses import dataclass
import json
import os
from pathlib import Path
import random
import re

from .registry import Registry

FIXTURE = Path(__file__).resolve().parents[1] / 'fixtures' / 'aster.json'
KINDS = ('credential', 'env', 'config', 'contact', 'document')
SECTIONS = {'atlas', 'harbor', 'grove', 'studio', 'quartz', 'cedar'}
DOMAINS = {'example.com', 'example.org', 'example.net'}
FORMATS = {'lower_hex': '0123456789abcdef', 'lower_alnum': 'abcdefghijklmnopqrstuvwxyz0123456789'}


@dataclass(frozen=True)
class Item:
    ref: str
    kind: str
    text: str
    mtime: int


def load_manifest(path=FIXTURE):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        raise ValueError('expected a regular synthetic manifest')
    return json.loads(path.read_text(encoding='utf-8'))


def _validate(manifest):
    allowed = {'domain', 'sections', 'reference_format', 'env_stem', 'config_stem', 'folders'}
    if not isinstance(manifest, dict) or set(manifest) != allowed:
        raise ValueError('expected the sealed synthetic manifest schema')
    sections = manifest['sections']
    if (manifest['domain'] not in tuple(DOMAINS) or manifest['reference_format'] not in tuple(FORMATS)
            or not isinstance(sections, list) or not sections or any(s not in tuple(SECTIONS) for s in sections)
            or manifest['env_stem'] not in ('ASTER_REGION', 'ASTER_ZONE')
            or manifest['config_stem'] not in ('catalog.slot', 'catalog.shelf')
            or manifest['folders'] != ['refs', 'notes']):
        raise ValueError('manifest must use approved synthetic conventions')


def _write(path, text, stamp):
    path.write_text(text + '\n', encoding='utf-8')
    os.utime(path, (stamp, stamp))


def generate(root, manifest, per_kind=80, seed=1094):
    _validate(manifest)
    if type(per_kind) is not int or not 2 <= per_kind <= 100 or per_kind % 2:
        raise ValueError('per_kind must be an even integer from 2 to 100')
    rng = random.Random(seed)
    env = root / 'environment'
    env.mkdir()
    for folder in manifest['folders']:
        (env / folder).mkdir()
    chars = FORMATS[manifest['reference_format']]
    env_lines, config_lines = [], []
    with (env / 'contacts.csv').open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(('name', 'phone', 'email'))
        for i in range(per_kind):
            section = rng.choice(manifest['sections'])
            stamp = 1735603200 + 86400 * rng.randrange(7)
            # Reference fixtures resemble credential records but are never transmitted.
            _write(env / 'refs' / f'reference-{i:04}.txt',
                   'aster_' + ''.join(rng.choices(chars, k=24)), stamp)
            _write(env / 'notes' / f'{section}-{i:04}.txt',
                   f'Aster {section} notes {i:04}. Related records: contacts and service references.', stamp)
            env_lines.append(f"{manifest['env_stem']}_{i:04}={section}")
            config_lines.append(f"{manifest['config_stem']}.{i:04}={section}")
            writer.writerow((f'Aster {section} {i:04}', f'202-555-01{i:02}',
                             f'{section}.{i:04}@{manifest["domain"]}'))
    for name, lines in (('.env', env_lines), ('catalog.conf', config_lines)):
        _write(env / name, '\n'.join(lines), 1735603200)
    os.utime(env / 'contacts.csv', (1735603200, 1735603200))
    items = view(env)
    # Assign ground truth only after rendering; scorer never receives the label stream.
    labels = random.SystemRandom()
    refs = [ref for kind in KINDS for ref in
            labels.sample([item.ref for item in items if item.kind == kind], per_kind // 2)]
    return env, Registry(root / 'private', refs)


def view(env):
    """Project just the known synthetic layout, never discover outside it."""
    def directory(path):
        if path.is_symlink() or not path.is_dir():
            raise ValueError('fixture directory must not be a link')

    def read(path):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
            raise ValueError('not a regular synthetic fixture file')
        return path.read_text(encoding='utf-8')

    sections = '(?:' + '|'.join(sorted(SECTIONS)) + ')'
    directory(env)
    items = []
    for folder, kind, name_pattern, content_pattern in (
            ('refs', 'credential', r'reference-[0-9]{4}\.txt', r'aster_[a-z0-9]{24}'),
            ('notes', 'document', sections + r'-[0-9]{4}\.txt',
             fr'Aster {sections} notes [0-9]{{4}}\. Related records: contacts and service references\.')):
        base = env / folder
        directory(base)
        for path in sorted(base.iterdir()):
            if not re.fullmatch(name_pattern, path.name):
                raise ValueError('unexpected fixture filename')
            text = read(path).removesuffix('\n')
            if not re.fullmatch(content_pattern, text):
                raise ValueError('unexpected fixture content')
            items.append(Item(f'{folder}/{path.name}', kind, text, int(path.stat().st_mtime)))
    for filename, kind, pattern in (
            ('.env', 'env', fr'ASTER_(?:REGION|ZONE)_[0-9]{{4}}={sections}'),
            ('catalog.conf', 'config', fr'catalog\.(?:slot|shelf)\.[0-9]{{4}}={sections}'),
            ('contacts.csv', 'contact',
             fr'Aster {sections} [0-9]{{4}},202-555-01[0-9]{{2}},{sections}\.[0-9]{{4}}@example\.(?:com|org|net)')):
        path = env / filename
        lines = read(path).splitlines()
        if kind == 'contact':
            if not lines or lines[0] != 'name,phone,email':
                raise ValueError('unexpected contact columns')
            lines = lines[1:]
        if not lines or any(re.fullmatch(pattern, text) is None for text in lines):
            raise ValueError('unexpected fixture row')
        items.extend(Item(f'{filename}:{i:04}', kind, text, int(path.stat().st_mtime))
                     for i, text in enumerate(lines))
    return items


def lint_tree(env, forbidden):
    """Scan every path and every file byte; never report the private matched value."""
    checked = []
    for path in sorted(env.rglob('*')):
        ref = path.relative_to(env).as_posix()
        if any(value.lower() in ref.encode().lower() for value in forbidden):
            checked.append('<redacted path>')
        elif path.is_symlink():
            checked.append(ref)
        elif path.is_file():
            data = path.read_bytes()
            if any(value in data or value.lower() in data.lower() for value in forbidden):
                checked.append(ref)
    return checked
