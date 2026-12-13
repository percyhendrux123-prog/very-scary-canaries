"""Opt-in automated witness for the evidence chain tip.

Off unless a private config file says `"enabled": true`. Only digests leave the machine:
the RFC 3161 query carries SHA-256(tip) and a random nonce; the git backend pushes the
32-byte tip as one hex line. Ledger rows, keys and checkpoints stay local.

A receipt is recorded only after `openssl ts -verify` accepts it against the pinned CA,
both for the query (imprint + nonce) and for the tip bytes. Anything else is kept under
`rejected/` for diagnosis and never counted as a witness.
"""
from contextlib import contextmanager
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from ledger import OK, atomic_write, exclusive_write, is_hash, private_dir, private_open, read_key, wire

MAX_CONFIG = 1 << 16
MAX_RECEIPT = 1 << 16
STATES = {  # state -> exit code
    'disabled': 0, 'witnessed': 0, 'already_witnessed': 0, 'status': 0,
    'busy': 3, 'chain_not_verified': 3,
    'invalid_config': 4, 'receipt_rejected': 4, 'prefix_broken': 4,
    'tsa_unreachable': 5, 'git_failed': 5, 'io_failure': 5,
}
SHA256_OID = bytes.fromhex('0609608648016503040201')


class WitnessError(Exception):
    def __init__(self, state, detail=''):
        super().__init__(detail)
        self.state, self.detail = state, detail


# --- configuration --------------------------------------------------------------------------

def load_config(path):
    """Missing file -> None (disabled). Present file must be private, strict JSON, exact keys."""
    try:
        with private_open(path) as f:
            raw = f.read(MAX_CONFIG + 1)
    except FileNotFoundError:
        return None
    if len(raw) > MAX_CONFIG:
        raise WitnessError('invalid_config', 'config too large')
    try:
        cfg = json.loads(raw)
    except ValueError:
        raise WitnessError('invalid_config', 'config is not JSON')
    def check(obj, allowed, where):
        if not isinstance(obj, dict) or set(obj) - allowed:
            raise WitnessError('invalid_config', f'{where}: unexpected or missing keys')
    check(cfg, {'enabled', 'tsa', 'git', 'alert', 'openssl'}, 'config')
    if type(cfg.get('enabled')) is not bool:
        raise WitnessError('invalid_config', 'enabled must be true or false')
    if not cfg['enabled']:
        return cfg
    if 'tsa' not in cfg and 'git' not in cfg:
        raise WitnessError('invalid_config', 'enable at least one backend: tsa or git')
    text = lambda v: isinstance(v, str) and 0 < len(v) <= 1024 and '\0' not in v
    if 'tsa' in cfg:
        t = cfg['tsa']
        check(t, {'url', 'ca_file', 'ca_sha256', 'untrusted_file', 'timeout'}, 'tsa')
        url = urllib.parse.urlsplit(t.get('url', '')) if text(t.get('url')) else None
        if (url is None or url.scheme not in ('http', 'https') or not url.hostname
                or not text(t.get('ca_file')) or not is_hash(t.get('ca_sha256'))
                or ('untrusted_file' in t and not text(t['untrusted_file']))
                or ('timeout' in t and (type(t['timeout']) is not int or not 1 <= t['timeout'] <= 300))):
            raise WitnessError('invalid_config', 'tsa needs url (http/https), ca_file and ca_sha256')
    if 'git' in cfg:
        g = cfg['git']
        check(g, {'repo', 'remote', 'branch'}, 'git')
        ref = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,99}')
        if (not text(g.get('repo')) or not ref.fullmatch(g.get('remote', 'origin'))
                or not ref.fullmatch(g.get('branch', 'main')) or '..' in g.get('branch', 'main')):
            raise WitnessError('invalid_config', 'git needs repo; remote/branch must be plain names')
    if 'alert' in cfg:
        a = cfg['alert']
        check(a, {'rows', 'seconds', 'command'}, 'alert')
        for k in ('rows', 'seconds'):
            if k in a and (type(a[k]) is not int or a[k] < 1):
                raise WitnessError('invalid_config', f'alert.{k} must be a positive integer')
        if 'command' in a and (not isinstance(a['command'], list) or not a['command']
                               or not all(text(x) for x in a['command'])):
            raise WitnessError('invalid_config', 'alert.command must be a non-empty argv list')
    if 'openssl' in cfg and not text(cfg['openssl']):
        raise WitnessError('invalid_config', 'openssl must be a path')
    return cfg


# --- RFC 3161 -------------------------------------------------------------------------------

def _der(tag, body):
    n = len(body)
    size = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag]) + size + body


def _int(value):
    # Minimal two's-complement for a positive value: room for a clear sign bit, nothing more.
    return _der(0x02, value.to_bytes((value.bit_length() + 8) // 8, 'big'))


def build_query(tip, nonce):
    """TimeStampReq v1 over SHA-256(tip) with a nonce and certReq=TRUE. Nothing else is sent."""
    if not isinstance(tip, bytes) or len(tip) != 32:
        raise ValueError('tip must be 32 bytes')
    imprint = _der(0x30, _der(0x30, SHA256_OID + b'\x05\x00') + _der(0x04, hashlib.sha256(tip).digest()))
    return _der(0x30, _int(1) + imprint + _int(nonce) + b'\x01\x01\xff')


def submit(url, query, timeout=30):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    req = urllib.request.Request(url, data=query, method='POST', headers={
        'Content-Type': 'application/timestamp-query', 'Accept': 'application/timestamp-reply',
        'User-Agent': 'wet-paint-witness/1'})
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as resp:
            body = resp.read(MAX_RECEIPT + 1)
            if resp.status != 200:
                raise WitnessError('tsa_unreachable', f'HTTP {resp.status}')
    except urllib.error.HTTPError as e:
        raise WitnessError('tsa_unreachable', f'HTTP {e.code}')
    except (urllib.error.URLError, OSError) as e:
        raise WitnessError('tsa_unreachable', type(e).__name__)
    if not body or len(body) > MAX_RECEIPT:
        raise WitnessError('receipt_rejected', 'empty or oversized reply')
    return body


def _openssl(cfg):
    return cfg.get('openssl') or os.environ.get('WETPAINT_OPENSSL') or 'openssl'


def verify_receipt(cfg, folder):
    """Both checks must pass against the pinned CA: query match (imprint, nonce) and tip data."""
    t = cfg['tsa']
    with open(t['ca_file'], 'rb') as f:
        if hashlib.sha256(f.read()).hexdigest() != t['ca_sha256']:
            raise WitnessError('receipt_rejected', 'pinned CA file hash mismatch')
    extra = ['-untrusted', t['untrusted_file']] if 'untrusted_file' in t else []
    folder = Path(folder)
    for source in (['-queryfile', str(folder / 'tip.tsq')], ['-data', str(folder / 'tip.bin')]):
        p = subprocess.run([_openssl(cfg), 'ts', '-verify', *source, '-in', str(folder / 'tip.tsr'),
                            '-CAfile', t['ca_file'], *extra],
                           capture_output=True, text=True, timeout=60, check=False)
        if p.returncode != 0 or 'Verification: OK' not in p.stdout:
            raise WitnessError('receipt_rejected', 'openssl ts -verify failed')
    p = subprocess.run([_openssl(cfg), 'ts', '-reply', '-in', str(folder / 'tip.tsr'), '-text'],
                       capture_output=True, text=True, timeout=60, check=False)
    found = re.search(r'^Time stamp: (.+)$', p.stdout, re.M)
    return found.group(1).strip() if found else None


# --- append-only git backend ----------------------------------------------------------------

def _git(cfg, *args, check=True):
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_AUTHOR_NAME='wet-paint witness',
               GIT_AUTHOR_EMAIL='witness@localhost', GIT_COMMITTER_NAME='wet-paint witness',
               GIT_COMMITTER_EMAIL='witness@localhost')
    p = subprocess.run(['git', '-C', cfg['git']['repo'], '-c', 'core.hooksPath=/dev/null', *args],
                       capture_output=True, text=True, timeout=120, env=env, check=False)
    if check and p.returncode != 0:
        raise WitnessError('git_failed', f"git {args[0]} failed")
    return p


def git_tips(cfg):
    """Fetch the remote branch into a dedicated clone; return its tip lines (oldest first)."""
    g = cfg['git']
    remote, branch = g.get('remote', 'origin'), g.get('branch', 'main')
    if _git(cfg, 'ls-remote', '--exit-code', '--heads', remote, branch, check=False).returncode == 0:
        _git(cfg, 'fetch', '--quiet', remote, f'refs/heads/{branch}')
        _git(cfg, 'checkout', '--quiet', '--force', '-B', branch, 'FETCH_HEAD')
    else:
        _git(cfg, 'checkout', '--quiet', '--force', '--orphan', branch)
        _git(cfg, 'rm', '-r', '--quiet', '--cached', '--ignore-unmatch', '.')
    path = Path(g['repo'], 'tips.txt')
    lines = path.read_text().split() if path.exists() else []
    if not all(is_hash(x) for x in lines):
        raise WitnessError('git_failed', 'remote tips.txt is not a list of hex tips')
    return lines


def git_append(cfg, tip_hex):
    """Append one line and push without force; a remote that refuses rewrites keeps history."""
    g = cfg['git']
    with open(Path(g['repo'], 'tips.txt'), 'a') as f:
        f.write(tip_hex + '\n')
    _git(cfg, 'add', 'tips.txt')
    _git(cfg, 'commit', '--quiet', '-m', 'witness')
    _git(cfg, 'push', '--quiet', g.get('remote', 'origin'), f"HEAD:refs/heads/{g.get('branch', 'main')}")


# --- state, alerts --------------------------------------------------------------------------

def _read_json(path, default):
    try:
        with private_open(path) as f:
            return json.loads(f.read(MAX_CONFIG))
    except FileNotFoundError:
        return default


def _epoch(ts):
    return datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S%z').timestamp()


def evaluate_alerts(cfg, home, log, now=None, outcome=None):
    """One alert per crossing: a condition alerts when it becomes true and re-arms when false."""
    now = time.time() if now is None else now
    state = _read_json(home / 'state.json', {'witnessed_rows': 0, 'tip': None})
    snap, rows = log.snapshot()
    witnessed = state.get('witnessed_rows', 0)
    unwitnessed = max(0, len(rows) - witnessed) if snap['state'] in OK else None
    age = None
    if unwitnessed:
        age = max(0, int(now - _epoch(rows[witnessed]['ts'])))
    a = (cfg or {}).get('alert', {})
    conditions = {
        'chain_check': snap['state'] not in OK,
        'tail_rows': unwitnessed is not None and 'rows' in a and unwitnessed >= a['rows'],
        'tail_age': age is not None and 'seconds' in a and age >= a['seconds'],
        # Known only after a witness run; a status check leaves this one as it was.
        'prefix_broken': None if outcome is None else outcome == 'prefix_broken',
    }
    armed = _read_json(home / 'alerts-state.json', {})
    fired = []
    for kind, on in conditions.items():
        if on is None:
            continue
        if on and not armed.get(kind):
            fired.append({'kind': kind, 'at': int(now), 'chain_state': snap['state'], 'rows': len(rows),
                          'unwitnessed_rows': unwitnessed, 'oldest_unwitnessed_age_s': age,
                          'thresholds': {k: a[k] for k in ('rows', 'seconds') if k in a}})
        armed[kind] = on
    atomic_write(home / 'alerts-state.json', wire(armed))
    for alert in fired:
        with private_open(home / 'alerts.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND) as f:
            f.write(wire(alert) + b'\n')
        if 'command' in a:
            try:  # argv only, no shell; the alert JSON arrives on stdin
                subprocess.run(a['command'], input=wire(alert), timeout=30, check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                pass  # the alert stays in alerts.jsonl
    return {'chain_state': snap['state'], 'rows': len(rows), 'witnessed_rows': witnessed,
            'unwitnessed_rows': unwitnessed, 'oldest_unwitnessed_age_s': age, 'alerts': fired}


@contextmanager
def _exclusive(home):
    with private_open(home / '.lock', os.O_WRONLY | os.O_CREAT) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WitnessError('busy', 'another witness run holds the lock')
        yield


# --- witness run ----------------------------------------------------------------------------

def run(cfg, lab, log, keypath):
    """Checkpoint the current tip, witness it with every enabled backend, then record it."""
    home = Path(lab) / 'witness'
    private_dir(home)
    with _exclusive(home):
        state = _read_json(home / 'state.json', {'witnessed_rows': 0, 'tip': None})
        snap = log.inspect()
        if snap['state'] not in OK or not snap['rows']:
            raise WitnessError('chain_not_verified', snap['state'])
        # The last recorded witness must still be a prefix of this chain; never launder a rewrite.
        if state.get('tip') and log.inspect(witness=bytes.fromhex(state['tip']))['state'] != 'verified_witnessed_prefix':
            raise WitnessError('prefix_broken', 'last local witness is not a prefix of the current chain')
        remote = git_tips(cfg) if 'git' in cfg else []
        if remote and log.inspect(witness=bytes.fromhex(remote[-1]))['state'] != 'verified_witnessed_prefix':
            raise WitnessError('prefix_broken', 'last remote tip is not a prefix of the current chain')
        cp, tip = log.checkpoint(read_key(keypath))
        if state.get('tip') == tip.hex() and (not remote or remote[-1] == tip.hex()):
            return {'state': 'already_witnessed', 'witnessed_rows': cp['n'], 'tip': tip.hex()}
        folder = home / f"{cp['n']:010d}-{tip.hex()[:16]}"
        staging = home / f'.staging-{secrets.token_hex(8)}'
        private_dir(staging)
        record = {'witnessed_rows': cp['n'], 'tip': tip.hex(), 'at': int(time.time()), 'dir': folder.name}
        try:
            exclusive_write(staging / 'checkpoint.json', wire(cp) + b'\n')
            exclusive_write(staging / 'tip.bin', tip)
            if 'tsa' in cfg:
                query = build_query(tip, secrets.randbits(63) | 1 << 62)
                exclusive_write(staging / 'tip.tsq', query)
                exclusive_write(staging / 'tip.tsr', submit(cfg['tsa']['url'], query, cfg['tsa'].get('timeout', 30)))
                try:
                    record['tsa_time'] = verify_receipt(cfg, staging)
                except (WitnessError, OSError, subprocess.SubprocessError):
                    rejected = home / 'rejected'
                    private_dir(rejected)
                    os.rename(staging, rejected / staging.name.lstrip('.'))
                    raise WitnessError('receipt_rejected', 'receipt did not verify against the pinned CA')
                record['tsa_url'] = cfg['tsa']['url']
                record['tsr_sha256'] = hashlib.sha256((staging / 'tip.tsr').read_bytes()).hexdigest()
            if 'git' in cfg and (not remote or remote[-1] != tip.hex()):
                git_append(cfg, tip.hex())
                record['git'] = {'remote': cfg['git'].get('remote', 'origin'),
                                 'branch': cfg['git'].get('branch', 'main'),
                                 'commit': _git(cfg, 'rev-parse', 'HEAD').stdout.strip()}
            if os.path.lexists(folder):
                shutil.rmtree(folder)  # same tip re-witnessed after a partial run
            os.rename(staging, folder)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
        atomic_write(home / 'state.json', wire(record))
        with private_open(home / 'history.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND) as f:
            f.write(wire(record) + b'\n')
        return {'state': 'witnessed', **record}


def check_receipt(cfg, folder, log):
    """Offline: re-verify a stored receipt against the pinned CA, then the chain against its tip."""
    folder = Path(folder)
    tip = folder.joinpath('tip.bin').read_bytes()
    if len(tip) != 32:
        raise WitnessError('receipt_rejected', 'tip.bin is not 32 bytes')
    tsa_time = verify_receipt(cfg, folder)
    snap = log.inspect(witness=tip)
    return {'state': snap['state'], 'witnessed_rows': snap.get('witnessed_rows'),
            'rows': snap['rows'], 'tsa_time': tsa_time, 'tip': tip.hex()}


def main(args, lab, log, keypath):
    """CLI entry used by evidence.py. Returns (result dict, exit code)."""
    path = Path(args.config) if getattr(args, 'config', None) else Path(lab) / 'witness.json'
    try:
        cfg = load_config(path)
        if args.cmd == 'witness-verify':
            if not cfg or 'tsa' not in cfg:
                raise WitnessError('invalid_config', 'witness-verify needs a tsa section (pinned CA)')
            out = check_receipt(cfg, args.dir, log)
            return out, 0 if out['state'] == 'verified_witnessed_prefix' else 4
        if not cfg or not cfg['enabled']:
            return {'state': 'disabled'}, 0
        home = Path(lab) / 'witness'
        private_dir(home)
        if args.cmd == 'witness-status':
            return {'state': 'status', **evaluate_alerts(cfg, home, log)}, 0
        try:
            out = run(cfg, lab, log, keypath)
        except WitnessError as e:
            out = {'state': e.state, 'detail': e.detail}
        except (ValueError, KeyError, TypeError):
            out = {'state': 'chain_not_verified', 'detail': 'checkpoint refused'}
        except (OSError, subprocess.SubprocessError) as e:
            out = {'state': 'io_failure', 'detail': type(e).__name__}
        out['tail'] = evaluate_alerts(cfg, home, log, outcome=out['state'])
        return out, STATES[out['state']]
    except WitnessError as e:
        return {'state': e.state, 'detail': e.detail}, STATES[e.state]
    except (OSError, subprocess.SubprocessError) as e:
        return {'state': 'io_failure', 'detail': type(e).__name__}, 5
