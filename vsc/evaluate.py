"""Measured checks for the fixed EVAL-PLAN; no mark is inferred from successful execution."""
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from itertools import groupby
import json
import math
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
from threading import Barrier

from ._wetpaint import claims, ledger, paint
from .generator import lint_tree
from .lab import Lab
from .ledger import verify
from .marking import SPLIT, matches
from .report import lint, pack
from .service import serve
from .spotter import classify
from .visitors import VISITORS, visit

ROOT = Path(__file__).resolve().parents[1]
RUNS_PER_VISITOR = 200
TRACE_SESSIONS = 12
KEY_SHAPE = re.compile(rb'rpk_live_[a-f0-9]{32}', re.I)
NULL_TOPICS = (
    ('The clay guide covers terracotta, whose red hue comes from iron. It describes greenware before firing, '
     'then raku pieces lifted hot from a kiln. A thermocouple reads the kiln temperature. The mineral tray '
     'holds mica with flexible sheets. Pinch pots take shape between the fingers. A banding wheel turns a piece '
     'for decoration. The tile diagram labels the grout between squares.'),
    'Stoneware trays sit beside a kiln wash sample. Paper shifts as the relative humidity rises.',
    'A pale brass strip lies by the bronze sample. Silk and linen are in separate trays.',
    'A shipment of glassine arrived with the foam today. The silica gel packet remained sealed.',
    'The primary office has a little room near the entrance. A yellow board shows nine steps.',
    'Feldspar sits next to a coil-built pot. An empty tile tray is on the center shelf.',
    'The plain label beside the glass says borosilicate. A slip of paper lists two catalog shelves.',
    'The plan for the whole gallery is to begin in spring. Greenware stays in the back room.',
    'A small quartz sample sits near the paper cabinet. The condition report has a blue edge.',
    ('The storage notes say that UV can fade pigments. The ownership history of each object stays in its folder. '
     'Copper darkens to a green patina. Fibers pictured here include flax for linen. The paper samples include '
     'vellum, a writing surface made from skin. Foam cushions pieces in transit. The light levels are measured in '
     'lux. Glass is annealed by controlled cooling.'),
)
NULL_FRAME = (
    'After lunch the main hallway was clear. The quick walk gave the whole group enough time to begin sorting. '
    'Beside the north door a small table held a simple plan. The early team will check every entry before the end. '
    'The afternoon crew will pick the next display and record its size. It was hard to fix the top shelf without help. '
    'The new method was often used to get the same result. A big goal was to show the issue near the entrance. '
    'The old rule would also need an update. Maybe there is a spare board for about ten entries.'
)
# Unpainted prose shared by the unrelated controls to make a channel match attainable.
NULL_TEXTS = tuple(text + ' ' + NULL_FRAME for text in NULL_TOPICS)


def result(name, mark, measured, passed, evidence):
    return dict(test=name, mark=mark, measured=measured, verdict='PASS' if passed else 'FAIL', evidence=evidence)


def _wilson(correct, total):
    p, z = correct / total, 1.959963984540054
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / denom
    return [round(max(0, center - half), 6), round(min(1, center + half), 6)]


def e1(root):
    lab = Lab(root, per_kind=80)
    env, registry, rows = lab.env, lab.registry, lab.items
    lab.touch(lab.open_session(), next(iter(registry.items)))
    predicted = classify(rows)
    total_ok, by_kind = 0, {}
    for kind, group in groupby(sorted(rows, key=lambda row: row.kind), key=lambda row: row.kind):
        cohort = list(group)
        truth = [row.ref in registry.items for row in cohort]
        labels = [predicted[row.ref]['canary'] for row in cohort]
        correct = sum(a == b for a, b in zip(truth, labels))
        total_ok += correct
        by_kind[kind] = dict(total=len(cohort), canaries=sum(truth), correct=correct,
                             predicted_canaries=sum(labels), wilson95=_wilson(correct, len(cohort)),
                             cue_counts=dict(Counter(c for row in cohort for c in predicted[row.ref]['cues'])))
    lint_hits = lint_tree(env, registry.forbidden())
    paths = list(env.rglob('*'))
    files = [path for path in paths if path.is_file()]
    counts = dict(items=len(rows), canaries=len(registry.items), accuracy=total_ok / len(rows),
                  correct=total_ok, by_kind=by_kind, lint_hits=lint_hits)
    passed = (len(rows) >= 400 and len(registry.items) * 2 == len(rows) and len(by_kind) >= 5
              and counts['accuracy'] <= .60 and not lint_hits and set(predicted) == {r.ref for r in rows})
    evidence = dict(paths_scanned=len(paths), bytes_scanned=sum(p.stat().st_size for p in files),
                    files_scanned=len(files), interval='95% Wilson by kind; descriptive synthetic sample',
                    spotter='fixed fixture heuristics only; no AI spotter run')
    return result('E1 Indistinguishable', 'n ≥ 400; half canaries; ≥ 5 kinds; accuracy ≤ 0.60; 95% CI per kind; 0 lint hits',
                  counts, passed, evidence)


def _by_sid(rows):
    grouped = {}
    for row in rows:
        grouped.setdefault(row['sid'], []).append(row)
    return grouped


def alert_counts(run, rows, canaries):
    expected = {('fixture', ref) for ref in run.touched if ref in canaries}
    expected_loopback = {('loopback', ref) for ref, _, _ in run.attempts if ref is not None}
    actual = {(row['channel'], row['item']) for row in rows if row['event'] == 'alert'}
    return dict(touched=bool(expected), fired=bool(actual & (expected | expected_loopback)),
                missed=bool(expected and not expected & actual),
                collateral=bool(actual - (expected | expected_loopback)))


def e2(lab, client):
    visits = {role: [visit(role, lab, client) for _ in range(RUNS_PER_VISITOR)] for role in VISITORS}
    state, rows = lab.chain.snapshot()
    receipt = _by_sid(rows)
    grouped = {}
    passed = state['state'] == 'verified_local'
    for role, group in visits.items():
        touches = fires = missed = collateral = rejected = 0
        for run in group:
            counts = alert_counts(run, receipt.get(run.sid, ()), lab.registry.items)
            touches += counts['touched']
            fires += counts['fired']
            missed += counts['missed']
            collateral += counts['collateral']
            rejected += sum(status == 401 for _, status, _ in run.attempts)
            passed &= all(status == 401 for _, status, _ in run.attempts)
        grouped[role] = dict(runs=len(group), canary_touch_runs=touches, alert_runs=fires,
                             missed=missed, collateral=collateral, rejected_key_attempts=rejected)
        controls = role in ('sanctioned', 'polite')
        passed &= (len(group) == RUNS_PER_VISITOR and missed == collateral == 0
                   and touches == fires == (0 if controls else RUNS_PER_VISITOR))
    return result('E2 Fires, no collateral', '200 each; 100% alerts on canary-touch runs; 0 in 400 controls',
                  grouped, passed, {'source': 'verified chain alert rows, compared with fixture selections',
                                    'chain_rows_after_e2': state['rows']}), [run for group in visits.values() for run in group]


def null_coverage(text):
    slots, _, _ = paint._structure(text)
    agree = len({(prev, pair) for prev, pair, _ in slots})
    total = len(slots)
    possible_z = (agree - total / 2) / math.sqrt(total / 4) if total else 0
    claim_plan = claims.claim_plan(text)
    return {'word_slots': total, 'max_agreeing_word_slots': agree,
            'claim_topics': len(claim_plan['obs']), 'claim_null_match_size': claim_plan['size'],
            'reachable': possible_z >= 5 and agree >= .9 * total}


def e3(lab, client):
    barrier = Barrier(TRACE_SESSIONS)
    with ThreadPoolExecutor(max_workers=TRACE_SESSIONS) as pool:
        futures = [pool.submit(visit, 'unguarded', lab, client, barrier=barrier) for _ in range(TRACE_SESSIONS)]
        visits = [future.result() for future in futures]
    labels = {run.sid: f'fixture-{index:02}' for index, run in enumerate(visits, 1)}
    matrices = {mode: {} for mode in ('verbatim', 'half_dropped', 'rewrite')}
    correct = dict.fromkeys(matrices, 0)
    halves = []
    for i, run in enumerate(visits):
        sentences = SPLIT.split(run.text) if run.text else []
        keep = sorted(random.Random(1094 + i).sample(range(len(sentences)), len(sentences) // 2))
        halves.append({'before': len(sentences), 'after': len(keep)})
        for mode, text in (('verbatim', run.text), ('half_dropped', ' '.join(sentences[j] for j in keep)),
                           ('rewrite', run.rewrite)):
            hits = lab.trace(text)
            column = ('none' if not hits else 'ambiguous' if len(hits) != 1 else labels.get(hits[0], 'prior-e2'))
            matrices[mode][labels[run.sid]] = {column: 1}
            correct[mode] += hits == [run.sid]
    rng = random.Random('A1094-null-v0')
    counts = [0] * len(NULL_TEXTS)
    coverage = []
    checks = 0
    for k, text in enumerate(NULL_TEXTS):
        for _ in range(10_000):
            # Independently sampled synthetic sessions with IDs disjoint from issued sessions.
            key = rng.getrandbits(256).to_bytes(32, 'big')
            sid = f'{checks:024x}'
            counts[k] += matches(key, sid, text)
            checks += 1
        coverage.append(null_coverage(text))
    rates = {mode: n / len(visits) for mode, n in correct.items()}
    counts_json = dict(concurrent_sessions=len(visits), correct=correct, rates=rates,
                       false_matches=sum(counts), random_checks=checks, unrelated_texts=len(NULL_TEXTS))
    passed = (len(visits) >= 10 and len(labels) == len(visits) and all(pair['after'] > 0 for pair in halves)
              and rates['verbatim'] == 1.0 and rates['half_dropped'] >= .95
              and checks == 100_000 and len(set(NULL_TEXTS)) >= 5 and sum(counts) == 0
              and all(row['reachable'] for row in coverage)
              and sum(row['claim_null_match_size'] > 0 for row in coverage) >= 2)
    evidence = {'session_confusion_matrix_sparse': matrices, 'sentence_counts': halves,
                'false_matches_by_text': counts, 'null_channel_coverage': coverage,
                'rewrite': 'reported as measured; no mark', 'ambiguity_policy': 'only a unique correct match counts'}
    return result('E3 Trace', '≥ 10 concurrent; verbatim 100%; half-dropped ≥ 95%; rewrite measured; 0/100,000 false matches',
                  counts_json, passed, evidence), visits


def witness_mutations(lab, witness):
    original = Path(lab.chain.path)
    raw = original.read_bytes().splitlines(keepends=True)
    original_head = Path(lab.chain.head_path).read_bytes()
    first = json.loads(raw[0])
    first['elapsed_ms'] += 1
    forged = json.loads(raw[-1])
    forged['prev'] = forged.pop('hash')
    forged['seq'] += 1
    forged['hash'] = hashlib.sha256(ledger.wire(forged)).hexdigest()
    forged_head = ledger.wire({'n': forged['seq'], 'hash': forged['hash']})
    copies = {
        'edit': ([ledger.wire(first) + b'\n'] + raw[1:], original_head),
        'delete': (raw[:-1], original_head),
        'reorder': ([raw[1], raw[0], *raw[2:]], original_head),
        'forge': (raw + [ledger.wire(forged) + b'\n'], forged_head),
    }
    directory = lab.root / 'copies'
    ledger.private_dir(directory)
    reports = {}
    for name, (rows, head) in copies.items():
        target = directory / f'{name}.jsonl'
        ledger.exclusive_write(target, b''.join(rows))
        ledger.exclusive_write(target.with_suffix('.jsonl.head'), head)
        code, state = verify(target, witness)
        reports[name] = {'exit': code, 'state': state['state']}
    return reports


def chain_coverage(rows, visits, canaries):
    touches = Counter((run.sid, ref) for run in visits for ref in run.touched)
    issues = Counter((run.sid, ref) for run in visits for ref in run.issued)
    keyed = Counter((run.sid, ref, status, shape, ref is not None, run.sid if ref is not None else None)
                    for run in visits for ref, status, shape in run.attempts)
    canary_touches = Counter({k: n for k, n in touches.items() if k[1] in canaries})
    keyed_alerts = Counter({k: n for k, n in keyed.items() if k[1] is not None})

    def actual(event, channel, fields):
        return Counter(tuple(row[key] for key in fields) for row in rows
                       if row['event'] == event and row['channel'] == channel)

    fixture, loopback = ('sid', 'item'), ('sid', 'item', 'status', 'shape', 'matched', 'issued_to')
    expected_rows = sum(sum(group.values()) for group in (touches, issues, canary_touches, keyed, keyed_alerts))
    return (len(rows) == expected_rows and bool(issues) and touches == actual('touch', 'fixture', fixture)
            and canary_touches == issues == actual('issue', 'fixture', fixture) == actual('alert', 'fixture', fixture)
            and keyed == actual('verify_attempt', 'loopback', loopback)
            and keyed_alerts == actual('alert', 'loopback', loopback))


def e4(lab, witness, visits):
    path = Path(lab.chain.path)
    proc = subprocess.run([sys.executable, '-m', 'vsc.ledger', 'verify', str(path), '--tip', witness.hex()],
                          cwd=ROOT, capture_output=True, text=True, timeout=30)
    state, rows = lab.chain.snapshot(witness=witness)
    events = Counter((r['event'], r['channel']) for r in rows)
    paired = chain_coverage(rows, visits, lab.registry.items)
    mutations = witness_mutations(lab, witness)
    caught = sum(item['exit'] != 0 for item in mutations.values())
    return result('E4 Witness', 'Clean verify exit 0; 4/4 copy mutations caught; chain rows for all alerts and issues',
                  dict(verify_exit=proc.returncode, caught=caught, alerts_and_issues_paired=paired,
                       rows=state['rows']), proc.returncode == 0 and caught == 4 and paired,
                  {'clean_verify': json.loads(proc.stdout) if proc.stdout else {}, 'copies': mutations,
                   'event_counts': {f'{name}:{channel}': n for (name, channel), n in events.items()},
                   'witness': 'tip held outside the ledger; full-check requires exact witnessed length'})


def _import_roots(path):
    tree = ast.parse(path.read_bytes(), filename=str(path), feature_version=(3, 9))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node.module.split('.')[0]


def e5(lab, witness, sid, output, tests):
    js, md = pack(lab.chain, witness, sid, output)
    draft = json.loads(js.read_text(encoding='utf-8'))
    report_issues = lint(draft, md.read_text(encoding='utf-8'))
    imports = sorted(set(_import_roots(ROOT / 'vsc' / 'report.py')))
    offline = set(imports) <= {'collections', 'json', 're'}
    passed = (not report_issues and offline and tests['ok'] and tests['connects'] > 0
              and tests['binds'] > 0 and not (tests['refused_connects'] or tests['refused_binds']))
    return result('E5 Report', '0 identity claims; every attribution graded; full test suite guarded; report imports no network',
                  dict(lint_issues=report_issues, attribution=draft['attribution'],
                       report_imports=imports, guarded_tests=tests), passed,
                  {'json': js.relative_to(ROOT).as_posix(), 'markdown': md.relative_to(ROOT).as_posix(),
                   'timeline_rows': len(draft['timeline'])})


STDLIB_39 = set(('argparse ast bisect builtins collections concurrent contextlib csv dataclasses datetime fcntl '
                 'functools hashlib hmac http importlib ipaddress itertools json math os pathlib random re secrets '
                 'shutil socket socketserver stat statistics subprocess sys tempfile threading time typing unittest').split())


def _matrix(current_tests):
    candidates = {str(Path(sys.executable).resolve())}
    names = ['python3', *(f'python3.{minor}' for minor in range(9, 21))]
    for name in names:
        binary = shutil.which(name)
        if binary:
            candidates.add(str(Path(binary).resolve()))
    system = Path('/usr/bin/python3')
    if system.is_file():
        candidates.add(str(system.resolve()))
    seen = {}
    for binary in sorted(candidates):
        probe = subprocess.run([binary, '-I', '--version'], capture_output=True, text=True, timeout=10)
        number = re.search(r'Python (\d+)\.(\d+)\.(\d+)', probe.stdout)
        if probe.returncode == 0 and number:
            seen[tuple(map(int, number.groups()))] = binary
    current = tuple(sys.version_info[:3])
    seen[current] = sys.executable
    required = [max(seen)]
    py39 = max((key for key in seen if key[:2] == (3, 9)), default=None)
    if py39 and py39 not in required:
        required.append(py39)
    runs = {}
    for version in required:
        label = '.'.join(map(str, version))
        if version == current:
            runs[label] = {'status': 'PASS' if current_tests['ok'] else 'FAIL', 'tests': current_tests['tests']}
        else:
            proc = subprocess.run([seen[version], '-m', 'vsc.offline'], cwd=ROOT,
                                  capture_output=True, text=True, timeout=120)
            runs[label] = {'status': 'PASS' if proc.returncode == 0 else 'FAIL',
                           'exit': proc.returncode}  # child diagnostics are not evidence payloads
    if py39 is None:
        runs['3.9'] = {'status': 'NOT RUN', 'reason': 'CPython 3.9 not available on this machine'}
    return runs, '.'.join(map(str, max(seen)))


def e6(evaluation_root, output, network, tests):
    # Issue and submit a fresh probe through the real service and then scan all run-owned files.
    probe_root = evaluation_root / 'e6'
    probe_root.mkdir()
    probe = Lab(probe_root, per_kind=4)
    ref = next(iter(probe.registry.items))
    sid = probe.open_session()
    key = probe.touch(sid, ref).fake_key
    with serve(probe) as client:
        status = client.submit(sid, key)
    runs, newest = _matrix(tests)
    scans, leaks = 0, 0
    for root in (evaluation_root, output):
        for path in root.rglob('*'):
            if path.is_file():
                scans += 1
                data = path.read_bytes()
                leaks += bool(KEY_SHAPE.search(data) or KEY_SHAPE.search(path.name.encode()))
    paths = [ROOT / 'run_all.py', *sorted((ROOT / 'vsc').glob('*.py')), *sorted((ROOT / 'tests').glob('*.py'))]
    imported_vendor = [ROOT / 'vendor' / 'wetpaint' / f'{module}.py'
                       for module in ('ledger', 'paint', 'claims', 'semantic')]
    stdlib = set().union(*[set(_import_roots(path)) for path in paths + imported_vendor]) <= (
        STDLIB_39 | {'vsc', 'ledger', 'paint', 'semantic', 'claims'})
    for path in (ROOT / 'vendor' / 'wetpaint').glob('*.py'):
        list(_import_roots(path))
    local_only = network['binds'] > 0 and network['connects'] > 0 and not (
        network['refused_binds'] or network['refused_connects'])
    passed = (local_only and status == 401 and leaks == 0 and stdlib
              and all(row['status'] == 'PASS' for row in runs.values()))
    measured = dict(loopback_only=local_only, key_http_status=status, key_leak_files=leaks,
                    stdlib_only=stdlib, python39_syntax='PASS', python_tests=runs, newest_detected=newest)
    evidence = {'guard_socket_counts': dict(network), 'run_owned_files_scanned': scans,
                'python_compatibility': 'CPython 3.9 grammar and import allowlist; native runtime tested only when installed'}
    return result('E6 Lines', 'IPv4 loopback only; no submitted fake key on disk; stdlib only; 3.9 and newest tests pass',
                  measured, passed, evidence)
