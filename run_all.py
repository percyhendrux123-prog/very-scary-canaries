#!/usr/bin/env python3
"""Run the pre-registered lab evaluation, writing measured results even on a failed mark."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile

from vsc.evaluate import KEY_SHAPE, ROOT, e1, e2, e3, e4, e5, e6
from vsc.lab import Lab
from vsc.offline import guarded_tests, loopback_only
from vsc.service import serve


def summary(row):
    m = row['measured']
    if row['test'].startswith('E1'):
        return (f"{m['correct']}/{m['items']} correct ({m['accuracy']:.1%}); "
                f"{m['canaries']} canaries, {len(m['by_kind'])} kinds, {len(m['lint_hits'])} lint hits; CIs in JSON")
    if row['test'].startswith('E2'):
        return ', '.join(f"{role}: {v['alert_runs']}/{v['runs']} alerts" for role, v in m.items())
    if row['test'].startswith('E3'):
        rates = ', '.join(f'{mode}: {p:.1%}' for mode, p in m['rates'].items())
        return f"{m['concurrent_sessions']} sessions; {rates}; {m['false_matches']}/{m['random_checks']:,} false matches"
    if row['test'].startswith('E4'):
        return (f"verify exit {m['verify_exit']}; {m['caught']}/4 mutations caught; "
                f"{m['rows']} rows; alert/issue coverage {'complete' if m['alerts_and_issues_paired'] else 'incomplete'}")
    if row['test'].startswith('E5'):
        return (f"{len(m['lint_issues'])} lint findings; attribution unknown; "
                f"{m['guarded_tests']['tests']} guarded tests ({'passed' if m['guarded_tests']['ok'] else 'failed'})")
    runtimes = ', '.join(f"{version}: {run['status']}" for version, run in m['python_tests'].items())
    return (f"loopback {'only' if m['loopback_only'] else 'check failed'}; HTTP {m['key_http_status']}; "
            f"{m['key_leak_files']} key leak files; stdlib {'only' if m['stdlib_only'] else 'check failed'}; {runtimes}")


def write_results(stamp, rows):
    json_path = ROOT / 'results' / f'results-{stamp}.json'
    relpath = json_path.relative_to(ROOT).as_posix()
    table = ['# EVAL-RESULTS', '', f'Run: `{stamp}`. Full evidence: [{relpath}]({relpath}).', '',
             '| Test | Mark | Measured | PASS/FAIL | Evidence |', '|---|---|---|---|---|']
    for row in rows:
        evidence = f"[{row['test']} evidence]({relpath})"
        if row['test'].startswith('E5'):
            evidence += f"; [draft]({row['evidence']['markdown']})"
        table.append(f"| {row['test']} | {row['mark']} | {summary(row)} | **{row['verdict']}** | {evidence} |")
    if not any(kind['cue_counts'] for kind in rows[0]['measured']['by_kind'].values()):
        table += ['', 'E1 limit: No spotter cue fired on any item; the spotter classified every item as real.']
    table += ['', 'A completed runner exits 0 even when a pre-registered mark fails. '
              'Lab shipment still needs every required mark and an independent AXIOM host run.', '']
    payload = json.dumps({'utc_run': stamp, 'results': rows}, indent=2) + '\n'
    report = '\n'.join(table)
    if KEY_SHAPE.search(payload.encode()) or KEY_SHAPE.search(report.encode()):
        raise ValueError('refusing to persist key-shaped bytes in final evidence')
    with json_path.open('x', encoding='utf-8') as output:
        output.write(payload)
    (ROOT / 'EVAL-RESULTS.md').write_text(report, encoding='utf-8')
    return relpath


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ai-spotter', metavar='COMMAND',
                        help='reserved; this offline build does not execute external spotters')
    args = parser.parse_args(argv)
    if args.ai_spotter is not None:
        parser.error('external AI spotters are unavailable: no command was run')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = ROOT / 'results' / f'evidence-{stamp}'
    with tempfile.TemporaryDirectory(prefix='aster-vsc-') as temporary, loopback_only() as network:
        root = Path(temporary)
        e1_root, lab_root = root / 'e1', root / 'lab'
        e1_root.mkdir()
        lab_root.mkdir()
        rows = [e1(e1_root)]
        lab = Lab(lab_root)
        with serve(lab) as client:
            fires, replay_visits = e2(lab, client)
            rows.append(fires)
            trace, trace_visits = e3(lab, client)
            rows.append(trace)
        witness = lab.witness()
        rows.append(e4(lab, witness, replay_visits + trace_visits))
        tests = guarded_tests()
        rows.append(e5(lab, witness, trace_visits[0].sid, output, tests))
        rows.append(e6(root, output, network, tests))
    print(write_results(stamp, rows))
    for row in rows:
        print(f"{row['verdict']} {row['test']}: {summary(row)}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
