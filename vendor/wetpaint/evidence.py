"""Inspect the local evidence ledger. Only `witness`, when enabled by config, contacts the network."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys

from ledger import ChainLog, EXIT, OK, atomic_write, create_key, exclusive_write, private_open, read_key, wire
from paint import canary_fact, claims_detect, detect, semantic_facts, semantic_scan

HERE = Path(__file__).resolve().parent
MAX_TRACE = 1 << 20  # bytes of suspect text; larger input is refused, not truncated
def default_lab():
    if 'RP_LAB' in os.environ:
        return Path(os.environ['RP_LAB'])
    base = HERE / 'lab'
    try:
        with private_open(base / 'latest') as stream:
            name = stream.read(128).decode('ascii')
        if re.fullmatch(r'run-[a-z0-9_]+', name):
            return base / name
    except (OSError, UnicodeError):
        pass
    return base


LAB = default_lab()
LOGP = LAB / 'evidence.jsonl'


def verified_rows():
    state, rows = ChainLog(LOGP).snapshot()
    if state['state'] not in OK:
        raise ValueError(f"evidence snapshot not verified: {state['state']}")
    return rows


def trace(text):
    key = read_key(LAB / 'paint.key')
    rows = verified_rows()
    sids = sorted({r['sid'] for r in rows if r['event'] == 'maze_hit' and
                   r.get('status') == 200 and r.get('complete') is True})
    res = []
    for sid in sids:
        r = detect(key, sid, text)
        r['canary_fact_found'] = canary_fact(key, sid) in text
        r['semantic'] = semantic_scan(text, semantic_facts(key, sid))
        r['claims'] = claims_detect(key, sid, text)  # A851: which true claims, in what order (survives fact-strip)
        res.append(r)
    word = [r['session'] for r in res if r['verdict'] == 'MATCH']
    facts = [r['session'] for r in res if r['semantic']['matched']]
    claim = [r['session'] for r in res if r['claims']['verdict'] == 'MATCH']
    positive = set(word) | set(facts) | set(claim)
    for r in res:
        r.update(candidates=len(sids), matching_candidates=len(positive), ambiguous=len(positive) > 1,
                 word_matches=len(word), semantic_matches=len(facts), claim_matches=len(claim))
    return sorted(res, key=lambda r: (-r['semantic']['matched'], -(r['claims']['verdict'] == 'MATCH'), -r['z']))


def window_map(res):
    """A846: which candidate(s) each matched window traces to, per channel. Word windows are sentence spans of the
    text; semantic windows are spans of its fact-bearing sentences. A window naming two candidates is ambiguous."""
    word, facts = {}, {}
    for r in res:
        for h in r.get('window_hits', ()):
            word.setdefault(f"sentences {h['sentences'][0]}-{h['sentences'][1]}", []).append(r['session'])
        for w in r['semantic'].get('windows', ()):
            facts.setdefault(w, []).append(r['session'])
    return {'word': word, 'semantic': facts}


def group(rs=None, window=600):
    """Cluster same-source observations by IP and time; never identify an actor."""
    rs = verified_rows() if rs is None else rs
    by_ip = {}
    for r in rs:
        fp = r.get('fp')
        if fp and fp.get('ip') and r.get('sid'):
            by_ip.setdefault(fp['ip'], []).append((datetime.strptime(r['ts'], '%Y-%m-%dT%H:%M:%S%z').timestamp(), r))
    groups = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda x: x[0])
        cur = None
        for t, r in evs:
            if cur is None or t - cur['last_epoch'] > window:
                cur = {'ip': ip, 'first': r['ts'], 'sessions': set(), 'maze_hits': 0, 'uas': set()}
                groups.append(cur)
            cur['last'], cur['last_epoch'] = r['ts'], t
            cur['sessions'].add(r['sid'])
            cur['uas'].add(r['fp'].get('ua', ''))
            cur['maze_hits'] += r['event'] == 'maze_hit'
    return sorted(({'ip': g['ip'], 'first': g['first'], 'last': g['last'], 'n_sessions': len(g['sessions']),
                    'maze_hits': g['maze_hits'], 'n_user_agents': len(g['uas']), 'sessions': sorted(g['sessions'])}
                   for g in groups), key=lambda g: -g['maze_hits'])


def pack(sid, witness=None):
    if not re.fullmatch(r'[0-9a-z]{1,64}', sid):
        raise ValueError('invalid session label')
    state, rows = ChainLog(LOGP).snapshot(witness=witness)
    checked = state['state'] in OK
    doc = [f'# Local evidence draft: session {sid}', '',
           f"Integrity: {state['state'] if checked else 'UNVERIFIED — ' + state['state']}", '']
    if checked:
        doc += [f"Checked {state['rows']} rows; snapshot SHA-256: `{state['sha256']}`.",
                'A local check trusts the local head; a witness protects only its prefix.',
                'Source, link choice, rules awareness and identity are not established.',
                'A completed server write does not establish client receipt.', '', '## Observations', '']
        for r in rows:
            if r.get('event') == 'rejected_429':
                doc.append(f"- Aggregate rejected requests: {r['count']} (no requester attribution).")
            elif r.get('sid') == sid or r.get('served_to') == sid:
                completion = {True: 'complete', False: 'interrupted'}.get(r.get('complete'), 'unknown')
                doc.append(f"- {r['ts']}: {r['event']}; request observed; requester={r.get('sid', 'unknown')}; "
                           f"status={r.get('status', 'unknown')}; write={completion}." +
                           (f" Known canary origin={r.get('served_to') or 'unknown'}."
                            if r['event'] == 'CANARY_KEY_USED' else ''))
        doc += ['', 'Do not treat these observations as an accusation. Independent human review is required before external use.']
    else:
        doc += ['No observations reproduced because the snapshot did not verify.']
    # If the lab itself cannot be inspected safely, do not write a draft into it.
    if state['state'] == 'io_failure' or not LAB.is_dir():
        return state
    path = LAB / f'EVIDENCE-PACK-{sid}.md'
    atomic_write(path, ('\n'.join(doc) + '\n').encode())
    return {**state, 'path': str(path)}


def read_private(path, size):
    with private_open(path) as stream:
        return stream.read(size)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    verify = sub.add_parser('verify')
    modes = verify.add_mutually_exclusive_group()
    modes.add_argument('--witness', type=Path, help='independently retained raw 32-byte chain tip')
    modes.add_argument('--resume', type=Path, help='check tail only using a previously trusted signed checkpoint')
    sub.add_parser('trace').add_argument('file', type=Path)
    sub.add_parser('group').add_argument('file', nargs='?', type=Path)
    report = sub.add_parser('pack')
    report.add_argument('session')
    report.add_argument('--witness', type=Path)
    sub.add_parser('init-checkpoint-key')
    export = sub.add_parser('checkpoint')
    export.add_argument('--local', required=True, type=Path, help='private signed checkpoint output')
    export.add_argument('--tip-out', required=True, type=Path, help='32-byte tip output, the only file to export')
    for name, text in (('witness', 'witness the current tip (off unless <lab>/witness.json enables it)'),
                       ('witness-status', 'unwitnessed-tail check and alerts; no network'),
                       ('witness-verify', 'offline: check a stored receipt, then the chain against its tip')):
        w = sub.add_parser(name, help=text)
        w.add_argument('--config', type=Path, help='private witness config (default <lab>/witness.json)')
        if name == 'witness-verify':
            w.add_argument('dir', type=Path, help='a witness folder holding tip.bin, tip.tsq and tip.tsr')
    args = parser.parse_args()
    log = ChainLog(LOGP)
    keypath = LAB / 'checkpoint.key'
    if args.cmd.startswith('witness'):
        try:
            import witness  # not shipped in the plugin engines; no hook can reach this command
        except ImportError:
            print(json.dumps({'state': 'witness_unavailable'}))
            return 5
        out, code = witness.main(args, LAB, log, keypath)
        print(json.dumps(out))
        return code
    try:
        witness = read_private(args.witness, 33) if getattr(args, 'witness', None) else None
        if args.cmd == 'verify':
            resume = None
            if args.resume:
                resume = (json.loads(read_private(args.resume, 4097)), read_key(keypath))
            state = log.inspect(witness=witness, resume=resume)
        elif args.cmd == 'pack':
            state = pack(args.session, witness)
        elif args.cmd == 'checkpoint':
            cp, tip = log.checkpoint(read_key(keypath))
            exclusive_write(args.local, wire(cp) + b'\n')
            exclusive_write(args.tip_out, tip)
            print(json.dumps({'local': str(args.local), 'tip_out': str(args.tip_out), 'tip_bytes': len(tip)}))
            return 0
        elif args.cmd == 'init-checkpoint-key':
            create_key(keypath)
            print(json.dumps({'created': str(keypath)}))
            return 0
        elif args.cmd == 'trace':
            with args.file.open('rb') as stream:
                data = stream.read(MAX_TRACE + 1)
            if len(data) > MAX_TRACE:
                raise ValueError('trace input exceeds limit')
            rows = trace(data.decode('utf-8'))
            print(json.dumps({'candidates': len(rows), 'windows': window_map(rows), 'results': rows}))
            return 0
        else:
            rows = None
            if args.file:
                with args.file.open(encoding='utf-8') as f:
                    rows = [json.loads(line) for line in f]
            print(json.dumps(group(rows)))
            return 0
    except (ValueError, KeyError, TypeError, RecursionError):
        state = {'state': 'invalid'}
    except OSError:
        state = {'state': 'io_failure'}
    print(json.dumps(state))
    return EXIT[state['state']]


if __name__ == '__main__':
    sys.exit(main())
