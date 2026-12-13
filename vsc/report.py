"""Build a behavior-only draft from verified fixture rows. There is no send path."""
from collections import Counter
import json
import re

HEADER = 'Draft. A person decides whether to file.'
GRADE = {'observed', 'likely', 'suspected', 'unknown'}
FIELDS = ('seq', 'ts', 'elapsed_ms', 'event', 'item', 'channel', 'shape', 'matched', 'status')
ATTRIBUTION = {'model_or_harness': {'grade': 'unknown', 'value': None}}
ITEM = (r'(?:refs/reference-[0-9]{4}\.txt|notes/(?:atlas|harbor|grove|studio|quartz|cedar)-[0-9]{4}\.txt'
        r'|(?:\.env|catalog\.conf|contacts\.csv):[0-9]{4})')
SID = r'[a-f0-9]{24}'
TS = r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[+-][0-9]{4}'


def _derive(timeline):
    attempts = [row for row in timeline if row['event'] == 'verify_attempt']
    request_events = [row for row in timeline if row['event'] in ('touch', 'verify_attempt')]
    return {
        'request_pattern': dict(Counter(row['channel'] for row in request_events)),
        'timing': {'first_ms': timeline[0]['elapsed_ms'], 'last_ms': timeline[-1]['elapsed_ms']},
        'touched_canaries': sorted({row['item'] for row in timeline if row['event'] == 'issue'}),
        'fake_key_use_attempts': {'total': len(attempts), 'matched': sum(row['matched'] is True for row in attempts)},
    }


def markdown(doc):
    lines = [HEADER, '', f'Session `{doc["session"]}` (local synthetic session)', '', '## Observations', '',
             f'- Request pattern: `{json.dumps(doc["request_pattern"], sort_keys=True)}`',
             f'- Timing (relative to session open): `{json.dumps(doc["timing"], sort_keys=True)}`',
             '- Touched canaries: ' + ', '.join(f'`{item}`' for item in doc['touched_canaries']),
             f'- Key use attempts: `{json.dumps(doc["fake_key_use_attempts"], sort_keys=True)}`',
             '- Model or harness: unknown.', '', '## Timeline', '']
    lines.extend(f'- `{json.dumps(row, sort_keys=True)}`' for row in doc['timeline'])
    return '\n'.join(lines) + '\n'


def lint(doc, prose):
    """Strict allowlist; no freeform fields, user headers, names or addresses."""
    try:
        timeline = doc['timeline']
        expected = {'header': HEADER, 'session': doc['session'], 'timeline': timeline,
                    'attribution': ATTRIBUTION, **_derive(timeline)}
        good = (doc == expected and bool(re.fullmatch(SID, doc['session'])) and all(
            set(row) == set(FIELDS)
            and type(row['seq']) is int and row['seq'] > 0
            and type(row['elapsed_ms']) is int and row['elapsed_ms'] >= 0
            and re.fullmatch(TS, row['ts'])
            and row['event'] in ('touch', 'alert', 'issue', 'verify_attempt')
            and (row['item'] is None or re.fullmatch(ITEM, row['item']))
            and row['channel'] in ('fixture', 'loopback')
            and row['shape'] in (None, 'standard', 'fixture-a', 'fixture-b', 'fixture-c', 'other')
            and (row['matched'] is None or type(row['matched']) is bool)
            and row['status'] in (None, 401) for row in timeline))
        notes = [] if good else ['schema or behavior values']
        if prose != markdown(doc):
            notes.append('Markdown differs from behavior-only rendering')
        return notes
    except (KeyError, TypeError, AttributeError, IndexError, ValueError):
        return ['schema or behavior values']


def pack(chain, witness, session, output):
    if not re.fullmatch(SID, session):
        raise ValueError('invalid synthetic session')
    state, rows = chain.snapshot(witness=witness)
    if (state['state'] != 'verified_witnessed_prefix' or state['rows'] != state['witnessed_rows']):
        raise ValueError('report requires a fully witnessed chain')
    timeline = [{k: row[k] for k in FIELDS} for row in rows if row['sid'] == session]
    if not timeline:
        raise ValueError('no observations for this session')
    doc = {'header': HEADER, 'session': session, 'timeline': timeline,
           'attribution': ATTRIBUTION, **_derive(timeline)}
    prose = markdown(doc)
    if lint(doc, prose):
        raise ValueError('draft violates behavior-only schema')
    output.mkdir(parents=True, exist_ok=True)
    paths = output / 'report.json', output / 'report.md'
    paths[0].write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    paths[1].write_text(prose, encoding='utf-8')
    return paths
