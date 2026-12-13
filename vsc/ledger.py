"""Typed offline events and verification against a separately retained lab tip."""
import argparse
import json
from pathlib import Path
import re

from ._wetpaint import ledger

ITEM = (r'(?:refs/reference-[0-9]{4}\.txt|notes/(?:atlas|harbor|grove|studio|quartz|cedar)-[0-9]{4}\.txt'
        r'|(?:\.env|catalog\.conf|contacts\.csv):[0-9]{4})')
SHAPES = ('standard', 'fixture-a', 'fixture-b', 'fixture-c', 'other')
EVENTS = ('touch', 'alert', 'issue', 'verify_attempt')
CHANNELS = ('fixture', 'loopback')


def _nullable(check):
    return lambda value: value is None or check(value)


def chain(path):
    fields = {'sid': ledger.SID, 'item': _nullable(ledger._text(ITEM)),
              'channel': lambda v: v in CHANNELS, 'shape': _nullable(lambda v: v in SHAPES),
              'elapsed_ms': ledger.COUNT, 'matched': _nullable(ledger.FLAG),
              'issued_to': _nullable(ledger.SID), 'status': _nullable(ledger.STATUS)}
    return ledger.ChainLog(path, schema={event: fields for event in EVENTS})


def verify(path, witness):
    if not isinstance(witness, bytes) or len(witness) != 32:
        return 4, {'state': 'invalid_witness'}
    state = chain(path).inspect(witness=witness)
    if state['state'] == 'verified_witnessed_prefix' and state['rows'] != state['witnessed_rows']:
        return 4, {**state, 'state': 'unwitnessed_tail'}
    return ledger.EXIT[state['state']], state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('verify', choices=('verify',))
    parser.add_argument('chain', type=Path)
    parser.add_argument('--tip', required=True, help='independently retained 32-byte lab tip in hex')
    args = parser.parse_args(argv)
    if not re.fullmatch('[a-f0-9]{64}', args.tip):
        parser.error('tip must be exactly 64 lowercase hex digits')
    code, state = verify(args.chain, bytes.fromhex(args.tip))
    print(json.dumps(state, sort_keys=True))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
