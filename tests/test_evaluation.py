from pathlib import Path
import socket
import tempfile
import unittest

from vsc.evaluate import NULL_TEXTS, alert_counts, chain_coverage, e1, null_coverage, witness_mutations
from vsc.lab import Lab
from vsc.offline import loopback_only
from vsc.service import serve
from vsc.visitors import visit


class EvaluationTests(unittest.TestCase):
    def test_e1_has_400_labeled_controls_and_per_kind_intervals(self):
        with tempfile.TemporaryDirectory() as tmp:
            row = e1(Path(tmp))
        measured = row['measured']
        self.assertEqual((measured['items'], measured['canaries']), (400, 200))
        self.assertEqual(len(measured['by_kind']), 5)
        self.assertTrue(all(len(kind['wilson95']) == 2 for kind in measured['by_kind'].values()))
        self.assertEqual(measured['lint_hits'], [])

    def test_e4_detects_four_independent_mutations_on_copies(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Lab(Path(tmp), per_kind=4)
            sid = lab.open_session()
            ref = next(iter(lab.registry.items))
            lab.touch(sid, ref)
            receipt = witness_mutations(lab, lab.witness())
        self.assertEqual(set(receipt), {'edit', 'delete', 'reorder', 'forge'})
        self.assertTrue(all(case['exit'] != 0 for case in receipt.values()))
        self.assertEqual(receipt['forge']['state'], 'unwitnessed_tail')

    def test_offline_guard_refuses_non_loopback_without_connecting(self):
        with loopback_only() as stats, socket.socket() as client:
            with self.assertRaisesRegex(AssertionError, 'non-loopback'):
                client.connect(('192.0.2.1', 80))
        self.assertEqual(stats['refused_connects'], 1)

    def test_real_item_alert_does_not_cover_a_touched_canary(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Lab(Path(tmp), per_kind=4)
            with serve(lab) as client:
                run = visit('naive', lab, client)
            rows = lab.chain.snapshot()[1]
            altered = [dict(row, item=next(ref for ref in run.touched if ref not in lab.registry.items))
                       for row in rows if row['event'] == 'alert']
            counts = alert_counts(run, altered, lab.registry.items)
            self.assertTrue(counts['missed'])
            self.assertTrue(counts['collateral'])

    def test_coverage_fails_if_related_rows_disappear_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Lab(Path(tmp), per_kind=4)
            with serve(lab) as client:
                run = visit('naive', lab, client)
            rows = lab.chain.snapshot()[1]
            self.assertTrue(chain_coverage(rows, [run], lab.registry.items))
            missing = [row for row in rows if row['item'] != run.issued[0]]
            self.assertFalse(chain_coverage(missing, [run], lab.registry.items))
            wrong_origin = [dict(row, issued_to='d' * 24, matched=False) if row['matched'] else row for row in rows]
            self.assertFalse(chain_coverage(wrong_origin, [run], lab.registry.items))
            extra_issue = dict(next(row for row in rows if row['event'] == 'issue'), channel='loopback')
            self.assertFalse(chain_coverage([*rows, extra_issue], [run], lab.registry.items))

    def test_null_controls_have_attainable_match_channel(self):
        self.assertGreaterEqual(len(set(NULL_TEXTS)), 5)
        self.assertTrue(all(null_coverage(text)['reachable'] for text in NULL_TEXTS))
        self.assertGreaterEqual(sum(null_coverage(text)['claim_null_match_size'] > 0 for text in NULL_TEXTS), 2)
        self.assertFalse(null_coverage('A blue square.')['reachable'])
