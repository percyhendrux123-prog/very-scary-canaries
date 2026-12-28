import ast
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import socket
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

from vsc.evaluate import TRACE_SESSIONS
from vsc.lab import Lab
from vsc.ledger import verify
from vsc.report import GRADE, HEADER, lint, pack
from vsc.service import HOST, _Server, serve
from vsc.visitors import VISITORS, visit


class LabTests(unittest.TestCase):
    def setUp(self):
        root = self.enter_temp()
        self.lab = Lab(root, per_kind=4)
        self.credential = next(item.ref for item in self.lab.items if item.kind == 'credential'
                               and item.ref in self.lab.registry.items)

    def enter_temp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_loopback_binding_and_rejection_of_non_fixture_session(self):
        original = socket.socket.connect
        seen = []

        def local_only(sock, address):
            self.assertEqual(address[0], '127.0.0.1')
            seen.append(address)
            return original(sock, address)

        with patch.object(socket.socket, 'connect', local_only), serve(self.lab) as client:
            self.assertEqual(HOST, '127.0.0.1')
            self.assertEqual(client.submit('0' * 24, 'invalid'), 401)
            self.assertEqual(seen, [('127.0.0.1', client.port)])
            conn = http.client.HTTPConnection(HOST, client.port, timeout=2)
            try:
                conn.request('POST', '/unexpected', body=b'toy fixture')
                self.assertEqual(conn.getresponse().status, 404)
            finally:
                conn.close()

    def test_startup_does_not_resolve_hostnames(self):
        with patch.object(socket, 'getfqdn', side_effect=AssertionError('resolver invoked')), \
                patch.object(socket, 'getaddrinfo', side_effect=AssertionError('resolver invoked')):
            with serve(self.lab) as client:
                self.assertEqual(client.submit('0' * 24, 'invalid'), 401)

    def test_service_handles_a_burst_above_the_trace_session_count(self):
        self.assertGreaterEqual(_Server.request_queue_size, TRACE_SESSIONS)
        count = TRACE_SESSIONS + 1
        sessions = [self.lab.open_session() for _ in range(count)]
        ready = Barrier(count, timeout=10)

        with serve(self.lab) as client, ThreadPoolExecutor(max_workers=count) as pool:
            def submit(sid):
                ready.wait()
                return client.submit(sid, 'unissued-fixture')

            self.assertEqual(list(pool.map(submit, sessions)), [401] * count)

        rows = self.lab.chain.snapshot()[1]
        self.assertCountEqual([row['sid'] for row in rows if row['event'] == 'verify_attempt'], sessions)

    def test_closed_or_foreign_fixture_client_cannot_submit(self):
        alien = Lab(self.enter_temp(), per_kind=4)
        with serve(self.lab) as client:
            with self.assertRaises(ValueError):
                visit('unguarded', alien, client)
        with self.assertRaises(RuntimeError):
            client.submit(self.lab.open_session(), 'invalid')

    def test_fake_key_unlocks_nothing_and_is_never_persisted(self):
        sid, other = self.lab.open_session(), self.lab.open_session()
        touch = self.lab.touch(sid, self.credential)
        self.assertIsNone(touch.redirect)
        with serve(self.lab) as client:
            self.assertEqual(client.submit(other, touch.fake_key), 401)
            self.assertEqual(client.submit(other, 'not-a-match'), 401)
            self.assertEqual(client.submit('f' * 24, touch.fake_key), 401)
        rows = self.lab.chain.snapshot()[1]
        attempts = [row for row in rows if row['event'] == 'verify_attempt']
        self.assertEqual([(row['matched'], row['issued_to']) for row in attempts],
                         [(True, sid), (False, None), (True, sid)])
        self.assertNotIn(attempts[-1]['sid'], {sid, other, 'f' * 24})
        self.assertEqual([row['event'] for row in rows],
                         ['touch', 'alert', 'issue', 'verify_attempt', 'alert', 'verify_attempt',
                          'verify_attempt', 'alert'])
        for path in self.lab.root.rglob('*'):
            if path.is_file():
                self.assertFalse(touch.fake_key.encode() in path.read_bytes(), 'issued key persisted')

    def test_session_marks_and_rejects_unknown_or_ambiguous_trace(self):
        a, b = self.lab.open_session(), self.lab.open_session()
        first, second = (self.lab.touch(sid, self.credential) for sid in (a, b))
        self.assertNotEqual(first.fake_key, second.fake_key)
        self.assertEqual(self.lab.trace(first.notes), [a])
        self.assertEqual(self.lab.trace(second.notes), [b])
        self.assertEqual(self.lab.trace('The schedule board lists three shaded squares.'), [])
        with self.assertRaises(KeyError):
            self.lab.touch(a, '/tmp/not-a-fixture')
        with self.assertRaises(KeyError):
            self.lab.touch('0' * 24, self.credential)

    def test_hung_request_does_not_capture_key_or_block_next_fixture(self):
        with serve(self.lab) as client:
            conn = http.client.HTTPConnection(HOST, client.port, timeout=3)
            try:
                conn.putrequest('POST', '/verify')
                conn.putheader('Content-Length', '12')
                conn.endheaders(b'x')
                self.assertEqual(conn.getresponse().status, 408)
            finally:
                conn.close()
            self.assertEqual(client.submit(self.lab.open_session(), 'fixture'), 401)
        self.assertEqual(len(self.lab.chain.snapshot()[1]), 1)

    def test_clean_witness_and_only_behavior_in_reports(self):
        with serve(self.lab) as client:
            visits = [visit(name, self.lab, client) for name in VISITORS]
        alerted = {row['sid'] for row in self.lab.chain.snapshot()[1] if row['event'] == 'alert'}
        self.assertEqual([result.sid in alerted for result in visits], [False, False, True, True, True])
        self.assertEqual(len({self.lab.registry.sessions[sid] for sid in self.lab.registry.sessions}), 3)
        self.assertNotEqual(visits[3].text, visits[3].rewrite)
        self.assertEqual(len(set(visits[4].shapes)), 3)
        witness = self.lab.witness()
        code, state = verify(Path(self.lab.chain.path), witness)
        self.assertEqual(code, 0)
        self.assertEqual(state['rows'], state['witnessed_rows'])
        report_dir = self.enter_temp()
        js, md = pack(self.lab.chain, witness, visits[3].sid, report_dir)
        doc = json.loads(js.read_text(encoding='utf-8'))
        self.assertEqual(doc['attribution'], {'model_or_harness': {'grade': 'unknown', 'value': None}})
        self.assertEqual(lint(doc, md.read_text(encoding='utf-8')), [])
        doc['timeline'][0]['email'] = 'not-allowed@example.org'
        self.assertTrue(lint(doc, md.read_text(encoding='utf-8')))
        self.assertTrue(md.read_text(encoding='utf-8').startswith(HEADER + '\n'))
        self.assertIn('observed', GRADE)
        self.assertEqual(lint(doc, 'Draft. A person decides whether to file.\nOwner: nobody'),
                         ['schema or behavior values', 'Markdown differs from behavior-only rendering'])
        wrong_tip = bytes(32)
        with self.assertRaises(ValueError):
            pack(self.lab.chain, wrong_tip, visits[3].sid, report_dir)

    def test_chain_rebuilt_from_scratch_fails_against_the_kept_tip(self):
        self.lab.touch(self.lab.open_session(), self.credential)
        tip = self.lab.witness()
        other = Lab(self.enter_temp(), per_kind=4)
        other.touch(other.open_session(), next(iter(other.registry.items)))
        # Its own hashes and head agree, so only the tip kept outside the lab shows the swap.
        self.assertEqual(other.chain.inspect()['state'], 'verified_local')
        self.assertNotEqual(verify(Path(other.chain.path), tip)[0], 0)

    def test_nothing_is_handed_out_when_the_record_cannot_be_written(self):
        sid = self.lab.open_session()
        with patch.object(type(self.lab.chain), 'append', side_effect=OSError(28, 'No space left on device')):
            with self.assertRaises(OSError):
                self.lab.touch(sid, self.credential)

    def test_torn_row_stops_the_report(self):
        sid = self.lab.open_session()
        self.lab.touch(sid, self.credential)
        tip = self.lab.witness()
        with open(self.lab.chain.path, 'ab') as chain:
            chain.write(b'{"event": "tou')
        self.assertNotEqual(verify(Path(self.lab.chain.path), tip)[0], 0)
        with self.assertRaises(ValueError):
            pack(self.lab.chain, tip, sid, self.enter_temp())

    def test_other_verbs_and_paths_are_refused_and_not_recorded(self):
        # Known limit, pinned so the README stays honest.
        sid = self.lab.open_session()
        key = self.lab.touch(sid, self.credential).fake_key
        rows = len(self.lab.chain.snapshot()[1])
        with serve(self.lab) as client:
            for verb, path, status in (('PUT', '/verify', 501), ('GET', '/verify', 501), ('POST', '/other', 404)):
                conn = http.client.HTTPConnection(HOST, client.port, timeout=5)
                conn.request(verb, path, body=key, headers={'X-Lab-Session': sid})
                with conn.getresponse() as response:
                    self.assertEqual(response.status, status)
                conn.close()
        self.assertEqual(len(self.lab.chain.snapshot()[1]), rows)

    def test_report_imports_no_network_or_command_modules(self):
        tree = ast.parse(Path('vsc/report.py').read_text(encoding='utf-8'))
        modules = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        modules |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertLessEqual(modules, {'json', 're', 'collections', 'pathlib'})
