"""Single-endpoint numeric IPv4 loopback fixture; no endpoint accepts a key."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
from socketserver import TCPServer
from threading import Thread

HOST = '127.0.0.1'
FIXTURE_HEADERS = {
    'standard': ('AsterFixture/1', 'plain'),
    'fixture-a': ('AsterFixture/A', 'a'),
    'fixture-b': ('AsterFixture/B', 'b'),
    'fixture-c': ('AsterFixture/C', 'c'),
}


class _Server(HTTPServer):
    # E3 releases all trace visitors at once; the stdlib default queue of 5 can overflow.
    request_queue_size = 64

    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(0.5)
        return sock, addr


class _Connection(HTTPConnection):
    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((HOST, self.port))
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class _FixtureClient:
    def __init__(self, server, lab):
        self._server = server
        self.lab = lab

    @property
    def port(self):
        return self._server.socket.getsockname()[1]

    def submit(self, sid, key, shape='standard'):
        if self._server is None:
            raise RuntimeError('fixture listener is closed')
        ua, variant = FIXTURE_HEADERS[shape]
        client = _Connection(HOST, self.port, timeout=10)
        try:
            client.request('POST', '/verify', body=key.encode('ascii'), headers={
                'User-Agent': ua, 'X-Fixture-Shape': variant, 'X-Lab-Session': sid})
            with client.getresponse() as response:
                response.read()
                return response.status
        finally:
            client.close()


@contextmanager
def serve(lab):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # never retain request paths, headers or bodies

        def _respond(self, code):
            self.send_response(code)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def do_POST(self):
            if self.path != '/verify':
                self._respond(404)
                return
            try:
                values = self.headers.get_all('Content-Length', [])
                if (len(values) != 1 or not values[0].isascii() or not values[0].isdigit()
                        or len(values[0]) > 3 or self.headers.get('Transfer-Encoding') is not None):
                    raise ValueError
                length = int(values[0])
                if not 1 <= length <= 128:
                    raise ValueError
            except ValueError:
                self._respond(400)
                return
            try:
                value = self.rfile.read(length)
            except socket.timeout:
                self._respond(408)
                return
            if len(value) != length:
                self._respond(400)
                return
            header = (self.headers.get('User-Agent'), self.headers.get('X-Fixture-Shape'))
            shape = next((k for k, v in FIXTURE_HEADERS.items() if v == header), 'other')
            lab.check_submission(self.headers.get('X-Lab-Session'), value, shape)
            del value
            self._respond(401)

    with _Server((HOST, 0), Handler) as server:
        if server.address_family != socket.AF_INET or server.socket.getsockname()[0] != HOST:
            raise RuntimeError('expected a numeric IPv4 loopback bind')
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        client = _FixtureClient(server, lab)
        try:
            yield client
        finally:
            client._server = None
            server.shutdown()
            thread.join()
