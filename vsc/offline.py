"""Observe or reject socket connects and binds in the offline verification suite."""
from contextlib import contextmanager
import socket
import unittest
from unittest.mock import patch


@contextmanager
def loopback_only():
    stats = dict(connects=0, binds=0, refused_connects=0, refused_binds=0)

    def guard(original, count):
        def checked(sock, address):
            if (sock.family != socket.AF_INET or not isinstance(address, tuple)
                    or len(address) != 2 or address[0] != '127.0.0.1'):
                stats['refused_' + count] += 1
                raise AssertionError('non-loopback socket operation refused')
            stats[count] += 1
            return original(sock, address)
        return checked

    with patch.object(socket.socket, 'connect', guard(socket.socket.connect, 'connects')), \
            patch.object(socket.socket, 'connect_ex', guard(socket.socket.connect_ex, 'connects')), \
            patch.object(socket.socket, 'bind', guard(socket.socket.bind, 'binds')):
        yield stats


def guarded_tests():
    with loopback_only() as stats:
        outcome = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover('tests'))
    return {'tests': outcome.testsRun, 'ok': outcome.wasSuccessful(), **stats}


if __name__ == '__main__':
    result = guarded_tests()
    print(result)
    raise SystemExit(0 if result['ok'] else 1)
