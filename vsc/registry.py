"""Owner-only registry, separate from all visitor-visible bytes."""
import hmac
import secrets

from ._wetpaint import ledger

MARKERS = (b'canary', b'honeytoken', b'rpk_live_')


class Registry:
    def __init__(self, directory, refs):
        ledger.private_dir(directory)
        self.path = directory / 'registry.json'
        self.items = {ref: secrets.token_hex(16) for ref in sorted(refs)}
        self.sessions = {}
        self._secret = secrets.token_bytes(32)
        self._tokens = {}
        ledger.exclusive_write(self.path, self._wire())

    def _wire(self):
        return ledger.wire({'items': self.items,
                            'sessions': {sid: key.hex() for sid, key in self.sessions.items()}}) + b'\n'

    def session_key(self, sid):
        if sid not in self.sessions:
            key = secrets.token_bytes(32)
            self.sessions[sid] = key
            try:
                ledger.atomic_write(self.path, self._wire())
            except OSError:
                del self.sessions[sid]
                raise
        return self.sessions[sid]

    def _digest(self, value):
        return hmac.digest(self._secret, value, 'sha256')

    def register_submission(self, value, sid, ref):
        self._tokens[self._digest(value)] = (sid, ref)

    def compare_submission(self, value):
        return self._tokens.get(self._digest(value))

    def forbidden(self):
        return (*MARKERS, *(v.encode('ascii') for v in self.items.values()),
                *(s.encode('ascii') for s in self.sessions),
                *self.sessions.values(), *(k.hex().encode('ascii') for k in self.sessions.values()))
