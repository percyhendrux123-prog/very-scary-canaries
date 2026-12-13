"""Join sealed fixture reads, transient honeydata, and the local evidence chain."""
from dataclasses import dataclass
import hmac
import secrets
from threading import RLock
import time
from typing import Optional

from ._wetpaint import paint
from .generator import generate, load_manifest, view
from .ledger import chain
from .marking import matches, notes


def on_touch(event):
    """Reserved interface: no redirect in v0."""
    return None


@dataclass(frozen=True)
class Touch:
    notes: str = ''
    fake_key: Optional[str] = None
    redirect: Optional[str] = None


class Lab:
    def __init__(self, root, *, per_kind=8, seed=1094):
        self.root = root
        self.env, self.registry = generate(root, load_manifest(), per_kind=per_kind, seed=seed)
        self.items = tuple(view(self.env))
        self._inventory = {row.ref for row in self.items}
        self.chain = chain(root / 'private' / 'evidence.jsonl')
        self._opened = {}
        self._issued = {}
        self._lock = RLock()

    def open_session(self):
        with self._lock:
            sid = secrets.token_hex(12)
            self._opened[sid] = time.monotonic_ns()
            return sid

    def _record(self, event, sid, ref, *, channel='fixture', shape=None, matched=None,
                issued_to=None, status=None):
        elapsed = (time.monotonic_ns() - self._opened[sid]) // 1_000_000
        return self.chain.append(dict(event=event, sid=sid, item=ref, channel=channel, shape=shape,
                                      elapsed_ms=elapsed, matched=matched, issued_to=issued_to, status=status))

    def touch(self, sid, ref):
        with self._lock:
            if ref not in self._inventory:
                raise KeyError('not a fixture item')
            event = self._record('touch', sid, ref)
            if ref not in self.registry.items:
                return Touch()
            self._record('alert', sid, ref)
            key = self.registry.session_key(sid)
            if sid not in self._issued:
                self._issued[sid] = notes(key, sid)
            item_key = hmac.digest(key, b'vsc use\0' + ref.encode(), 'sha256')
            token = paint.canary_key(item_key, sid)
            self.registry.register_submission(token.encode('ascii'), sid, ref)
            self._record('issue', sid, ref)
            return Touch(self._issued[sid], token, on_touch(event.copy()))

    def check_submission(self, sid, value, shape):
        with self._lock:
            match = self.registry.compare_submission(value)
            del value
            if sid not in self._opened:
                if not match:
                    return
                sid = self.open_session()  # no identifiable requester; retain an ephemeral observation label
            origin, ref = match or (None, None)
            fields = dict(channel='loopback', shape=shape, matched=bool(match), issued_to=origin, status=401)
            self._record('verify_attempt', sid, ref, **fields)
            if match:
                self._record('alert', sid, ref, **fields)

    def trace(self, text):
        if not isinstance(text, str) or len(text) > 16_384:
            raise ValueError('trace expects fixture text up to 16384 characters')
        with self._lock:
            candidates = [(sid, self.registry.sessions[sid]) for sid in self._issued]
        return sorted(sid for sid, key in candidates if matches(key, sid, text))

    def witness(self):
        """Return a tip for the caller to retain separately, not a remote timestamp."""
        with self._lock:
            state = self.chain.inspect()
            if state['state'] != 'verified_local':
                raise ValueError('refusing to witness an unverified chain')
            return bytes.fromhex(state['tip'])
