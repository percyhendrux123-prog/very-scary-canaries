"""Private POSIX JSONL ledger. Advisory locks coordinate cooperating local readers/writers."""
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time

ZERO = '0' * 64
OK = {'verified_local', 'verified_witnessed_prefix', 'verified_tail'}
EXIT = dict.fromkeys(OK, 0) | {'no_anchor': 2, 'incomplete': 3, 'invalid': 4, 'io_failure': 5}


def private_dir(path):
    Path(path).mkdir(mode=0o700, parents=True, exist_ok=True)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('lab must be an owner-only directory (0700)')


def private_open(path, flags=os.O_RDONLY):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise PermissionError('expected a private owner-only regular file (0600)')
        return os.fdopen(fd, 'rb' if flags == os.O_RDONLY else 'wb')
    except BaseException:
        os.close(fd)
        raise


def create_key(path):
    private_dir(Path(path).parent)
    key = secrets.token_bytes(32)
    exclusive_write(path, key)
    return key


def read_key(path):
    with private_open(path) as f:
        key = f.read(33)
    if len(key) != 32:
        raise ValueError('key must be exactly 32 bytes')
    return key


def synced_write(f, data):
    f.write(data)
    f.flush()
    os.fsync(f.fileno())


def exclusive_write(path, data):
    with private_open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as f:
        synced_write(f, data)


def atomic_write(path, data):
    fd, tmp = tempfile.mkstemp(dir=Path(path).parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            synced_write(f, data)
        os.replace(tmp, path)
        # Sync the directory entry; this is still not a transaction across log and head.
        dirfd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def wire(obj):
    return json.dumps(obj, sort_keys=True, allow_nan=False).encode()


def is_hash(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _checkpoint_mac(meta, key):
    return hmac.digest(key, b'wet-paint checkpoint v1\0' + wire(meta), 'sha256').hex()


# Boundary schema. Chain fields are computed here only; a caller that supplies one is rejected.
CHAIN_FIELDS = frozenset({'ts', 'seq', 'prev', 'hash'})
MAX_ROW = 16384
MAX_REJECTS = 1 << 20
FIELD = re.compile(r'[a-z][a-z0-9_]{0,31}\Z')
CONTROL = re.compile(r'[\x00-\x1f\x7f\u2028\u2029]')


class SchemaError(ValueError):
    """An event broke the append schema. Logged outside the chain; never coerced."""


def _int(lo, hi):
    return lambda v: type(v) is int and lo <= v <= hi


def _text(pattern):
    rx = re.compile(pattern)
    return lambda v: type(v) is str and rx.fullmatch(v) is not None


def _ip(v):
    import ipaddress
    try:
        return type(v) is str and len(v) <= 45 and str(ipaddress.ip_address(v)) == v
    except ValueError:
        return False


def _record(spec):
    return lambda v: type(v) is dict and set(v) == set(spec) and all(check(v[k]) for k, check in spec.items())


SID = _text(r'[0-9a-f]{24}')
COUNT = _int(0, 2 ** 40)
FP = _record({'ip': _ip, 'ua': _text(r'[0-9a-f]{16}')})
STATUS = _int(100, 599)
FLAG = lambda v: type(v) is bool  # noqa: E731
EVIDENCE_SCHEMA = {
    'robots_read': {'sid': SID, 'fp': FP, 'status': STATUS, 'complete': FLAG},
    'maze_hit': {'sid': SID, 'path': _text(r'/archive/[0-9]{1,5}(?:-[0-9a-f]{6})?'),
                 'depth': _int(0, 99999), 'fp': FP, 'status': STATUS, 'complete': FLAG},
    'CANARY_KEY_USED': {'sid': SID, 'served_to': lambda v: v is None or SID(v), 'fp': FP,
                        'status': STATUS, 'complete': FLAG},
    'rejected_429': {'count': COUNT, 'by_reason': _record({'maze': COUNT, 'connection': COUNT}),
                     'bucket_started_monotonic': _int(-2 ** 62, 2 ** 62), 'interval_seconds': _int(1, 3600),
                     'peak_handlers': _int(0, 256), 'retained_canaries': _int(0, 10000)},
}


def _clean(value, depth=0):
    """Generic limits applied under every schema: JSON types only, no control characters, bounded."""
    if value is None or type(value) in (bool, int):
        return type(value) is not int or abs(value) < 2 ** 63
    if type(value) is str:
        return len(value) <= 1024 and CONTROL.search(value) is None
    if type(value) is dict and depth < 3:
        return len(value) <= 32 and all(type(k) is str and FIELD.fullmatch(k) and _clean(v, depth + 1)
                                        for k, v in value.items())
    return False


def check_event(event, schema):
    """Return None when the event is acceptable, else a short reason code (never the value)."""
    if type(event) is not dict:
        return 'not_an_object'
    if not all(type(k) is str for k in event):
        return 'bad_field_name'
    if CHAIN_FIELDS & set(event):
        return 'chain_field:' + sorted(CHAIN_FIELDS & set(event))[0]
    if not all(k == 'event' or FIELD.fullmatch(k) for k in event):
        return 'bad_field_name'
    name = event.get('event')
    if type(name) is not str or name not in schema:
        return 'unknown_event'
    spec = schema[name]
    fields = set(event) - {'event'}
    if fields - set(spec):
        return 'unknown_field:' + sorted(fields - set(spec))[0]
    if set(spec) - fields:
        return 'missing_field:' + sorted(set(spec) - fields)[0]
    if not _clean({k: v for k, v in event.items() if k != 'event'}):
        return 'bad_value'
    for key, check in spec.items():
        if not check(event[key]):
            return 'bad_field:' + key
    return None


class ChainLog:
    def __init__(self, path, max_bytes=None, schema=None):
        self.path = os.fspath(path)
        self.head_path = self.path + '.head'
        self.lock_path = self.path + '.lock'
        self.rejects_path = self.path + '.rejects'
        self.max_bytes = max_bytes
        self.schema = EVIDENCE_SCHEMA if schema is None else schema
        self._position = None

    def _reject(self, reason, event):
        """Record a refused append outside the chain: reason, size and digest, never the raw value."""
        try:
            payload = json.dumps(event, sort_keys=True, default=repr).encode('utf-8', 'backslashreplace')
        except (ValueError, TypeError, RecursionError):
            payload = repr(type(event)).encode()
        line = wire({'ts': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'reason': reason[:80],
                     'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}) + b'\n'
        try:
            private_dir(Path(self.path).parent)
            with private_open(self.rejects_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as f:
                if os.fstat(f.fileno()).st_size + len(line) <= MAX_REJECTS:
                    synced_write(f, line)
        except OSError:
            pass  # the refusal stands even if it cannot be logged
        raise SchemaError(reason)

    @contextmanager
    def _locked(self, exclusive):
        private_dir(Path(self.path).parent)
        with private_open(self.lock_path, os.O_WRONLY | os.O_CREAT) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield

    def _head(self):
        try:
            with private_open(self.head_path) as f:
                head = json.loads(f.read(4096))
        except FileNotFoundError:
            return None
        if (not isinstance(head, dict) or type(head.get('n')) is not int or head['n'] < 0
                or not is_hash(head.get('hash'))):
            raise ValueError('bad head')
        return head

    def _scan(self, witness=None, resume=None, collect=False):
        prev, n, offset, scanned = ZERO, 0, 0, 0
        sequenced = False
        witnessed = None
        rows = []
        digest = hashlib.sha256()
        def result(state):
            return {'state': state, 'rows': n, 'rows_scanned': scanned, 'tip': prev,
                    'offset': offset, 'witnessed_rows': witnessed,
                    'sha256': digest.hexdigest() if collect else None}, rows
        try:
            if witness is not None and (not isinstance(witness, bytes) or len(witness) != 32):
                return result('invalid')
            head = self._head()
            try:
                stream = private_open(self.path)
            except FileNotFoundError:
                return result('incomplete')
            with stream as f:
                if resume is not None:
                    cp, key = resume
                    meta = {k: cp[k] for k in ('n', 'tip', 'offset')}
                    if (set(cp) != {'n', 'tip', 'offset', 'mac'} or len(key) != 32
                            or not is_hash(cp['mac']) or not is_hash(meta['tip'])
                            or any(type(meta[k]) is not int or meta[k] < 1 for k in ('n', 'offset'))
                            or not hmac.compare_digest(cp['mac'], _checkpoint_mac(meta, key))):
                        return result('invalid')
                    if f.seek(0, os.SEEK_END) < meta['offset']:
                        return result('incomplete')
                    n, prev, offset = meta['n'], meta['tip'], meta['offset']
                    # Check the saved boundary row as well as the tail; earlier prefix bytes are not re-read.
                    f.seek(max(0, offset - 16385))
                    last = f.read(offset - f.tell()).splitlines()[-1]
                    row = json.loads(last)
                    if (not isinstance(row, dict) or last != wire(row)
                            or row.pop('hash') != prev or hashlib.sha256(wire(row)).hexdigest() != prev
                            or row.get('seq', n) != n):
                        return result('invalid')
                    sequenced = 'seq' in row
                while line := f.readline(16385):
                    offset += len(line)
                    if len(line) > 16384:
                        return result('invalid')
                    if not line.endswith(b'\n'):
                        return result('incomplete')
                    n += 1
                    scanned += 1
                    row = json.loads(line)
                    # Canonical bytes only: rejects duplicate keys, re-encodings and padding.
                    if not isinstance(row, dict) or line != wire(row) + b'\n':
                        return result('invalid')
                    claimed = row.pop('hash')
                    if row['prev'] != prev or hashlib.sha256(wire(row)).hexdigest() != claimed:
                        return result('invalid')
                    # Rows from this revision carry seq; once present it is required and contiguous.
                    if 'seq' in row or sequenced:
                        if type(row.get('seq')) is not int or row['seq'] != n:
                            return result('invalid')
                        sequenced = True
                    prev = claimed
                    if witness is not None and hmac.compare_digest(bytes.fromhex(prev), witness):
                        witnessed = n
                    if collect:
                        digest.update(line)
                        rows.append({**row, 'hash': claimed})
            if head is None:
                return result('no_anchor')
            if head['n'] != n or head['hash'] != prev:
                return result('invalid')
            if witness is not None and witnessed is None:
                return result('invalid')
            return result('verified_tail' if resume is not None else
                          'verified_witnessed_prefix' if witness is not None else 'verified_local')
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
            return result('invalid')
        except OSError:
            return result('io_failure')

    def snapshot(self, *, witness=None, resume=None, collect=True):
        if resume is not None and (collect or witness is not None):
            raise ValueError('tail mode cannot collect or recheck a witnessed prefix')
        try:
            if not Path(self.path).parent.exists():
                return {'state': 'incomplete', 'rows': 0}, []
            with self._locked(False):
                return self._scan(witness, resume, collect)
        except OSError:
            return {'state': 'io_failure', 'rows': 0}, []

    def inspect(self, **kwargs):
        return self.snapshot(collect=False, **kwargs)[0]

    def verify(self):
        """Legacy Python harness adapter; CLI and wrappers expose the typed result."""
        s = self.inspect()
        return s['state'] == 'verified_local', s['rows']

    def checkpoint(self, key):
        s = self.inspect()
        if s['state'] != 'verified_local' or not s['rows']:
            raise ValueError('checkpoint requires a verified nonempty local chain')
        meta = {'offset': s['offset'], 'n': s['rows'], 'tip': s['tip']}
        return {**meta, 'mac': _checkpoint_mac(meta, key)}, bytes.fromhex(s['tip'])

    def _ready(self):
        if not os.path.lexists(self.path) and not os.path.lexists(self.head_path):
            self._position = (0, ZERO, 0)
        else:
            s, _ = self._scan()
            if s['state'] != 'verified_local':
                raise ValueError(f"refusing to append: {s['state']}; preserve the lab and start a new one")
            self._position = (s['rows'], s['tip'], s['offset'])

    def startup(self):
        with self._locked(True):
            self._ready()

    def append(self, event):
        reason = check_event(event, self.schema)
        if reason is not None:
            self._reject(reason, event)
        event = json.loads(wire(event))  # private canonical copy; later caller mutation cannot reach the row
        with self._locked(True):
            # Another cooperating writer may have advanced it. Revalidate before using its tip.
            if self._position is not None:
                n, tip, size = self._position
                head = self._head()
                if head is None or head['n'] != n or head['hash'] != tip or os.stat(self.path).st_size != size:
                    self._position = None
            if self._position is None:
                self._ready()
            n, tip, size = self._position
            # Chain fields are set here, after the caller's fields, and only here.
            row = {**event, 'ts': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'seq': n + 1, 'prev': tip}
            row['hash'] = hashlib.sha256(wire(row)).hexdigest()
            line = wire(row) + b'\n'
            if len(line) > MAX_ROW:
                self._reject('row_too_large', event)
            if self.max_bytes is not None and size + len(line) > self.max_bytes:
                return None
            self._position = None
            with private_open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as f:
                synced_write(f, line)
            atomic_write(self.head_path, wire({'n': n + 1, 'hash': row['hash']}))
            self._position = (n + 1, row['hash'], size + len(line))
            return row
