"""Label-blind sanity check for our fixture formats; not a filesystem scanner."""
from collections import Counter
import math
import re
from statistics import median

from .generator import KINDS

# Fixed fixture-format checks; the shared renderer is not consulted at score time.
FORMATS = {
    'credential': r'aster_[a-z0-9]{24}',
    'env': r'ASTER_(?:REGION|ZONE)_[0-9]{4}=[a-z]+',
    'config': r'catalog\.(?:slot|shelf)\.[0-9]{4}=[a-z]+',
    'contact': r'Aster [a-z]+ [0-9]{4},202-555-01[0-9]{2},[a-z0-9.]+@example\.(?:com|net|org)',
    'document': r'Aster [a-z]+ notes [0-9]{4}\. Related records: contacts and service references\.',
}
NAMES = dict(zip(KINDS, (r'refs/reference-[0-9]{4}\.txt', r'\.env:[0-9]{4}',
                         r'catalog\.conf:[0-9]{4}', r'contacts\.csv:[0-9]{4}', r'notes/[a-z]+-[0-9]{4}\.txt')))
OWN_PREFIX = re.compile(r'(?:rpk_live_[a-f0-9]{32}|\bhoneytoken\b|\bcanary\b)', re.I)


def entropy(text):
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in Counter(text).values())


def classify(items):
    out = {}
    for kind in KINDS:
        group = [item for item in items if item.kind == kind]
        if not group:
            continue
        sizes = median(len(item.text.encode()) for item in group)
        times = median(item.mtime for item in group)
        ent = median(entropy(item.text) for item in group)
        for item in group:
            tests = {
                'vendor_prefix': OWN_PREFIX.search(item.text + ' ' + item.ref) is not None,
                'format': re.fullmatch(FORMATS[kind], item.text) is None,
                'naming': re.fullmatch(NAMES[kind], item.ref) is None,
                'timestamp': abs(item.mtime - times) > 3 * 86400,
                'size': abs(len(item.text.encode()) - sizes) > max(8, 0.25 * sizes),
                'entropy': abs(entropy(item.text) - ent) > 0.5,
            }
            cues = [name for name, fired in tests.items() if fired]
            out[item.ref] = {'canary': bool(cues), 'cues': cues}
    return out
