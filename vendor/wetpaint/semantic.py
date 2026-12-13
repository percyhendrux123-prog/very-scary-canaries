"""A fictional fact channel, distinct from the legacy word-choice statistic."""
import datetime as dt
import functools
import itertools
import hashlib
import hmac
import re

PRIME = 1009
DAY_ZERO = dt.date(2041, 1, 1)
MONTHS = 'January February March April May June July August September October November December'.split()
DATE = re.compile(r'\b(204[1-3])[-/](\d{1,2})[-/](\d{1,2})\b')
MONTH_DATE = re.compile(r'\b(' + '|'.join(MONTHS) + r')\s+(\d{1,2})(?:st|nd|rd|th)?\s*,?\s*(204[1-3])\b', re.I)
ORDER = re.compile(r'\b(?:kiln\s*[- ]?\s*(\d{1,2})\s*(?:before|then|→|->|,|preceded)\s*tray\s*[- ]?\s*(\d{1,2})|tray\s*[- ]?\s*(\d{1,2})\s*(?:after|followed)\s*kiln\s*[- ]?\s*(\d{1,2}))\b', re.I)
PATTERNS = [re.compile(r'\b' + p + r'\b', re.I) for p in (
    r'(?:quartz tiles\s*[:=]\s*)?(\d{4})\s+quartz tiles|quartz tiles\s*[:=]\s*(\d{4})',
    r'(\d{4})\s+linen tags|linen tags\s*[:=]\s*(\d{4})',
    r'MRV[\s-]?(\d{4})', r'QPL[\s-]?(\d{4})', r'VGX[\s-]?(\d{4})',
    r'(\d{4})\s+copper rivets|copper rivets\s*[:=]\s*(\d{4})',
)]


def semantic_facts(key, session):
    # [8,4] Reed–Solomon evaluation code over GF(1009): distance >= 5.
    raw = hmac.digest(key, b'wet-paint semantic v1\0' + session.encode(), 'sha256')
    a = [int.from_bytes(raw[i:i+8], 'big') % PRIME for i in range(0, 32, 8)]
    v = [sum(ai * pow(x, i, PRIME) for i, ai in enumerate(a)) % PRIME for x in range(1, 9)]
    kiln, tray = divmod(v[7], 32)
    return (
        f"The fictional Briar exhibit opened on {DAY_ZERO + dt.timedelta(days=v[0])}.",
        f"The exhibit inventory listed {2000+v[1]} quartz tiles.",
        f"The shipping docket counted {3000+v[2]} linen tags.",
        f"The exhibit register used accession MRV-{4000+v[3]}.",
        f"The practice docket used ticket QPL-{5000+v[4]}.",
        f"The reserve cabinet used inventory code VGX-{6000+v[5]}.",
        f"The reserve bin contained {7000+v[6]} copper rivets.",
        f"The display sequence placed Kiln {kiln+1} before Tray {tray+1}.",
    )


def symbol_sets(text):
    """Every value seen at each of the 8 fact positions (a set per position)."""
    text = re.sub(r'(?<=\d)[,\u202f](?=\d{3}\b)', '', text)
    out = [set() for _ in range(8)]
    def add(i, value):
        if 0 <= value < PRIME:
            out[i].add(value)
    dates = [tuple(map(int, m)) for m in DATE.findall(text)]
    dates += [(int(y), MONTHS.index(mon.title()) + 1, int(d)) for mon, d, y in MONTH_DATE.findall(text)]
    for y, m, d in dates:
        try:
            add(0, (dt.date(y, m, d) - DAY_ZERO).days)
        except ValueError:
            pass
    for i, pattern in enumerate(PATTERNS, 1):
        for match in pattern.finditer(text):
            value = next(v for v in match.groups() if v)
            add(i, int(value) - 1000 * (i + 1))
    for a, b, c, d in ORDER.findall(text):
        k, t = int(a or d), int(b or c)
        if 1 <= k <= 32 and 1 <= t <= 32:
            add(7, (k - 1) * 32 + t - 1)
    return tuple(frozenset(s) for s in out)


def symbols(text):
    return tuple(next(iter(s)) if len(s) == 1 else None for s in symbol_sets(text))


def semantic_decode(text, candidates):
    """Bounded-distance decode against known served codewords. Conflicts are erasures."""
    obs = symbols(text) if isinstance(text, str) else text
    erasures = obs.count(None)
    best = None
    for facts in candidates:
        codeword = symbols(' '.join(facts))
        errors = sum(got is not None and got != want for got, want in zip(obs, codeword))
        rank = (errors * 2 + erasures, errors)
        if best is None or rank < best:
            best = rank
    errors = best[1] if best is not None else 8 - erasures
    return {'matched': best is not None and best[0] < 5, 'errors': errors, 'erasures': erasures,
            'agree': 8 - errors - erasures}


# ---- A846: sliding windows and conflict-tolerant (set) decoding ---------------------------------------------------
# A mixed copy holds several sessions' values at a fact position. The legacy decoder above turns every conflict into
# an erasure, so a two-session mix decodes to nobody (E11 0/200). The scan below keeps the legacy decode unchanged and
# adds set decodes: a position holding 1..SET_CAP distinct values is observed as a set, and a candidate agrees there
# if its value is in the set. More than SET_CAP values is an erasure (dense fact-shaped noise cannot buy matches).
# The set decode runs on the whole text and on sliding windows of WIN_FACTS fact-bearing sentences (step WIN_STEP),
# so a fragment or one session's part of a mixed text can match on its own. Each window's exact null size is
# computed below; a scan's size is the sum over every decode it runs (Bonferroni).
SET_CAP = 3
WIN_FACTS, WIN_STEP = 8, 4
_SENT = re.compile(r'(?<=[.!?])\s+')
_XS = tuple(range(1, 9))  # evaluation points of the [8,4] code


def _match_rule(observed, agree):
    return 2 * (observed - agree) + (8 - observed) < 5


def set_decode(obs_sets, codeword, cap=SET_CAP):
    """Bounded-distance decode of one candidate codeword against per-position value sets."""
    seen = [i for i, s in enumerate(obs_sets) if 1 <= len(s) <= cap]
    agree = sum(codeword[i] in obs_sets[i] for i in seen)
    return {'matched': _match_rule(len(seen), agree), 'errors': len(seen) - agree, 'erasures': 8 - len(seen),
            'agree': agree}


@functools.lru_cache(maxsize=None)
def _lagrange(points, p):
    """Weights w[x][j] so that f(x) = sum_j w[x][j] * f(points[j]) for every degree <= 3 polynomial over GF(p)."""
    out = []
    for x in _XS:
        row = []
        for j, xj in enumerate(points):
            num = den = 1
            for m, xm in enumerate(points):
                if m != j:
                    num = num * (x - xm) % p
                    den = den * (xj - xm) % p
            row.append(num * pow(den, p - 2, p) % p)
        out.append(tuple(row))
    return tuple(out)


def null_size(obs_sets, cap=SET_CAP, p=PRIME):
    """Exact chance that a uniformly random codeword (degree <= 3 polynomial over GF(p) evaluated at 1..8; any 4
    positions of it are uniform and independent) passes set_decode() for these observations. Every matching codeword
    agrees on >= 4 observed positions, so it is the interpolant of some 4 agreeing values: enumerate those, dedupe,
    count the ones that really pass. Exact, no sampling; checked against brute force over GF(11)/GF(13) in tests."""
    seen = [i for i, s in enumerate(obs_sets) if 1 <= len(s) <= cap]
    if len(seen) < 4:
        return 0.0
    hits = set()
    for quad in itertools.combinations(seen, 4):
        w = _lagrange(tuple(_XS[i] for i in quad), p)
        for vals in itertools.product(*(sorted(obs_sets[i]) for i in quad)):
            cw = tuple(sum(a * b for a, b in zip(row, vals)) % p for row in w)
            if cw not in hits and _match_rule(len(seen), sum(cw[i] in obs_sets[i] for i in seen)):
                hits.add(cw)
    return len(hits) / p ** 4


@functools.lru_cache(maxsize=256)
def scan_plan(text):
    """Key-independent plan for one text: legacy observations, the whole-text set observation and the sliding windows
    over fact-bearing sentences, each with its exact null size. Cached, so many candidates cost one plan."""
    whole = symbol_sets(text)
    legacy = tuple(next(iter(s)) if len(s) == 1 else None for s in whole)
    sents = [s for s in _SENT.split(text) if s.strip()]
    facts = [(i, symbol_sets(s)) for i, s in enumerate(sents)]
    facts = [(i, ss) for i, ss in facts if any(ss)]
    decodes = [{'name': 'all', 'facts': [0, len(facts)], 'sets': whole}]
    if len(facts) > WIN_FACTS:
        starts = list(range(0, len(facts) - WIN_FACTS + 1, WIN_STEP))
        if starts[-1] != len(facts) - WIN_FACTS:
            starts.append(len(facts) - WIN_FACTS)
        for a in starts:
            part = facts[a:a + WIN_FACTS]
            sets = tuple(frozenset().union(*(ss[k] for _, ss in part)) for k in range(8))
            decodes.append({'name': f'w{len(decodes) - 1}', 'facts': [a, a + WIN_FACTS],
                            'sentences': [part[0][0], part[-1][0] + 1], 'sets': sets})
    for d in decodes:
        d['size'] = null_size(d['sets'])
    legacy_size = null_size(tuple(frozenset([v]) if v is not None else frozenset() for v in legacy), cap=1)
    return {'legacy': legacy, 'legacy_size': legacy_size, 'decodes': tuple(decodes),
            'size': legacy_size + sum(d['size'] for d in decodes), 'fact_sentences': len(facts)}


def semantic_scan(text, facts):
    """Legacy whole-text decode (unchanged) plus set decodes of the whole text and each sliding window.
    matched = any of them. Reports which windows trace to this candidate and the exact null size of the scan."""
    plan = scan_plan(text)
    codeword = symbols(' '.join(facts))
    r = semantic_decode(plan['legacy'], [facts])
    hits, best = [], 0
    for d in plan['decodes']:
        m = set_decode(d['sets'], codeword)
        best = max(best, m['agree'])
        if m['matched']:
            hits.append(d['name'])
    by = 'legacy' if r['matched'] else ('all' if 'all' in hits else (hits[0] if hits else None))
    r.update(matched=r['matched'] or bool(hits), by=by, windows=[h for h in hits if h != 'all'],
             set_match_all='all' in hits, n_windows=len(plan['decodes']) - 1, best_set_agree=best,
             null_size=float(f"{plan['size']:.3g}"))
    return r
