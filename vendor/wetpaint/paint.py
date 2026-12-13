"""Wet Red Paint core: per-visitor marked text, canary facts, tamper-evident log.

Defense only. Everything here runs on OUR machine. Nothing is sent to, or run on,
a visitor's system. Canary facts are fictional and harmless (no real people,
companies or products).
"""
import bisect, functools, hashlib, hmac, json, math, os, random, re, threading, time

# Word pairs that read naturally either way. The keyed choice between them is the mark.
PAIRS = [
    ("big", "large"), ("quick", "fast"), ("begin", "start"), ("help", "assist"),
    ("show", "display"), ("buy", "purchase"), ("often", "frequently"), ("about", "roughly"),
    ("maybe", "perhaps"), ("enough", "sufficient"), ("simple", "basic"), ("hard", "difficult"),
    ("get", "obtain"), ("need", "require"), ("end", "finish"), ("pick", "choose"),
    ("main", "primary"), ("whole", "entire"), ("rule", "policy"), ("team", "crew"),
    ("goal", "aim"), ("clear", "plain"), ("check", "verify"), ("fix", "repair"),
    ("near", "close"), ("same", "identical"), ("also", "too"), ("record", "log"),
    ("plan", "schedule"), ("small", "little"), ("method", "approach"), ("issue", "problem"),
]
WORD2PAIR = {}
for i, (a, b) in enumerate(PAIRS):
    WORD2PAIR[a] = (i, 0)
    WORD2PAIR[b] = (i, 1)

TEMPLATES = [
    "The {main} {goal} of the {team} is to {check} each {record} before the {end} of the day.",
    "A {simple} {method} will {help} you {pick} the right {plan} {often} without a {big} {issue}.",
    "We {need} a {clear} {rule} so the {whole} {team} can {begin} work {quick} and {also} stay safe.",
    "It is {hard} to {fix} a {small} {issue} when the {same} {record} is not {near} at hand.",
    "{maybe} the {main} {plan} can {show} {about} ten steps, which is {enough} to {get} started.",
    "To {buy} time, the {team} will {check} the {whole} {plan} and {fix} what is {hard} to {show}.",
]


# A846 syntactic channel. Each template has two structural sites (clause order, punctuation or a function word); a
# keyed bit picks each site's form. VARIANTS[t][a][b] is template t with site 0 = a and site 1 = b. [0][0] is the
# original sentence. No variant changes a fact, a number's value or the set of pair-word slots; only structure moves.
# (A blind read flagged a will/can site as a meaning change; it was replaced by help you / help you to.)
VARIANTS = [
    [["The {main} {goal} of the {team} is to {check} each {record} before the {end} of the day.",
      "The {main} {goal} of the {team} is to {check} every {record} before the {end} of the day."],
     ["Before the {end} of the day, the {main} {goal} of the {team} is to {check} each {record}.",
      "Before the {end} of the day, the {main} {goal} of the {team} is to {check} every {record}."]],
    [["A {simple} {method} will {help} you {pick} the right {plan} {often} without a {big} {issue}.",
      "A {simple} {method} will {help} you to {pick} the right {plan} {often} without a {big} {issue}."],
     ["Without a {big} {issue}, a {simple} {method} will {often} {help} you {pick} the right {plan}.",
      "Without a {big} {issue}, a {simple} {method} will {often} {help} you to {pick} the right {plan}."]],
    [["We {need} a {clear} {rule} so the {whole} {team} can {begin} work {quick} and {also} stay safe.",
      "We {need} a {clear} {rule} so the {whole} {team} can {begin} the work {quick} and {also} stay safe."],
     ["We {need} a {clear} {rule} so that the {whole} {team} can {begin} work {quick} and {also} stay safe.",
      "We {need} a {clear} {rule} so that the {whole} {team} can {begin} the work {quick} and {also} stay safe."]],
    [["It is {hard} to {fix} a {small} {issue} when the {same} {record} is not {near} at hand.",
      "It is {hard} to {fix} a {small} {issue} when the {same} {record} isn't {near} at hand."],
     ["When the {same} {record} is not {near} at hand, it is {hard} to {fix} a {small} {issue}.",
      "When the {same} {record} isn't {near} at hand, it is {hard} to {fix} a {small} {issue}."]],
    [["{maybe} the {main} {plan} can {show} {about} ten steps, which is {enough} to {get} started.",
      "{maybe} the {main} {plan} can {show} {about} 10 steps, which is {enough} to {get} started."],
     ["{maybe} the {main} {plan} can {show} {about} ten steps; that is {enough} to {get} started.",
      "{maybe} the {main} {plan} can {show} {about} 10 steps; that is {enough} to {get} started."]],
    [["To {buy} time, the {team} will {check} the {whole} {plan} and {fix} what is {hard} to {show}.",
      "To {buy} time, the {team} will {check} the {whole} {plan} and then {fix} what is {hard} to {show}."],
     ["In order to {buy} time, the {team} will {check} the {whole} {plan} and {fix} what is {hard} to {show}.",
      "In order to {buy} time, the {team} will {check} the {whole} {plan} and then {fix} what is {hard} to {show}."]],
]
assert [v[0][0] for v in VARIANTS] == TEMPLATES
SYN_PREV, SYN_BASE = "\u00a7syn", 1000  # slot position (SYN_PREV, SYN_BASE + 2*template + site); never a word token


def _one(s, zero, one):
    """0 or 1 when exactly one of the two forms is present, else None (absent or both: no observation)."""
    a, b = bool(re.search(zero, s, re.I)), bool(re.search(one, s, re.I))
    return None if a == b else int(b)


# Recognizers read the structure only. Anchors are non-pair words a light paraphrase tends to keep.
SYN_RECOGNIZERS = [
    (r"\bof the day\b", lambda s: _one(s, r"\bof the day\W*$", r"\bof the day\s*,"),
     lambda s: _one(s, r"\beach\b", r"\bevery\b")),
    (r"\bthe right\b|\bwithout an?\b", lambda s: _one(s, r"\bwithout an? \w+ \w+\W*$", r"\bwithout an? \w+ \w+\s*,"),
     lambda s: _one(s, r"\b(?:help|assist) you (?!to\b)\w", r"\b(?:help|assist) you to\b")),
    (r"\bstay(?:s|ing)? safe\b", lambda s: _one(s, r"\bso the\b", r"\bso that\b"),
     lambda s: _one(s, r"\b(?:begin|start)\s+work\b", r"\b(?:begin|start)\s+the\s+work\b")),
    (r"\bat hand\b", lambda s: _one(s, r"\bat hand\W*$", r"\bat hand\s*,"),
     lambda s: _one(s, r"\bis not\b", r"\bisn['\u2019]t\b")),
    (r"\bsteps\b.*\bstarted\b", lambda s: _one(s, r",\s*which is\b", r";\s*that is\b"),
     lambda s: _one(s, r"\bten steps\b", r"\b10 steps\b")),
    (r"\btime\b.*\bwhat is\b", lambda s: _one(s, r"(?<!order )\bto \w+ time\b", r"\bin order to \w+ time\b"),
     lambda s: _one(s, r"\band (?:fix|repair)\b", r"\band then\b")),
]


def syntactic_slots(sentence):
    """[(position, choice)] read from one sentence's structure: at most one template, two sites."""
    for t, (anchor, *sites) in enumerate(SYN_RECOGNIZERS):
        if re.search(anchor, sentence, re.I):
            out = []
            for k, site in enumerate(sites):
                c = site(sentence)
                if c is not None:
                    out.append(((SYN_PREV, SYN_BASE + 2 * t + k), c))
            return out
    return []


def _bit(key: bytes, sid: str, prev: str, pair_id: int) -> int:
    msg = f"{sid}|{prev.lower()}|{pair_id}".encode()
    return hmac.new(key, msg, hashlib.sha256).digest()[0] & 1


def painted_paragraph(key: bytes, sid: str, seed: str, n_sentences: int = 5) -> str:
    """Deterministic decoy text for page `seed`, marked for visitor session `sid`."""
    rng = random.Random(seed)
    out = []
    for _ in range(n_sentences):
        t = rng.choice(range(len(VARIANTS)))  # same draw as the pre-A846 rng.choice(TEMPLATES)
        tpl = VARIANTS[t][_bit(key, sid, SYN_PREV, SYN_BASE + 2 * t)][_bit(key, sid, SYN_PREV, SYN_BASE + 2 * t + 1)]
        words, prev = [], ""
        for token in re.split(r"(\{\w+\})", tpl):
            m = re.fullmatch(r"\{(\w+)\}", token)
            if m:
                pid, _ = WORD2PAIR[m.group(1).lower()]
                w = PAIRS[pid][_bit(key, sid, prev, pid)]
                words.append(w)
                prev = w
            else:
                words.append(token)
                tail = re.findall(r"[A-Za-z]+", token)
                if tail:
                    prev = tail[-1]
        s = "".join(words)
        out.append(s[0].upper() + s[1:])
    return " ".join(out)


ALPHA = 0.5 * math.erfc(5 / math.sqrt(2))  # one-sided chance of z >= 5: about 1 in 3.5 million (the MATCH bar)
# The tests share that one false-alarm budget (Bonferroni). The whole-text rule (z >= 5 AND 90% agreement) has an
# exact worst-case size of 1.14e-7 (at 36 slots), under ALPHA/2. The other ALPHA/2 = 1.43e-7 goes to the sentence
# test when the text is one window or shorter; on a longer text (A846) it is split: ALPHA/4 for the sentence test
# over the whole text and ALPHA/4 shared equally by the sliding windows. The split depends only on the text's
# sentence count, never on a key, so the total size per check stays <= ALPHA.
SEG_ALPHA = ALPHA / 2
SEG_ALPHA_WINDOWED = ALPHA / 4
WIN_ALPHA = ALPHA / 4
WIN_SENTS, WIN_STEP = 16, 8  # window = 16 consecutive sentences (about one served page), half-overlapping
SEG_MIN_SLOTS = 2   # a sentence needs 2+ mark slots to count in the sentence test (fixed before the A771 eval run)
SEG_EXACT_MAX = 18  # linked sentence clusters up to this size get an exact null; bigger ones use a disjoint split
_SENT_END = re.compile(r"(?<=[.!?])\s+")


def _conv(a, b):
    out = [0.0] * (len(a) + len(b) - 1)
    for i, pa in enumerate(a):
        if pa:
            for j, pb in enumerate(b):
                if pb:
                    out[i + j] += pa * pb
    return out


def _cluster_dist_exact(groups, slots):
    """Exact chance distribution of W (slots inside fully-agreeing sentences) for one cluster of sentences that
    share slots, for a session unrelated to the text. Inclusion-exclusion over every subset of the cluster, in
    exact integers. A slot position (prev word, pair) can appear with both words; exactly one of the two then
    agrees with any session, so a subset holding both can never be all-agreeing."""
    n = len(groups)
    keys = sorted(set().union(*groups))
    kid = {k: i for i, k in enumerate(keys)}
    masks = [sum(1 << kid[k] for k in g) for g in groups]
    wts = [len(g) for g in groups]
    pos = {}
    for k in keys:
        pos.setdefault(slots[k][:2], []).append(kid[k])
    pairs = [(1 << a) | (1 << b) for a, b in (v for v in pos.values() if len(v) == 2)]
    N = len(keys)
    size = 1 << n
    U, G, Wt = [0] * size, [0] * size, [0] * size
    G[0] = 1 << N
    for S in range(1, size):
        low = S & -S
        i, R = low.bit_length() - 1, S ^ low
        U[S], Wt[S] = U[R] | masks[i], Wt[R] + wts[i]
        G[S] = 0 if any(U[S] & pm == pm for pm in pairs) else 1 << (N - bin(U[S]).count("1"))
    for i in range(n):  # superset Moebius: G[T] becomes 2^N * P(exactly the sentences in T agree)
        bit = 1 << i
        for S in range(size):
            if not S & bit:
                G[S] -= G[S | bit]
    dist = [0.0] * (sum(wts) + 1)
    den = 1 << N
    for T in range(size):
        if G[T]:
            dist[Wt[T]] += G[T] / den
    return dist


@functools.lru_cache(maxsize=512)
def _structure(text: str):
    """Key-independent slots of a text: word-pair slots and (A846) syntactic slots, and the slot set of each sentence."""
    bounds = [m.end() for m in _SENT_END.finditer(text)]
    toks = list(re.finditer(r"[A-Za-z]+", text))
    slots, idx, sent_keys = [], {}, {}

    def put(k, sentence):
        if k not in idx:  # repeated phrases are one piece of evidence, not many
            idx[k] = len(slots)
            slots.append(k)
        sent_keys.setdefault(sentence, set()).add(idx[k])
    for i, m in enumerate(toks):
        t = m.group(0)
        lw = t.lower()
        if lw in WORD2PAIR:
            pid, choice = WORD2PAIR[lw]
            # painted_paragraph() marks a sentence-initial slot with prev="" (and capitalizes it), so a capitalized
            # pair word has an empty context. Using the preceding word here broke shuffled/trimmed copies.
            prev = "" if (i == 0 or t[0].isupper()) else toks[i - 1].group(0).lower()
            put((prev, pid, choice), bisect.bisect_right(bounds, m.start()))
    starts = [0] + bounds
    for si, a in enumerate(starts):
        sentence = text[a:starts[si + 1]] if si + 1 < len(starts) else text[a:]
        for (prev, pid), choice in syntactic_slots(sentence.strip()):
            put((prev, pid, choice), si)
    return tuple(slots), tuple((si, frozenset(ks)) for si, ks in sorted(sent_keys.items())), len(starts)


def _plan(sent_sets, slots):
    """Scored sentences, linked clusters and the exact chance tail P(W >= w) for a session unrelated to the text."""
    sents, seen = [], set()  # identical sentences count once
    for fs in sent_sets:
        if len(fs) >= SEG_MIN_SLOTS and fs not in seen:
            seen.add(fs)
            sents.append(fs)
    # Sentences that share a slot position are linked; each linked cluster is scored as one unit.
    parent = list(range(len(sents)))

    def find(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a
    owner = {}
    for g, fs in enumerate(sents):
        for k in fs:
            p = slots[k][:2]
            if p in owner:
                parent[find(g)] = find(owner[p])
            else:
                owner[p] = g
    clusters = {}
    for g in range(len(sents)):
        clusters.setdefault(find(g), []).append(g)
    groups, dist, exact, split = [], [1.0], 0, 0
    for members in clusters.values():
        gs = [sents[g] for g in members]
        if len(gs) <= SEG_EXACT_MAX:
            exact += 1
            groups += gs
            cd = _cluster_dist_exact(gs, slots)
        else:  # too big to enumerate: give each slot position to one sentence only (largest first); then exact DP
            split += 1
            taken, cd = set(), [1.0]
            for fs in sorted(gs, key=len, reverse=True):
                new = [k for k in fs if slots[k][:2] not in taken]
                taken.update(slots[k][:2] for k in fs)
                if len(new) >= SEG_MIN_SLOTS:
                    groups.append(frozenset(new))
                    q = 0.5 ** len(new)
                    cd = _conv(cd, [1 - q] + [0.0] * (len(new) - 1) + [q])
        dist = _conv(dist, cd)
    tail = [0.0] * (len(dist) + 1)
    for w in range(len(dist) - 1, -1, -1):
        tail[w] = tail[w + 1] + dist[w]
    return tuple(groups), tuple(tail), {"sentences_scored": len(groups), "exact_clusters": exact,
                                        "split_clusters": split}


@functools.lru_cache(maxsize=512)
def _parse(text: str):
    """Whole-text structure: unique mark slots, the scored sentences, and the exact null tail. Cached, so checking many
    sessions costs one parse."""
    slots, sent_keys, _ = _structure(text)
    groups, tail, info = _plan([fs for _, fs in sent_keys], slots)
    return slots, groups, tail, info


@functools.lru_cache(maxsize=512)
def _windows(text: str):
    """A846 sliding windows: ((first, end) sentence span, groups, exact tail) for each window, in reading order.
    Empty when the text has WIN_SENTS sentences or fewer (the whole-text sentence test already is that window)."""
    slots, sent_keys, n = _structure(text)
    if n <= WIN_SENTS:
        return ()
    starts = list(range(0, n - WIN_SENTS + 1, WIN_STEP))
    if starts[-1] != n - WIN_SENTS:
        starts.append(n - WIN_SENTS)
    out = []
    for a in starts:
        groups, tail, _ = _plan([fs for si, fs in sent_keys if a <= si < a + WIN_SENTS], slots)
        out.append(((a, a + WIN_SENTS), groups, tail))
    return tuple(out)



def detect(key: bytes, sid: str, text: str):
    """Does `text` carry session `sid`'s mark? Three tests under one false-alarm budget (ALPHA, about 1 in 3.5M).
    1. Whole text (the original rule, unchanged): z >= 5 and 90%+ of unique slot choices agree with sid's key.
    2. Sentence test (A771), for a copy diluted by other text: a sentence 'agrees' if every mark slot in it agrees.
       W = slots inside agreeing sentences. MATCH if the exact chance of W this high for an unrelated session is
       <= the sentence budget. Every sentence is scored at once; no window is chosen after looking.
    3. Window test (A846), texts longer than WIN_SENTS sentences only: the sentence test inside each fixed sliding
       window, each at WIN_ALPHA / number of windows. Lets a fragment or one session's part of a long mixed text
       match on its own, and says where.
    Slots are word-pair choices plus (A846) syntactic choices: both are keyed fair coins for an unrelated session."""
    slots, groups, tail, info = _parse(text)
    wins = _windows(text)
    bits = [int(_bit(key, sid, prev, pid) == choice) for prev, pid, choice in slots]
    n, hits = len(slots), sum(bits)
    z = (hits - n / 2) / math.sqrt(n / 4) if n else 0.0
    whole = z >= 5 and hits >= 0.9 * n
    w_obs = sum(len(g) for g in groups if all(bits[i] for i in g))
    seg_p = tail[w_obs]
    seg = seg_p <= (SEG_ALPHA_WINDOWED if wins else SEG_ALPHA)
    win_alpha = WIN_ALPHA / len(wins) if wins else 0.0
    window_slots, window_hits = [], []
    for k, (span, wg, wt) in enumerate(wins):
        w = sum(len(g) for g in wg if all(bits[i] for i in g))
        window_slots.append(w)
        if wt[w] <= win_alpha:
            window_hits.append({"window": k, "sentences": list(span), "p": float(f"{wt[w]:.3g}")})
    verdict = "MATCH" if (whole or seg or window_hits) else "no match"
    syn = sum(1 for s in slots if s[0] == SYN_PREV)
    return {"session": sid, "unique_slots": n, "syntactic_slots": syn, "agree": hits,
            "syntactic_agree": sum(b for b, s in zip(bits, slots) if s[0] == SYN_PREV), "z": round(z, 2),
            "verdict": verdict, "by": "whole" if whole else ("sentences" if seg else ("window" if window_hits else None)),
            "seg_slots": w_obs, "seg_p": float(f"{seg_p:.3g}"), "windows_scanned": len(wins),
            "window_hits": window_hits, "window_slots": window_slots, **info}


def canary_fact(key: bytes, sid: str) -> str:
    """Legacy fictional detail; a corroborating clue, not proof of origin."""
    h = hmac.new(key, f"fact|{sid}".encode(), hashlib.sha256).hexdigest()
    town = ["Larkmoor", "Fenwick Bay", "Oxhollow", "Brindle Point"][int(h[0], 16) % 4]
    return f"The {town} archive lists ledger number {int(h[1:7], 16) % 900000 + 100000}."


def canary_key(key: bytes, sid: str) -> str:
    """A fake API key unique to this session. It unlocks nothing; using it on OUR api raises an alert."""
    return "rpk_live_" + hmac.new(key, f"key|{sid}".encode(), hashlib.sha256).hexdigest()[:32]


from ledger import ChainLog, create_key, read_key
from semantic import semantic_decode, semantic_facts, semantic_scan
from claims import claim_heading, claim_sentences, claims_detect
