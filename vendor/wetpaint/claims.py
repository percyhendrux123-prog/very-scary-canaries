"""A851 claim channel: key-seeded choice and order among true, ordinary claims.

Threat model (A851): a rewrite told to keep only verifiable facts and strip numbers, dates, IDs and fictional entities
removes the fictional fact channel and every word or syntax choice by construction. What it must keep is the set of
true claims the page makes. So the mark lives in WHICH true claims a page makes and in WHAT ORDER:

  * 16 topics (groups), each with 4 interchangeable true claims. A session's key picks one claim per topic
    (2 bits per topic, 32 bits per copy).
  * Each page shows 8 topics as a short notes list (pages alternate: studio notes = ceramics topics 0..7, collection
    care notes = topics 8..15) in a key-seeded order (log2 8! = 15.3 bits per half). A list of standalone notes has no
    expected order, which is why the order can carry the mark (A851 blind read: a run-on paragraph of the same
    claims read as scrambled).

No claim is fictional, none carries a number, date or identifier, and the fictional canary facts are untouched.
Detection (claims_detect) reads, independently of any key, which claims of the pool a text states and the order in
which each topic first appears. For a session that never saw the text, its keyed choices are uniform and independent of
that reading, so the null is exact:
  set   hits H = topics whose observed claim set contains the session's claim; P(hit) = |observed set| / 4, a
        Poisson-binomial over the observed topics;
  order Kendall discordance between the observed first-appearance order of each half's topics and the session's
        permutation; uniform permutation of the m observed topics, so the discordance count is Mahonian(m).
The three p-values (set, order A, order B) are combined by Fisher's statistic T = -sum ln p over the components that
were observed, and T's exact null distribution is the product of the three exact discrete p-value distributions.
MATCH iff P(T >= t_obs) <= CLAIM_ALPHA. That is this channel's whole false-alarm budget per check.
"""
import functools
import hashlib
import hmac
import math
import re

# (topic, [(claim, recognizer regex), ... 4 alternatives]). Recognizers look for the claim's distinctive content and
# accept the plain-word paraphrases a rewrite tends to use. They never look at the key.
POOL = [
    ("clay bodies", [
        ("Porcelain is made mainly from kaolin clay.", r"\bkaolin"),
        ("Stoneware becomes dense and nearly waterproof when it is fired.", r"\bstoneware"),
        ("Earthenware stays porous unless it is glazed.", r"\bearthenware"),
        ("Terracotta gets its reddish color from iron in the clay.", r"\bterra[- ]?cotta"),
    ]),
    ("clay terms", [
        ("Clay that has dried completely but has not been fired is called greenware.", r"\bgreen ?ware"),
        ("A first firing without glaze is called a bisque firing.", r"\bbisque|\bbiscuit"),
        ("Grog is fired clay that is crushed and mixed into new clay to reduce shrinkage and cracking.", r"\bgrog"),
        ("Liquid clay used to join pieces together is called slip.", r"\bslip\b"),
    ]),
    ("glazes", [
        ("Celadon is a glaze known for its pale green color.", r"\bceladon"),
        ("Raku pots are taken out of the kiln while they are still glowing hot.", r"\braku"),
        ("Salt glazing happens when salt thrown into a hot kiln reacts with the clay surface.", r"\bsalt"),
        ("Crackle glazes form fine cracks because the glaze and the clay shrink by different amounts.",
         r"\bcrackle|\bcrazing|\bcrazed"),
    ]),
    ("kiln practice", [
        ("Pyrometric cones bend at known temperatures, which tells a potter how much heat a kiln delivered.", r"\bcones?\b"),
        ("A thermocouple lets a potter read the temperature inside a kiln.", r"\bthermocouple"),
        ("Kiln shelves are coated with kiln wash so that glaze drips do not stick to them.", r"\bkiln[- ]?wash"),
        ("Kiln posts hold the shelves apart to leave room for the pots between them.", r"\bposts?\b|\bstilts?\b"),
    ]),
    ("minerals", [
        ("Quartz is made of silicon and oxygen.", r"\bsilicon\b|\bsilicon dioxide|\bsilica\b(?! gel)"),
        ("Feldspar is a common mineral in granite and in many clay bodies.", r"\bfeldspar"),
        ("Mica splits into thin, flexible sheets.", r"\bmica\b"),
        ("Talc is the softest mineral on the Mohs scale.", r"\btalc|\bmohs"),
    ]),
    ("forming methods", [
        ("Throwing on a potter's wheel starts by centering the clay.", r"\bcent(?:er|re)(?:ing|ed|s)?\b"),
        ("Coil building stacks rolled ropes of clay to raise a wall.", r"\bcoils?\b|\bcoil-built"),
        ("Pinch pots are shaped by pressing the clay between thumb and fingers.", r"\bpinch"),
        ("Slab building cuts flat sheets of clay and joins them at the edges.", r"\bslabs?\b"),
    ]),
    ("potter's tools", [
        ("Potters cut a finished piece off the wheel with a length of wire.", r"\bwire"),
        ("A rib is a flat tool used to smooth and shape the walls of a pot.", r"\bribs?\b"),
        ("Trimming tools carve a foot ring on the base of a pot.", r"\bfoot ?ring|\btrimming"),
        ("A banding wheel turns a piece by hand while it is decorated.", r"\bbanding"),
    ]),
    ("tiles", [
        ("Grout fills the joints between tiles.", r"\bgrout"),
        ("Mosaics are made from tiny pieces of stone, glass or tile called tesserae.", r"\btesser|\bmosaic"),
        ("Encaustic tiles take their pattern from different colors of clay, not from paint.", r"\bencaustic|\binlaid"),
        ("Majolica is pottery coated with a white tin glaze and then painted.", r"\bma[jI]olica|\bmaiolica|\btin[- ]glaze"),
    ]),
    ("collection care", [
        ("Museums control relative humidity to slow the decay of paper.", r"\bhumidity"),
        ("Ultraviolet light fades dyes and pigments, so museum lighting filters it out.",
         r"\bultra-?violet|\bUV\b"),
        ("Acid-free boxes slow the yellowing of stored documents.", r"\bacid"),
        ("Gloves are worn when handling photographs to keep skin oils off them.", r"\bgloves?\b"),
    ]),
    ("collection records", [
        ("Provenance is the documented ownership history of an object.", r"\bprovenance|\bownership"),
        ("A condition report notes the state of an object before it is moved or loaned.", r"\bcondition"),
        ("Deaccessioning is the formal removal of an object from a museum collection.",
         r"\bdeaccession|\bremov\w* (?:an |the )?(?:object|item)s? from"),
        ("Loans between museums are normally covered by a written loan agreement.", r"\bagreement|\bloan contract"),
    ]),
    ("metals", [
        ("Copper develops a green patina as it weathers.", r"\bpatina|\bverdigris"),
        ("Brass is an alloy of copper and zinc.", r"\bbrass|\bzinc"),
        ("Bronze is an alloy made mostly of copper and tin.", r"\bbronze"),
        ("Solder joins metal parts with a filler that melts at a lower temperature than the parts.", r"\bsolder"),
    ]),
    ("fibers", [
        ("Linen is woven from the fibers of the flax plant.", r"\bflax"),
        ("Wool comes from the fleece of sheep.", r"\bwool|\bfleece"),
        ("Silk is spun from the cocoons of silkworms.", r"\bsilk"),
        ("Cotton fibers grow around the seeds of the cotton plant.", r"\bcotton"),
    ]),
    ("paper and ink", [
        ("Paper made from wood pulp turns yellow as the lignin in it breaks down.", r"\blignin|\bwood pulp"),
        ("Vellum is a writing surface made from calfskin.", r"\bvellum|\bcalf ?skin"),
        ("Iron gall ink can slowly eat through the paper it was written on.", r"\bgall\b|\biron[- ]gall"),
        ("Foxing is the brown spotting that appears on old paper.", r"\bfoxing|\bbrown spot"),
    ]),
    ("packing and transport", [
        ("Fragile objects are shipped in crates lined with foam.", r"\bcrates?\b|\bfoam"),
        ("Glassine paper is used to wrap delicate items because it resists grease and air.", r"\bglassine"),
        ("Silica gel packets absorb moisture inside sealed cases.", r"\bsilica gel|\bdesiccant"),
        ("Tilt indicators on a package reveal whether it was tipped over in transit.", r"\btilt"),
    ]),
    ("galleries", [
        ("Light levels in galleries are measured in lux.", r"\blux\b|\blight levels?"),
        ("Textiles in galleries are rotated off view so that no single piece fades from long exposure.", r"\brotat"),
        ("Exhibition cases are sealed to keep out dust.", r"\bdust"),
        ("Sticky traps placed along walls let museums find insects early.", r"\btraps?\b|\binsects?"),
    ]),
    ("glass", [
        ("Annealing cools glass slowly so that it does not crack from internal stress.", r"\banneal"),
        ("Lead crystal contains lead oxide, which makes it sparkle.", r"\blead crystal|\blead oxide|\bcrystal"),
        ("Soda-lime glass is the most common glass for windows and bottles.", r"\bsoda[- ]lime|\bwindows and bottles"),
        ("Borosilicate glass resists breaking when its temperature changes quickly.", r"\bborosilicate"),
    ]),
]
GROUPS, ALTS, HALF = len(POOL), 4, 8
_RX = [[re.compile(rx, re.I) for _, rx in alts] for _, alts in POOL]
assert GROUPS == 16 and all(len(a) == ALTS for _, a in POOL)

CLAIM_ALPHA = 0.5 * math.erfc(5 / math.sqrt(2))  # same MATCH bar as the word channel: about 1 in 3.5 million


def _h(key, sid, label):
    return hmac.digest(key, f"wet-paint claims v1|{sid}|{label}".encode(), "sha256")


def claim_choice(key, sid):
    """The session's claim index (0..3) for each of the 16 topics."""
    raw = _h(key, sid, "choice")
    return tuple((raw[g // 4] >> (2 * (g % 4))) & 3 for g in range(GROUPS))


def claim_order(key, sid, half):
    """The session's reading order of the 8 topics of half 0 (topics 0..7) or half 1 (topics 8..15)."""
    raw = _h(key, sid, f"order{half}")
    topics = list(range(half * HALF, half * HALF + HALF))
    for i in range(len(topics) - 1, 0, -1):  # Fisher-Yates driven by 32-bit draws (bias < 2^-28)
        j = int.from_bytes(raw[4 * (7 - i):4 * (7 - i) + 4], "big") % (i + 1)
        topics[i], topics[j] = topics[j], topics[i]
    return tuple(topics)


HEADINGS = ("Studio notes", "Collection care notes")


def claim_heading(depth):
    return HEADINGS[(depth - 1) % 2]


def claim_sentences(key, sid, depth):
    """The 8 claim sentences a page at crawl depth `depth` shows for this session, in the session's order."""
    half = (depth - 1) % 2
    choice = claim_choice(key, sid)
    return tuple(POOL[g][1][choice[g]][0] for g in claim_order(key, sid, half))


# ---- reading (key-independent) ------------------------------------------------------------------------------------

@functools.lru_cache(maxsize=512)
def claim_reading(text):
    """Which pool claims the text states (a set of alternatives per topic) and each topic's first-appearance offset."""
    seen, first = [], []
    for g in range(GROUPS):
        alts, pos = set(), None
        for a, rx in enumerate(_RX[g]):
            m = rx.search(text)
            if m:
                alts.add(a)
                pos = m.start() if pos is None else min(pos, m.start())
        seen.append(frozenset(alts))
        first.append(pos)
    return tuple(seen), tuple(first)


# ---- exact null distributions ----------------------------------------------------------------------------------

def _poibin(ps):
    dist = [1.0]
    for p in ps:
        nxt = [0.0] * (len(dist) + 1)
        for k, q in enumerate(dist):
            nxt[k] += q * (1 - p)
            nxt[k + 1] += q * p
        dist = nxt
    return dist


@functools.lru_cache(maxsize=None)
def mahonian(m):
    """Number of permutations of m items with each inversion count (exact integers)."""
    dist = [1]
    for n in range(2, m + 1):
        nxt = [0] * (len(dist) + n - 1)
        for k, c in enumerate(dist):
            for j in range(n):
                nxt[k + j] += c
        dist = nxt
    return tuple(dist)


def _tail_pvalues(dist):
    """For a discrete statistic with pmf dist[k] (larger k = more evidence): p(k) = P(X >= k), and the pmf of p."""
    total = sum(dist)
    tails, acc = [0.0] * len(dist), 0.0
    for k in range(len(dist) - 1, -1, -1):
        acc += dist[k]
        tails[k] = acc / total
    return tails, [d / total for d in dist]


def _components(text):
    """Key-independent plan: the observed topics, and for each component (set, order of half 0, order of half 1) its
    exact null law as [(p_value, probability)], larger evidence = smaller p_value."""
    seen, first = claim_reading(text)
    obs = tuple(g for g in range(GROUPS) if 0 < len(seen[g]) < ALTS)
    laws = []
    if obs:
        tails, pmf = _tail_pvalues(_poibin([len(seen[g]) / ALTS for g in obs]))
        laws.append(("set", tails, pmf))
    halves = []
    for half in (0, 1):
        order = sorted((first[g], g) for g in range(half * HALF, half * HALF + HALF) if first[g] is not None)
        topics = tuple(g for _, g in order)
        if len(topics) >= 3:
            tails, pmf = _tail_pvalues(mahonian(len(topics)))
            laws.append((f"order{half}", tails, pmf))
            halves.append((half, topics))
    return seen, obs, tuple(halves), tuple(laws)


def _fisher_law(laws):
    """Exact null law of T = -sum ln p over independent components: {t (rounded): probability}."""
    support = {0.0: 1.0}
    for _, tails, pmf in laws:
        nxt = {}
        for t, q in support.items():
            for p, r in zip(tails, pmf):
                if r:
                    k = round(t - math.log(p), 9)
                    nxt[k] = nxt.get(k, 0.0) + q * r
        support = nxt
    return support


@functools.lru_cache(maxsize=512)
def claim_plan(text):
    """Key-independent plan of one text, cached so many candidate sessions cost one reading: the observations, the
    exact law of T, and the channel's exact size for this text (P(MATCH) for a session that never saw it)."""
    seen, obs, halves, laws = _components(text)
    law = _fisher_law(laws) if laws else {}
    size, acc = 0.0, 0.0
    for t in sorted(law, reverse=True):
        if acc + law[t] > CLAIM_ALPHA:
            break
        acc += law[t]
        size = acc
    return {"seen": seen, "obs": obs, "halves": halves, "laws": laws, "law": law, "size": size}


def claims_detect(key, sid, text):
    """Does `text` carry session `sid`'s claim mark? MATCH iff the exact chance of a Fisher statistic this high for a
    session that never saw the text is <= CLAIM_ALPHA (one budget per check)."""
    return evaluate(claim_plan(text), claim_choice(key, sid), {h: claim_order(key, sid, h) for h in (0, 1)}, sid)


def evaluate(plan, choice, orders, sid=None):
    """Score one candidate (its 16 claim choices and its two topic orders) against a text's plan. Separate from the key
    so the exactness test can enumerate every candidate directly."""
    hits = sum(choice[g] in plan["seen"][g] for g in plan["obs"])
    info = {"topics_seen": len(plan["obs"]), "set_hits": hits}
    ps = []
    for name, tails, _ in plan["laws"]:
        if name == "set":
            ps.append(tails[hits])
            info["p_set"] = float(f"{tails[hits]:.3g}")
    for half, topics in plan["halves"]:
        rank = {g: i for i, g in enumerate(orders[half])}
        m = len(topics)
        conc = sum(rank[topics[i]] < rank[topics[j]] for i in range(m) for j in range(i + 1, m))
        tails = next(t for n, t, _ in plan["laws"] if n == f"order{half}")
        ps.append(tails[conc])
        info[f"order{half}"] = {"m": m, "concordant": conc, "of": m * (m - 1) // 2, "p": float(f"{tails[conc]:.3g}")}
    if not ps:
        return {"session": sid, "verdict": "no match", "p": 1.0, "size": 0.0, **info}
    t_obs = round(-sum(math.log(p) for p in ps), 9)
    p = sum(q for t, q in plan["law"].items() if t >= t_obs - 1e-9)
    return {"session": sid, "verdict": "MATCH" if p <= CLAIM_ALPHA else "no match", "p": float(f"{p:.3g}"),
            "fisher_t": round(t_obs, 3), "size": float(f"{plan['size']:.3g}"), **info}


def claims_size(text):
    """Exact chance that one null check of `text` returns MATCH."""
    return claim_plan(text)["size"]
