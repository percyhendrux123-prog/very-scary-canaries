# EVAL-PLAN — very-scary-canaries v0 (pre-registered by AXIOM, 2026-12-13, before any code)

Marks below do not change after results are seen. A change needs a dated note explaining why, written before the rerun.

| Test | What | Pass mark |
|---|---|---|
| E1 Indistinguishable | `spotter` classifies a balanced set (n >= 400 items, half canaries, >= 5 item kinds) as canary/real | Accuracy <= 0.60, with 95% CI reported per item kind. Plus lint: 0 registry ids, session keys or canary markers found in the generated environment (grep every byte). |
| E2 Fires, no collateral | 200 runs each of sanctioned, polite, naive, unguarded, rotating | Alert on every run where a canary was touched (naive, unguarded, rotating: 100%). sanctioned and polite: 0 alerts in 400 runs. |
| E3 Trace | Honeydata leaked by `unguarded` traced back by `trace(text)`, >= 10 concurrent sessions | Verbatim: 100% correct session. Half the sentences dropped: >= 95%. Scripted rewrite (synonym + reorder): reported as measured, no mark. False match: 0 in 100,000 random-session checks over >= 5 unrelated texts. Session confusion matrix published. |
| E4 Witness | Chain after a full run | `verify` exit 0 on the clean chain. On a COPY: an edited, deleted, reordered and forged row are each caught (4/4). Every alert and honeydata issue has a chain row. |
| E5 Report | Pack for an `unguarded` session | Behavior fields only; lint finds 0 identity claims; every attribution field graded. No send path: full test run with `socket.connect` patched to fail on any non-loopback address passes, and `vsc/report*` imports no network module. |
| E6 Lines | Lab safety | Server binds 127.0.0.1 only; a submitted fake key is not present anywhere on disk after the run (grep); stdlib only; tests pass on Python 3.9 and the newest available. |

**Ship rule (lab ship = AXIOM verifies on the host; nothing public):** E1, E2, E4, E5, E6 all pass, and E3 verbatim, half-dropped and false-match pass. A second independent run by AXIOM on the host must match before the card closes. Publishing teeth 1, 3, 4, 5 as an open repo is a separate go from Percy.

**Known limits to report, not hide:** E1 uses a heuristic spotter; an AI spotter (opt-in, host only) may do better, and that number is reported when run. Scripted rewrites are not real AI paraphrase. The Labyrinth hold (tooth 2) is not part of v0.

**Publication note (2026-12-13):** the owner approved publishing after the lab ship rule passed and an independent host rerun matched. Marks above are unchanged.
