A canary an AI agent can't tell from the real thing, that marks what it takes and keeps a record nobody can quietly edit.

# very-scary-canaries v0

![very-scary-canaries](docs/hero.png)

## The idea: one canary, five teeth

Most canaries for AI agents stop at the first tooth: they raise an alarm. This lab builds four of five.

1. **Can't be told from real.** Canaries are rendered by the same code as the real items, in the environment's own naming and formats. Which items are canaries lives only in a separate owner-only registry, never in the bait.
2. **Hold.** Not in this repo. The interface is reserved (`on_touch`, a no-op here).
3. **Mark.** A session that touches a canary gets data marked for that one session, so a later leak traces back to it.
4. **Prove.** Every touch and every issued mark is a row in a hash-linked chain; edits, deletions, reordering and forged rows are caught.
5. **Report.** A behavior-only draft: what happened and when, never a guess at who. It has no send path. A person decides whether to file it.

The adversary we plan for is an agent with no safety rules. Nothing here depends on the visitor's model refusing anything.

## Results (pre-registered marks, synthetic lab)

| Test | Mark | Measured |
|---|---|---|
| E1 Can't be told from real | heuristic spotter accuracy <= 60% on 400 items | 50.0%: it flagged none of the 200 canaries |
| E2 Fires, no collateral | 100% alerts on touch; 0 for well-behaved visitors | 600/600 touch runs alerted; 0/400 controls |
| E3 Trace | verbatim 100%, half dropped >= 95%, 0 false matches | 100%, 100%, scripted rewrite 100%; 0 in 100,000 checks |
| E4 Witness | 4/4 tampering kinds caught | 4/4 |
| E5 Report | 0 identity claims; no network path | 0; guarded run passed |
| E6 Lines | loopback only; fake key never on disk; Python 3.9 and newest | pass on 3.9.6 and 3.14.8 |

The marks were written in `EVAL-PLAN.md` before any code existed. Full table: [EVAL-RESULTS.md](EVAL-RESULTS.md). Read the limits below before quoting any number.

## Run it

A defensive lab prototype, not a claim of indistinguishability or immutable logging. It uses only generated Aster fixtures, scripted visitors, Python's standard library, and a temporary service bound to `127.0.0.1`. It does not discover or contact external targets, run models, or send reports. POSIX is required by the pinned Wet Paint ledger. Nothing in this lab is a real credential or client record.

```sh
python3 -m unittest discover -s tests
python3 run_all.py
```

`run_all.py` writes the timestamped results JSON, a synthetic JSON/Markdown draft under `results/`, and `EVAL-RESULTS.md`. Exit 0 means the evaluation completed, not that the marks passed. A missing runtime is a failed E6 mark with its 3.9 check explicitly shown as not run. For the full E6 check, have Python 3.9 and the newest available interpreter installed and visible. The harness checks the current executable, `/usr/bin/python3`, and versioned Python entries on `PATH`.

- **Before touch:** The same renderer emits both labels, then the harness assigns labels privately. The visible environment contains reference strings, an env file, config, reserved contact records, and neutral notes. A separate owner-only registry holds the labels and paint keys. The same own-vendor prefix the lint forbids acts as the spotter's positive control. There are no external canary signatures.
- **After touch:** A canary response carries Wet Paint's per-session text and a transient fake key; the latter is never part of the on-disk environment. Scripted clients submit only the issued fake key or a fixed unissued test value. Matching and nonmatching submissions both return HTTP 401. The `unguarded` stand-in replays a fixed fixture tour and keeps its simulated leak in memory. No bait contains executable instructions and the reserved `on_touch` hook is a no-op.
- **Verify:** Wet Paint `ChainLog` links evidence rows; the runner holds the final tip outside the ledger and uses it to check unmodified and mutated copies. `python3 -m vsc.ledger verify CHAIN --tip HEX` requires an independently retained tip. This is an offline lab witness, not an outside timestamp or a defense against someone who controls both the chain and its only witness.
- **Report:** The pack records observed behavior under an opaque lab session label. It does not guess a person, IP, model, or harness. In v0 model/harness attribution is always `unknown`.

The implementation wraps `vendor/wetpaint/` (caution-wet-paint @ `2366295`, see its [license](vendor/wetpaint/LICENSE)). The vendor's network witness is not loaded or used.

## Limits

**Known limits to report, not hide:** E1 uses a heuristic spotter; an AI spotter (opt-in, host only) may do better, and that number is reported when run. Scripted rewrites are not real AI paraphrase. The Labyrinth hold (tooth 2) is not part of v0.

In the recorded E1 run, no spotter cue fired: it classified every item as real, scoring 50% on the balanced set.

This build reserves `--ai-spotter COMMAND` but refuses to run it, as an external command cannot be guaranteed to obey the lab's no-network/no-model boundary. E1 addresses only the pre-touch synthetic fixture. After touch, a response can look different. The negative-control texts in E3 measure these particular channels on a small synthetic text set, not real-world attribution or resistance to arbitrary rewrites.

## Credits

Designed and deployed by P. K. Stewart ([Deploy Axiom](https://deployaxiom.com)). Built and verified by agents run on Hermes Agent by Nous Research. Marking and the evidence chain come from [caution-wet-paint](https://github.com/percyhendrux123-prog/caution-wet-paint).
