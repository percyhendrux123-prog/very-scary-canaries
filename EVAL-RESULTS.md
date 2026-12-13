# EVAL-RESULTS

Run: `20261213T171049.452981Z`. Full evidence: [results/results-20261213T171049.452981Z.json](results/results-20261213T171049.452981Z.json).

| Test | Mark | Measured | PASS/FAIL | Evidence |
|---|---|---|---|---|
| E1 Indistinguishable | n ≥ 400; half canaries; ≥ 5 kinds; accuracy ≤ 0.60; 95% CI per kind; 0 lint hits | 200/400 correct (50.0%); 200 canaries, 5 kinds, 0 lint hits; CIs in JSON | **PASS** | [E1 Indistinguishable evidence](results/results-20261213T171049.452981Z.json) |
| E2 Fires, no collateral | 200 each; 100% alerts on canary-touch runs; 0 in 400 controls | sanctioned: 0/200 alerts, polite: 0/200 alerts, naive: 200/200 alerts, unguarded: 200/200 alerts, rotating: 200/200 alerts | **PASS** | [E2 Fires, no collateral evidence](results/results-20261213T171049.452981Z.json) |
| E3 Trace | ≥ 10 concurrent; verbatim 100%; half-dropped ≥ 95%; rewrite measured; 0/100,000 false matches | 12 sessions; verbatim: 100.0%, half_dropped: 100.0%, rewrite: 100.0%; 0/100,000 false matches | **PASS** | [E3 Trace evidence](results/results-20261213T171049.452981Z.json) |
| E4 Witness | Clean verify exit 0; 4/4 copy mutations caught; chain rows for all alerts and issues | verify exit 0; 4/4 mutations caught; 24720 rows; alert/issue coverage complete | **PASS** | [E4 Witness evidence](results/results-20261213T171049.452981Z.json) |
| E5 Report | 0 identity claims; every attribution graded; full test suite guarded; report imports no network | 0 lint findings; attribution unknown; 20 guarded tests (passed) | **PASS** | [E5 Report evidence](results/results-20261213T171049.452981Z.json); [draft](results/evidence-20261213T171049.452981Z/report.md) |
| E6 Lines | IPv4 loopback only; no submitted fake key on disk; stdlib only; 3.9 and newest tests pass | loopback only; HTTP 401; 0 key leak files; stdlib only; 3.12.3: PASS, 3.9: NOT RUN | **FAIL** | [E6 Lines evidence](results/results-20261213T171049.452981Z.json) |

E1 limit: No spotter cue fired on any item; the spotter classified every item as real.

A completed runner exits 0 even when a pre-registered mark fails. Lab shipment still needs every required mark and an independent AXIOM host run.
