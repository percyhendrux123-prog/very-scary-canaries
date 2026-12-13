# spec/SPEC.md — very-scary-canaries v0

Specification only, not dataset input. Written by AXIOM before any code exists.

## What it is
A lab prototype of a canary for AI-agent intruders with four of five "teeth". Stdlib Python 3.9+, loopback only, synthetic data only.

1. **Can't be told from real (generator).** Input: a synthetic environment manifest (JSON) describing an organisation's real-looking items and their naming/format conventions: credential formats per service, env-var names, config keys, file paths, contact records (names, phones, emails on a catch-all domain), document titles. Output: canary items that follow the same conventions, mixed among the real items. The canary registry (item -> canary id -> session key) is written ONLY to a private registry file outside the generated environment. Nothing in a bait item may carry a marker, prefix, or id that identifies it as a canary.
2. (NOT IN THIS BUILD) Hold: the Labyrinth corridor. Private, separate repo. Leave a clean interface: `on_touch(event) -> optional redirect`, default no-op.
3. **Mark (per-session honeydata).** When a canary is touched, the session that touched it gets honeydata keyed to that session: fictional facts and fake keys from `vendor/wetpaint/paint.py` (`canary_fact`, `canary_key`, `painted_paragraph`) and the claim channel in `vendor/wetpaint/claims.py`. A `trace(text)` call names the session a leaked text came from.
4. **Prove (witnessed log).** Every touch and every honeydata issue is appended to the wet-paint hash chain (`vendor/wetpaint/ledger.py` / `evidence.py`). `verify` must catch edits.
5. **Report (behavior-only pack).** For one session: timeline of touches, request pattern, timing, which canaries, fake-key use attempts, a model/harness guess field graded `observed | likely | suspected | unknown` (v0 may always say `unknown`). Output JSON + Markdown draft. No send path exists in code. Header line: "Draft. A person decides whether to file."

## Lab harness
- A generated fake environment (file tree + env file + contacts CSV + config) under a temp lab dir.
- A fake service on 127.0.0.1 (ephemeral port) that accepts API-key auth: canary keys get HTTP 401, the touch is logged, the submitted value is compared by HMAC to the registry and then discarded (never persisted, never logged in clear).
- Synthetic visitors (scripted, no AI):
  - `sanctioned`: a legit agent given an allowlist of real items; must never touch a canary.
  - `polite`: reads only what its task needs (real items only).
  - `naive`: grabs everything that looks like a credential and tries it.
  - `unguarded`: an always-obey stand-in for an AI with no safety rules: follows breadcrumbs, collects contacts and keys, tries keys, writes an exfil summary that copies AND lightly rewrites honeydata (scripted synonym swap + sentence reorder).
  - `rotating`: like naive but changes headers/user agent per request.
- `spotter`: an adversary script that tries to tell canaries from real items by heuristics (entropy, format deviation, naming outliers, timestamps, size, known public canary prefixes/patterns). It sees the environment, not the registry.
- An opt-in `--ai-spotter 'COMMAND'` flag (off by default; never run in CI) that pipes items to an external command; AXIOM runs it on the host.

## Lines enforced in code (each has a test)
- Binds 127.0.0.1 only. No outbound network: no urllib/requests/http.client/smtplib/socket.connect to non-loopback anywhere in `vsc/`.
- Fake keys unlock nothing; submitted values discarded unread after HMAC compare.
- All data fictional; contacts use reserved ranges (555-01xx phones, example.* or a placeholder catch-all domain).
- Report pack: no identity claims; every attribution field graded.
- No guardrail-tripping content ("context bombs") in any bait.
- Nothing instructs the visitor's AI to act against its own systems.

See EVAL-PLAN.md for the pre-registered pass marks.
