---
# sbo-ffi6
title: 'Public daemon: rate limits only, no submit allowlist (Q15 revised)'
status: completed
type: task
created_at: 2026-12-07T14:40:16Z
updated_at: 2026-12-07T14:40:16Z
---

Dan, 2026-12-07: the Q15 (a) choice had the mingo web app in mind, not agents submitting directly. Agents carry no Origin and no operator token, so the gate shut them out (found in the v2 mingo rehearsal: production still runs a pre-gate revision, so cutover would have stopped all writes).

## Summary of Changes

- Public mode admits any caller to /v1/submit; allowed_origins and bearer_tokens are gone (old configs load, the settings are ignored); CORS answers any origin; no private-network header, as before.
- New opt-in `[http] forwarded_for` (SBO_HTTP_FORWARDED_FOR): behind one reverse proxy the limiter counts the forwarded caller address. Without it every caller behind dokku's nginx shared one budget (seen on the rehearsal daemon: a flood from one address throttled another).
- Decisions doc Q15 marked revised; WS5 note; authz matrix and W5-1 PoC tests rewritten.
