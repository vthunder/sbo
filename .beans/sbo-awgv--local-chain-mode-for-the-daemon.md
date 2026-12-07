---
# sbo-awgv
title: Local chain mode for the daemon
status: completed
type: feature
created_at: 2026-12-07T09:24:00Z
updated_at: 2026-12-07T09:24:00Z
---

Dan, 2026-12-07: add a local chain mode so a full repository can be rehearsed without Avail.

## Summary of Changes

- `crates/sbo-daemon/src/local_chain.rs`: a directory that stands in for Avail. Slots from wall-clock time; a submission goes into the next slot's block file; exclusive file lock for every read and write.
- `[local_chain]` config and `SBO_LOCAL_CHAIN`; the light client manager, RPC client and TurboDA client branch on it, so sync, validation and the submit queue are unchanged.
- `sbo-daemon local-chain head|submit`.
- docs/local-chain.md.
- Verified end to end: a genesis and a governed update through /v1/submit on a local chain.

Not done: zkvm proving on a local chain (no DA proof exists); the daemon keeps repo state under ~/.sbo regardless of config (documented).
