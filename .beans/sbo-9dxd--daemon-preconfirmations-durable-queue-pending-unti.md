---
# sbo-9dxd
title: 'Daemon preconfirmations: durable queue, pending until final, signed promise, status by hash'
status: completed
type: feature
priority: normal
created_at: 2026-12-17T22:36:08Z
updated_at: 2026-12-18T00:09:33Z
---

Dan, 2026-12-17: make the daemon give preconfirmations, so clients act on an accepted write in seconds instead of ~60-75 s (Avail ~40 s to a final block, plus the one-batch-in-flight wait). Not a sequencer: writers may still post directly; replay is unchanged (Dan agreed; the based design stays).

The daemon already validates at submit (validate_message on confirmed + pending) and serves accepted writes as confirmed:false. Missing:

- [x] durable submit queue (entries on disk with their object hashes; removed when the batch is final; reloaded, re-staged and resubmitted on start)
- [x] pending entries live until their batch is final (+60 s grace for replay to apply them; long backstop), not a 60 s TTL from submit
- [x] GET /v1/submission?hash=: queued | submitted | landed (block) | unknown
- [x] /v1/submit returns hashes and a preconfirmation signed with the [node] key: repo, hashes, checked-at head, issued_at, land_by
- [x] docs (Indexer and Client Specification: Preconfirmations, non-normative)
- [x] clients act on preconfirmed entries: browserid-pay agreements 0.3.5 (DaemonChain counts a pending entry at the record's now, landed: false, when the daemon answers /v1/submission). The paymaster and adjudicator deliberately still act only on confirmed entries (money, record time).
- [x] mingo at the new SBO_REV, stage, e2e, promote (daemon promoted 2026-12-18; end-to-end test tests/preconfirm_e2e.rs)

Next: numbered batches submitted in parallel (separate bean).

## Summary of Changes

- Submit queue kept on disk until each batch is final; reloaded, restaged and resubmitted on start.
- Pending writes live until final (+60 s grace, 30 min backstop).
- /v1/submit returns hashes and a node-signed preconfirmation (preconfirm.rs); GET /v1/submission?hash=.
- Spec: Indexer and Client Specification, Preconfirmations (non-normative).
- End-to-end test with the real binary on a local chain, including a kill before finality.
- Clients: browserid-pay agreements 0.3.5 counts preconfirmed entries provisionally; 0.3.6 holds deliver until the deal has landed.
- Promoted to production (mingo daemon at b9f453f). Dulybound e2e run 8: steps between parties noticed in 0-7 s (were 21-75 s).
