---
# sbo-9dxd
title: 'Daemon preconfirmations: durable queue, pending until final, signed promise, status by hash'
status: in-progress
type: feature
priority: normal
created_at: 2026-12-17T22:36:08Z
updated_at: 2026-12-17T22:41:04Z
---

Dan, 2026-12-17: make the daemon give preconfirmations, so clients act on an accepted write in seconds instead of ~60-75 s (Avail ~40 s to a final block, plus the one-batch-in-flight wait). Not a sequencer: writers may still post directly; replay is unchanged (Dan agreed; the based design stays).

The daemon already validates at submit (validate_message on confirmed + pending) and serves accepted writes as confirmed:false. Missing:

- [ ] durable submit queue (entries on disk with their object hashes; removed when the batch is final; reloaded, re-staged and resubmitted on start)
- [ ] pending entries live until their batch is final (+60 s grace for replay to apply them; long backstop), not a 60 s TTL from submit
- [ ] GET /v1/submission?hash=: queued | submitted | landed (block) | unknown
- [ ] /v1/submit returns hashes and a preconfirmation signed with the [node] key: repo, hashes, checked-at head, issued_at, land_by
- [x] docs (Indexer and Client Specification: Preconfirmations, non-normative)
- [ ] clients (browserid-pay SDK, paymaster) act on preconfirmed entries
- [ ] mingo at the new SBO_REV, stage, e2e, promote

Next: numbered batches submitted in parallel (separate bean).
