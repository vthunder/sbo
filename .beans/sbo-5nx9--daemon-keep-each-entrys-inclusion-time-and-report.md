---
# sbo-5nx9
title: 'Daemon: keep each entry''s inclusion time and report the record''s current time'
status: completed
type: feature
priority: normal
created_at: 2026-12-11T21:21:42Z
updated_at: 2026-12-11T21:28:10Z
---

From browserid-pay-m0zt (Dan, 2026-12-11): deadlines in agreements become times, not block heights, so a record need not sit on a blockchain. The daemon already knows each block's inclusion time and judges certificates by it; readers never see it.

- [x] StoredObject keeps inclusion_time (outside the state root: the trie leaf is object_hash)
- [x] /v1/object and /v1/list return it as `time` for confirmed entries
- [x] the repo keeps the inclusion time of the last block processed; GET /v1/head returns { block, time }
- [x] tests
- [x] spec text: what a record gives its readers

Note: a snapshot carries an entry's time the way it carries its block number, not covered by the state root.

## Summary of Changes

- StoredObject.inclusion_time, set from the block's time in message_to_stored_object; additive, serde default, not in the trie.
- ObjectView.time (absent when unconfirmed or stored before this change); Repo.head_time; GET /v1/head.
- Authorization spec, 'Reading the clock'.
- Entries stored before this have no time until the record is replayed. Not deployed: mingo ships the daemon at a pinned SBO_REV, so a daemon with this needs that pin moved and a resync.
- sbo-zkvm could not be built on the dev box (a risc0 artifact download returned 403), so only sbo-core and sbo-daemon tests were run here.
