---
# sbo-nglu
title: Serve each entry's place in its block (position)
status: completed
type: bug
created_at: 2026-12-18T01:25:23Z
updated_at: 2026-12-18T01:25:23Z
---

Dulybound run 9 (2026-12-18): a delivery and the buyer's acknowledgement landed in the same block; the paymaster ordered same-block entries by id, read the acknowledgement as before the delivery and ignored it, and the charge waited for a second acknowledgement (127 s). The record knows its order inside a block but the daemon did not serve it.

## Summary of Changes
- StoredObject.position (not in the state root): the write's message index among the SBO writes in its block, counted during sync.
- ObjectView.position on /v1/object and /v1/list for confirmed entries.
- Authorization spec: readers sort by (block, position), never by id or time.
- tests/preconfirm_e2e.rs: a two-message submission lands in one block in submission order, ids reversed.
