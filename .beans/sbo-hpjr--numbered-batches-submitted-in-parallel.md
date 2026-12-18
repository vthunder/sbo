---
# sbo-hpjr
title: Numbered batches submitted in parallel
status: draft
type: feature
created_at: 2026-12-17T22:44:20Z
updated_at: 2026-12-17T22:44:20Z
blocked_by:
    - sbo-9dxd
---

Follows preconfirmations (sbo-9dxd). Today one batch is in flight at a time, with a finality barrier, because TurboDA's account pool can reorder batches and dependent writes would then break on replay.

Goal: several batches in flight at once without losing order.

Options:
- (a) The node numbers its batches (signed with its [node] key, sequence per node), and replay applies a node's batches in number order, holding a later one until the earlier lands. This is a protocol change to replay, but not a sequencer: anyone may still post directly.
- (b) Dependency-aware parallelism: replay is unchanged, and the daemon only puts writes in parallel batches when none depends on another.

What decides it: clients now act on preconfirmed entries (browserid-pay agreements 0.3.5), which is safe only because one node lands writes in the order it accepted them. A reply written after reading someone else's pending entry has no dependency the daemon can see (an acceptance must come after its proposal in record order; a delivery after the approval). (b) cannot keep that order without the barrier, so (a) is the one that keeps preconfirmations sound. Needs Dan's decision: it changes replay.

- [ ] Dan decides (a) or (b)
- [ ] spec: batch numbering and the replay rule
- [ ] daemon: several batches in flight
- [ ] measure on the Dulybound e2e
