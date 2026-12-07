---
# sbo-bu4o
title: Checkpoint authority cannot write on a domain-certified repo
status: completed
type: bug
priority: high
created_at: 2026-12-07T09:29:23Z
updated_at: 2026-12-07T12:15:43Z
---

Found 2026-12-07 on a local chain with a mingo-shaped (Mode B) genesis. Not a v2 regression: it follows from the November audit rules (sbo-yd72: no signer-key fallback, no bare-key owners).

- The daemon builds checkpoint.v1 with no Owner and no Creator (`build_checkpoint_wire`, main.rs). Replay drops such a write: 'no owner: a write must name an Owner or Creator'.
- The authority cannot get a name either. On a primary-domain repo, claiming `/sys/names/sys-checkpointer` requires controlling `sys-checkpointer@<domain>`, so the self-signed claim in the genesis is refused.
- The root policy grants it by key (`to: {key}`), which never gets evaluated because attribution fails first.

Net: on-chain checkpoints cannot be published on a Mode B repository. Fast-sync that requires a signed on-chain checkpoint has nothing to verify.

Needs a decision, options:
- [ ] let the genesis prefix carry key-rooted machine names (sys signs the claim for the checkpoint key), or
- [ ] make the checkpointer an email identity with a warrant (mingo-3kyo), or
- [ ] admit a write whose signer key is named by a `to: {key}` grant with Owner set to that authority's declared name.

Check first whether production (avail:turing:530) has had any checkpoint since 2026-11-06.

Reproduce: mingo `rehearsal_files` test + sbo docs/local-chain.md.

## Summary of Changes

Resolved by naming machine keys (see sbo-5exx): the domain key certifies the checkpoint key as sys-checkpointer@<domain>, the key posts its own name record, and the daemon publishes checkpoints owned by that name. On a local chain with a mingo-shaped genesis: 'Post /sys/checkpoints/block-2 by sys-checkpointer@mingo.example.com applied'.

Not checked: whether production has had a checkpoint since 2026-11-06 (it runs an older sbo revision).
