---
# sbo-z2zy
title: 'sbo-daemon: verify_proof counts any "DEV:" receipt as verified in every build'
status: completed
type: bug
created_at: 2026-12-03T16:08:23Z
updated_at: 2026-12-03T16:08:23Z
---

Found by the 2026-12-03 test review. sync.rs verify_proof returned verified for any receipt starting with DEV:, with no feature or config guard, so anyone posting an SBOP with a DEV: receipt got it stored as verified. Impact today: none in practice (nothing reads StoredProof.verified yet, light mode already refused DEV receipts, production runs no prover), but a trap for whatever consumes it next.

## Summary of Changes

DEV: receipts count only when the node is configured with prover.dev_mode (SyncEngine::with_dev_proofs, wired from config in main.rs); otherwise they are stored unverified with a warning. Unit test a_dev_receipt_is_not_verified_unless_dev_proofs_are_enabled.
