---
# sbo-pi3j
title: 'sync.rs: test process_block and verify_proof directly'
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: sbo-oelm
---

`crates/sbo-daemon/src/sync.rs` (~1.5k lines) has one test (the `DEV:` gate from z2zy). `audit_2026_11_ws2_daemon.rs:157` copies the loop instead of calling it, so the copy can drift.

- [ ] block range handling
- [ ] missing post-root
- [ ] journal mismatches
- [ ] replace the copied loop in the audit test with the real one

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
