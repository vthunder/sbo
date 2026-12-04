---
# sbo-46je
title: 'rpc.rs: pure decode-and-decompress step with fuzz target'
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: sbo-oelm
---

`crates/sbo-daemon/src/rpc.rs` (0 tests) decodes untrusted chain data; the gzip cap is buried in a network-bound method. `sbo-rpc/decode.rs` has 6 tests and no fuzz target.

- [ ] split decode+decompress into a pure function
- [ ] cap tests and a fuzz target

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
