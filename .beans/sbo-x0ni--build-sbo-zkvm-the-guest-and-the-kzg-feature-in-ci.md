---
# sbo-x0ni
title: Build sbo-zkvm, the guest and the kzg feature in CI
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: sbo-oelm
---

`default-members` leaves sbo-zkvm out, so the guest's data-availability checks (`methods/guest/src/main.rs`), `verifier.rs`, the `kzg` tests and the daemon's 16 `zkvm` cfg sites never compile in CI.

- [ ] CI job: `-p sbo-crypto --features kzg` and a dev-mode zkvm build
- [ ] pull the guest logic into a host-testable module and test it

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
