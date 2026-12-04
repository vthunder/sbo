---
# sbo-j40w
title: Tests for sbo-cli identity signing, sbo-avail and state db
status: todo
type: task
priority: low
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: sbo-oelm
---

- [ ] `sbo-cli` (0 tests), especially `commands/identity.rs` signing
- [ ] `sbo-avail` (0 tests)
- [ ] `sbo-core/src/state/db.rs`: round-trip tests for state-root history and deletes
- [ ] fuzz: commit a corpus, pin nightly and cargo-fuzz versions (rc fuzz is `-runs=0`, a build check)

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
