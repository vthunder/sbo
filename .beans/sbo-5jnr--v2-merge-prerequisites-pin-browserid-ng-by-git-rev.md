---
# sbo-5jnr
title: 'v2 merge prerequisites: pin browserid-ng by git rev; CI cannot build the path dependency'
status: todo
type: task
created_at: 2026-12-07T00:11:10Z
updated_at: 2026-12-07T00:11:10Z
---

The v2 branch's Cargo.toml points browserid-core and browserid-dnssec at ../browserid-ng (its v2 branch is local and unpushed). CI and mingo's daemon Dockerfile clone sbo alone, so neither can build this branch.

- [ ] browserid-ng v2 is pushed (Dan's call: push to main there is a release; a v2 branch push is not)
- [ ] replace the two path dependencies with git + rev, in Cargo.toml and fuzz/
- [ ] cargo deny check on the new tree (ed25519-dalek is gone; the curve25519-dalek advisory ignore may now only be reachable through avail)
- [ ] sbo-zkvm: its risc0 build script fails locally under --all-targets; confirm it is the missing toolchain and not this branch
