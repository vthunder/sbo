---
# sbo-ki54
title: 'sbo conformance.yml: rust-toolchain action pinned to the 1.85.0 tag commit ignores the toolchain input'
status: completed
type: bug
priority: normal
tags:
    - sbo
created_at: 2026-11-12T22:21:59Z
updated_at: 2026-12-01T14:14:21Z
---

conformance on sbo main (041eceaa, 2026-11-12) fails: `proptest@1.12.0 requires rustc 1.88`, running rustc 1.85.0. The step uses dtolnay/rust-toolchain@cfcaf53b (the 1.85.0 tag commit), which takes the version from the tag and ignores `toolchain: "1.93.1"` (log: Unexpected input(s) 'toolchain'). The 55243dd batch changed the input but not the pin. conformance only runs on main/schedule (not the mirror or PR), so it never surfaced pre-submission.

Also stale in the same repo: test.yml, fuzz-smoke.yml and supply-chain.yml are pinned to 48b64ba9 (# 1.93.0) on the local checkout; check origin/main.

## Todo
- [x] Pin conformance.yml so the toolchain input is honoured (done instead with the action's master commit 683b588, PR #3)
- [x] Grep every workflow in all five repos for a tag-commit pin combined with a toolchain input (2026-12-01: none left)
- [x] ~~Add a lint to ip-verify~~ (ip-verify retired with the freeze, 2026-12-01)
- [x] Next approval batch (PR #3)

## Summary of Changes
Fixed by sbo PR #3 (2026-11-13): conformance, fuzz-smoke and the rc fuzz job pin dtolnay/rust-toolchain's master commit 683b588 where a toolchain input is passed; conformance on main runs 1.93.1.
