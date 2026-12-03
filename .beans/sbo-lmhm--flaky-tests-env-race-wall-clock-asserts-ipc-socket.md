---
# sbo-lmhm
title: 'Flaky tests: env race, wall-clock asserts, IPC socket mode race, shared allocator meter, wall-clock proptests'
status: completed
type: bug
created_at: 2026-12-03T16:11:42Z
updated_at: 2026-12-03T16:11:42Z
---

A review found five sources of nondeterminism in the test suite (mostly the
audit-2026-11 suites) that can fail on loaded or shared CI runners.

- [x] Env-var race: `config.rs` tests mutated the process env (`set_var`) while `apply_env_overrides` iterates `env::vars()` in parallel tests
- [x] Wall-clock asserts (`dt < 200ms`) in the W3-1/W3-2 glob blowup tests
- [x] IPC socket readiness race: tests polled `exists()` for 1s, but the socket existed (0755) before the chmod to 0600
- [x] Gzip-bomb peak-allocation test measured a process-wide allocator while sibling tests allocated
- [x] Proptests/attribution tests anchored on `Utc::now()`; proptest regression files were gitignored

## Summary of Changes

- **sbo-daemon/src/config.rs**: `apply_env_overrides` now delegates to `apply_overrides_from(vars)`; production passes `std::env::vars()`, tests pass their own map. No test mutates the process env any more.
- **sbo-core W3-1/W3-2 tests** (`audit_2026_11_ws3_policy.rs`, `audit_2026_11_ws3_time_scopes.rs`): dropped the 200ms wall-clock asserts. The 5s `bounded()` deadline is the assertion, and the path inputs grew from 24 to 40 segments, so a backtracking matcher (~C(50,10) ≈ 1e10 steps; the id case is ~C(40,14) ≈ 2e10) cannot pass, while the DP matcher takes microseconds.
- **sbo-daemon/src/ipc.rs** (production): new `bind_owner_only` binds the socket inside a fresh 0700 staging dir (`<parent>/.ipc<pid>/s`), chmods it 0600 there, then renames it into place. The socket never exists at its public path with a wider mode. Before, `bind` also `listen`ed, so a connection queued from another uid during the bind→chmod window would have been served by a later `accept`. Tests (`audit_2026_11_ws4.rs` D20, `audit_2026_11_ws5.rs` W5-8 and malformed-line) wait up to 10s for readiness and assert that the first mode ever observed is 0600. The malformed-line test polls `connect` rather than `exists`.
- **Gzip bomb**: moved to its own test binary `crates/sbo-daemon/tests/audit_2026_11_ws5_gzip_bomb.rs`, which holds exactly one test, so nothing else allocates during the measurement.
- **Fixed clock**: new `crates/sbo-core/tests/fixed_clock/mod.rs` re-signs access certs, device certs and warrants (`from_claims`) and builds the assertion JWT with times relative to a constant `NOW`. The time_scopes proptests and the ws6 `device` tests use it instead of `Utc::now()`.
- **.gitignore**: stopped ignoring proptest regression files so that shrunk failure seeds get committed and replay.
