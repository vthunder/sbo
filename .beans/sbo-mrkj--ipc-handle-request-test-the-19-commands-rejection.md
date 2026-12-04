---
# sbo-mrkj
title: 'IPC handle_request: test the 19 commands'' rejection paths'
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: sbo-oelm
---

`crates/sbo-daemon/src/main.rs` `handle_request` (~770 lines) has 2 tests.

- [ ] RepoAdd duplicate and anchor handling
- [ ] malformed paths
- [ ] Submit / SubmitIdentity rejections

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
