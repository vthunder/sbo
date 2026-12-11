---
# sbo-cotu
title: 'Daemon test: a delegated agent write stores its grantor'
status: completed
type: task
priority: normal
created_at: 2026-12-11T21:46:53Z
updated_at: 2026-12-11T22:49:42Z
---

sbo-6jdd added StoredObject.grantor with no daemon-level test, because the daemon tests have no fixture for a presentation whose grantor differs from its grantee. Build one (see sbo-core tests/audit_2026_11_ws6.rs fixture()) and assert grantor through validate_message and message_to_stored_object, including None for a self-grant and for an as: write.

## Summary of Changes

crates/sbo-daemon/tests/grantor.rs: a presentation whose grantor differs from its grantee, proven with a synthetic DNSSEC chain under a pinned root, run through validate_message and message_to_stored_object. Covers a delegated write (grantor stored), a self-grant, an as: write, and a grant that does not verify (all None).
