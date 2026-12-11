---
# sbo-cotu
title: 'Daemon test: a delegated agent write stores its grantor'
status: todo
type: task
created_at: 2026-12-11T21:46:53Z
updated_at: 2026-12-11T21:46:53Z
---

sbo-6jdd added StoredObject.grantor with no daemon-level test, because the daemon tests have no fixture for a presentation whose grantor differs from its grantee. Build one (see sbo-core tests/audit_2026_11_ws6.rs fixture()) and assert grantor through validate_message and message_to_stored_object, including None for a self-grant and for an as: write.
