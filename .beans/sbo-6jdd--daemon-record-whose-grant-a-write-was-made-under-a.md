---
# sbo-6jdd
title: 'Daemon: record whose grant a write was made under and return it to readers'
status: completed
type: feature
priority: normal
created_at: 2026-12-11T21:45:31Z
updated_at: 2026-12-11T21:46:53Z
---

From the browserid-pay paymaster interface draft (2026-12-11): a paymaster must check that the agent that signed a deal acted under a grant from the person whose money it is asked to commit. The daemon verifies that grant when it validates the write and then forgets it; readers see only the acting identity (creator).

- [x] StoredObject keeps the warrant grantor when it differs from the author (outside the state root)
- [x] /v1/object and /v1/list return it as `grantor`
- [x] existing tests pass; a daemon-level test with a delegated grant is a follow-up bean

## Summary of Changes

StoredObject.grantor and ObjectView.grantor, set from the verified presentation in message_to_stored_object (validate::attributed_grantor). Existing sbo-core and sbo-daemon tests pass. There is no daemon-level test with a delegated presentation (no such fixture exists in the daemon tests); the grantor value itself is covered in sbo-core device_attribution tests. Worth a daemon test when a delegated fixture is built.
