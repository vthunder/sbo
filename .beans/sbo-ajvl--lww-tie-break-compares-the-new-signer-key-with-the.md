---
# sbo-ajvl
title: LWW tie-break compares the new signer key with the stored owner reference
status: todo
type: bug
created_at: 2026-12-06T23:48:30Z
updated_at: 2026-12-06T23:48:30Z
---

Found during the v0.6 port (sbo-8exq); present on main too.

Content Spec, Total order: HLC, then signer public key, then object_hash. `validate::lww_admits` builds the new side from `msg.signing_key` and the old side from `StoredObject.owner`, which since D16/D55 is an email or a name, never a key. So at equal HLC the signer term compares a key string with a name, and the object_hash tie-break is unreachable on the confirmed path: a replayed duplicate with an equal HLC is admitted. `pending::overlay_wins` and `reconcile_applied` compare owner with owner, so the three paths can disagree (threat-model I26).

Before v0.6 the conformance vectors hid this by putting an `ed25519:` key string in the stored owner `Id`. A v0.6 key string is longer than an `Id` allows, so the vectors now use symbolic signers and LWW-05/lww_admits is listed in `LWW_EXPECTED_FAIL`.

## Decision needed

- [ ] Store the signer with the object. Either the full key string (literal spec, about 2.6 KB per object for ML-DSA) or its key hash (51 bytes, and the spec's order becomes 'by key hash').
- [ ] Use it on all three paths; remove the expected-fail entry.
