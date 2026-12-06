---
# sbo-npn3
title: 'Spec proposal: typed keys, the DNSSEC bar, attester evidence (v0.6)'
status: completed
type: task
created_at: 2026-12-06T21:29:32Z
updated_at: 2026-12-06T21:29:32Z
---

Draft at specs/proposals/typed-keys-and-attester.md. Companion to browserid-ng docs/specs/browserid-ng-protocol-v2-patch.md and the design sketch in browserid-ng docs/plans/2026-12-06-key-agility-and-attester-design-sketch.md.

## Summary of Changes

Wrote the proposal: wire version 0.6 with mldsa44 and rsa3072-pss-sha256 replacing ed25519, the dnssec.v2 evidence payload carrying issuer keys, the attester and bar trust anchors, the latch on /sys/dnssec/<domain>, and the amended monotonic-freshness rule. Not yet reviewed or applied to the normative specs.
