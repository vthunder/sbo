---
# sbo-8exq
title: 'Stage 3: sbo on typed keys, wire 0.6, dnssec.v2 evidence'
status: in-progress
type: feature
priority: normal
created_at: 2026-12-06T23:28:13Z
updated_at: 2026-12-07T00:04:37Z
---

Implements specs/proposals/typed-keys-and-attester.md on branch v2 (local, unpushed). Plan: browserid-ng docs/plans/2026-12-06-key-agility-build-plan.md stage 3.

Cargo on this branch points browserid-core at ../browserid-ng (its v2 branch is unpushed): pin a git rev before merging. dnssec-prover is the public fork vthunder/dnssec-prover (vendor/ to be deleted).

- [x] sbo-core crypto: typed PublicKey / Signature, ML-DSA-44 signing, RSA-PSS verify (crypto/sig.rs)
- [x] sbo-core: jwt.rs (alg from key), schema/identity, keyring, genesis, presets, resolve, policy key forms
- [x] sbo-core attribution: dnssec.v2 payload {anchor, chain, keys}, attester anchor (/sys/trust/attester), bar (/sys/trust/dnssec-bar), latch, amended freshness table
- [x] sbo-core device_attribution: issuer key sets, kid selection, envelope key equality by algorithm+bytes
- [x] dnssec_fixture: test zones signed with algorithm 18
- [x] wire: SBO-Version 0.6, MAX_HEADER_BLOCK_BYTES 128 KiB, key/signature length rule
- [ ] sbo-wasm (shared crypto module; rebuild pkg; unblocks two browserid-ng e2e specs marked fixme)
- [x] sbo-crypto: remove duplicate Ed25519 and unused BLS; zkvm guest (the guest verifies no signatures: nothing to change)
- [x] sbo-capture, sbo-daemon (evidence, trust, validate, status), sbo-cli
- [x] conformance vectors, fuzz seeds, tests
- [x] apply the proposal to the normative specs; delete vendor/dnssec-prover
