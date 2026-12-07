#![no_main]
//! WS3 (D51): untrusted evidence reaches the verifier from the chain
//! (`/sys/dnssec/<domain>` payloads, `Auth-Evidence`), from `/v1/dnssec`, and
//! from the submit gate. Since v0.6 that is a `dnssec.v2` JSON payload
//! wrapping RFC 9102 bytes for `dnssec_prover`. The extractor must be total;
//! an `Ok` cannot come from arbitrary bytes (it needs a chain to the IANA
//! root or to the pinned attester key), so any `Ok` here is a finding.

use base64::Engine;
use libfuzzer_sys::fuzz_target;
use sbo_core::attribution::{
    extract_provider_key, extract_provider_key_with_anchors, verify_dnssec_proof_for_domain, verify_domain_self_cert, BarEntry, Evidence, EvidenceAnchor,
    RootKsk, TrustAnchors,
};

fuzz_target!(|data: &[u8]| {
    // The bytes as a whole payload.
    let r = extract_provider_key(data, "example.com");
    assert!(r.is_err(), "arbitrary bytes validated as evidence");
    let _ = verify_dnssec_proof_for_domain(data, "example.com");
    let _ = verify_domain_self_cert("mldsa44:00", data, "example.com", 1_800_000_000);

    // The bytes as the chain of a well-formed payload, with a bar and an
    // attester key pinned so both anchors reach the chain validator.
    let key = sbo_fuzz::fixture().idp.public_key();
    let anchors = TrustAnchors::default()
        .with_bar(vec![BarEntry { algorithms: vec![8, 13, 15, 18], valid_from: 0 }])
        .with_attester(vec![RootKsk { key_tag: 1, algorithm: 18, public_key: base64::engine::general_purpose::STANDARD.encode([0x5a; 1312]), valid_from: 0, valid_until: None }]);
    for anchor in [EvidenceAnchor::DnsRoot, EvidenceAnchor::Attester] {
        let payload = Evidence::new(anchor, data, vec![key.clone()]).encode();
        let r = extract_provider_key_with_anchors(&payload, "example.com", &anchors, Some(1_800_000_000));
        assert!(r.is_err(), "arbitrary chain bytes validated");
    }
});
