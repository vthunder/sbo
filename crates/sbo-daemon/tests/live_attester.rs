//! Against the deployed reference attester: capture `dnssec.v2` evidence for
//! a real issuer the way `/v1/submit` does, and judge it the way a genesis is
//! judged (no `/sys/trust/*` yet: the built-in attester key and the bar).
//! Needs the network, so it is ignored by default:
//!
//! ```text
//! LIVE_ISSUER=id.dsp.fyi cargo test -p sbo-daemon --test live_attester -- --ignored --nocapture
//! ```

use sbo_core::attribution::{verify_dnssec_proof_for_domain_with_anchors, TrustAnchors};

#[tokio::test]
#[ignore = "needs the network, the deployed attester and LIVE_ISSUER"]
async fn captured_evidence_for_a_live_issuer_validates() {
    let Ok(domain) = std::env::var("LIVE_ISSUER") else {
        eprintln!("LIVE_ISSUER is not set; nothing checked");
        return;
    };
    let evidence = sbo_daemon::evidence::capture(&domain).await.expect("capture");
    let payload: serde_json::Value = serde_json::from_slice(&evidence).expect("dnssec.v2 is JSON");
    println!(
        "evidence: {} bytes, anchor {}, {} key(s)",
        evidence.len(),
        payload["anchor"],
        payload["keys"].as_array().map_or(0, Vec::len)
    );
    let anchors = sbo_daemon::validate::genesis_anchors(&TrustAnchors::default());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (from, until) =
        verify_dnssec_proof_for_domain_with_anchors(&evidence, &domain, &anchors, Some(now)).expect("the evidence validates");
    println!("valid from {from} until {until} ({} days left)", (until - now) / 86400);
}
