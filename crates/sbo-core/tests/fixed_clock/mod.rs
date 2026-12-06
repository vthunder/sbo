//! A fixed clock for presentation fixtures. browserid-core stamps `iat`/`exp`
//! from the wall clock, so a test that captured `Utc::now()` separately could
//! straddle a second boundary (flaky), and proptest regressions anchored on
//! the wall clock never replay. These helpers re-sign each object with times
//! relative to a constant [`NOW`] (lifetimes preserved).

#![allow(dead_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sbo_core::browserid_core::device::{AccessCert, DeviceCert, Warrant};
use sbo_core::browserid_core::{Assertion, KeyPair};

/// 2026-05-28T20:26:40Z — any constant works; the verifier never reads the
/// wall clock.
pub const NOW: i64 = 1_780_000_000;

pub fn access_cert_at(c: AccessCert, now: i64, idp: &KeyPair) -> AccessCert {
    let mut cl = c.claims().clone();
    let life = cl.exp - cl.iat;
    cl.iat = now;
    cl.exp = now + life;
    AccessCert::from_claims(cl, idp).unwrap()
}

pub fn device_cert_at(c: DeviceCert, now: i64, idp: &KeyPair) -> DeviceCert {
    let mut cl = c.claims().clone();
    let life = cl.exp - cl.iat;
    cl.iat = now;
    cl.exp = now + life;
    DeviceCert::from_claims(cl, idp).unwrap()
}

pub fn warrant_at(w: Warrant, now: i64, config: &KeyPair) -> Warrant {
    let mut cl = w.claims().clone();
    let life = cl.exp - cl.iat;
    cl.iat = now;
    cl.exp = now + life;
    Warrant::from_claims(cl, config).unwrap()
}

/// An assertion for `aud` expiring at `now + secs`, signed exactly as
/// `Assertion::create` signs (compact JWT, `alg` of the access key).
pub fn assertion_at(aud: &str, now: i64, secs: i64, access: &KeyPair) -> Assertion {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-DSA-44","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(serde_json::json!({"exp": now + secs, "aud": aud}).to_string());
    let msg = format!("{header}.{claims}");
    let sig = URL_SAFE_NO_PAD.encode(access.sign(msg.as_bytes()));
    Assertion::parse(&format!("{msg}.{sig}")).unwrap()
}
