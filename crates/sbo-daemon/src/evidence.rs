//! Write-time DNSSEC evidence: a submitting node keeps `/sys/dnssec/<issuer>`
//! fresh for every issuer a write's attribution will need, and posts the
//! refresh AHEAD of the write so it precedes it in chain order.
//!
//! Replay validation (`validate.rs`) only ever reads evidence already on
//! chain — deterministic, no live DNS. That is correct for replay and useless
//! for a writer: an email-rooted write whose issuer's on-chain RRSIG window
//! has lapsed is simply disregarded. Every client used to carry its own
//! "ensure evidence, then submit" (mingo's `ensure_dnssec_fresh`,
//! browserid-pay's `dsp-genesis dnssec-refresh`, …). This module is that
//! logic, once, inside `/v1/submit`.
//!
//! The refresh object is a `dnssec.v2` object at `/sys/dnssec/<domain>`,
//! signed by this node's key and owned by the node's name on the repository
//! ([`node_writer`]). The `/sys/dnssec/**` policy grants create/update to any
//! identity and requires the payload to be valid evidence, so the node needs
//! a name and nothing more.

use sbo_core::browserid_core::chain::ChainPresentation;
use sbo_core::crypto::SigningKey;
use sbo_core::message::Message;
use sbo_core::presets::signed_object;

use crate::state_view::StateView;
use crate::validate::fetch_evidence_object;

/// Headroom (seconds) beyond "now" the on-chain window must cover, absorbing
/// inclusion latency. Same default the `/v1/dnssec` clients used.
pub const DEFAULT_MARGIN_SECS: i64 = 3600;

/// The issuer domains whose on-chain evidence this write's attribution will
/// demand. A key-rooted write (no `Auth-Cert`) needs none.
///
/// - device model: the 4-object presentation in `Auth-Cert` — the access
///   cert's issuer (grantee) AND the config cert's issuer (grantor; different
///   on a cross-issuer grant);
/// - a managed agent's 7 objects: the agent's issuer, the manager's issuer,
///   the owner's issuer, and the registry that signed the registration (the
///   host of its `status.uri`), whose proof is what lets replay verify the
///   registration's signature without the network;
/// - legacy: a single identity JWT in `Auth-Cert` — its `iss`
///   (`domain:<d>`; `self` needs nothing).
pub fn required_issuers(msg: &Message) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |d: String| {
        if !d.is_empty() && !out.contains(&d) {
            out.push(d);
        }
    };
    if let Some(cert) = msg.auth_cert.as_deref() {
        if cert.contains('~') {
            if let Ok(pres) = ChainPresentation::parse(cert) {
                for d in sbo_core::device_attribution::presentation_issuers(&pres) {
                    push(d);
                }
            }
        } else if let Ok(claims) = sbo_core::jwt::decode_identity_claims(cert) {
            if let Some(d) = claims.iss.strip_prefix("domain:") {
                push(d.to_string());
            }
        }
    }
    out
}

/// Hard cap on distinct issuers one submit may make this node capture
/// evidence for (W5-9): one presentation names at most four (a managed
/// agent's: its own issuer, the manager's, the owner's, and the registry;
/// four objects name two), and a batch is one writer's work.
pub const MAX_ISSUERS_PER_SUBMIT: usize = 4;

/// The issuers this write may make the node capture evidence for — only
/// after the presentation is shown to be **internally consistent** (W5-9):
///
/// - the envelope signing key is the access cert's certified `access-key`;
/// - the assertion is signed by that key and names the warrant's audience;
/// - the warrant is signed by the config cert's key and its grantee is the
///   access cert's identity.
///
/// For a managed agent's seven objects the same idea, one link longer
/// ([`chain_is_consistent`]).
///
/// Issuer signatures on the certs (and the registry's on a registration)
/// still need the DNSSEC-proven keys the capture fetches, so they are checked
/// afterwards by attribution; but a bundle that fails these offline joins is
/// garbage and must not drive a live DNS walk per invented issuer (I2 class:
/// network before signatures). `Err` is the reason; the caller refuses the
/// submit with it.
pub fn capture_issuers(msg: &Message) -> Result<Vec<String>, String> {
    let Some(cert) = msg.auth_cert.as_deref() else {
        return Ok(Vec::new());
    };
    if !cert.contains('~') {
        // Legacy single identity JWT: one issuer, nothing to cross-check offline.
        return Ok(required_issuers(msg));
    }
    let chain = ChainPresentation::parse(cert).map_err(|e| format!("presentation: {e}"))?;
    let Some(pres) = chain.as_access_presentation() else {
        chain_is_consistent(&chain, msg)?;
        return Ok(sbo_core::device_attribution::presentation_issuers(&chain));
    };
    let ac = pres.access_cert.claims();
    let cc = pres.config_cert.claims();
    let wc = pres.warrant.claims();

    if ac.access_key.to_chain() != msg.signing_key.to_string() {
        return Err("presentation: envelope signing key is not the access cert's access-key".into());
    }
    pres.assertion
        .verify(&ac.access_key)
        .map_err(|e| format!("presentation: assertion not signed by the access-key: {e}"))?;
    if pres.assertion.audience() != wc.audience {
        return Err("presentation: assertion audience != warrant audience".into());
    }
    pres.warrant
        .verify(&cc.public_key)
        .map_err(|e| format!("presentation: warrant not signed by the config cert key: {e}"))?;
    if !sbo_core::browserid_core::identity::identity_eq(&wc.grantee, &ac.identity) {
        return Err("presentation: warrant grantee != access cert identity".into());
    }

    let mut out = vec![ac.iss.clone()];
    if !out.contains(&cc.iss) {
        out.push(cc.iss.clone());
    }
    Ok(out)
}

/// The offline joins of a managed agent's seven objects, before any capture:
///
/// - the envelope signing key is the access cert's certified `access-key`;
/// - the assertion is signed by that key and names the agent record's
///   audience;
/// - the agent record is signed by the manager's config cert key, its
///   grantee is the access cert's identity, and its `parent` is the hash of
///   the presented manager grant;
/// - the manager grant is signed by the owner's config cert key and its
///   grantee is the record's manager;
/// - the registration names the record's grantor, manager and grantee, and
///   its bit is the record's, on the manager grant's list.
///
/// Everything else (issuer and registry signatures, windows, narrowing) is
/// attribution's, with proven keys.
fn chain_is_consistent(chain: &ChainPresentation, msg: &Message) -> Result<(), String> {
    use sbo_core::browserid_core::identity::identity_eq;
    let [link] = chain.links.as_slice() else {
        return Err("presentation: expected one link between the actor and the root".into());
    };
    let ac = chain.access_cert.claims();
    let rc = link.record.claims();
    let reg = link.registration.claims();
    let gc = chain.warrant.claims();

    if ac.access_key.to_chain() != msg.signing_key.to_string() {
        return Err("presentation: envelope signing key is not the access cert's access-key".into());
    }
    chain
        .assertion
        .verify(&ac.access_key)
        .map_err(|e| format!("presentation: assertion not signed by the access-key: {e}"))?;
    if chain.assertion.audience() != rc.audience {
        return Err("presentation: assertion audience != agent record audience".into());
    }
    link.record
        .verify(&link.config_cert.claims().public_key)
        .map_err(|e| format!("presentation: agent record not signed by the manager's config cert key: {e}"))?;
    if !identity_eq(&rc.grantee, &ac.identity) {
        return Err("presentation: agent record grantee != access cert identity".into());
    }
    if rc.parent != sbo_core::browserid_core::chain::object_hash(chain.warrant.encoded()) {
        return Err("presentation: agent record parent is not the presented manager grant".into());
    }
    chain
        .warrant
        .verify(&chain.config_cert.claims().public_key)
        .map_err(|e| format!("presentation: warrant not signed by the config cert key: {e}"))?;
    if !identity_eq(&gc.grantee, &rc.manager) {
        return Err("presentation: warrant grantee != agent record manager".into());
    }
    if !identity_eq(&reg.grantor, &rc.grantor)
        || !identity_eq(&reg.manager, &rc.manager)
        || !identity_eq(&reg.grantee, &rc.grantee)
    {
        return Err("presentation: registration does not name the agent record's grantor, manager and grantee".into());
    }
    if reg.status != rc.status || gc.status.as_ref().map(|s| &s.uri) != Some(&reg.status.uri) {
        return Err("presentation: registration's bit is not the agent record's, on the manager grant's list".into());
    }
    Ok(())
}

/// The on-chain proof's RRSIG window for `domain`, if a valid proof is there.
pub fn on_chain_window(state: &dyn StateView, domain: &str) -> Option<(i64, i64)> {
    let bytes = fetch_evidence_object(state, &format!("/sys/dnssec/{domain}"))?;
    let anchors = crate::validate::load_trust_anchors(state);
    sbo_core::attribution::verify_dnssec_proof_for_domain_with_anchors(&bytes, domain, &anchors, Some(now_secs())).ok()
}

/// Does `domain`'s on-chain evidence cover `deadline`?
pub fn is_fresh(state: &dyn StateView, domain: &str, deadline: i64) -> bool {
    on_chain_window(state, domain).is_some_and(|(_, exp)| exp >= deadline)
}

/// A node key and the name it writes as on one repository.
pub struct NodeWriter<'a> {
    pub key: &'a SigningKey,
    pub name: String,
    /// The node's own name claim, to post first, when it holds no name yet
    /// and the repository lets it claim one.
    pub claim: Option<Vec<u8>>,
}

/// The name a self-signed repository's node claims when none is configured.
pub fn default_node_name(key: &SigningKey) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(key.public_key().to_string().as_bytes());
    format!("node-{}", hex::encode(&digest[..6]))
}

/// How this node writes on the repository behind `state`.
///
/// - Its key already holds a name there: that name.
/// - No name, self-signed repository (names are first-come): `preferred`,
///   with the self-signed claim to post first.
/// - No name, domain-certified repository: an error. Only the operator can
///   name a key there, with a record certified by the domain key.
pub fn node_writer<'a>(state: &dyn StateView, key: &'a SigningKey, preferred: Option<&str>) -> Result<NodeWriter<'a>, String> {
    let pubkey = key.public_key().to_string();
    if let Some(name) = state.get_name_for_pubkey(&pubkey).map_err(|e| format!("name lookup: {e}"))? {
        return Ok(NodeWriter { key, name, claim: None });
    }
    if let Some(domain) = crate::validate::primary_domain(state) {
        return Err(format!(
            "this node's key holds no name on this repository, and names here belong to {domain}: \
             the operator must post a /sys/names/<name> record for it, certified by the domain key"
        ));
    }
    let name = preferred.map(str::to_string).unwrap_or_else(|| default_node_name(key));
    let token = sbo_core::jwt::create_self_signed_identity(key, &name, None).map_err(|e| format!("node name claim: {e}"))?;
    let claim = signed_object(key, "/sys/names/", &name, "identity.v1", "application/jwt", token.into_bytes(), None, None, None);
    Ok(NodeWriter { key, name, claim: Some(claim) })
}

/// The refresh write: `/sys/dnssec/<domain>` = `proof`, signed by the node
/// and owned by its name.
pub fn refresh_wire(node: &NodeWriter<'_>, domain: &str, proof: Vec<u8>) -> Vec<u8> {
    signed_object(
        node.key,
        "/sys/dnssec/",
        domain,
        "dnssec.v2",
        "application/json",
        proof,
        Some(&node.name),
        None,
        None,
    )
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Capture fresh `dnssec.v2` evidence for `domain`: the real chain when it
/// meets the bar, else the attester's proof, with the issuer's keys.
pub async fn capture(domain: &str) -> Result<Vec<u8>, String> {
    let resolver: std::net::SocketAddr = sbo_capture::DEFAULT_RESOLVER
        .parse()
        .map_err(|e| format!("bad default resolver: {e}"))?;
    sbo_capture::capture_evidence(resolver, domain)
        .await
        .map_err(|e| format!("DNSSEC capture failed for '{domain}': {e}"))
}

/// The issuers in `issuers` whose on-chain evidence does not cover
/// `deadline` (synchronous — takes no state borrow across an await).
pub fn stale_issuers(state: &dyn StateView, issuers: &[String], deadline: i64) -> Vec<String> {
    issuers
        .iter()
        .filter(|d| !is_fresh(state, d, deadline))
        .cloned()
        .collect()
}

/// Capture a proof and build the refresh write for each stale issuer, in
/// order. A capture failure is an error: the write would be unattributed
/// anyway, and a silent gap is exactly what this exists to end.
pub async fn build_refreshes(node: &NodeWriter<'_>, stale: &[String]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for d in stale {
        let proof = capture(d).await?;
        out.push((d.clone(), refresh_wire(node, d, proof)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbo_core::browserid_core::device::{AccessCert, DeviceCert, Holder, HolderMatcher, Purpose, Warrant};
    use sbo_core::browserid_core::{Assertion, KeyPair};
    use chrono::Duration;
    use sbo_core::message::{Action, Id, ObjectType, Path};

    fn message_with_auth_cert(cert: Option<&str>) -> Message {
        let key = SigningKey::generate();
        let mut msg = Message {
            action: Action::Post,
            path: Path::parse("/x/").unwrap(),
            id: Id::new("y").unwrap(),
            object_type: ObjectType::Object,
            signing_key: key.public_key(),
            signature: sbo_core::crypto::Signature::unsigned(),
            content_type: None,
            content_hash: None,
            payload: None,
            owner: None,
            creator: None,
            content_encoding: None,
            content_schema: None,
            policy_ref: None,
            related: None,
            hlc: None,
            prev: None,
            auth_cert: cert.map(str::to_string),
            auth_evidence: None,
            auth_warrant: None, extra_headers: Vec::new(),
        };
        msg.sign(&key);
        msg
    }

    /// A device-model presentation whose access cert is issued by `grantee_iss`
    /// and whose config cert (the grantor's) by `grantor_iss`.
    fn presentation(grantee_iss: &str, grantor_iss: &str) -> String {
        let idp_a = KeyPair::generate();
        let idp_b = KeyPair::generate();
        let access_kp = KeyPair::generate();
        let config_kp = KeyPair::generate();
        let holder = Holder::new("ag.k1").unwrap();
        let access = AccessCert::create(
            grantee_iss, "agent@a.test", holder.clone(), &access_kp.public_key(),
            Duration::hours(1), &idp_a, None,
        )
        .unwrap();
        let config = DeviceCert::create(
            grantor_iss, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.1").unwrap(),
            vec!["user@b.test".to_string()], Duration::days(90), &idp_b, None,
        )
        .unwrap();
        let warrant = Warrant::create(
            "user@b.test", "agent@a.test", HolderMatcher::new("ag.k1").unwrap(),
            "sbo+raw://avail:turing:530/", vec!["action:post".into()], Duration::days(30), &config_kp, None,
        )
        .unwrap();
        let assertion = Assertion::create("sbo+raw://avail:turing:530/", Duration::minutes(5), &access_kp).unwrap();
        format!("{}~{}~{}~{}", access.encoded(), assertion.encoded(), warrant.encoded(), config.encoded())
    }

    #[test]
    fn key_rooted_write_needs_no_issuers() {
        assert!(required_issuers(&message_with_auth_cert(None)).is_empty());
    }

    #[test]
    fn device_presentation_yields_both_issuers_once() {
        let same = presentation("a.test", "a.test");
        assert_eq!(required_issuers(&message_with_auth_cert(Some(&same))), vec!["a.test"]);
        let cross = presentation("a.test", "browserid.me");
        assert_eq!(
            required_issuers(&message_with_auth_cert(Some(&cross))),
            vec!["a.test", "browserid.me"]
        );
    }

    #[test]
    fn legacy_identity_jwt_yields_its_domain() {
        let domain_key = SigningKey::generate();
        let user = SigningKey::generate();
        let token = sbo_core::jwt::create_domain_certified_identity(
            &domain_key, "sandmill.org", "alice@sandmill.org", &user.public_key(), None,
        )
        .unwrap();
        assert_eq!(required_issuers(&message_with_auth_cert(Some(&token))), vec!["sandmill.org"]);
        let selfsigned = sbo_core::jwt::create_self_signed_identity(&user, "alice", None).unwrap();
        assert!(required_issuers(&message_with_auth_cert(Some(&selfsigned))).is_empty());
    }

    #[test]
    fn refresh_wire_is_a_dnssec_object_owned_by_the_node() {
        let key = SigningKey::generate();
        let node = NodeWriter { key: &key, name: "sys-node".into(), claim: None };
        let wire = refresh_wire(&node, "example.org", b"proof-bytes".to_vec());
        let msgs = sbo_core::wire::parse_batch(&wire).unwrap();
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(m.path.to_string(), "/sys/dnssec/");
        assert_eq!(m.id.as_str(), "example.org");
        assert_eq!(m.content_schema.as_deref(), Some("dnssec.v2"));
        assert!(m.auth_cert.is_none());
        assert_eq!(m.owner.as_ref().map(|o| o.as_str()), Some("sys-node"));
        assert_eq!(m.signing_key, key.public_key());
        assert_eq!(m.payload.as_deref(), Some(&b"proof-bytes"[..]));
    }
}
