//! Test preset message generation

use crate::crypto::{SigningKey, ContentHash};
use crate::message::{Message, Action, ObjectType, Id, Path};
use crate::wire;

/// Generate genesis batch (sys identity + root policy concatenated)
/// Returns a single batch suitable for atomic DA submission
///
/// This creates a Mode A (self-signed sys) genesis per the Genesis Specification.
///
/// The root policy carries an explicit `to: owner` grant for
/// update/transfer/delete on `/**` (audit 2026-11 Q13 (a), sbo-2jtp): there
/// is no owner fast-path in the evaluator any more, so what owners may do is
/// what the governing policy grants them. A community policy that replaces
/// the root for its subtree must carry its own owner grant (policy resolution
/// is nearest-ancestor, not merged).
pub fn genesis(signing_key: &SigningKey) -> Vec<u8> {
    let public_key = signing_key.public_key();

    // 1. System identity (JWT, self-signed)
    let sys_jwt = crate::jwt::create_self_signed_identity(signing_key, "sys", None)
        .expect("JWT creation should not fail");
    let sys_bytes = sys_jwt.as_bytes().to_vec();
    let sys_hash = ContentHash::sha256(&sys_bytes);

    let mut sys_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new("sys").unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(sys_hash),
        payload: Some(sys_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    sys_msg.sign(signing_key);

    // 2. Root policy (unchanged - still JSON)
    let policy_payload = serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create"], "on": "/sys/names/"},
            {"to": "owner", "can": ["update", "delete"], "on": "/sys/names/"},
            {"to": "owner", "can": ["*"], "on": "/$owner/**"},
            {"to": "owner", "can": ["update", "transfer", "delete"], "on": "/**"}
        ]
    });
    let policy_bytes = serde_json::to_vec(&policy_payload).unwrap();
    let policy_hash = ContentHash::sha256(&policy_bytes);

    let mut policy_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/policies/").unwrap(),
        id: Id::new("root").unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(policy_hash),
        payload: Some(policy_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("policy.v2".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    policy_msg.sign(signing_key);

    // Concatenate messages directly for atomic batch submission
    let mut batch = wire::serialize(&sys_msg);
    batch.extend(wire::serialize(&policy_msg));
    batch
}

/// Generate Mode B genesis (domain-certified sys)
///
/// Creates: domain object, domain-certified sys identity, root policy
/// The domain is established first, then sys is certified by that domain.
pub fn genesis_with_domain(
    domain_signing_key: &SigningKey,
    sys_signing_key: &SigningKey,
    domain_name: &str,
) -> Vec<u8> {
    let domain_public_key = domain_signing_key.public_key();
    let sys_public_key = sys_signing_key.public_key();

    // 1. Domain object (JWT, self-signed by domain key)
    let domain_jwt = crate::jwt::create_domain(domain_signing_key, domain_name)
        .expect("JWT creation should not fail");
    let domain_bytes = domain_jwt.as_bytes().to_vec();
    let domain_hash = ContentHash::sha256(&domain_bytes);

    let mut domain_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/domains/").unwrap(),
        id: Id::new(domain_name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: domain_public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(domain_hash),
        payload: Some(domain_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("domain.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    domain_msg.sign(domain_signing_key);

    // 2. System identity (JWT, domain-certified)
    let sys_email = format!("sys@{}", domain_name);
    let sys_jwt = crate::jwt::create_domain_certified_identity(
        domain_signing_key,
        domain_name,
        &sys_email,
        &sys_public_key,
        None,
    )
    .expect("JWT creation should not fail");
    let sys_bytes = sys_jwt.as_bytes().to_vec();
    let sys_hash = ContentHash::sha256(&sys_bytes);

    let mut sys_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new("sys").unwrap(),
        object_type: ObjectType::Object,
        signing_key: sys_public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(sys_hash),
        payload: Some(sys_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    sys_msg.sign(sys_signing_key);

    // 3. Root policy
    let (dnssec_grant, dnssec_restriction) = dnssec_self_auth_policy_entries();
    let policy_payload = serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create"], "on": "/sys/names/"},
            {"to": "owner", "can": ["update", "delete"], "on": "/sys/names/"},
            {"to": "owner", "can": ["*"], "on": "/$owner/**"},
            {"to": "owner", "can": ["update", "transfer", "delete"], "on": "/**"},
            dnssec_grant
        ],
        "restrictions": [dnssec_restriction]
    });
    let policy_bytes = serde_json::to_vec(&policy_payload).unwrap();
    let policy_hash = ContentHash::sha256(&policy_bytes);

    let mut policy_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/policies/").unwrap(),
        id: Id::new("root").unwrap(),
        object_type: ObjectType::Object,
        signing_key: sys_public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(policy_hash),
        payload: Some(policy_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("policy.v2".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    policy_msg.sign(sys_signing_key);

    // Concatenate in order: domain, sys, policy
    let mut batch = wire::serialize(&domain_msg);
    batch.extend(wire::serialize(&sys_msg));
    batch.extend(wire::serialize(&policy_msg));
    batch
}

/// Generate Mode B genesis with domain-signing restriction
///
/// Like genesis_with_domain, but the root policy requires all identities
/// in /sys/names/* to have payloads signed by a domain object in /sys/domains/*.
///
/// Creates: domain object, domain-certified sys identity, root policy with restriction
pub fn genesis_with_domain_and_restriction(
    domain_signing_key: &SigningKey,
    sys_signing_key: &SigningKey,
    domain_name: &str,
) -> Vec<u8> {
    let domain_public_key = domain_signing_key.public_key();
    let sys_public_key = sys_signing_key.public_key();

    // 1. Domain object (JWT, self-signed by domain key)
    let domain_jwt = crate::jwt::create_domain(domain_signing_key, domain_name)
        .expect("JWT creation should not fail");
    let domain_bytes = domain_jwt.as_bytes().to_vec();
    let domain_hash = ContentHash::sha256(&domain_bytes);

    let mut domain_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/domains/").unwrap(),
        id: Id::new(domain_name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: domain_public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(domain_hash),
        payload: Some(domain_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("domain.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    domain_msg.sign(domain_signing_key);

    // 2. System identity (JWT, domain-certified)
    let sys_email = format!("sys@{}", domain_name);
    let sys_jwt = crate::jwt::create_domain_certified_identity(
        domain_signing_key,
        domain_name,
        &sys_email,
        &sys_public_key,
        None,
    )
    .expect("JWT creation should not fail");
    let sys_bytes = sys_jwt.as_bytes().to_vec();
    let sys_hash = ContentHash::sha256(&sys_bytes);

    let mut sys_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new("sys").unwrap(),
        object_type: ObjectType::Object,
        signing_key: sys_public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(sys_hash),
        payload: Some(sys_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    sys_msg.sign(sys_signing_key);

    // 3. Root policy with domain-signing restriction
    let (dnssec_grant, dnssec_restriction) = dnssec_self_auth_policy_entries();
    let policy_payload = serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create"], "on": "/sys/names/"},
            {"to": "owner", "can": ["update", "delete"], "on": "/sys/names/"},
            {"to": "owner", "can": ["*"], "on": "/$owner/**"},
            {"to": "owner", "can": ["update", "transfer", "delete"], "on": "/**"},
            dnssec_grant
        ],
        "restrictions": [
            {
                "on": "/sys/names/",
                "require": {
                    "schema": "identity.v1",
                    "require_payload_signed_by": { "path": "/sys/domains/*" }
                }
            },
            dnssec_restriction
        ]
    });
    let policy_bytes = serde_json::to_vec(&policy_payload).unwrap();
    let policy_hash = ContentHash::sha256(&policy_bytes);

    let mut policy_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/policies/").unwrap(),
        id: Id::new("root").unwrap(),
        object_type: ObjectType::Object,
        signing_key: sys_public_key.clone(),
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(policy_hash),
        payload: Some(policy_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("policy.v2".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    policy_msg.sign(sys_signing_key);

    // Concatenate in order: domain, sys, policy
    let mut batch = wire::serialize(&domain_msg);
    batch.extend(wire::serialize(&sys_msg));
    batch.extend(wire::serialize(&policy_msg));
    batch
}

/// Generate a simple post message
pub fn post(signing_key: &SigningKey, path: &str, id: &str, payload: &[u8]) -> Vec<u8> {
    let public_key = signing_key.public_key();
    let content_hash = ContentHash::sha256(payload);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(path).unwrap(),
        id: Id::new(id).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload.to_vec()),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: None,
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Claim a name at /sys/names/<name> (self-signed identity)
/// This should succeed with root policy's {"to": "*", "can": ["create"], "on": "/sys/names/"}
pub fn claim_name(signing_key: &SigningKey, name: &str) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let jwt = crate::jwt::create_self_signed_identity(signing_key, name, None)
        .expect("JWT creation should not fail");
    let payload_bytes = jwt.as_bytes().to_vec();
    let content_hash = ContentHash::sha256(&payload_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new(name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Claim a KEY-ROOTED name (`identity.v1`) carrying browserid `Auth-Cert` +
/// DNSSEC `Auth-Evidence`. On a domain repo, claiming `/sys/names/<name>` maps to
/// `<name>@<domain>` and the name-claim gate requires proving control of that
/// email — so a key-rooted claim must still attach attribution. The RESULTING
/// record is key-rooted (the pubkey lives in the identity JWT), so the identity's
/// subsequent writes authorize by SIGNATURE (no per-write cert), while this one
/// claim proves the right to occupy the domain handle. This is the "public key"
/// auth method for a domain handle.
pub fn claim_name_attributed(
    signing_key: &SigningKey,
    name: &str,
    auth_cert: &str,
    auth_evidence: &str,
) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let jwt = crate::jwt::create_self_signed_identity(signing_key, name, None)
        .expect("JWT creation should not fail");
    let payload_bytes = jwt.as_bytes().to_vec();
    let content_hash = ContentHash::sha256(&payload_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new(name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: Some(auth_cert.to_string()),
        auth_evidence: Some(auth_evidence.to_string()),
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Claim a name with a profile link
pub fn claim_name_with_profile(signing_key: &SigningKey, name: &str, profile_path: &str) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let jwt = crate::jwt::create_self_signed_identity(signing_key, name, Some(profile_path))
        .expect("JWT creation should not fail");
    let payload_bytes = jwt.as_bytes().to_vec();
    let content_hash = ContentHash::sha256(&payload_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new(name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Claim an email-rooted identity (`identity.email.v1`) at
/// `/sys/names/<name>`, carrying browserid + DNSSEC attribution.
///
/// Unlike key-rooted [`claim_name`], the controller is the `Owner` header (the
/// email); the signing key is ephemeral and speaks for the email only via the
/// attached `Auth-Cert` / `Auth-Evidence` (verified at L2 against the write's
/// inclusion time). `name` is the local name to register; `email` is the
/// controller; `iat` is the issued-at timestamp (UNIX seconds).
pub fn claim_email_identity(
    signing_key: &SigningKey,
    name: &str,
    email: &str,
    auth_cert: &str,
    auth_evidence: &str,
    iat: i64,
) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let payload_bytes = serde_json::to_vec(&serde_json::json!({ "iat": iat }))
        .expect("identity.email.v1 payload serialization should not fail");
    let content_hash = ContentHash::sha256(&payload_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new(name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload_bytes),
        owner: Some(Id::new(email).expect("email is a valid Owner Id")),
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.email.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: Some(auth_cert.to_string()),
        auth_evidence: Some(auth_evidence.to_string()),
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Post the pinned authorized-broker list to `/sys/trust/brokers`.
///
/// This is the on-chain trust anchor consumed by the L2 attribution verifier:
/// a browserid certificate whose issuer differs from the email's domain is only
/// honored if the issuer is in this list. It MUST live on-chain (not in local
/// config) so every replayer converges on the same authorization decisions.
///
/// Seed it during genesis (genesis mode permits the write before the root
/// policy exists) or via an authorized key once policy governs `/sys/trust/`.
/// The payload is a JSON array of provider domains, e.g. `["id.sandmill.org"]`.
pub fn set_trust_brokers(signing_key: &SigningKey, brokers: &[&str]) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let payload_bytes = serde_json::to_vec(&brokers).expect("broker list serialization");
    let content_hash = ContentHash::sha256(&payload_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/trust/").unwrap(),
        id: Id::new("brokers").unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload_bytes),
        owner: Some(Id::new("sys").unwrap()),
        creator: None,
        content_encoding: None,
        content_schema: Some("trust.brokers.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Pin the attester keys at `/sys/trust/attester` (`attester.v1`): each key
/// in force from `valid_from` with no end. Seed it during genesis, beside
/// [`set_trust_brokers`]. A key that is not `mldsa44` is an error: an
/// attester key signs DNSSEC algorithm 18 only.
pub fn set_trust_attester(
    signing_key: &SigningKey,
    keys: &[browserid_core::PublicKey],
    valid_from: i64,
) -> Result<Vec<u8>, String> {
    if keys.is_empty() {
        return Err("no attester key given".into());
    }
    let mut entries = Vec::new();
    for key in keys {
        let mut ksk = crate::attribution::RootKsk::for_attester_key(key)
            .ok_or_else(|| format!("attester key {} is not mldsa44", key.kid()))?;
        ksk.valid_from = valid_from;
        entries.push(ksk);
    }
    let payload = serde_json::to_vec(&serde_json::json!({ "keys": entries })).expect("attester.v1 serialization");
    Ok(signed_object(signing_key, "/sys/trust/", "attester", "attester.v1", "application/json", payload, Some("sys"), None, None))
}

/// Pin the DNSSEC algorithm bar at `/sys/trust/dnssec-bar` (`dnssec-bar.v1`):
/// one entry, in force from `valid_from`. Seed it during genesis.
pub fn set_trust_dnssec_bar(signing_key: &SigningKey, algorithms: &[u8], valid_from: i64) -> Vec<u8> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "history": [{ "algorithms": algorithms, "valid_from": valid_from }]
    }))
    .expect("dnssec-bar.v1 serialization");
    signed_object(signing_key, "/sys/trust/", "dnssec-bar", "dnssec-bar.v1", "application/json", payload, Some("sys"), None, None)
}

/// Post an RFC 9102 DNSSEC proof of `_browserid.<domain>` to `/sys/dnssec/<domain>`.
///
/// This is the on-chain, self-authenticating evidence the L2 attribution verifier
/// consults when a write carries no inline `auth_evidence` (the conventional
/// fallback in `resolve_evidence`): to honor a browserid cert issued by `<domain>`,
/// the verifier needs `<domain>`'s `_browserid` provider key, proven via DNSSEC.
/// The payload IS the raw RFC 9102 proof chain (re-validated against the pinned
/// IANA root on every replay). The proof has an RRSIG validity window, so this
/// object must be refreshed before it expires.
///
/// Sign with an authority over `/sys/dnssec/` (the sys key at genesis, or an
/// authorized key once policy governs the path).
pub fn set_dnssec(signing_key: &SigningKey, domain: &str, proof: &[u8]) -> Vec<u8> {
    let public_key = signing_key.public_key();
    let content_hash = ContentHash::sha256(proof);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/dnssec/").unwrap(),
        id: Id::new(domain).expect("domain is a valid id"),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(content_hash),
        payload: Some(proof.to_vec()),
        owner: Some(Id::new("sys").unwrap()),
        creator: None,
        content_encoding: None,
        content_schema: Some("dnssec.v2".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Policy fragments that make `/sys/dnssec/<domain>` objects **self-authorizing**:
/// a `(grant, restriction)` pair to splice into a `policy.v2` document.
///
/// The grant lets ANY signer create/update `/sys/dnssec/**`; the restriction
/// forces every such write's payload to be a valid RFC 9102 DNSSEC proof for the
/// object's domain id (the `dnssec_proof` predicate — see the Policy Spec). The
/// proof is re-verified offline against the pinned IANA root on every replay, so
/// the payload proves its own write-authority and the open grant is safe. This
/// lets clients keep on-chain attribution evidence fresh on their own writes,
/// with no privileged refresher — universally useful to any sbo repo that does
/// email/DNSSEC attribution, so it lives here rather than in app genesis code.
///
/// Apps that want to *tighten* it (e.g. "valid proof AND an existing member")
/// add an `attested` clause to the returned restriction's `require` object.
pub fn dnssec_self_auth_policy_entries() -> (serde_json::Value, serde_json::Value) {
    let grant = serde_json::json!(
        {"to": "*", "can": ["create", "update"], "on": "/sys/dnssec/**"}
    );
    let restriction = serde_json::json!({
        "on": "/sys/dnssec/**",
        "require": {
            "schema": "dnssec.v2",
            "content_type": "application/json",
            "dnssec_proof": true
        }
    });
    (grant, restriction)
}

/// Create a domain object at /sys/domains/<domain_name>
///
/// Domains are self-signed authority objects that can certify identities.
/// The domain JWT contains: iss ("self"), sub (domain name), public_key, iat.
pub fn create_domain(signing_key: &SigningKey, domain_name: &str) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let jwt = crate::jwt::create_domain(signing_key, domain_name)
        .expect("JWT creation should not fail");
    let payload_bytes = jwt.as_bytes().to_vec();
    let content_hash = ContentHash::sha256(&payload_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/domains/").unwrap(),
        id: Id::new(domain_name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("domain.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Post to own namespace after claiming a name
/// Path format: /<name>/...
/// This should succeed with root policy's {"to": "owner", "can": ["*"], "on": "/$owner/**"}
pub fn post_to_own_namespace(signing_key: &SigningKey, name: &str, subpath: &str, id: &str, payload: &[u8]) -> Vec<u8> {
    let public_key = signing_key.public_key();
    let content_hash = ContentHash::sha256(payload);

    // Build path: /<name>/<subpath>/
    let path_str = format!("/{}/{}/", name, subpath.trim_matches('/'));

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(&path_str).unwrap(),
        id: Id::new(id).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload.to_vec()),
        owner: Some(Id::new(name).expect("name is a valid Owner Id")),
        creator: None,
        content_encoding: None,
        content_schema: None,
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Post to another user's namespace (should be DENIED by policy)
/// This tests that unauthorized access is blocked
pub fn post_unauthorized(signing_key: &SigningKey, target_namespace: &str, id: &str, payload: &[u8]) -> Vec<u8> {
    let public_key = signing_key.public_key();
    let content_hash = ContentHash::sha256(payload);

    // Try to write to someone else's namespace
    let path_str = format!("/{}/nfts/", target_namespace);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(&path_str).unwrap(),
        id: Id::new(id).unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload.to_vec()),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: None,
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Post a policy with restrictions (max_size, content_type)
pub fn policy_with_restrictions(signing_key: &SigningKey, target_path: &str, max_size: usize) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let policy_payload = serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create", "update"], "on": format!("{}**", target_path)}
        ],
        "restrictions": [
            {
                "on": format!("{}**", target_path),
                "require": {
                    "max_size": max_size,
                    "content_type": "application/json"
                }
            }
        ]
    });
    let policy_bytes = serde_json::to_vec(&policy_payload).unwrap();
    let policy_hash = ContentHash::sha256(&policy_bytes);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(target_path).unwrap(),
        id: Id::new("_policy").unwrap(),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(policy_hash),
        payload: Some(policy_bytes),
        owner: Some(Id::new("sys").unwrap()),
        creator: None,
        content_encoding: None,
        content_schema: Some("policy.v2".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

// ===========================================================================
// Phase 7.2 — Mingo message builders + aggregated genesis
//
// Thin wrappers that build the content/community schemas the Mingo demo writes
// (community.v1, collection.v1, attestation.v1, post/comment/reaction). They
// share the envelope scaffold via [`signed_object`] and emit canonical wire
// bytes, exactly like the builders above. None of these carry new protocol
// logic — they just shape payloads the existing schema validators accept.
// ===========================================================================

/// Build and sign a single content object, returning canonical wire bytes.
///
/// The common scaffold behind the Mingo builders: `Owner` is set when `owner`
/// is given (an email/name controller), `HLC`/`Prev` are stamped when provided
/// (content-layer ordering), and the payload's `Content-Hash` is computed here.
#[allow(clippy::too_many_arguments)]
/// Sign a single object into wire bytes. A generic genesis/preset building
/// block (path, id, schema, content-type, payload, optional owner/hlc/prev).
pub fn signed_object(
    signing_key: &SigningKey,
    path: &str,
    id: &str,
    schema: &str,
    content_type: &str,
    payload: Vec<u8>,
    owner: Option<&str>,
    hlc: Option<&str>,
    prev: Option<&str>,
) -> Vec<u8> {
    let public_key = signing_key.public_key();
    let content_hash = ContentHash::sha256(&payload);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(path).expect("path should be well-formed"),
        id: Id::new(id).expect("id should be well-formed"),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some(content_type.to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload),
        owner: owner.map(|o| Id::new(o).expect("owner should be a valid Id")),
        creator: None,
        content_encoding: None,
        content_schema: Some(schema.to_string()),
        policy_ref: None,
        related: None,
        hlc: hlc.map(|s| s.to_string()),
        prev: prev.map(|s| s.to_string()),
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// General-purpose `post` builder for arbitrary objects: like [`signed_object`]
/// but with an **optional** `content_schema` (omitted from the wire when `None`,
/// rather than serialized as an empty string) and no HLC/`Prev`. This is the
/// builder the `sbo uri post` command uses. `content_type` is carried verbatim
/// (unlike [`post`], which hardcodes `application/json`).
pub fn post_object(
    signing_key: &SigningKey,
    path: &str,
    id: &str,
    content_type: &str,
    schema: Option<&str>,
    owner: Option<&str>,
    payload: Vec<u8>,
) -> Vec<u8> {
    let public_key = signing_key.public_key();
    let content_hash = ContentHash::sha256(&payload);

    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(path).expect("path should be well-formed"),
        id: Id::new(id).expect("id should be well-formed"),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: Some(content_type.to_string()),
        content_hash: Some(content_hash),
        payload: Some(payload),
        owner: owner.map(|o| Id::new(o).expect("owner should be a valid Id")),
        creator: None,
        content_encoding: None,
        content_schema: schema.map(|s| s.to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Build a signed `transfer` envelope for the object at `(path, id)`. At least
/// one of `new_path`/`new_id`/`new_owner` must be `Some` (enforced on parse).
/// `new_owner` may be `"null:"` to delete (transfer to the null owner). Transfer
/// carries no payload, so no `Content-*` headers are emitted. Targets direct
/// (key-rooted) signers — admin/sys keys and self-sovereign owners; attributed
/// (email-rooted) transfer reuses the attribution-capture path and is layered on
/// by the caller if needed.
pub fn transfer(
    signing_key: &SigningKey,
    path: &str,
    id: &str,
    new_path: Option<&str>,
    new_id: Option<&str>,
    new_owner: Option<&str>,
) -> Vec<u8> {
    let public_key = signing_key.public_key();

    let mut msg = Message {
        action: Action::Transfer {
            new_owner: new_owner.map(|o| Id::new(o).expect("new_owner should be a valid Id")),
            new_path: new_path.map(|p| Path::parse(p).expect("new_path should be well-formed")),
            new_id: new_id.map(|i| Id::new(i).expect("new_id should be a valid Id")),
        },
        path: Path::parse(path).expect("path should be well-formed"),
        id: Id::new(id).expect("id should be a valid Id"),
        object_type: ObjectType::Object,
        signing_key: public_key,
        signature: crate::crypto::Signature::unsigned(),
        content_type: None,
        content_hash: None,
        payload: None,
        owner: None,
        // Actor is the signer; the target object is located by (path, id). No
        // Creator header — setting it would make the signer appear to *act as*
        // that identity in policy evaluation.
        creator: None,
        content_encoding: None,
        content_schema: None,
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    msg.sign(signing_key);

    wire::serialize(&msg)
}

/// Build a `collection.v1` descriptor at `collection_path` with `ID: _config`
/// (Content Spec §Durability Tiers). `batched` is the demo default for spaces;
/// `max_authoring_lag_s` widens the collection's back-dating bound `W`.
pub fn collection_config(
    signing_key: &SigningKey,
    collection_path: &str,
    batched: bool,
    batch_interval_s: Option<i64>,
    max_authoring_lag_s: Option<i64>,
    schema: Option<&str>,
) -> Vec<u8> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "durability": if batched { "batched" } else { "on-chain" },
        "batch_interval_s": batch_interval_s,
        "max_authoring_lag_s": max_authoring_lag_s,
        "schema": schema,
    }))
    .expect("collection.v1 payload serialization");
    signed_object(
        signing_key,
        collection_path,
        crate::schema::COLLECTION_CONFIG_ID,
        "collection.v1",
        "application/json",
        payload,
        None,
        None,
        None,
    )
}

/// Build an `attestation.v1` in the issuer's namespace at
/// `/<issuer>/attestations/<subject>/` with `ID: <type>` (Attestation Spec
/// §Storage — stored under the issuer so a subject can't delete claims about
/// themselves). `Owner` is the issuer. `value` is opaque to validators.
#[allow(clippy::too_many_arguments)]
pub fn attestation(
    signing_key: &SigningKey,
    issuer: &str,
    subject: &str,
    type_: &str,
    value: serde_json::Value,
    issued_at: i64,
    expires: Option<i64>,
) -> Vec<u8> {
    let path = crate::schema::storage_path(issuer, subject);
    let payload = serde_json::to_vec(&serde_json::json!({
        "subject": subject,
        "type": type_,
        "value": value,
        "issued_at": issued_at,
        "expires": expires,
        "issuer": issuer,
    }))
    .expect("attestation.v1 payload serialization");
    signed_object(
        signing_key,
        &path,
        type_,
        "attestation.v1",
        "application/json",
        payload,
        Some(issuer),
        None,
        None,
    )
}

/// Build a `post.v1` content object (Content Spec §Content Schemas). `owner` is
/// the author's controller (an email-rooted identity, conventionally), `hlc`/
/// `prev` stamp content-layer ordering when supplied.
#[allow(clippy::too_many_arguments)]
pub fn content_post(
    signing_key: &SigningKey,
    path: &str,
    id: &str,
    body: &str,
    owner: Option<&str>,
    hlc: Option<&str>,
    prev: Option<&str>,
) -> Vec<u8> {
    let payload = serde_json::to_vec(&serde_json::json!({ "body": body }))
        .expect("post.v1 payload serialization");
    signed_object(
        signing_key,
        path,
        id,
        "post.v1",
        "application/json",
        payload,
        owner,
        hlc,
        prev,
    )
}

/// Build a `comment.v1` content object — a reply; `parent` (the URI of the
/// post/comment replied to) is required for threading.
#[allow(clippy::too_many_arguments)]
pub fn comment(
    signing_key: &SigningKey,
    path: &str,
    id: &str,
    body: &str,
    parent: &str,
    owner: Option<&str>,
    hlc: Option<&str>,
    prev: Option<&str>,
) -> Vec<u8> {
    let payload = serde_json::to_vec(&serde_json::json!({ "body": body, "parent": parent }))
        .expect("comment.v1 payload serialization");
    signed_object(
        signing_key,
        path,
        id,
        "comment.v1",
        "application/json",
        payload,
        owner,
        hlc,
        prev,
    )
}

/// Build a `reaction.v1` content object — a toggle-able reaction keyed by
/// `(author, target, kind)`, resolved LWW by `HLC`. `state` false is a tombstone.
#[allow(clippy::too_many_arguments)]
pub fn reaction(
    signing_key: &SigningKey,
    path: &str,
    id: &str,
    target: &str,
    kind: &str,
    state: bool,
    owner: Option<&str>,
    hlc: Option<&str>,
    prev: Option<&str>,
) -> Vec<u8> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "target": target,
        "kind": kind,
        "state": state,
    }))
    .expect("reaction.v1 payload serialization");
    signed_object(
        signing_key,
        path,
        id,
        "reaction.v1",
        "application/json",
        payload,
        owner,
        hlc,
        prev,
    )
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;

    #[test]
    fn claim_email_identity_roundtrips() {
        let key = SigningKey::generate();
        let wire = claim_email_identity(
            &key,
            "alice",
            "alice@example.com",
            "CERT.JWT.SIG",
            "inline:AAAA",
            1_700_000_000,
        );
        let msg = wire::parse(&wire).expect("serialized message should parse");
        assert_eq!(msg.path.to_string(), "/sys/names/");
        assert_eq!(msg.id.as_str(), "alice");
        assert_eq!(msg.content_schema.as_deref(), Some("identity.email.v1"));
        assert_eq!(msg.owner.as_ref().map(|o| o.as_str()), Some("alice@example.com"));
        assert_eq!(msg.auth_cert.as_deref(), Some("CERT.JWT.SIG"));
        assert_eq!(msg.auth_evidence.as_deref(), Some("inline:AAAA"));
        // Signature must verify, and the schema arm must accept the payload.
        crate::message::verify_message(&msg).expect("signature should verify");
        crate::schema::validate_schema(&msg).expect("identity.email.v1 payload should validate");
    }

    #[test]
    fn post_object_roundtrips() {
        let key = SigningKey::generate();
        // No schema, JSON payload — the common `uri post` case.
        let wire = post_object(
            &key, "/scratch/", "obj-1", "application/json", None, None,
            br#"{"hello":"world"}"#.to_vec(),
        );
        let msg = wire::parse(&wire).expect("serialized post should parse");
        crate::message::verify_message(&msg).expect("signature should verify");
        assert!(matches!(msg.action, Action::Post));
        assert_eq!(msg.path.to_string(), "/scratch/");
        assert_eq!(msg.id.as_str(), "obj-1");
        assert_eq!(msg.content_type.as_deref(), Some("application/json"));
        assert_eq!(msg.content_schema, None, "no --schema => no Content-Schema header");
        assert_eq!(msg.owner, None);

        // With an explicit content-type, schema, and owner.
        let wire = post_object(
            &key, "/scratch/", "blob", "application/octet-stream",
            Some("raw.v1"), Some("alice@example.com"), vec![1, 2, 3, 4],
        );
        let msg = wire::parse(&wire).expect("serialized post should parse");
        crate::message::verify_message(&msg).expect("signature should verify");
        assert_eq!(msg.content_type.as_deref(), Some("application/octet-stream"));
        assert_eq!(msg.content_schema.as_deref(), Some("raw.v1"));
        assert_eq!(msg.owner.as_ref().map(|o| o.as_str()), Some("alice@example.com"));
        assert_eq!(msg.payload.as_deref(), Some(&[1, 2, 3, 4][..]));
    }

    #[test]
    fn transfer_roundtrips_all_field_combos() {
        let key = SigningKey::generate();

        // move (new_path + new_id)
        let wire = transfer(&key, "/a/", "x", Some("/b/"), Some("y"), None);
        let msg = wire::parse(&wire).expect("transfer should parse");
        crate::message::verify_message(&msg).expect("signature should verify");
        match &msg.action {
            Action::Transfer { new_owner, new_path, new_id } => {
                assert_eq!(new_path.as_ref().map(|p| p.to_string()).as_deref(), Some("/b/"));
                assert_eq!(new_id.as_ref().map(|i| i.as_str()), Some("y"));
                assert!(new_owner.is_none());
            }
            _ => panic!("expected Transfer"),
        }
        assert!(msg.payload.is_none(), "transfer carries no payload");

        // chown (new_owner only)
        let wire = transfer(&key, "/a/", "x", None, None, Some("bob@example.com"));
        let msg = wire::parse(&wire).expect("transfer should parse");
        crate::message::verify_message(&msg).expect("signature should verify");
        match &msg.action {
            Action::Transfer { new_owner, new_path, new_id } => {
                assert_eq!(new_owner.as_ref().map(|o| o.as_str()), Some("bob@example.com"));
                assert!(new_path.is_none() && new_id.is_none());
            }
            _ => panic!("expected Transfer"),
        }

        // delete spelling (new_owner = null:)
        let wire = transfer(&key, "/a/", "x", None, None, Some("null:"));
        let msg = wire::parse(&wire).expect("delete-transfer should parse");
        crate::message::verify_message(&msg).expect("signature should verify");
        match &msg.action {
            Action::Transfer { new_owner, .. } => {
                assert_eq!(new_owner.as_ref().map(|o| o.as_str()), Some("null:"));
            }
            _ => panic!("expected Transfer"),
        }
    }

    #[test]
    fn transfer_requires_at_least_one_new_field() {
        // A transfer envelope with no New-* headers must be rejected on parse.
        let key = SigningKey::generate();
        let mut msg = Message {
            action: Action::Transfer { new_owner: None, new_path: None, new_id: None },
            path: Path::parse("/a/").unwrap(),
            id: Id::new("x").unwrap(),
            object_type: ObjectType::Object,
            signing_key: key.public_key(),
            signature: crate::crypto::Signature::unsigned(),
            content_type: None, content_hash: None, payload: None,
            owner: None, creator: None, content_encoding: None, content_schema: None,
            policy_ref: None, related: None, hlc: None, prev: None,
            auth_cert: None, auth_evidence: None, auth_warrant: None, extra_headers: Vec::new(),
        };
        msg.sign(&key);
        let wire = wire::serialize(&msg);
        assert!(wire::parse(&wire).is_err(),
            "transfer with no New-* must be rejected on parse");
    }

    /// Parse a builder's wire bytes, then verify signature + schema acceptance.
    fn parse_verified(wire_bytes: &[u8]) -> Message {
        let msg = wire::parse(wire_bytes).expect("serialized message should parse");
        crate::message::verify_message(&msg).expect("signature should verify");
        crate::schema::validate_schema(&msg).expect("payload should validate against its schema");
        msg
    }

    #[test]
    fn collection_config_builder_validates() {
        let key = SigningKey::generate();
        let msg = parse_verified(&collection_config(
            &key,
            "/communities/cooks/spaces/general/",
            true,
            Some(5),
            Some(3600),
            Some("post.v1"),
        ));
        assert_eq!(msg.id.as_str(), "_config");
        let c = crate::schema::parse_collection(msg.payload.as_ref().unwrap()).unwrap();
        assert_eq!(c.durability, crate::schema::Durability::Batched);
        assert_eq!(c.max_authoring_lag_s, Some(3600));
    }

    #[test]
    fn attestation_builder_stores_under_issuer() {
        let key = SigningKey::generate();
        let msg = parse_verified(&attestation(
            &key,
            "cooks@mingo.place",
            "alice@mingo.place",
            "role:moderator",
            serde_json::json!(true),
            1_700_000_000,
            None,
        ));
        assert_eq!(
            msg.path.to_string(),
            "/cooks@mingo.place/attestations/alice@mingo.place/"
        );
        assert_eq!(msg.id.as_str(), "role:moderator");
        assert_eq!(msg.owner.as_ref().map(|o| o.as_str()), Some("cooks@mingo.place"));
        let a = crate::schema::parse_attestation(msg.payload.as_ref().unwrap()).unwrap();
        assert_eq!(a.subject, "alice@mingo.place");
        assert_eq!(a.type_, "role:moderator");
    }

    #[test]
    fn content_builders_carry_hlc_and_validate() {
        let key = SigningKey::generate();
        let owner = Some("alice@mingo.place");

        let post = parse_verified(&content_post(
            &key,
            "/communities/cooks/spaces/general/",
            "p1",
            "Sourdough tips",
            owner,
            Some("1700000000000.0"),
            None,
        ));
        assert_eq!(post.content_schema.as_deref(), Some("post.v1"));
        assert_eq!(post.hlc.as_deref(), Some("1700000000000.0"));

        let comment = parse_verified(&comment(
            &key,
            "/communities/cooks/spaces/general/",
            "c1",
            "Nice!",
            "/communities/cooks/spaces/general/alice@mingo.place/p1",
            owner,
            Some("1700000000001.0"),
            Some("1700000000000.0"),
        ));
        assert_eq!(comment.content_schema.as_deref(), Some("comment.v1"));
        assert_eq!(comment.prev.as_deref(), Some("1700000000000.0"));

        let reaction = parse_verified(&reaction(
            &key,
            "/communities/cooks/spaces/general/",
            "r1",
            "/communities/cooks/spaces/general/alice@mingo.place/p1",
            "upvote",
            true,
            owner,
            Some("1700000000002.0"),
            None,
        ));
        assert_eq!(reaction.content_schema.as_deref(), Some("reaction.v1"));
    }


    /// The self-authorizing policy fragment must admit the object
    /// `set_dnssec` writes: same schema, same content type.
    #[test]
    fn dnssec_policy_fragment_admits_the_evidence_object() {
        let key = SigningKey::generate();
        let wire = set_dnssec(&key, "example.org", b"{}");
        let msg = &crate::wire::parse_batch(&wire).unwrap()[0];
        let (_, restriction) = dnssec_self_auth_policy_entries();
        assert_eq!(restriction["require"]["schema"].as_str(), msg.content_schema.as_deref());
        assert_eq!(restriction["require"]["content_type"].as_str(), msg.content_type.as_deref());
    }

    /// The anchor presets write what the daemon's loader parses.
    #[test]
    fn trust_anchor_presets_round_trip_through_the_parsers() {
        use crate::attribution::{TrustAnchors, PROTOCOL_BAR};
        let key = SigningKey::generate();
        let attester = browserid_core::KeyPair::generate().public_key();
        let wire = set_trust_attester(&key, &[attester.clone()], 1_800_000_000).unwrap();
        let msg = &crate::wire::parse_batch(&wire).unwrap()[0];
        assert_eq!((msg.path.to_string().as_str(), msg.id.as_str()), ("/sys/trust/", "attester"));
        let keys = TrustAnchors::parse_attester(msg.payload.as_ref().unwrap()).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!((keys[0].algorithm, keys[0].valid_from, keys[0].valid_until), (18, 1_800_000_000, None));
        assert!(keys[0].active_at(1_800_000_000) && !keys[0].active_at(1_799_999_999));
        assert!(set_trust_attester(&key, &[], 0).is_err());

        let wire = set_trust_dnssec_bar(&key, PROTOCOL_BAR, 1_800_000_000);
        let msg = &crate::wire::parse_batch(&wire).unwrap()[0];
        assert_eq!(msg.id.as_str(), "dnssec-bar");
        let bar = TrustAnchors::parse_bar(msg.payload.as_ref().unwrap()).unwrap();
        assert_eq!((bar[0].algorithms.as_slice(), bar[0].valid_from), (PROTOCOL_BAR, 1_800_000_000));
    }
}
