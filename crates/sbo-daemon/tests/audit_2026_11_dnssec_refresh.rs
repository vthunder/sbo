//! Security audit 2026-11 remediation, daemon level: a `/sys/dnssec/<domain>`
//! refresh is monotonic (`sbo-uv8a`, D33, Q16 (a)) — never lowers the
//! incumbent's RRSIG expiration nor carries an older DNSKEY set. Offline,
//! over synthetic chains from `sbo_core::dnssec_fixture`, through
//! `validate_message`.

use sbo_core::crypto::{ContentHash, Signature, SigningKey};
use sbo_core::dnssec_fixture::{browserid_txt_for_sbo_key, ChainSpec, SyntheticRoot, ZoneKey};
use sbo_core::message::{Action, Id, Message, ObjectType, Path};
use sbo_core::policy::Policy;
use sbo_core::state::{StateDb, StoredObject};
use sbo_daemon::validate::{validate_message, L2Context, ValidationResult};
use tempfile::tempdir;

const T0: i64 = 1_700_000_000;
const T1: i64 = 1_700_100_000;
const T2: i64 = 1_700_200_000;
const DOMAIN: &str = "example.test";

fn ctx(db: &StateDb, t: i64) -> L2Context {
    L2Context::for_block(Some(t), db)
}

fn is_valid(r: &ValidationResult) -> bool {
    matches!(r, ValidationResult::Valid { .. })
}

fn reason(r: &ValidationResult) -> String {
    match r {
        ValidationResult::Valid { .. } => "valid".into(),
        ValidationResult::Invalid { reason, .. } => reason.clone(),
    }
}

fn put_obj(db: &StateDb, path: &str, id: &str, schema: Option<&str>, content_type: &str, payload: &[u8]) {
    db.put_object(&StoredObject {
        path: Path::parse(path).unwrap(),
        id: Id::new(id).unwrap(),
        creator: Id::new("sys").unwrap(),
        owner: Id::new("sys").unwrap(),
        content_type: content_type.to_string(),
        content_hash: ContentHash::sha256(payload),
        payload: payload.to_vec(),
        policy_ref: None,
        related: None,
        content_schema: schema.map(|s| s.to_string()),
        owner_ref: Some("sys".to_string()),
        block_number: 1,
        object_hash: [7u8; 32],
        hlc: None,
        prev: None,
    })
    .unwrap();
}

/// Root policy: anyone may create/update `/sys/domains/**`, and `/sys/dnssec/**`
/// is self-authorizing (the `dnssec_proof` restriction).
fn put_root_policy(db: &StateDb) {
    let policy: Policy = serde_json::from_value(serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create", "update"], "on": "/sys/dnssec/**"},
            {"to": "*", "can": ["create"], "on": "/sys/domains/**"}
        ],
        "restrictions": [{
            "on": "/sys/dnssec/**",
            "require": {"schema": "dnssec.v2", "content_type": "application/json", "dnssec_proof": true}
        }]
    }))
    .unwrap();
    db.put_policy(&Path::parse("/sys/policies/").unwrap(), &policy).unwrap();
    put_obj(db, "/sys/policies/", "root", Some("policy.v2"), "application/json", b"{}");
}

fn pin_root(db: &StateDb, root: &SyntheticRoot) {
    put_obj(db, "/sys/trust/", "dns-root", Some("dns-root.v1"), "application/json", &root.dns_root_v1(0, None));
    put_obj(db, "/sys/trust/", "dnssec-bar", Some("dnssec-bar.v1"), "application/json", &sbo_core::dnssec_fixture::dnssec_bar_v1());
}

fn post(key: &SigningKey, path: &str, id: &str, schema: &str, content_type: &str, payload: &[u8]) -> Message {
    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(path).unwrap(),
        id: Id::new(id).unwrap(),
        object_type: ObjectType::Object,
        signing_key: key.public_key(),
        signature: Signature::unsigned(),
        content_type: Some(content_type.to_string()),
        content_hash: Some(ContentHash::sha256(payload)),
        payload: Some(payload.to_vec()),
        owner: Some(Id::new(&q6_name_for(key)).unwrap()),
        creator: None,
        content_encoding: None,
        content_schema: Some(schema.to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None,
        extra_headers: Vec::new(),
    };
    msg.sign(key);
    msg
}

/// A deterministic local name for a test key: every write names an owner that
/// is a name or an email (audit 2026-11 Q6, no signer-key fallback).
fn q6_name_for(key: &SigningKey) -> String {
    let pk = key.public_key().to_string();
    format!("n{}", &pk.trim_start_matches("mldsa44:")[..12])
}

/// Register the key-rooted `identity.v1` record `q6_name_for(key)` resolves to.
fn q6_register(db: &StateDb, key: &SigningKey) {
    let name = q6_name_for(key);
    let jwt = sbo_core::jwt::create_self_signed_identity(key, &name, None).unwrap();
    db.put_object(&StoredObject {
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new(&name).unwrap(),
        creator: Id::new(&name).unwrap(),
        owner: Id::new(&name).unwrap(),
        content_type: "application/jwt".to_string(),
        content_hash: ContentHash::sha256(jwt.as_bytes()),
        payload: jwt.into_bytes(),
        policy_ref: None,
        related: None,
        content_schema: Some("identity.v1".to_string()),
        owner_ref: Some(name.clone()),
        block_number: 1,
        object_hash: [6u8; 32],
        hlc: None,
        prev: None,
    })
    .unwrap();
    db.put_name_claim(&key.public_key().to_string(), &name).unwrap();
}

fn dnssec_write(key: &SigningKey, proof: &[u8]) -> Message {
    post(key, "/sys/dnssec/", DOMAIN, "dnssec.v2", "application/json", proof)
}

fn validate(db: &StateDb, msg: &Message, t: i64) -> ValidationResult {
    validate_message(msg, db, std::path::Path::new("/tmp"), &ctx(db, t))
}

// ───────────────────────── D33 ─────────────────────────

/// AUDIT-2026-11 D33 (Q16 (a)): a refresh whose RRSIG expiration is older than
/// the incumbent's is rejected; equal or newer is accepted.
#[test]
fn d33_refresh_cannot_lower_the_incumbent_rrsig_expiration() {
    let root = SyntheticRoot::generate();
    let txt = browserid_txt_for_sbo_key(&SigningKey::generate().public_key());
    let k = SigningKey::generate();
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    q6_register(&db, &k);
    put_root_policy(&db);
    pin_root(&db, &root);

    // Incumbent: a valid chain expiring at T2, planted as the current occupant.
    put_obj(&db, "/sys/dnssec/", DOMAIN, Some("dnssec.v2"), "application/json", &root.browserid_chain(DOMAIN, &txt, T0, T2));

    let older = dnssec_write(&k, &root.browserid_chain(DOMAIN, &txt, T0, T2 - 1));
    let r = validate(&db, &older, T1);
    assert!(!is_valid(&r), "older expiration must be rejected, got {r:?}");
    assert!(reason(&r).contains("rollback"), "{}", reason(&r));

    let same = dnssec_write(&k, &root.browserid_chain(DOMAIN, &txt, T0, T2));
    assert!(is_valid(&validate(&db, &same, T1)), "equal expiration is an idempotent refresh");
    let newer = dnssec_write(&k, &root.browserid_chain(DOMAIN, &txt, T0, T2 + 1));
    assert!(is_valid(&validate(&db, &newer, T1)), "newer expiration refreshes");
    // Any other party may refresh (permissionless), subject to the same rule.
    let stranger = SigningKey::generate();
    q6_register(&db, &stranger);
    assert!(is_valid(&validate(&db, &dnssec_write(&stranger, &root.browserid_chain(DOMAIN, &txt, T0, T2 + 1)), T1)));
    assert!(!is_valid(&validate(&db, &dnssec_write(&stranger, &root.browserid_chain(DOMAIN, &txt, T0, T2 - 1)), T1)));
}

/// AUDIT-2026-11 D33 (Q16 (a)): a pre-rotation DNSKEY set — still inside its
/// window, with a later expiration — cannot replace the rotated incumbent.
#[test]
fn d33_refresh_cannot_carry_a_pre_rotation_dnskey_set() {
    let root = SyntheticRoot::generate();
    let txt = browserid_txt_for_sbo_key(&SigningKey::generate().public_key());
    let k = SigningKey::generate();
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    q6_register(&db, &k);
    put_root_policy(&db);
    pin_root(&db, &root);

    let rotated = ChainSpec::new(DOMAIN, &txt)
        .window(T0, T2)
        .leaf_key(ZoneKey::generate(&format!("{DOMAIN}.")))
        .leaf_dnskey_window(T1, T2)
        .build(&root);
    put_obj(&db, "/sys/dnssec/", DOMAIN, Some("dnssec.v2"), "application/json", &rotated);

    let pre_rotation = ChainSpec::new(DOMAIN, &txt)
        .window(T0, T2 + 100)
        .leaf_key(ZoneKey::generate(&format!("{DOMAIN}.")))
        .leaf_dnskey_window(T0, T2 + 100)
        .build(&root);
    let r = validate(&db, &dnssec_write(&k, &pre_rotation), T1 + 1);
    assert!(!is_valid(&r), "pre-rotation key set must be rejected, got {r:?}");
    assert!(reason(&r).contains("DNSKEY"), "{}", reason(&r));

    // The first write into an empty slot is not a refresh: no incumbent, no rule.
    let dir2 = tempdir().unwrap();
    let db2 = StateDb::open(dir2.path()).unwrap();
    put_root_policy(&db2);
    q6_register(&db2, &k);
    pin_root(&db2, &root);
    assert!(is_valid(&validate(&db2, &dnssec_write(&k, &pre_rotation), T1 + 1)));
}

// ───────────────────────── the daemon's own refresh ─────────────────────────

/// The write `/v1/submit` posts ahead of a client's message
/// (`evidence::refresh_wire`): a throwaway key, no Owner, no name record. It
/// is admitted on its merits, as an empty slot's first evidence and as a
/// refresh of an occupied one, and it stays subject to the freshness rule.
/// Found on a local chain: it was refused with "no owner", so no attributed
/// write could follow once the on-chain evidence was stale or absent.
#[test]
fn the_daemons_unowned_refresh_is_admitted_on_its_merits() {
    let root = SyntheticRoot::generate();
    let txt = browserid_txt_for_sbo_key(&SigningKey::generate().public_key());
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    put_root_policy(&db);
    pin_root(&db, &root);
    let refresh = |proof: Vec<u8>, domain: &str| {
        let wire = sbo_daemon::evidence::refresh_wire(domain, proof);
        sbo_core::wire::parse(&wire).unwrap()
    };

    // Into an empty slot.
    let first = refresh(root.browserid_chain(DOMAIN, &txt, T0, T2), DOMAIN);
    assert!(first.owner.is_none() && first.creator.is_none());
    let r = validate(&db, &first, T1);
    assert!(is_valid(&r), "{}", reason(&r));

    // Over an occupant: newer is a refresh, older is a rollback.
    put_obj(&db, "/sys/dnssec/", DOMAIN, Some("dnssec.v2"), "application/json", &root.browserid_chain(DOMAIN, &txt, T0, T2));
    let r = validate(&db, &refresh(root.browserid_chain(DOMAIN, &txt, T0, T2 + 1), DOMAIN), T1);
    assert!(is_valid(&r), "{}", reason(&r));
    assert!(!is_valid(&validate(&db, &refresh(root.browserid_chain(DOMAIN, &txt, T0, T2 - 1), DOMAIN), T1)));

    // Not evidence, evidence for another domain, evidence outside its window,
    // evidence under an unpinned root: all refused.
    assert!(!is_valid(&validate(&db, &refresh(b"{}".to_vec(), DOMAIN), T1)));
    assert!(!is_valid(&validate(&db, &refresh(root.browserid_chain(DOMAIN, &txt, T0, T2 + 1), "other.example"), T1)));
    assert!(!is_valid(&validate(&db, &refresh(root.browserid_chain(DOMAIN, &txt, T0, T2 + 1), DOMAIN), T2 + 200_000)));
    let stranger_root = SyntheticRoot::generate();
    assert!(!is_valid(&validate(&db, &refresh(stranger_root.browserid_chain(DOMAIN, &txt, T0, T2 + 1), DOMAIN), T1)));

    // The exemption is for evidence only: an unowned write anywhere else, by
    // the same kind of key, is still refused.
    let k = SigningKey::generate();
    let mut elsewhere = post(&k, "/notes/", "x", "note.v1", "application/json", b"{}");
    elsewhere.owner = None;
    elsewhere.sign(&k);
    let r = validate(&db, &elsewhere, T1);
    assert!(reason(&r).contains("no owner"), "{}", reason(&r));
}
