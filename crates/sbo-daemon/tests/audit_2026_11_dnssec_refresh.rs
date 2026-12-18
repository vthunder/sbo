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
        inclusion_time: None,
        position: None,
        grantor: None,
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
            {"to": "*", "can": ["create"], "on": "/sys/domains/**"},
            {"to": "*", "can": ["create"], "on": "/sys/names/"}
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
    q6_register_as(db, key, &q6_name_for(key));
}

fn q6_register_as(db: &StateDb, key: &SigningKey, name: &str) {
    let name = name.to_string();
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
        inclusion_time: None,
        position: None,
        grantor: None,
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
/// (`evidence::refresh_wire`) is the node's own: signed by the node key,
/// owned by the node's name. It passes the ordinary rules, and an unowned
/// write to `/sys/dnssec/` is refused like any other.
#[test]
fn the_daemons_refresh_is_an_ordinary_write_by_a_named_node() {
    use sbo_daemon::evidence::{node_writer, refresh_wire};
    let root = SyntheticRoot::generate();
    let txt = browserid_txt_for_sbo_key(&SigningKey::generate().public_key());
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    put_root_policy(&db);
    pin_root(&db, &root);

    // A self-signed repository: the node holds no name yet, so it claims one
    // first. Both writes validate in order.
    let key = SigningKey::generate();
    let node = node_writer(&db, &key, Some("sys-node")).unwrap();
    assert_eq!(node.name, "sys-node");
    let claim = sbo_core::wire::parse(node.claim.as_ref().expect("a claim to post first")).unwrap();
    let r = validate(&db, &claim, T1);
    assert!(is_valid(&r), "{}", reason(&r));
    // (apply the claim, as the pipeline would)
    q6_register_as(&db, &key, "sys-node");

    // Named: no claim, and the refresh is owned by the name.
    let node = node_writer(&db, &key, None).unwrap();
    assert!(node.claim.is_none());
    assert_eq!(node.name, "sys-node");
    let first = sbo_core::wire::parse(&refresh_wire(&node, DOMAIN, root.browserid_chain(DOMAIN, &txt, T0, T2))).unwrap();
    assert_eq!(first.owner.as_ref().map(|o| o.as_str()), Some("sys-node"));
    let r = validate(&db, &first, T1);
    assert!(is_valid(&r), "{}", reason(&r));

    // Subject to the same payload and freshness rules as anyone's.
    put_obj(&db, "/sys/dnssec/", DOMAIN, Some("dnssec.v2"), "application/json", &root.browserid_chain(DOMAIN, &txt, T0, T2));
    let parse = |w: Vec<u8>| sbo_core::wire::parse(&w).unwrap();
    assert!(is_valid(&validate(&db, &parse(refresh_wire(&node, DOMAIN, root.browserid_chain(DOMAIN, &txt, T0, T2 + 1))), T1)));
    assert!(!is_valid(&validate(&db, &parse(refresh_wire(&node, DOMAIN, root.browserid_chain(DOMAIN, &txt, T0, T2 - 1))), T1)));
    assert!(!is_valid(&validate(&db, &parse(refresh_wire(&node, DOMAIN, b"{}".to_vec())), T1)));
    assert!(!is_valid(&validate(&db, &parse(refresh_wire(&node, "other.example", root.browserid_chain(DOMAIN, &txt, T0, T2 + 1))), T1)));

    // A proof past its window is not evidence at this block's time.
    let late = validate(&db, &parse(refresh_wire(&node, DOMAIN, root.browserid_chain(DOMAIN, &txt, T0, T2 + 1))), T2 + 200_000);
    assert!(reason(&late).contains("validity window"), "{}", reason(&late));

    // No owner, no write: there is no exception for evidence.
    let mut unowned = parse(refresh_wire(&node, DOMAIN, root.browserid_chain(DOMAIN, &txt, T0, T2 + 1)));
    unowned.owner = None;
    unowned.sign(&key);
    let r = validate(&db, &unowned, T1);
    assert!(reason(&r).contains("no owner"), "{}", reason(&r));

    // A key that is not the node's cannot write as the node.
    let stranger = SigningKey::generate();
    let mut forged = parse(refresh_wire(&node, DOMAIN, root.browserid_chain(DOMAIN, &txt, T0, T2 + 1)));
    forged.signing_key = stranger.public_key();
    forged.sign(&stranger);
    assert!(!is_valid(&validate(&db, &forged, T1)));
}
