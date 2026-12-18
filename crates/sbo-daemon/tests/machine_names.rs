//! How an operator names a machine key (a node, the checkpoint authority) on
//! a domain-certified repository: the domain key certifies the key as
//! `<name>@<domain>`, and the key posts its own `/sys/names/<name>` record.
//! It is the rule the genesis applies to `sys`, after genesis
//! (`validate_name_claim`, `domain_certified_claim`).

use sbo_core::crypto::{ContentHash, Signature, SigningKey};
use sbo_core::message::{Action, Id, Message, ObjectType, Path};
use sbo_core::policy::Policy;
use sbo_core::state::{StateDb, StoredObject};
use sbo_daemon::validate::{validate_message, L2Context, ValidationResult};
use tempfile::tempdir;

const T: i64 = 1_700_100_000;
const DOMAIN: &str = "example.test";

fn put_obj(db: &StateDb, path: &str, id: &str, schema: &str, content_type: &str, payload: &[u8]) {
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
        content_schema: Some(schema.to_string()),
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

/// A repository with a root policy that lets anyone create a name, and, when
/// `domain_key` is given, a `/sys/domains/<DOMAIN>` record for that key.
fn repo(domain_key: Option<&SigningKey>) -> (tempfile::TempDir, StateDb) {
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    let policy: Policy = serde_json::from_value(serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create"], "on": "/sys/names/"},
            {"to": "owner", "can": ["update"], "on": "/sys/names/"}
        ]
    }))
    .unwrap();
    db.put_policy(&Path::parse("/sys/policies/").unwrap(), &policy).unwrap();
    put_obj(&db, "/sys/policies/", "root", "policy.v2", "application/json", b"{}");
    if let Some(k) = domain_key {
        let token = sbo_core::jwt::create_domain(k, DOMAIN).unwrap();
        put_obj(&db, "/sys/domains/", DOMAIN, "domain.v1", "application/jwt", token.as_bytes());
    }
    (dir, db)
}

/// `key` posts `/sys/names/<name>` carrying `token`.
fn claim(key: &SigningKey, name: &str, token: &str) -> Message {
    let payload = token.as_bytes().to_vec();
    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new(name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: key.public_key(),
        signature: Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(ContentHash::sha256(&payload)),
        payload: Some(payload),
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
        auth_warrant: None,
        extra_headers: Vec::new(),
    };
    msg.sign(key);
    msg
}

fn certified(domain_key: &SigningKey, domain: &str, subject: &str, key: &SigningKey) -> String {
    sbo_core::jwt::create_domain_certified_identity(domain_key, domain, subject, &key.public_key(), None).unwrap()
}

fn verdict(db: &StateDb, msg: &Message) -> Result<(), String> {
    match validate_message(msg, db, std::path::Path::new("/tmp"), &L2Context::for_block(Some(T), db)) {
        ValidationResult::Valid { .. } => Ok(()),
        ValidationResult::Invalid { reason, .. } => Err(reason),
    }
}

#[test]
fn the_domain_key_names_a_machine_key() {
    let domain_key = SigningKey::generate();
    let node = SigningKey::generate();
    let (_dir, db) = repo(Some(&domain_key));

    let token = certified(&domain_key, DOMAIN, &format!("sys-node@{DOMAIN}"), &node);
    verdict(&db, &claim(&node, "sys-node", &token)).expect("a name the domain certified");
}

#[test]
fn a_bare_key_still_cannot_claim_a_name_the_domain_owns() {
    let domain_key = SigningKey::generate();
    let node = SigningKey::generate();
    let (_dir, db) = repo(Some(&domain_key));

    let own = sbo_core::jwt::create_self_signed_identity(&node, "sys-node", None).unwrap();
    let err = verdict(&db, &claim(&node, "sys-node", &own)).unwrap_err();
    assert!(err.contains("requires controlling that identity"), "{err}");
}

#[test]
fn a_certificate_that_is_not_the_domains_for_this_key_and_name_is_refused() {
    let domain_key = SigningKey::generate();
    let node = SigningKey::generate();
    let (_dir, db) = repo(Some(&domain_key));
    let me = format!("sys-node@{DOMAIN}");

    // Signed by some other key.
    let forged = certified(&SigningKey::generate(), DOMAIN, &me, &node);
    let err = verdict(&db, &claim(&node, "sys-node", &forged)).unwrap_err();
    assert!(err.contains("not signed by"), "{err}");

    // Certified for a different name than the slot it is posted to.
    let other_name = certified(&domain_key, DOMAIN, &format!("sys-other@{DOMAIN}"), &node);
    let err = verdict(&db, &claim(&node, "sys-node", &other_name)).unwrap_err();
    assert!(err.contains("certified for"), "{err}");

    // Certified for another key: the envelope signer is not the key named
    // (refused at the schema stage, before this rule).
    let someone = SigningKey::generate();
    let for_someone = certified(&domain_key, DOMAIN, &me, &someone);
    assert!(verdict(&db, &claim(&node, "sys-node", &for_someone)).is_err());

    // Certified by a domain this repository does not anchor.
    let elsewhere = SigningKey::generate();
    let foreign = certified(&elsewhere, "elsewhere.test", "sys-node@elsewhere.test", &node);
    let err = verdict(&db, &claim(&node, "sys-node", &foreign)).unwrap_err();
    assert!(err.contains("not this repository's domain"), "{err}");
}

/// A token that says a domain certified it is checked wherever it appears. A
/// self-signed repository anchors no domain, so it accepts none: before this
/// rule such a token was stored unverified.
#[test]
fn a_self_signed_repository_accepts_no_domain_certified_name() {
    let node = SigningKey::generate();
    let (_dir, db) = repo(None);

    let token = certified(&SigningKey::generate(), DOMAIN, &format!("sys-node@{DOMAIN}"), &node);
    let err = verdict(&db, &claim(&node, "sys-node", &token)).unwrap_err();
    assert!(err.contains("not this repository's domain"), "{err}");

    // Its own self-signed claim is first-come, as before.
    let own = sbo_core::jwt::create_self_signed_identity(&node, "sys-node", None).unwrap();
    verdict(&db, &claim(&node, "sys-node", &own)).expect("first-come");
}
