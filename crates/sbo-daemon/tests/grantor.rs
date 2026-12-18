//! A write made under someone else's grant stores that person as `grantor`
//! (sbo-6jdd). Offline: the issuer's key is proven by a synthetic DNSSEC chain
//! under a pinned root, the way the daemon proves it for a real write.

use sbo_core::browserid_core::device::{AccessCert, AccessPresentation, DeviceCert, Holder, HolderMatcher, Purpose, Warrant};
use sbo_core::browserid_core::{Assertion, KeyPair};
use chrono::{Duration, Utc};
use sbo_core::crypto::{ContentHash, Signature, SigningKey};
use sbo_core::dnssec_fixture::{browserid_txt, SyntheticRoot};
use sbo_core::message::{Action, Id, Message, ObjectType, Path};
use sbo_core::policy::Policy;
use sbo_core::state::{StateDb, StoredObject};
use sbo_core::uri::SboRawUri;
use sbo_daemon::validate::{attributed_grantor, message_to_stored_object, validate_message, L2Context, ValidationResult};
use tempfile::tempdir;

const ISSUER: &str = "example.test";
const PERSON: &str = "dan@example.test";
const AGENT: &str = "dan+buyer@example.test";
const AUD: &str = "sbo+raw://local:test:1/";

fn put_obj(db: &StateDb, path: &str, id: &str, schema: &str, payload: &[u8]) {
    db.put_object(&StoredObject {
        path: Path::parse(path).unwrap(),
        id: Id::new(id).unwrap(),
        creator: Id::new("sys").unwrap(),
        owner: Id::new("sys").unwrap(),
        content_type: "application/json".to_string(),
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

/// A record whose policy lets anyone create under `/notes/**`, with the
/// issuer's key provable at `/sys/dnssec/<issuer>` under a pinned root.
fn record(idp: &KeyPair, now: i64) -> (tempfile::TempDir, StateDb) {
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    let policy: Policy = serde_json::from_value(serde_json::json!({
        "grants": [{"to": "*", "can": ["create"], "on": "/notes/**"}]
    }))
    .unwrap();
    db.put_policy(&Path::parse("/sys/policies/").unwrap(), &policy).unwrap();
    put_obj(&db, "/sys/policies/", "root", "policy.v2", b"{}");
    let root = SyntheticRoot::generate();
    put_obj(&db, "/sys/trust/", "dns-root", "dns-root.v1", &root.dns_root_v1(0, None));
    put_obj(&db, "/sys/trust/", "dnssec-bar", "dnssec-bar.v1", &sbo_core::dnssec_fixture::dnssec_bar_v1());
    let chain = root.browserid_chain(ISSUER, &browserid_txt(&idp.public_key()), now - 86_400, now + 86_400);
    put_obj(&db, "/sys/dnssec/", ISSUER, "dnssec.v2", &chain);
    (dir, db)
}

/// A write by `actor`, holding a grant that `grantor` signed for it.
fn write_under(idp: &KeyPair, grantor: &str, actor: &str) -> Message {
    write_as(idp, grantor, actor, actor, &[])
}

/// The same, written in the name of `author` (the actor, or the grantor when
/// the grant carries `as:<grantor>`).
fn write_as(idp: &KeyPair, grantor: &str, actor: &str, author: &str, extra_scopes: &[&str]) -> Message {
    let access = KeyPair::generate();
    let config = KeyPair::generate();
    let access_cert =
        AccessCert::create(ISSUER, actor, Holder::new("agent.holder").unwrap(), &access.public_key(), Duration::hours(24), idp, None).unwrap();
    let config_cert = DeviceCert::create(
        ISSUER, &config.public_key(), Purpose::Authorization, Holder::new("person.holder").unwrap(),
        vec![grantor.to_string()], Duration::days(90), idp, None,
    )
    .unwrap();
    let warrant = Warrant::create(
        grantor, actor, HolderMatcher::new("agent.holder").unwrap(), AUD,
        ["action:post", "path:/notes/**"].iter().chain(extra_scopes).map(|s| s.to_string()).collect(), Duration::days(90), &config, None,
    )
    .unwrap();
    let assertion = Assertion::create(AUD, Duration::days(1), &access).unwrap();
    let presentation = AccessPresentation { access_cert, assertion, warrant, config_cert }.encode();

    let key = SigningKey::from_bytes(access.secret_bytes());
    let payload = b"{}".to_vec();
    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(&format!("/notes/{author}/")).unwrap(),
        id: Id::new("note-1").unwrap(),
        object_type: ObjectType::Object,
        signing_key: key.public_key(),
        signature: Signature::unsigned(),
        content_type: Some("application/json".into()),
        content_hash: Some(ContentHash::sha256(&payload)),
        payload: Some(payload),
        owner: Some(Id::new(author).unwrap()),
        creator: None,
        content_encoding: None,
        content_schema: None,
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: Some(presentation),
        auth_evidence: None,
        auth_warrant: None,
        extra_headers: Vec::new(),
    };
    msg.sign(&key);
    msg
}

fn ctx(db: &StateDb, now: i64) -> L2Context {
    L2Context::for_block(Some(now), db).with_db(SboRawUri::parse(AUD).unwrap(), None)
}

fn stored(db: &StateDb, msg: &Message, now: i64) -> StoredObject {
    let l2 = ctx(db, now);
    match validate_message(msg, db, std::path::Path::new("/tmp"), &l2) {
        ValidationResult::Valid { .. } => {}
        ValidationResult::Invalid { reason, .. } => panic!("the write should be valid: {reason}"),
    }
    message_to_stored_object(msg, 5, Some(db), [9u8; 32], &l2).expect("stored")
}

#[test]
fn an_agents_write_stores_the_person_whose_grant_it_used() {
    let idp = KeyPair::generate();
    let now = Utc::now().timestamp();
    let (_dir, db) = record(&idp, now);
    let msg = write_under(&idp, PERSON, AGENT);
    let obj = stored(&db, &msg, now);
    assert_eq!(obj.creator.as_str(), AGENT, "the agent is the writer");
    assert_eq!(obj.grantor.as_deref(), Some(PERSON), "the person is who it wrote for");
}

#[test]
fn a_write_under_ones_own_grant_stores_no_grantor() {
    let idp = KeyPair::generate();
    let now = Utc::now().timestamp();
    let (_dir, db) = record(&idp, now);
    let msg = write_under(&idp, PERSON, PERSON);
    let obj = stored(&db, &msg, now);
    assert_eq!(obj.creator.as_str(), PERSON);
    assert_eq!(obj.grantor, None);
}

#[test]
fn a_write_in_the_grantors_own_name_stores_no_grantor() {
    let idp = KeyPair::generate();
    let now = Utc::now().timestamp();
    let (_dir, db) = record(&idp, now);
    // `as:<grantor>`: the agent writes as the person, so the person is the
    // writer and there is nobody further to name.
    let msg = write_as(&idp, PERSON, AGENT, PERSON, &[&format!("as:{PERSON}")]);
    let obj = stored(&db, &msg, now);
    assert_eq!(obj.creator.as_str(), PERSON);
    assert_eq!(obj.grantor, None);
}

#[test]
fn a_grant_that_does_not_verify_names_no_grantor() {
    let idp = KeyPair::generate();
    let now = Utc::now().timestamp();
    let (_dir, db) = record(&idp, now);
    // Certs from a key the issuer's DNS record does not carry.
    let stranger = KeyPair::generate();
    let msg = write_under(&stranger, PERSON, AGENT);
    assert_eq!(attributed_grantor(&msg, &db, &ctx(&db, now)), None);
}
