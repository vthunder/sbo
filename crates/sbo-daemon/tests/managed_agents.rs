//! A managed agent's write (browserid §5, §6.1: seven objects). The record
//! verifies the whole chain from what is in the log, stores the agent as the
//! writer and the owner as `grantor`, and authorizes on the agent record's
//! scopes, never the manager grant's wider ones.
//!
//! Offline, like `grantor.rs`: every signer's key (the agent's issuer, the
//! manager's, the owner's, and the registry that signed the registration) is
//! proven by a synthetic DNSSEC chain under a pinned root. Status lists are
//! handed to the gate's decision directly; nothing here opens a socket.

use std::collections::HashMap;

use chrono::Utc;
use sbo_core::attribution::AttributionError;
use sbo_core::browserid_core::chain::{
    object_hash, AgentRecord, AgentRecordClaims, AgentRegistration, AgentRegistrationClaims, ChainLink,
    ChainPresentation, MANAGE_AGENTS, TYP_AGENT_RECORD, TYP_AGENT_REGISTRATION,
};
use sbo_core::browserid_core::device::{
    AccessCert, AccessCertClaims, AccessPresentation, Binding, DeviceCert, DeviceCertClaims, Holder, HolderMatcher,
    Purpose, Warrant, WarrantClaims, TYP_ACCESS_CERT, TYP_DEVICE_CERT, TYP_WARRANT_V2,
};
use sbo_core::browserid_core::status::StatusList;
use sbo_core::browserid_core::{Assertion, KeyPair, StatusListToken, StatusRef};
use sbo_core::crypto::{ContentHash, Signature, SigningKey};
use sbo_core::device_attribution::{presentation_status_refs, verify_device_attribution, DeviceAttribution};
use sbo_core::dnssec_fixture::{browserid_txt, SyntheticRoot};
use sbo_core::message::{Action, Id, Message, ObjectType, Path};
use sbo_core::policy::Policy;
use sbo_core::state::{StateDb, StoredObject};
use sbo_core::uri::SboRawUri;
use sbo_daemon::evidence::{capture_issuers, required_issuers, MAX_ISSUERS_PER_SUBMIT};
use sbo_daemon::status::{authority_from_evidence, check_all_against};
use sbo_daemon::validate::{
    attributed_grantor, fetch_evidence_object, message_to_stored_object, resolve_issuer_evidence, validate_message,
    L2Context, ValidationResult,
};
use tempfile::tempdir;

const OWNER: &str = "dan@owner.test";
const OWNER_IDP: &str = "owner.test";
const MANAGER: &str = "service@manager.test";
const MANAGER_IDP: &str = "manager.test";
const AGENT: &str = "buyer@agents.test";
const AGENT_IDP: &str = "agents.test";
const REGISTRY: &str = "registry.test";
const AUD: &str = "sbo+raw://local:test:1/";

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

/// The registry's list carries the manager grant's bit and the agent's.
const GRANT_BIT: u64 = 42;
const AGENT_BIT: u64 = 77;
const MANAGER_CERT_BIT: u64 = 3;

fn status_uri(host: &str) -> String {
    format!("https://{host}/.well-known/browserid-status")
}
fn sref(host: &str, idx: u64) -> StatusRef {
    StatusRef { uri: status_uri(host), idx }
}
fn holder_binding(m: &str) -> sbo_core::browserid_core::BindingSet {
    Binding::Holder { matcher: HolderMatcher::new(m).unwrap() }.into()
}

/// Owner, manager and agent, each under its own issuer, and the owner's
/// registry. Every object is dated from `t0`, so a fixture can sit in the
/// past.
struct World {
    t0: i64,
    owner_idp: KeyPair,
    manager_idp: KeyPair,
    agent_idp: KeyPair,
    registry: KeyPair,
    owner_config: KeyPair,
    manager_config: KeyPair,
    /// The agent's access key.
    access: KeyPair,
    /// The manager's own access key, for a write under its own grant.
    manager_access: KeyPair,
}

impl World {
    fn new(t0: i64) -> Self {
        Self {
            t0,
            owner_idp: KeyPair::generate(),
            manager_idp: KeyPair::generate(),
            agent_idp: KeyPair::generate(),
            registry: KeyPair::generate(),
            owner_config: KeyPair::generate(),
            manager_config: KeyPair::generate(),
            access: KeyPair::generate(),
            manager_access: KeyPair::generate(),
        }
    }

    fn issuer_keys(&self) -> [(&'static str, &KeyPair); 4] {
        [
            (AGENT_IDP, &self.agent_idp),
            (MANAGER_IDP, &self.manager_idp),
            (OWNER_IDP, &self.owner_idp),
            (REGISTRY, &self.registry),
        ]
    }

    fn access_cert(&self, iss: &str, identity: &str, holder: &str, key: &KeyPair, idp: &KeyPair) -> AccessCert {
        AccessCert::from_claims(
            AccessCertClaims {
                typ: TYP_ACCESS_CERT.into(),
                iss: iss.into(),
                iat: self.t0 - 60,
                exp: self.t0 + 24 * HOUR,
                identity: identity.into(),
                holder: Holder::new(holder).unwrap(),
                access_key: key.public_key(),
                status: Some(sref(iss, 7)),
                constraints: None,
            },
            idp,
        )
        .unwrap()
    }
    fn assertion(&self, key: &KeyPair) -> Assertion {
        Assertion::create_at(AUD, None, self.t0 - 60, self.t0 + DAY, key).unwrap()
    }
    fn config_cert(&self, iss: &str, identity: &str, holder: &str, key: &KeyPair, idp: &KeyPair, idx: u64, exp: i64) -> DeviceCert {
        DeviceCert::from_claims(
            DeviceCertClaims {
                typ: TYP_DEVICE_CERT.into(),
                iss: iss.into(),
                iat: self.t0 - 60,
                exp,
                purpose: Purpose::Authorization,
                holder: Holder::new(holder).unwrap(),
                identities: vec![identity.into()],
                public_key: key.public_key(),
                status: Some(sref(iss, idx)),
                managed: None,
                constraints: None,
                prov: None,
            },
            idp,
        )
        .unwrap()
    }
    fn owner_cert(&self) -> DeviceCert {
        self.config_cert(OWNER_IDP, OWNER, "br.main", &self.owner_config, &self.owner_idp, 2, self.t0 + 90 * DAY)
    }
    fn manager_cert(&self, exp: i64) -> DeviceCert {
        self.config_cert(MANAGER_IDP, MANAGER, "mg.main", &self.manager_config, &self.manager_idp, MANAGER_CERT_BIT, exp)
    }

    /// The owner's grant to the manager: post under `/notes/**` and
    /// `/drafts/**`, and (with the marker) pass that on.
    fn grant(&self, scopes: &[&str]) -> Warrant {
        Warrant::from_claims(
            WarrantClaims {
                typ: TYP_WARRANT_V2.into(),
                iat: self.t0 - 60,
                exp: self.t0 + 90 * DAY,
                grantor: OWNER.into(),
                grantee: MANAGER.into(),
                holder: None,
                binding: Some(holder_binding("mg.*")),
                audience: AUD.into(),
                scopes: scopes.iter().map(|s| (*s).into()).collect(),
                status: Some(sref(REGISTRY, GRANT_BIT)),
                unknown: Default::default(),
            },
            &self.owner_config,
        )
        .unwrap()
    }
    fn manager_grant(&self) -> Warrant {
        self.grant(&[MANAGE_AGENTS, "action:post", "path:/notes/**", "path:/drafts/**"])
    }

    fn registration(&self, signer: &KeyPair) -> AgentRegistration {
        AgentRegistration::from_claims(
            AgentRegistrationClaims {
                typ: TYP_AGENT_REGISTRATION.into(),
                iss: REGISTRY.into(),
                grantor: OWNER.into(),
                manager: MANAGER.into(),
                grantee: AGENT.into(),
                status: sref(REGISTRY, AGENT_BIT),
                iat: self.t0 - 60,
            },
            signer,
        )
        .unwrap()
    }

    /// The agent record: narrower than the grant. `/notes/**` only.
    fn record(&self, grant: &Warrant, exp: i64) -> AgentRecord {
        AgentRecord::from_claims(
            AgentRecordClaims {
                typ: TYP_AGENT_RECORD.into(),
                iat: self.t0 - 60,
                exp,
                grantor: OWNER.into(),
                manager: MANAGER.into(),
                grantee: AGENT.into(),
                binding: holder_binding("ag.*"),
                audience: AUD.into(),
                scopes: vec!["action:post".into(), "path:/notes/**".into()],
                parent: object_hash(grant.encoded()),
                status: sref(REGISTRY, AGENT_BIT),
            },
            &self.manager_config,
        )
        .unwrap()
    }

    /// The agent's seven objects, with the parts a test varies.
    fn chain_with(&self, record_exp: i64, manager_cert_exp: i64, registration_signer: &KeyPair) -> String {
        let grant = self.manager_grant();
        let p = ChainPresentation {
            access_cert: self.access_cert(AGENT_IDP, AGENT, "ag.one", &self.access, &self.agent_idp),
            assertion: self.assertion(&self.access),
            links: vec![ChainLink {
                record: self.record(&grant, record_exp),
                config_cert: self.manager_cert(manager_cert_exp),
                registration: self.registration(registration_signer),
            }],
            warrant: grant,
            config_cert: self.owner_cert(),
        }
        .encode();
        assert_eq!(p.split('~').count(), 7);
        p
    }
    fn chain(&self) -> String {
        self.chain_with(self.t0 + 24 * HOUR, self.t0 + 90 * DAY, &self.registry)
    }

    /// The manager's own four objects under `grant`.
    fn managers_own(&self, grant: Warrant) -> String {
        let p = AccessPresentation {
            access_cert: self.access_cert(MANAGER_IDP, MANAGER, "mg.main", &self.manager_access, &self.manager_idp),
            assertion: self.assertion(&self.manager_access),
            warrant: grant,
            config_cert: self.owner_cert(),
        }
        .encode();
        assert_eq!(p.split('~').count(), 4);
        p
    }

    /// The agent's write to `/<top>/<agent>/`.
    fn agent_write(&self, presentation: String, top: &str) -> Message {
        write(&self.access, presentation, top, AGENT)
    }
}

/// A post to `/<top>/<author>/note-1`, owned by `author`, signed by the
/// access key the presentation certifies.
fn write(access: &KeyPair, presentation: String, top: &str, author: &str) -> Message {
    let key = SigningKey::from_bytes(access.secret_bytes());
    let payload = b"{}".to_vec();
    let mut msg = Message {
        action: Action::Post,
        path: Path::parse(&format!("/{top}/{author}/")).unwrap(),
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

/// Anyone may create under `/notes/**` and `/drafts/**`: what a write may do
/// here is decided by its grant, which is what these tests are about.
fn policy() -> Policy {
    serde_json::from_value(serde_json::json!({
        "grants": [
            {"to": "*", "can": ["create"], "on": "/notes/**"},
            {"to": "*", "can": ["create"], "on": "/drafts/**"}
        ]
    }))
    .unwrap()
}

/// A record with a pinned root and, on chain, a proof of every signer's key
/// except those in `without`.
fn record_without(w: &World, without: &[&str]) -> (tempfile::TempDir, StateDb) {
    let dir = tempdir().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    db.put_policy(&Path::parse("/sys/policies/").unwrap(), &policy()).unwrap();
    put_obj(&db, "/sys/policies/", "root", "policy.v2", b"{}");
    let root = SyntheticRoot::generate();
    put_obj(&db, "/sys/trust/", "dns-root", "dns-root.v1", &root.dns_root_v1(0, None));
    put_obj(&db, "/sys/trust/", "dnssec-bar", "dnssec-bar.v1", &sbo_core::dnssec_fixture::dnssec_bar_v1());
    for (domain, key) in w.issuer_keys() {
        if without.contains(&domain) {
            continue;
        }
        let chain = root.browserid_chain(domain, &browserid_txt(&key.public_key()), w.t0 - DAY, w.t0 + DAY);
        put_obj(&db, "/sys/dnssec/", domain, "dnssec.v2", &chain);
    }
    (dir, db)
}
fn record(w: &World) -> (tempfile::TempDir, StateDb) {
    record_without(w, &[])
}

fn ctx(db: &StateDb, at: i64) -> L2Context {
    L2Context::for_block(Some(at), db).with_db(SboRawUri::parse(AUD).unwrap(), None)
}

/// What the record stores for a write included at `at`, or why it refuses it.
fn included(db: &StateDb, msg: &Message, at: i64) -> Result<StoredObject, String> {
    let l2 = ctx(db, at);
    match validate_message(msg, db, std::path::Path::new("/tmp"), &l2) {
        ValidationResult::Valid { .. } => {}
        ValidationResult::Invalid { stage, reason } => return Err(format!("{stage}: {reason}")),
    }
    Ok(message_to_stored_object(msg, 5, Some(db), [9u8; 32], &l2).expect("stored"))
}

#[track_caller]
fn refused(db: &StateDb, msg: &Message, at: i64) {
    if let Ok(obj) = included(db, msg, at) {
        panic!("the write was accepted, as {} for {:?}", obj.creator.as_str(), obj.grantor);
    }
    assert_eq!(attributed_grantor(msg, db, &ctx(db, at)), None, "a refused write names no grantor");
}

/// The attribution step alone, with the reason it gives: what the record's
/// validation runs, from the same on-chain evidence.
fn attribution(db: &StateDb, msg: &Message, at: i64, authored_at: Option<i64>) -> Result<DeviceAttribution, AttributionError> {
    verify_device_attribution(
        &msg.signing_key.to_string(),
        msg.auth_cert.as_deref().unwrap(),
        |iss| resolve_issuer_evidence(msg, db, iss, at),
        AUD,
        at,
        authored_at,
        &ctx(db, at).anchors,
    )
}

#[track_caller]
fn attribution_refused(db: &StateDb, msg: &Message, at: i64, authored_at: Option<i64>, needle: &str) {
    match attribution(db, msg, at, authored_at) {
        Ok(a) => panic!("attributed to {}; expected a refusal naming {needle:?}", a.email),
        Err(e) => {
            let text = format!("{e:?} / {e}");
            assert!(text.contains(needle), "refused with {text}, expected {needle:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Accepted, and what is stored.
// ---------------------------------------------------------------------------

#[test]
fn an_agents_chained_write_is_stored_with_the_agent_as_writer_and_the_owner_as_grantor() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");

    let obj = included(&db, &msg, w.t0).expect("accepted");
    assert_eq!(obj.creator.as_str(), AGENT, "the agent is the writer");
    assert_eq!(obj.owner.as_str(), AGENT);
    assert_eq!(obj.grantor.as_deref(), Some(OWNER), "the owner is who it wrote for");
    assert_eq!(attributed_grantor(&msg, &db, &ctx(&db, w.t0)).as_deref(), Some(OWNER));

    let a = attribution(&db, &msg, w.t0, None).unwrap();
    assert_eq!(a.email, AGENT);
    assert_eq!(a.grantee, AGENT);
    assert_eq!(a.grantor, OWNER, "the root grantor, not the manager");
    assert_eq!(a.issuer, OWNER_IDP);
    assert_eq!(a.grantee_issuer, AGENT_IDP);
    // The agent record's scopes, not the manager grant's.
    assert_eq!(a.scopes, vec!["action:post".to_string(), "path:/notes/**".to_string()]);
}

#[test]
fn a_write_the_grant_allows_but_the_agent_record_does_not_is_refused() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    // `/drafts/**` is in the manager grant and not in the agent record.
    let msg = w.agent_write(w.chain(), "drafts");
    refused(&db, &msg, w.t0);

    // The chain itself verifies: the refusal is the record's scopes.
    let a = attribution(&db, &msg, w.t0, None).expect("the chain verifies");
    let denied = sbo_core::authorize::authorized_write_email(&a, "post", &msg.path.to_string(), None);
    assert_eq!(denied.unwrap_err(), "warrant scopes do not authorize this write");

    // The manager, presenting the same grant itself, may write there: the
    // grant is wider than the record, and the policy is not what refused.
    let own = write(&w.manager_access, w.managers_own(w.manager_grant()), "drafts", MANAGER);
    assert!(included(&db, &own, w.t0).is_ok());
}

#[test]
fn a_managers_own_write_under_a_grant_carrying_the_marker_is_accepted() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = write(&w.manager_access, w.managers_own(w.manager_grant()), "notes", MANAGER);
    let obj = included(&db, &msg, w.t0).expect("the marker restricts nothing");
    assert_eq!(obj.creator.as_str(), MANAGER);
    assert_eq!(obj.grantor.as_deref(), Some(OWNER));

    // The grant's other scopes still bind the manager.
    let outside = write(&w.manager_access, w.managers_own(w.grant(&[MANAGE_AGENTS, "action:post", "path:/notes/**"])), "drafts", MANAGER);
    refused(&db, &outside, w.t0);

    // And the marker grants nothing: alone, it authorizes no write.
    let bare = write(&w.manager_access, w.managers_own(w.grant(&[MANAGE_AGENTS])), "notes", MANAGER);
    refused(&db, &bare, w.t0);
}

// ---------------------------------------------------------------------------
// Proofs: every signer in the chain, and the registry.
// ---------------------------------------------------------------------------

#[test]
fn a_chain_names_four_signers_and_the_node_captures_evidence_for_each() {
    let w = World::new(Utc::now().timestamp());
    let msg = w.agent_write(w.chain(), "notes");
    let four = vec![AGENT_IDP.to_string(), MANAGER_IDP.to_string(), OWNER_IDP.to_string(), REGISTRY.to_string()];
    assert_eq!(required_issuers(&msg), four);
    assert_eq!(capture_issuers(&msg).unwrap(), four);
    assert_eq!(four.len(), MAX_ISSUERS_PER_SUBMIT);

    // A bundle that does not hang together drives no capture: here the
    // envelope is signed by a key the access cert does not certify.
    let stranger = KeyPair::generate();
    let forged = write(&stranger, w.chain(), "notes", AGENT);
    assert!(capture_issuers(&forged).unwrap_err().contains("access-key"));

    // Four objects still name two.
    let own = write(&w.manager_access, w.managers_own(w.manager_grant()), "notes", MANAGER);
    assert_eq!(capture_issuers(&own).unwrap(), vec![MANAGER_IDP.to_string(), OWNER_IDP.to_string()]);
}

#[test]
fn a_missing_proof_for_the_managers_issuer_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record_without(&w, &[MANAGER_IDP]);
    let msg = w.agent_write(w.chain(), "notes");
    refused(&db, &msg, w.t0);
    attribution_refused(&db, &msg, w.t0, None, &format!("MissingIssuerEvidence(\"{MANAGER_IDP}\")"));
}

#[test]
fn a_missing_proof_for_the_registry_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record_without(&w, &[REGISTRY]);
    let msg = w.agent_write(w.chain(), "notes");
    refused(&db, &msg, w.t0);
    attribution_refused(&db, &msg, w.t0, None, &format!("MissingIssuerEvidence(\"{REGISTRY}\")"));
}

#[test]
fn a_registration_the_registrys_proven_key_did_not_sign_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    // Signed by the manager's own issuer key: a real key, with a proof on
    // chain, and not the registry's.
    let msg = w.agent_write(w.chain_with(w.t0 + 24 * HOUR, w.t0 + 90 * DAY, &w.manager_idp), "notes");
    refused(&db, &msg, w.t0);
    // The registration names its signing key; the registry's proven record
    // does not carry that key.
    attribution_refused(&db, &msg, w.t0, None, "no issuer key with kid");
}

// ---------------------------------------------------------------------------
// Expiry at inclusion time.
// ---------------------------------------------------------------------------

#[test]
fn an_expired_agent_record_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain_with(w.t0 + HOUR, w.t0 + 90 * DAY, &w.registry), "notes");

    // In force: accepted.
    assert!(included(&db, &msg, w.t0).is_ok());
    // Included after the record ran out: refused.
    refused(&db, &msg, w.t0 + 2 * HOUR);
    // Authored while it was in force does not help: the record is held to
    // inclusion time, like the certs.
    attribution_refused(&db, &msg, w.t0 + 2 * HOUR, Some(w.t0), "agent record expired at inclusion time");
}

#[test]
fn an_expired_manager_config_cert_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain_with(w.t0 + 24 * HOUR, w.t0 + HOUR, &w.registry), "notes");
    assert!(included(&db, &msg, w.t0).is_ok());
    refused(&db, &msg, w.t0 + 2 * HOUR);
    attribution_refused(&db, &msg, w.t0 + 2 * HOUR, Some(w.t0), "manager config cert expired at inclusion time");
}

// ---------------------------------------------------------------------------
// Status: five refs at the submit gate.
// ---------------------------------------------------------------------------

/// The four lists the chain's five refs point at, each signed by its
/// authority, with `revoked` (list host, bit) set.
fn lists(w: &World, revoked: &[(&str, u64)]) -> HashMap<String, String> {
    w.issuer_keys()
        .into_iter()
        .map(|(host, key)| {
            let bits = revoked.iter().filter(|(h, _)| *h == host).map(|(_, i)| *i);
            let list = StatusList::from_revoked(bits, 1024);
            let uri = status_uri(host);
            let token = StatusListToken::create(host, &uri, &list, key).unwrap();
            (uri, token.encoded().to_string())
        })
        .collect()
}

/// The submit gate's revocation decision for a write (main.rs): every ref the
/// presentation carries, each list verified under its authority's key, proven
/// from the evidence on chain.
fn gate(db: &StateDb, msg: &Message, at: i64, lists: &HashMap<String, String>) -> Result<(), String> {
    let refs = presentation_status_refs(msg.auth_cert.as_deref().unwrap()).unwrap();
    let anchors = ctx(db, at).anchors;
    let mut keys = HashMap::new();
    for (_, _, authority) in &refs {
        let proven = fetch_evidence_object(db, &format!("/sys/dnssec/{authority}"))
            .and_then(|ev| authority_from_evidence(&ev, authority, &anchors, at));
        if let Some(k) = proven {
            keys.insert(authority.clone(), k);
        }
    }
    check_all_against(&refs, &keys, lists)
}

#[test]
fn the_gate_checks_five_refs_and_passes_a_chain_with_none_set() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");

    let refs = presentation_status_refs(msg.auth_cert.as_deref().unwrap()).unwrap();
    let seen: Vec<(&str, String, u64, &str)> =
        refs.iter().map(|(label, r, authority)| (*label, r.uri.clone(), r.idx, authority.as_str())).collect();
    assert_eq!(
        seen,
        vec![
            ("access cert", status_uri(AGENT_IDP), 7, AGENT_IDP),
            ("manager config cert", status_uri(MANAGER_IDP), MANAGER_CERT_BIT, MANAGER_IDP),
            ("registration", status_uri(REGISTRY), AGENT_BIT, REGISTRY),
            ("config cert", status_uri(OWNER_IDP), 2, OWNER_IDP),
            ("warrant", status_uri(REGISTRY), GRANT_BIT, REGISTRY),
        ]
    );
    assert_eq!(gate(&db, &msg, w.t0, &lists(&w, &[])), Ok(()));
    // Some other agent's bit on the same list is not this one's.
    assert_eq!(gate(&db, &msg, w.t0, &lists(&w, &[(REGISTRY, AGENT_BIT + 1)])), Ok(()));
}

#[test]
fn the_registration_bit_set_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");
    let err = gate(&db, &msg, w.t0, &lists(&w, &[(REGISTRY, AGENT_BIT)])).unwrap_err();
    assert_eq!(err, "registration revoked");
}

#[test]
fn the_managers_config_cert_bit_set_refuses_the_write() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");
    let err = gate(&db, &msg, w.t0, &lists(&w, &[(MANAGER_IDP, MANAGER_CERT_BIT)])).unwrap_err();
    assert_eq!(err, "manager config cert revoked");
}

#[test]
fn the_manager_grants_bit_set_refuses_the_agent_too() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");
    let err = gate(&db, &msg, w.t0, &lists(&w, &[(REGISTRY, GRANT_BIT)])).unwrap_err();
    assert_eq!(err, "warrant revoked");
}

#[test]
fn a_new_ref_that_cannot_be_checked_fails_closed() {
    let w = World::new(Utc::now().timestamp());
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");

    // The manager's issuer serves no list.
    let mut missing = lists(&w, &[]);
    missing.remove(&status_uri(MANAGER_IDP));
    let err = gate(&db, &msg, w.t0, &missing).unwrap_err();
    assert!(err.starts_with("manager config cert status unavailable (fail-closed)"), "{err}");

    // The registry's list is signed by someone else's key.
    let mut forged = lists(&w, &[]);
    let uri = status_uri(REGISTRY);
    let token = StatusListToken::create(REGISTRY, &uri, &StatusList::from_revoked([], 1024), &w.manager_idp).unwrap();
    forged.insert(uri, token.encoded().to_string());
    let err = gate(&db, &msg, w.t0, &forged).unwrap_err();
    assert!(err.starts_with("registration status unavailable (fail-closed)"), "{err}");
}

// ---------------------------------------------------------------------------
// Replay.
// ---------------------------------------------------------------------------

/// A second node's state: nothing but what the first has stored under
/// `/sys/` (the pinned root, the bar, the proofs) and the policy.
fn replica(db: &StateDb) -> (tempfile::TempDir, StateDb) {
    let dir = tempdir().unwrap();
    let copy = StateDb::open(dir.path()).unwrap();
    copy.put_policy(&Path::parse("/sys/policies/").unwrap(), &policy()).unwrap();
    for obj in db.list_objects_by_path_prefix("/sys/").unwrap() {
        copy.put_object(&obj).unwrap();
    }
    (dir, copy)
}

#[test]
fn replay_from_stored_evidence_gives_the_same_result() {
    // Written long ago: by today's clock every cert, the agent record and
    // every proof has run out, and no status list is anywhere to be had.
    let w = World::new(Utc::now().timestamp() - 400 * DAY);
    let included_at = w.t0 + 60;
    let (_dir, db) = record(&w);
    let msg = w.agent_write(w.chain(), "notes");
    let first = included(&db, &msg, included_at).expect("accepted when it was included");
    assert_eq!(first.creator.as_str(), AGENT);
    assert_eq!(first.grantor.as_deref(), Some(OWNER));

    // Another node, today, from the bytes in the block and the stored proofs.
    let wire = sbo_core::wire::serialize(&msg);
    let replayed_msg = sbo_core::wire::parse(&wire).unwrap();
    let (_dir2, db2) = replica(&db);
    let again = included(&db2, &replayed_msg, included_at).expect("accepted on replay");
    assert_eq!(again.creator.as_str(), first.creator.as_str());
    assert_eq!(again.owner.as_str(), first.owner.as_str());
    assert_eq!(again.owner_ref, first.owner_ref);
    assert_eq!(again.grantor, first.grantor);
    assert_eq!(again.inclusion_time, first.inclusion_time);

    // And a refusal replays as a refusal: without the registry's proof in
    // the log, the registration's signature cannot be verified.
    let (_dir3, bare) = record_without(&w, &[REGISTRY]);
    let (_dir4, bare2) = replica(&bare);
    refused(&bare, &msg, included_at);
    refused(&bare2, &replayed_msg, included_at);
}
