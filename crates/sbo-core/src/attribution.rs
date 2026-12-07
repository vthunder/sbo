//! SBO attribution verifier (the deterministic L2 check).
//!
//! Given a BrowserID certificate, a DNSSEC proof (RFC 9102), an inclusion
//! timestamp, and pinned trust anchors, this module deterministically decides
//! "this signing key speaks for this email at that time."
//!
//! This is self-contained: it does not touch owner/ownership resolution, the
//! state trie, or the wire `Message.owner` field.
//!
//! # Algorithm
//!
//! 1. Parse `auth_cert` (a BrowserID [`Certificate`]) and require the cert's
//!    certified public key to equal the SBO `public_key` argument.
//! 2. Validate `auth_evidence` as an RFC 9102 DNSSEC proof, anchored to the
//!    IANA root KSK, fully offline. Extract the validated
//!    `_browserid.<iss>` TXT record (→ the provider's key hashes) and the
//!    proof's RRSig validity window.
//! 3. Check `inclusion_time` lies within BOTH the proof's RRSig window AND the
//!    cert `[iat, exp]`.
//! 4. Verify the cert signature against the provider key from step 2.
//! 5. Authority: the email's domain == `iss` (primary IdP path), OR `iss` is in
//!    `anchors.brokers` (broker path). Otherwise reject.
//!
//! On success the returned [`Attribution`] window is the intersection of the
//! cert and proof windows: `[max(iat, inception), min(exp, expiration)]`.
//!
//! ## Trust anchor note
//!
//! The DNS root KSK the chain is validated against is the on-chain
//! `/sys/trust/dns-root` (`dns-root.v1`) history, selected at the write's
//! inclusion time (Authorization Spec §On-Chain Trust Anchors; audit 2026-11
//! D6, Q3 (a)). It is injected into the (vendored) `dnssec-prover` through
//! `verify_rr_stream_with_anchors`. A repository that has not pinned a root
//! falls back to the library's compiled-in IANA anchors ([`TrustAnchors`]
//! documents this). Offline coverage uses the synthetic chain builder in
//! `crate::dnssec_fixture` (feature `dnssec-fixtures`).

use browserid_core::{DnsRecord, IssuerKeys, PublicKey};
use dnssec_prover::rr::{DnsKey, Name, DS, RR};

/// DNSKEY RR type (IANA).
const DNSKEY_TYPE: u16 = 48;
use dnssec_prover::ser::parse_rr_stream;
use dnssec_prover::validation::{root_hints, verify_rr_stream_with_anchors, VerifiedRRStream};

/// The browserid key for an on-chain `<identifier>:<hex>` key string: the
/// same identifier and bytes. `None` if it is not a valid key.
pub fn chain_key(chain: &str) -> Option<PublicKey> {
    let k = crate::crypto::PublicKey::parse(chain).ok()?;
    let alg = browserid_core::Algorithm::from_name(k.algorithm.name())?;
    PublicKey::new(alg, &k.bytes).ok()
}
use thiserror::Error;

/// One entry of the `/sys/trust/dns-root` (`dns-root.v1`) key history
/// (Authorization Spec §DNS root KSK).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RootKsk {
    /// DNSKEY key tag (IANA).
    pub key_tag: u16,
    /// DNSSEC algorithm number (IANA).
    pub algorithm: u8,
    /// The root KSK public key: the DNSKEY public-key field, base64 (the
    /// presentation-format key, e.g. `AwEAAa…`).
    pub public_key: String,
    /// Activation window start (UNIX seconds).
    pub valid_from: i64,
    /// Activation window end; `None` = current.
    #[serde(default)]
    pub valid_until: Option<i64>,
}

impl RootKsk {
    /// Whether this key is active at `t`.
    pub fn active_at(&self, t: i64) -> bool {
        t >= self.valid_from && self.valid_until.is_none_or(|u| t <= u)
    }

    /// The history entry for an attester's typed key, in force for all time.
    /// `None` unless the key is `mldsa44`.
    pub fn for_attester_key(key: &PublicKey) -> Option<Self> {
        use base64::Engine as _;
        if key.algorithm() != browserid_core::Algorithm::MlDsa44 {
            return None;
        }
        let name: Name = ".".try_into().ok()?;
        let dnskey = DnsKey { name, flags: 257, protocol: 3, alg: DNSSEC_ALG_MLDSA44, pubkey: key.raw().to_vec() };
        Some(Self {
            key_tag: dnskey.key_tag(),
            algorithm: DNSSEC_ALG_MLDSA44,
            public_key: base64::engine::general_purpose::STANDARD.encode(&dnskey.pubkey),
            valid_from: i64::MIN,
            valid_until: None,
        })
    }

    /// The DS record (SHA-256, KSK flags 257, protocol 3) this key anchors, or
    /// `None` if the key does not decode or its computed tag disagrees with the
    /// declared one (a malformed history entry never anchors anything).
    pub fn to_ds(&self) -> Option<DS> {
        use base64::Engine as _;
        let pubkey = base64::engine::general_purpose::STANDARD.decode(self.public_key.trim()).ok()?;
        let name: Name = ".".try_into().ok()?;
        let dnskey = DnsKey { name: name.clone(), flags: 257, protocol: 3, alg: self.algorithm, pubkey };
        if dnskey.key_tag() != self.key_tag {
            return None;
        }
        // DS digest (RFC 4034 §5.1.4): SHA-256 over owner name (wire) || DNSKEY RDATA.
        use sha2::Digest as _;
        let mut ctx = sha2::Sha256::new();
        ctx.update([0u8]); // the root name "." in wire form
        ctx.update(dnskey.flags.to_be_bytes());
        ctx.update([dnskey.protocol, dnskey.alg]);
        ctx.update(&dnskey.pubkey);
        Some(DS { name, key_tag: self.key_tag, alg: self.algorithm, digest_type: 2, digest: ctx.finalize().to_vec() })
    }
}

/// DNSSEC algorithm 18, ML-DSA-44.
pub const DNSSEC_ALG_MLDSA44: u8 = 18;

/// The bar of this protocol version (browserid v2 §3.3): what a verifier
/// applies where a repository has pinned no `/sys/trust/dnssec-bar` yet, which
/// is only ever the genesis submission.
pub const PROTOCOL_BAR: &[u8] = &[DNSSEC_ALG_MLDSA44];

/// Pinned trust anchors corresponding to `/sys/trust/dns-root` and
/// `/sys/trust/brokers`.
#[derive(Debug, Clone, Default)]
pub struct TrustAnchors {
    /// The pinned DNS root KSK history (`/sys/trust/dns-root`), or `None` when
    /// the repository has not pinned one. **Fallback:** with no pinned root the
    /// verifier uses `dnssec-prover`'s compiled-in IANA anchors, so an
    /// un-pinned repository keeps working but its replay is only as durable as
    /// the library's anchor set; a pinned history is the spec's a-priori trust
    /// and is used exclusively.
    pub root_keys: Option<Vec<RootKsk>>,
    /// The pinned attester key history (`/sys/trust/attester`, `attester.v1`:
    /// the same shape as the root history, DNSKEYs of the attester's zone at
    /// the root name). `None` or an empty history pins no attester, and then
    /// no attester evidence validates.
    pub attester_keys: Option<Vec<RootKsk>>,
    /// The DNSSEC algorithm bar history (`/sys/trust/dnssec-bar`,
    /// `dnssec-bar.v1`). `None` means no real chain qualifies.
    pub bar: Option<Vec<BarEntry>>,
    /// The set of authorized broker provider domains (`/sys/trust/brokers`).
    pub brokers: Vec<String>,
}

/// One entry of the `/sys/trust/dnssec-bar` history: from `valid_from`, a
/// real DNSSEC chain is accepted only if every DNSKEY, DS and RRSIG in it
/// uses one of `algorithms`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BarEntry {
    /// DNSSEC algorithm numbers (IANA).
    pub algorithms: Vec<u8>,
    /// When this entry comes into force (UNIX seconds).
    pub valid_from: i64,
}

impl TrustAnchors {
    /// Construct trust anchors from a broker list with no pinned root (library
    /// IANA anchors).
    pub fn with_brokers(brokers: Vec<String>) -> Self {
        Self { brokers, ..Self::default() }
    }

    /// The anchors a verifier holds before a repository has pinned any: the
    /// protocol's bar ([`PROTOCOL_BAR`]) and the attester keys the verifier
    /// is configured with. Used for the genesis submission only (Genesis
    /// Spec, Mode B): its evidence is judged before `/sys/trust/*` exists.
    /// Anchors already pinned are kept.
    pub fn with_a_priori(mut self, attester_keys: &[PublicKey]) -> Self {
        if self.bar.is_none() {
            self.bar = Some(vec![BarEntry { algorithms: PROTOCOL_BAR.to_vec(), valid_from: i64::MIN }]);
        }
        if self.attester_keys.is_none() {
            let keys: Vec<RootKsk> = attester_keys.iter().filter_map(RootKsk::for_attester_key).collect();
            if !keys.is_empty() {
                self.attester_keys = Some(keys);
            }
        }
        self
    }

    /// Pin an attester key history (the parsed `attester.v1` payload).
    pub fn with_attester(mut self, keys: Vec<RootKsk>) -> Self {
        self.attester_keys = Some(keys);
        self
    }

    /// Pin a bar history (the parsed `dnssec-bar.v1` payload).
    pub fn with_bar(mut self, history: Vec<BarEntry>) -> Self {
        self.bar = Some(history);
        self
    }

    /// Parse an `attester.v1` payload. Same shape as `dns-root.v1`.
    pub fn parse_attester(payload: &[u8]) -> Result<Vec<RootKsk>, String> {
        Self::parse_dns_root(payload)
    }

    /// Parse a `dnssec-bar.v1` payload: `{"history":[{algorithms, valid_from}, …]}`.
    pub fn parse_bar(payload: &[u8]) -> Result<Vec<BarEntry>, String> {
        #[derive(serde::Deserialize)]
        struct BarV1 {
            history: Vec<BarEntry>,
        }
        serde_json::from_slice::<BarV1>(payload).map(|d| d.history).map_err(|e| e.to_string())
    }

    /// The attester DS anchors in force at `at` (all keys without a
    /// `valid_until` when the time is unknown). Empty when none is pinned.
    pub fn attester_anchors_at(&self, at: Option<i64>) -> Vec<DS> {
        self.attester_keys
            .iter()
            .flatten()
            .filter(|k| match at {
                Some(t) => k.active_at(t),
                None => k.valid_until.is_none(),
            })
            .filter_map(RootKsk::to_ds)
            .collect()
    }

    /// The bar in force at `at`: the entry with the latest `valid_from` at or
    /// before it (the latest entry when the time is unknown). Empty when no
    /// bar is pinned or none is in force yet: no real chain qualifies.
    pub fn bar_at(&self, at: Option<i64>) -> Vec<u8> {
        self.bar
            .iter()
            .flatten()
            .filter(|e| at.is_none_or(|t| e.valid_from <= t))
            .max_by_key(|e| e.valid_from)
            .map(|e| e.algorithms.clone())
            .unwrap_or_default()
    }

    /// Pin a root KSK history (the parsed `dns-root.v1` payload).
    pub fn with_dns_root(mut self, keys: Vec<RootKsk>) -> Self {
        self.root_keys = Some(keys);
        self
    }

    /// Parse a `dns-root.v1` payload: `{"keys":[{key_tag, algorithm, public_key,
    /// valid_from, valid_until}, …]}`.
    pub fn parse_dns_root(payload: &[u8]) -> Result<Vec<RootKsk>, String> {
        #[derive(serde::Deserialize)]
        struct DnsRootV1 {
            keys: Vec<RootKsk>,
        }
        serde_json::from_slice::<DnsRootV1>(payload).map(|d| d.keys).map_err(|e| e.to_string())
    }

    /// Whether a root history is pinned.
    pub fn has_pinned_root(&self) -> bool {
        self.root_keys.is_some()
    }

    /// The root DS anchors to validate a chain against at inclusion time `at`:
    /// the pinned keys active at `at` (all keys without a `valid_until` when the
    /// time is unknown), or the library's IANA set when nothing is pinned. A
    /// pinned history with no active key at `at` yields an empty set, which
    /// validates nothing (fail closed).
    pub fn root_anchors_at(&self, at: Option<i64>) -> Vec<DS> {
        match &self.root_keys {
            None => root_hints(),
            Some(keys) => keys
                .iter()
                .filter(|k| match at {
                    Some(t) => k.active_at(t),
                    None => k.valid_until.is_none(),
                })
                .filter_map(RootKsk::to_ds)
                .collect(),
        }
    }

    pub(crate) fn is_broker(&self, iss: &str) -> bool {
        self.brokers.iter().any(|b| b == iss)
    }
}

/// Failure modes of the attribution verifiers.
#[derive(Debug, Error)]
pub enum AttributionError {
    /// The certificate could not be parsed.
    #[error("certificate parse failed: {0}")]
    BadCertificate(String),
    /// The certificate certifies a different public key than the SBO key arg.
    #[error("certified key does not match the SBO public key")]
    KeyMismatch,
    /// The certificate has no email principal.
    #[error("certificate has no email principal")]
    MissingEmail,
    /// The DNSSEC proof bytes could not be deserialized.
    #[error("DNSSEC evidence could not be parsed")]
    EvidenceParse,
    /// The DNSSEC proof failed cryptographic validation against the root.
    #[error("DNSSEC evidence failed validation: {0}")]
    EvidenceInvalid(String),
    /// No validated `_browserid.<iss>` TXT record was found in the proof.
    #[error("no validated _browserid.{0} TXT record in evidence")]
    MissingProviderRecord(String),
    /// The provider TXT record could not be parsed into a key.
    #[error("provider DNS record parse failed: {0}")]
    BadProviderRecord(String),
    /// `inclusion_time` falls outside the proof's RRSig validity window.
    #[error("inclusion time {time} outside DNSSEC window [{from}, {until}]")]
    EvidenceWindowMismatch {
        /// The supplied inclusion time.
        time: i64,
        /// Window start (RRSig inception).
        from: i64,
        /// Window end (RRSig expiration).
        until: i64,
    },
    /// `inclusion_time` falls outside the certificate `[iat, exp]` window.
    #[error("inclusion time {time} outside cert window [{iat}, {exp}]")]
    CertWindowMismatch {
        /// The supplied inclusion time.
        time: i64,
        /// Certificate issued-at.
        iat: i64,
        /// Certificate expiry.
        exp: i64,
    },
    /// The certificate signature did not verify against the provider key.
    #[error("certificate signature verification failed")]
    SignatureInvalid,
    /// The device-model `access_cert~assertion~warrant~config_cert` presentation
    /// failed browserid-core's crypto/structural join (signature, expiry,
    /// audience, or the `(identity, subject, audience)` join).
    #[error("device presentation verification failed: {0}")]
    DevicePresentation(String),
    /// The warrant's `as:` scope is malformed: names someone other than the
    /// grantor, appears more than once, or lacks the required `path:` scope.
    #[error("invalid as: scope: {0}")]
    InvalidAsScope(String),
    /// An agent certificate was presented without the required warrant.
    #[error("agent certificate requires an Auth-Warrant")]
    MissingWarrant,
    /// The warrant could not be parsed or is structurally invalid.
    #[error("warrant invalid: {0}")]
    BadWarrant(String),
    /// A warrant binding (agent/delegator/parent-email) did not match.
    #[error("warrant binding mismatch: {0}")]
    WarrantBindingMismatch(String),
    /// The warrant (or its embedded parent certificate) signature did not verify.
    #[error("warrant signature verification failed")]
    WarrantSignatureInvalid,
    /// `inclusion_time` falls outside the warrant window, or the warrant was
    /// signed outside its parent certificate's window (signing-time rule).
    #[error("warrant window mismatch")]
    WarrantWindowMismatch,
    /// The warrant's delegator (parent) certificate is from a different issuer
    /// than the agent certificate, and no DNSSEC evidence for the delegator's
    /// issuer was supplied (needed to verify the parent certificate).
    #[error("cross-issuer warrant is missing DNSSEC evidence for the delegator's issuer")]
    MissingDelegatorEvidence,
    /// No DNSSEC evidence could be resolved for this issuer (grantee or grantor).
    #[error("missing DNSSEC evidence for issuer '{0}'")]
    MissingIssuerEvidence(String),
    /// The issuer is neither the email's domain nor a pinned broker.
    #[error("issuer '{iss}' is not authorized for email domain '{domain}'")]
    IssuerNotAuthorized {
        /// The certificate issuer.
        iss: String,
        /// The email's domain.
        domain: String,
    },
    /// The resulting validity window is empty (windows do not intersect).
    #[error("attribution window is empty after intersecting cert and proof windows")]
    EmptyWindow,
    /// The pinned `/sys/trust/dns-root` history has no key active at the
    /// inclusion time, so no chain can validate (fail closed).
    #[error("no pinned DNS root key is active at inclusion time {0}")]
    NoActiveRootAnchor(i64),
    /// A real DNSSEC chain uses an algorithm outside the bar in force.
    #[error("DNSSEC chain is below the algorithm bar (algorithm {0})")]
    BelowBar(u8),
    /// Attester evidence was offered but no attester key is pinned or active.
    #[error("no pinned attester key is active at inclusion time {0}")]
    NoActiveAttesterAnchor(i64),
    /// The evidence's `keys` are not a valid issuer key set, or one of them
    /// is not vouched for by the proven record.
    #[error("evidence keys rejected: {0}")]
    BadEvidenceKeys(String),
    /// Attester evidence for a domain whose `/sys/dnssec` slot holds a live
    /// real proof (the latch).
    #[error("attester evidence refused: a real DNSSEC proof for the domain is live until {0}")]
    Latched(i64),
    /// A `/sys/dnssec/<domain>` refresh would roll the incumbent proof back
    /// (older RRSIG expiration or an older DNSKEY set), Q16 (a).
    #[error("DNSSEC refresh rollback: {0}")]
    RefreshRollback(String),
}

/// Which trust anchor a piece of evidence is validated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum EvidenceAnchor {
    /// The real DNS root, subject to the bar.
    #[serde(rename = "dns-root")]
    DnsRoot,
    /// The attester's zone.
    #[serde(rename = "attester")]
    Attester,
}

/// A `dnssec.v2` payload: inline `Auth-Evidence` and `/sys/dnssec/<domain>`
/// objects carry exactly this JSON.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// The anchor the chain validates against.
    pub anchor: EvidenceAnchor,
    /// The RFC 9102 validation chain, base64url (unpadded) of DNS wire format.
    pub chain: String,
    /// The issuer's typed keys, one to four.
    pub keys: Vec<PublicKey>,
}

impl Evidence {
    /// Build a payload from a wire-format chain and the issuer's keys.
    pub fn new(anchor: EvidenceAnchor, chain: &[u8], keys: Vec<PublicKey>) -> Self {
        use base64::Engine as _;
        Self { anchor, chain: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(chain), keys }
    }

    /// Parse a `dnssec.v2` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, AttributionError> {
        serde_json::from_slice(payload).map_err(|_| AttributionError::EvidenceParse)
    }

    /// The payload bytes.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("evidence serializes")
    }

    /// The chain in DNS wire format.
    pub fn chain_bytes(&self) -> Result<Vec<u8>, AttributionError> {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&self.chain).map_err(|_| AttributionError::EvidenceParse)
    }
}

/// An issuer proven by evidence: its keys and what the proof covers.
#[derive(Debug, Clone)]
pub struct ProvenIssuer {
    /// The issuer's keys: the evidence's `keys`, each vouched for by the record.
    pub keys: IssuerKeys,
    /// The proven `_browserid` record.
    pub record: DnsRecord,
    /// The anchor the chain validated against.
    pub anchor: EvidenceAnchor,
    /// Proof-wide RRSIG window start (latest inception across the chain).
    pub inception: i64,
    /// Proof-wide RRSIG window end (earliest expiration across the chain).
    pub expiration: i64,
}

/// DNS TXT RR type (IANA).
const TXT_TYPE: u16 = 16;

fn record_name(domain: &str) -> Result<(String, Name), AttributionError> {
    // Names in dnssec-prover are FQDNs with a trailing dot.
    let target = format!("_browserid.{}.", domain.trim_end_matches('.'));
    let name: Name = target.clone().try_into().map_err(|_| AttributionError::MissingProviderRecord(domain.to_string()))?;
    Ok((target, name))
}

/// Validate a `dnssec.v2` payload for `iss` at inclusion time `at`
/// (Authorization Spec, DNSSEC Evidence, conditions 1, 2, 4 and 5):
///
/// 1. the chain validates for `_browserid.<iss>` TXT against the named
///    anchor's keys in force at `at`;
/// 2. for `dns-root`, every DNSKEY, DS and RRSIG in the chain uses an
///    algorithm in the bar in force at `at`;
/// 4. the TXT RRset holds exactly one `v=browserid2` record;
/// 5. every entry of `keys` is an `mldsa44` key whose hash is in that record.
///
/// The RRSIG window is returned, not checked: callers hold the inclusion
/// time against it. Condition 3 (the latch) needs repository state; see
/// [`check_not_latched`].
pub fn verify_issuer_evidence(
    payload: &[u8],
    iss: &str,
    anchors: &TrustAnchors,
    at: Option<i64>,
) -> Result<ProvenIssuer, AttributionError> {
    let evidence = Evidence::parse(payload)?;
    let chain = evidence.chain_bytes()?;
    let rrs: Vec<RR> = parse_rr_stream(&chain).map_err(|_| AttributionError::EvidenceParse)?;

    let ds = match evidence.anchor {
        EvidenceAnchor::DnsRoot => {
            let ds = anchors.root_anchors_at(at);
            if ds.is_empty() {
                return Err(AttributionError::NoActiveRootAnchor(at.unwrap_or(0)));
            }
            ds
        }
        EvidenceAnchor::Attester => {
            let ds = anchors.attester_anchors_at(at);
            if ds.is_empty() {
                return Err(AttributionError::NoActiveAttesterAnchor(at.unwrap_or(0)));
            }
            ds
        }
    };
    let verified: VerifiedRRStream =
        verify_rr_stream_with_anchors(&rrs, &ds).map_err(|e| AttributionError::EvidenceInvalid(format!("{:?}", e)))?;

    if evidence.anchor == EvidenceAnchor::DnsRoot {
        // Every link, not only the ones validation happened to use.
        let bar = anchors.bar_at(at);
        let below = rrs.iter().find_map(|rr| match rr {
            RR::RRSig(s) if !bar.contains(&s.alg) => Some(s.alg),
            RR::DnsKey(k) if !bar.contains(&k.alg) => Some(k.alg),
            RR::DS(d) if !bar.contains(&d.alg) => Some(d.alg),
            _ => None,
        });
        if let Some(alg) = below {
            return Err(AttributionError::BelowBar(alg));
        }
    }

    let (_, name) = record_name(iss)?;
    let txts: Vec<String> = verified
        .resolve_name(&name)
        .into_iter()
        .filter_map(|rr| match rr {
            RR::Txt(t) => Some(String::from_utf8_lossy(&t.data.as_vec()).into_owned()),
            _ => None,
        })
        .collect();
    let mut v2 = txts.iter().filter(|t| DnsRecord::is_v2(t));
    let record = match (v2.next(), v2.next()) {
        (Some(txt), None) => DnsRecord::parse(txt).map_err(|e| AttributionError::BadProviderRecord(e.to_string()))?,
        (Some(_), Some(_)) => {
            return Err(AttributionError::BadProviderRecord("more than one v=browserid2 record".into()))
        }
        (None, _) => return Err(AttributionError::MissingProviderRecord(iss.to_string())),
    };

    if let Some(k) = evidence.keys.iter().find(|k| !record.contains(k)) {
        return Err(AttributionError::BadEvidenceKeys(format!("key {} is not in the proven record", k.key_id())));
    }
    let keys = IssuerKeys::new(evidence.keys).map_err(|e| AttributionError::BadEvidenceKeys(e.to_string()))?;

    Ok(ProvenIssuer {
        keys,
        record,
        anchor: evidence.anchor,
        inception: verified.valid_from as i64,
        expiration: verified.expires as i64,
    })
}

/// The latch (condition 3): attester evidence for a domain is invalid at
/// `at` while the domain's `/sys/dnssec` slot holds real-root evidence whose
/// `_browserid` RRSIG has not expired. `occupant` is that slot's payload, if
/// any. It is read, not re-validated: only validated evidence is ever stored.
pub fn check_not_latched(
    anchor: EvidenceAnchor,
    occupant: Option<&[u8]>,
    domain: &str,
    at: i64,
) -> Result<(), AttributionError> {
    if anchor != EvidenceAnchor::Attester {
        return Ok(());
    }
    match occupant.and_then(|p| latched_until(p, domain)) {
        Some(until) if until >= at => Err(AttributionError::Latched(until)),
        _ => Ok(()),
    }
}

/// For stored real-root evidence, the expiration of the RRSIG over the
/// `_browserid.<domain>` TXT RRset (the latest, if several sign it). `None`
/// for attester evidence or a payload that does not parse.
pub fn latched_until(occupant: &[u8], domain: &str) -> Option<i64> {
    let evidence = Evidence::parse(occupant).ok()?;
    if evidence.anchor != EvidenceAnchor::DnsRoot {
        return None;
    }
    let chain = evidence.chain_bytes().ok()?;
    let rrs: Vec<RR> = parse_rr_stream(&chain).ok()?;
    let (target, _) = record_name(domain).ok()?;
    record_rrsig_expiration(&rrs, &target)
}

fn record_rrsig_expiration(rrs: &[RR], target: &str) -> Option<i64> {
    rrs.iter()
        .filter_map(|rr| match rr {
            RR::RRSig(sig) if sig.ty == TXT_TYPE && sig.name.as_str().eq_ignore_ascii_case(target) => {
                Some(sig.expiration as i64)
            }
            _ => None,
        })
        .max()
}

/// Validate evidence offline and return the issuer's keys together with the
/// proof's RRSig validity window `(inception, expiration)` in UNIX seconds.
/// With default anchors nothing validates: a bar or an attester must be pinned.
pub fn extract_provider_key(
    auth_evidence: &[u8],
    iss: &str,
) -> Result<(IssuerKeys, i64, i64), AttributionError> {
    extract_provider_key_with_anchors(auth_evidence, iss, &TrustAnchors::default(), None)
}

/// [`extract_provider_key`] against the pinned anchors in `anchors`,
/// selected as of inclusion time `at` (audit 2026-11 D6).
pub fn extract_provider_key_with_anchors(
    auth_evidence: &[u8],
    iss: &str,
    anchors: &TrustAnchors,
    at: Option<i64>,
) -> Result<(IssuerKeys, i64, i64), AttributionError> {
    let p = verify_issuer_evidence(auth_evidence, iss, anchors, at)?;
    Ok((p.keys, p.inception, p.expiration))
}

/// Validate an RFC 9102 DNSSEC proof offline against the pinned IANA root and
/// confirm it carries a `_browserid.<domain>` provider record, returning the
/// proof's RRSig validity window `(inception, expiration)` in UNIX seconds.
///
/// This is the building block for the *self-authorizing* `/sys/dnssec/<domain>`
/// write: the payload IS the proof, and a proof that does not validate, or that
/// is for a different domain (no `_browserid.<domain>` record), is rejected.
/// Domain-binding is therefore intrinsic — the caller passes the domain taken
/// from the write's target path, and a proof for any other domain fails with
/// [`AttributionError::MissingProviderRecord`].
pub fn verify_dnssec_proof_for_domain(
    proof: &[u8],
    domain: &str,
) -> Result<(i64, i64), AttributionError> {
    verify_dnssec_proof_for_domain_with_anchors(proof, domain, &TrustAnchors::default(), None)
}

/// [`verify_dnssec_proof_for_domain`] against pinned anchors as of `at`.
pub fn verify_dnssec_proof_for_domain_with_anchors(
    proof: &[u8],
    domain: &str,
    anchors: &TrustAnchors,
    at: Option<i64>,
) -> Result<(i64, i64), AttributionError> {
    let (_provider_key, inception, expiration) = extract_provider_key_with_anchors(proof, domain, anchors, at)?;
    Ok((inception, expiration))
}

/// What a `/sys/dnssec/<domain>` refresh is compared on (Q16 (a), audit D33):
/// the proof's validity window and the freshness of the `<domain>` zone's
/// DNSKEY set (the inception of the RRSIG that signs it, and its key tags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofFreshness {
    /// The anchor the proof validates against.
    pub anchor: EvidenceAnchor,
    /// Expiration of the RRSIG over the `_browserid` TXT RRset.
    pub record_expiration: i64,
    /// Proof-wide RRSIG window start (latest inception across the chain).
    pub inception: i64,
    /// Proof-wide RRSIG window end (earliest expiration across the chain).
    pub expiration: i64,
    /// Inception of the RRSIG covering the `<domain>.` DNSKEY RRset: a
    /// re-signed (rotated) key set has a later one, so a pre-rotation proof
    /// is detectably older even while its RRSIGs are still inside their window.
    pub dnskey_inception: i64,
    /// Key tags of the `<domain>.` DNSKEY RRset carried by the proof, sorted.
    pub key_tags: Vec<u16>,
}

/// Validate `proof` for `domain` against `anchors` as of `at` and report its
/// [`ProofFreshness`].
pub fn dnssec_proof_freshness(
    proof: &[u8],
    domain: &str,
    anchors: &TrustAnchors,
    at: Option<i64>,
) -> Result<ProofFreshness, AttributionError> {
    let proven = verify_issuer_evidence(proof, domain, anchors, at)?;
    let chain = Evidence::parse(proof)?.chain_bytes()?;
    let rrs: Vec<RR> = parse_rr_stream(&chain).map_err(|_| AttributionError::EvidenceParse)?;
    let (target, _) = record_name(domain)?;
    let zone = format!("{}.", domain.trim_end_matches('.'));
    let dnskey_inception = rrs
        .iter()
        .filter_map(|rr| match rr {
            RR::RRSig(sig) if sig.ty == DNSKEY_TYPE && sig.name.as_str() == zone => Some(sig.inception as i64),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let mut key_tags: Vec<u16> = rrs
        .iter()
        .filter_map(|rr| match rr {
            RR::DnsKey(k) if k.name.as_str() == zone => Some(k.key_tag()),
            _ => None,
        })
        .collect();
    key_tags.sort_unstable();
    key_tags.dedup();
    Ok(ProofFreshness {
        anchor: proven.anchor,
        record_expiration: record_rrsig_expiration(&rrs, &target).unwrap_or(proven.expiration),
        inception: proven.inception,
        expiration: proven.expiration,
        dnskey_inception,
        key_tags,
    })
}

/// Freshness rule for a write to an occupied `/sys/dnssec/<domain>`
/// (Attribution Spec, Monotonic freshness), at inclusion time `at`:
///
/// | Occupant | New | Condition |
/// |---|---|---|
/// | `dns-root` | `dns-root` | RRSIG expiration not lower, DNSKEY set not older |
/// | `attester` | `dns-root` | none |
/// | `attester` | `attester` | RRSIG expiration not lower |
/// | `dns-root` | `attester` | the occupant's `_browserid` RRSIG expired before `at` |
///
/// Equal values are allowed (an idempotent re-post is harmless).
pub fn check_dnssec_refresh_monotonic(
    new: &ProofFreshness,
    incumbent: &ProofFreshness,
    at: i64,
) -> Result<(), AttributionError> {
    use EvidenceAnchor::{Attester, DnsRoot};
    let not_lower = || {
        if new.expiration < incumbent.expiration {
            return Err(AttributionError::RefreshRollback(format!(
                "RRSIG expiration {} is older than the incumbent's {}",
                new.expiration, incumbent.expiration
            )));
        }
        Ok(())
    };
    match (incumbent.anchor, new.anchor) {
        (Attester, DnsRoot) => Ok(()),
        (Attester, Attester) => not_lower(),
        (DnsRoot, Attester) => {
            if incumbent.record_expiration >= at {
                return Err(AttributionError::Latched(incumbent.record_expiration));
            }
            Ok(())
        }
        (DnsRoot, DnsRoot) => {
            not_lower()?;
            if new.dnskey_inception < incumbent.dnskey_inception {
                return Err(AttributionError::RefreshRollback(format!(
                    "DNSKEY set signed at {} is older than the incumbent's {} (keys {:?} vs {:?})",
                    new.dnskey_inception, incumbent.dnskey_inception, new.key_tags, incumbent.key_tags
                )));
            }
            Ok(())
        }
    }
}

/// Verify a **self-certifying `domain.v1`** (Identity Spec §Domain Objects,
/// Validation Rule 4): the domain object's key is proven to control the DNS zone
/// `<domain>` by `dnssec.v2` evidence, at the object's inclusion time.
///
/// Checks, in order:
/// 1. the DNSSEC chain validates to the pinned root and yields the `_browserid.<domain>`
///    provider key (via [`extract_provider_key`]);
/// 2. `inclusion_time` lies within the proof's RRSig window (the inclusion-time
///    clock — not wall-clock "now" — so a genesis-pinned root stays verifiable
///    forever against the fixed genesis instant, and RRSig wall-clock expiry is
///    irrelevant);
/// 3. `domain_public_key` (the key in the `domain.v1` JWT, `mldsa44:<hex>`) has
///    its key hash in the proven record.
///
/// This is point-in-time certification: it attests control at `inclusion_time`.
/// Post-genesis lapse/transfer/rotation is out of scope (Identity Spec).
pub fn verify_domain_self_cert(
    domain_public_key: &str,
    evidence: &[u8],
    domain: &str,
    inclusion_time: i64,
) -> Result<(), AttributionError> {
    verify_domain_self_cert_with_anchors(domain_public_key, evidence, domain, inclusion_time, &TrustAnchors::default())
}

/// [`verify_domain_self_cert`] against the pinned root anchors (audit D6).
pub fn verify_domain_self_cert_with_anchors(
    domain_public_key: &str,
    evidence: &[u8],
    domain: &str,
    inclusion_time: i64,
    anchors: &TrustAnchors,
) -> Result<(), AttributionError> {
    let p = verify_issuer_evidence(evidence, domain, anchors, Some(inclusion_time))?;
    check_domain_binding(domain_public_key, &p.record, p.inception, p.expiration, inclusion_time)
}

/// The window + key-equality half of [`verify_domain_self_cert`], separated so it
/// can be unit-tested offline with a directly-supplied provider key (bypassing
/// DNSSEC — mirrors [`verify_attribution_with_provider_key`]).
pub fn check_domain_binding(
    domain_public_key: &str,
    record: &DnsRecord,
    inception: i64,
    expiration: i64,
    inclusion_time: i64,
) -> Result<(), AttributionError> {
    if inclusion_time < inception || inclusion_time > expiration {
        return Err(AttributionError::EvidenceWindowMismatch {
            time: inclusion_time,
            from: inception,
            until: expiration,
        });
    }

    // The domain object's key is `<identifier>:<hex>`. It is an issuer key,
    // so it must be `mldsa44`, and its key hash must be in the proven record.
    let key = chain_key(domain_public_key).ok_or(AttributionError::KeyMismatch)?;
    if !key.algorithm().allowed_for_issuer() || !record.contains(&key) {
        return Err(AttributionError::KeyMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use browserid_core::KeyPair;
    use chrono::Utc;

    // A fixed proof window around "now" for deterministic tests.
    fn window() -> (i64, i64) {
        let now = Utc::now().timestamp();
        (now - 3600, now + 3600)
    }

    fn record_of(key: &PublicKey) -> DnsRecord {
        DnsRecord::parse(&DnsRecord::format(std::slice::from_ref(key), None)).unwrap()
    }

    // --- Domain self-certification (check_domain_binding) --------------------
    // The DNSSEC extraction is exercised by the attribution tests above; these
    // cover the window + key-equality half, offline with a generated key.

    #[test]
    fn domain_self_cert_matching_key_in_window_ok() {
        let provider = KeyPair::generate();
        let pk = provider.public_key();
        let (inception, expiration) = window();
        let now = Utc::now().timestamp();
        // Domain object key in `mldsa44:<hex>` form; the record holds its hash.
        let dom_key = pk.to_chain();
        check_domain_binding(&dom_key, &record_of(&pk), inception, expiration, now).unwrap();
        // The base64url spelling is not an on-chain key.
        assert!(check_domain_binding(&pk.to_typed(), &record_of(&pk), inception, expiration, now).is_err());
    }

    #[test]
    fn domain_self_cert_key_mismatch_rejected() {
        let provider = KeyPair::generate();
        let other = KeyPair::generate();
        let (inception, expiration) = window();
        let now = Utc::now().timestamp();
        let wrong = other.public_key().to_chain();
        assert!(matches!(
            check_domain_binding(&wrong, &record_of(&provider.public_key()), inception, expiration, now),
            Err(AttributionError::KeyMismatch)
        ));
    }

    #[test]
    fn domain_self_cert_inclusion_outside_window_rejected() {
        let provider = KeyPair::generate();
        let pk = provider.public_key();
        let (inception, expiration) = window();
        let dom_key = pk.to_chain();
        // Before inception and after expiration both fail.
        assert!(matches!(
            check_domain_binding(&dom_key, &record_of(&pk), inception, expiration, inception - 1),
            Err(AttributionError::EvidenceWindowMismatch { .. })
        ));
        assert!(matches!(
            check_domain_binding(&dom_key, &record_of(&pk), inception, expiration, expiration + 1),
            Err(AttributionError::EvidenceWindowMismatch { .. })
        ));
    }
}
