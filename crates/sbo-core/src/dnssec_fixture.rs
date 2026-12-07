//! Offline DNSSEC fixtures: a synthetic RFC 9102 chain builder for tests
//! (audit 2026-11 W6-5, bean `sbo-ospt`). Feature `dnssec-fixtures`.
//!
//! Synthetic zones are signed with **ML-DSA-44 (DNSSEC algorithm 18)**, the
//! one algorithm in the bar, so a chain built here is acceptable real-root
//! evidence once its root is pinned and the bar is. [`ZoneKey::generate_p256`]
//! makes an ECDSA P-256 (alg 13) key for chains that must fall below the bar.
//! The builder produces exactly the record stream the verifier walks: for the
//! root and every zone cut down to `<domain>.`, a DNSKEY RRset + its RRSIG, a
//! DS in the parent + its RRSIG, and finally the `_browserid.<domain>.` TXT +
//! its RRSIG. An attester chain is the root DNSKEY and the TXT signed by it
//! directly. What the builder returns is the `dnssec.v2` payload: the chain,
//! its anchor, and the issuer keys.
//!
//! Byte-exact signing input mirrors `dnssec_prover::validation::verify_rrsig`:
//! the RRSIG RDATA prefix (through the signer name) followed by each covered
//! record in canonical wire form at `orig_ttl`, which is precisely what
//! `dnssec_prover::ser::write_rr` emits.
//!
//! This is **test-only** material: keys are random per process and the chain
//! is only ever meaningful against the matching synthetic root anchor.

use base64::Engine as _;
use dnssec_prover::rr::{DnsKey, Name, RRSig, Record, Txt, TxtBytes, DS, RR};
use dnssec_prover::ser::write_rr;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
use sha2::Digest as _;

use crate::attribution::{BarEntry, Evidence, EvidenceAnchor, RootKsk, TrustAnchors};

/// DNSSEC algorithm number for ECDSA P-256 / SHA-256. Below the bar.
pub const ALG_ECDSA_P256: u8 = 13;
/// DNSSEC algorithm number for ML-DSA-44 (draft-westerbaan-dnssec-mldsa).
pub const ALG_MLDSA44: u8 = 18;

/// The bar every fixture pins: algorithm 18 only, in force from the epoch.
pub fn bar() -> Vec<BarEntry> {
    vec![BarEntry { algorithms: vec![ALG_MLDSA44], valid_from: 0 }]
}

/// A `dnssec-bar.v1` payload for [`bar`].
pub fn dnssec_bar_v1() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "history": bar() })).expect("json")
}

enum Pair {
    MlDsa(crate::crypto::SigningKey),
    P256(EcdsaKeyPair, SystemRandom),
}
const KSK_FLAGS: u16 = 257;
const PROTOCOL: u8 = 3;
const TTL: u32 = 3600;

/// One synthetic zone signing key (KSK+ZSK in one, flags 257).
pub struct ZoneKey {
    name: Name,
    pair: Pair,
    alg: u8,
    /// The DNSKEY public-key field: the raw ML-DSA key, or X||Y for alg 13.
    pubkey: Vec<u8>,
}

impl ZoneKey {
    /// A fresh random ML-DSA-44 key for zone `name` (FQDN with trailing dot, `.` for root).
    pub fn generate(name: &str) -> Self {
        let key = crate::crypto::SigningKey::generate();
        let pubkey = key.public_key().bytes;
        Self { name: name.try_into().expect("zone name"), pair: Pair::MlDsa(key), alg: ALG_MLDSA44, pubkey }
    }

    /// A fresh random ECDSA P-256 key: a zone below the bar.
    pub fn generate_p256(name: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("keygen");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).expect("pkcs8");
        // ring hands back the uncompressed SEC1 point 0x04 || X || Y.
        let pubkey = pair.public_key().as_ref()[1..].to_vec();
        Self { name: name.try_into().expect("zone name"), pair: Pair::P256(pair, rng), alg: ALG_ECDSA_P256, pubkey }
    }

    /// The zone's DNSKEY record.
    pub fn dnskey(&self) -> DnsKey {
        DnsKey { name: self.name.clone(), flags: KSK_FLAGS, protocol: PROTOCOL, alg: self.alg, pubkey: self.pubkey.clone() }
    }

    /// The DS (SHA-256) a parent zone publishes for this key.
    pub fn ds(&self) -> DS {
        let k = self.dnskey();
        let mut ctx = sha2::Sha256::new();
        ctx.update(name_wire(&self.name));
        ctx.update(k.flags.to_be_bytes());
        ctx.update([k.protocol, k.alg]);
        ctx.update(&k.pubkey);
        DS { name: self.name.clone(), key_tag: k.key_tag(), alg: self.alg, digest_type: 2, digest: ctx.finalize().to_vec() }
    }

    /// Sign `records` (all of one `(name, type)` RRset) with this key.
    fn sign(&self, records: &[RR], inception: u32, expiration: u32) -> RRSig {
        let first = &records[0];
        let name = RR::name(first).clone();
        let ty = Record::ty(first);
        let key_tag = self.dnskey().key_tag();
        let mut data = Vec::new();
        data.extend_from_slice(&ty.to_be_bytes());
        data.push(self.alg);
        data.push(name.labels());
        data.extend_from_slice(&TTL.to_be_bytes());
        data.extend_from_slice(&expiration.to_be_bytes());
        data.extend_from_slice(&inception.to_be_bytes());
        data.extend_from_slice(&key_tag.to_be_bytes());
        data.extend_from_slice(&name_wire(&self.name));
        let mut sorted: Vec<&RR> = records.iter().collect();
        sorted.sort_unstable();
        for rr in sorted {
            write_rr(rr, TTL, &mut data);
        }
        let signature = match &self.pair {
            Pair::MlDsa(key) => key.sign(&data).0,
            Pair::P256(pair, rng) => pair.sign(rng, &data).expect("sign").as_ref().to_vec(),
        };
        RRSig {
            name,
            ty,
            alg: self.alg,
            labels: RR::name(first).labels(),
            orig_ttl: TTL,
            expiration,
            inception,
            key_tag,
            key_name: self.name.clone(),
            signature,
        }
    }
}

/// The root of a synthetic hierarchy: the key a test pins as its DNS root KSK.
pub struct SyntheticRoot {
    pub key: ZoneKey,
}

impl SyntheticRoot {
    pub fn generate() -> Self {
        Self { key: ZoneKey::generate(".") }
    }

    /// A root whose own key is below the bar (ECDSA P-256).
    pub fn generate_p256() -> Self {
        Self { key: ZoneKey::generate_p256(".") }
    }

    /// Anchors pinning this root as the DNS root, with the bar at algorithm 18.
    pub fn anchors(&self) -> TrustAnchors {
        TrustAnchors::default().with_dns_root(vec![self.root_ksk(0, None)]).with_bar(bar())
    }

    /// Anchors pinning this key as the attester (no DNS root, no bar).
    pub fn attester_anchors(&self) -> TrustAnchors {
        TrustAnchors::default().with_dns_root(Vec::new()).with_attester(vec![self.root_ksk(0, None)])
    }

    /// This key as the typed key a verifier is configured with for an attester.
    pub fn attester_key(&self) -> browserid_core::PublicKey {
        browserid_core::PublicKey::new(browserid_core::Algorithm::MlDsa44, &self.key.dnskey().pubkey).expect("an ML-DSA zone key")
    }

    /// Attester evidence for `_browserid.<domain>` = `record`: this key acts
    /// as the attester's zone key and signs the TXT directly.
    pub fn attester_evidence(&self, domain: &str, record: &ProviderRecord, inception: i64, expiration: i64) -> Vec<u8> {
        ChainSpec::new(domain, record).window(inception, expiration).attester().build(self)
    }

    /// The root DS anchor (what `dnssec-prover` matches the root DNSKEY against).
    pub fn ds(&self) -> DS {
        self.key.ds()
    }

    /// This root as a `/sys/trust/dns-root` history entry with the given window.
    pub fn root_ksk(&self, valid_from: i64, valid_until: Option<i64>) -> RootKsk {
        let k = self.key.dnskey();
        RootKsk {
            key_tag: k.key_tag(),
            algorithm: k.alg,
            public_key: base64::engine::general_purpose::STANDARD.encode(&k.pubkey),
            valid_from,
            valid_until,
        }
    }

    /// A complete `dns-root.v1` payload pinning only this root.
    pub fn dns_root_v1(&self, valid_from: i64, valid_until: Option<i64>) -> Vec<u8> {
        dns_root_v1(&[self.root_ksk(valid_from, valid_until)])
    }

    /// Real-root `dnssec.v2` evidence proving `_browserid.<domain>` = `record`
    /// under this root, every RRSIG valid over `[inception, expiration]`.
    /// Intermediate zones (one per label suffix of `domain`) get fresh random
    /// keys.
    pub fn browserid_chain(&self, domain: &str, record: &ProviderRecord, inception: i64, expiration: i64) -> Vec<u8> {
        ChainSpec::new(domain, record).window(inception, expiration).build(self)
    }
}

/// Serialize a `dns-root.v1` payload for a key history.
pub fn dns_root_v1(keys: &[RootKsk]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "keys": keys })).expect("json")
}

/// Fine-grained chain construction: lets a test re-sign the leaf zone with a
/// different key set or window (rotation / rollback scenarios, audit D33).
pub struct ChainSpec {
    domain: String,
    record: ProviderRecord,
    /// An attester chain: the TXT signed by the root key, no delegations.
    attester: bool,
    /// Sign intermediate and leaf zones with ECDSA P-256 (below the bar).
    p256_zones: bool,
    inception: u32,
    expiration: u32,
    /// Explicit leaf-zone key (defaults to a fresh one).
    leaf_key: Option<ZoneKey>,
    /// Window for the leaf DNSKEY RRSIG only (defaults to the chain window).
    leaf_dnskey_window: Option<(u32, u32)>,
}

impl ChainSpec {
    pub fn new(domain: &str, record: &ProviderRecord) -> Self {
        Self {
            domain: domain.trim_end_matches('.').to_string(),
            record: record.clone(),
            attester: false,
            p256_zones: false,
            inception: 0,
            expiration: u32::MAX,
            leaf_key: None,
            leaf_dnskey_window: None,
        }
    }

    pub fn window(mut self, inception: i64, expiration: i64) -> Self {
        self.inception = inception as u32;
        self.expiration = expiration as u32;
        self
    }

    /// Build attester evidence instead of a real-root chain.
    pub fn attester(mut self) -> Self {
        self.attester = true;
        self
    }

    /// Sign every zone below the root with ECDSA P-256: a valid chain that
    /// does not meet the bar.
    pub fn p256_zones(mut self) -> Self {
        self.p256_zones = true;
        self
    }

    pub fn leaf_key(mut self, key: ZoneKey) -> Self {
        self.leaf_key = Some(key);
        self
    }

    /// Sign the leaf zone's DNSKEY RRset over its own window (e.g. an older
    /// inception to model a pre-rotation key set).
    pub fn leaf_dnskey_window(mut self, inception: i64, expiration: i64) -> Self {
        self.leaf_dnskey_window = Some((inception as u32, expiration as u32));
        self
    }

    /// Build the `dnssec.v2` payload: the chain rooted at `root`, its anchor,
    /// and the record's keys.
    pub fn build(self, root: &SyntheticRoot) -> Vec<u8> {
        let anchor = if self.attester { EvidenceAnchor::Attester } else { EvidenceAnchor::DnsRoot };
        let keys = self.record.keys.clone();
        Evidence::new(anchor, &self.build_chain(root), keys).encode()
    }

    /// Build the RFC 9102 `AuthenticationChain` bytes rooted at `root`.
    pub fn build_chain(self, root: &SyntheticRoot) -> Vec<u8> {
        let labels: Vec<&str> = if self.attester { Vec::new() } else { self.domain.split('.').collect() };
        let gen = |z: &str| if self.p256_zones { ZoneKey::generate_p256(z) } else { ZoneKey::generate(z) };
        // Zones from the TLD down to the leaf: "place.", "mingo.place.", …
        let mut zone_names: Vec<String> = Vec::new();
        for i in (0..labels.len()).rev() {
            zone_names.push(format!("{}.", labels[i..].join(".")));
        }
        let leaf_name = zone_names.last().cloned().unwrap_or_default();

        let mut keys: Vec<ZoneKey> = Vec::new();
        for z in &zone_names {
            if *z == leaf_name {
                keys.push(self.leaf_key.unwrap_or_else(|| gen(z)));
                break;
            }
            keys.push(gen(z));
        }

        let (inc, exp) = (self.inception, self.expiration);
        let mut out: Vec<RR> = Vec::new();

        // Root apex: DNSKEY + self-signature.
        let root_set = vec![RR::DnsKey(root.key.dnskey())];
        let root_sig = root.key.sign(&root_set, inc, exp);
        out.extend(root_set);
        out.push(RR::RRSig(root_sig));

        let mut parent: &ZoneKey = &root.key;
        for (i, key) in keys.iter().enumerate() {
            // Delegation in the parent: DS + RRSIG by the parent key.
            let ds_set = vec![RR::DS(key.ds())];
            let ds_sig = parent.sign(&ds_set, inc, exp);
            out.extend(ds_set);
            out.push(RR::RRSig(ds_sig));
            // Apex: DNSKEY + self-signature (the leaf may use its own window).
            let set = vec![RR::DnsKey(key.dnskey())];
            let (ki, ke) = match (i + 1 == keys.len(), self.leaf_dnskey_window) {
                (true, Some(w)) => w,
                _ => (inc, exp),
            };
            let sig = key.sign(&set, ki, ke);
            out.extend(set);
            out.push(RR::RRSig(sig));
            parent = key;
        }

        // Leaf: the provider TXT record, signed by the leaf zone key.
        let txt_name: Name = format!("_browserid.{}.", self.domain).try_into().expect("txt name");
        let txt_set = vec![RR::Txt(Txt { name: txt_name, data: TxtBytes::new(self.record.txt.as_bytes()).expect("txt") })];
        let txt_sig = parent.sign(&txt_set, inc, exp);
        out.extend(txt_set);
        out.push(RR::RRSig(txt_sig));

        let mut bytes = Vec::new();
        for rr in &out {
            write_rr(rr, TTL, &mut bytes);
        }
        bytes
    }
}

/// Canonical (lowercase) wire form of a name, `.` → `[0]`.
fn name_wire(name: &Name) -> Vec<u8> {
    let mut out = Vec::new();
    let s = name.as_str().to_ascii_lowercase();
    if s == "." {
        out.push(0);
    } else {
        for label in s.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out
}

/// A `_browserid` record and the issuer keys it vouches for: what a chain
/// proves and what the evidence payload carries beside it.
#[derive(Debug, Clone)]
pub struct ProviderRecord {
    /// The TXT record content.
    pub txt: String,
    /// The issuer's keys.
    pub keys: Vec<browserid_core::PublicKey>,
}

/// The `_browserid` record for a browserid issuer key.
pub fn browserid_txt(provider: &browserid_core::PublicKey) -> ProviderRecord {
    browserid_record(std::slice::from_ref(provider))
}

/// The `_browserid` record for a set of issuer keys.
pub fn browserid_record(keys: &[browserid_core::PublicKey]) -> ProviderRecord {
    ProviderRecord { txt: browserid_core::DnsRecord::format(keys, None), keys: keys.to_vec() }
}

/// [`browserid_txt`] for an issuer key held as an SBO public key (so a test
/// can make the domain key and the DNS-published key the same).
pub fn browserid_txt_for_sbo_key(provider: &crate::crypto::PublicKey) -> ProviderRecord {
    let pk = crate::attribution::chain_key(&provider.to_string()).expect("mldsa44 public key");
    browserid_txt(&pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{
        check_dnssec_refresh_monotonic, check_not_latched, dnssec_proof_freshness, verify_issuer_evidence,
        AttributionError,
    };

    const T0: i64 = 1_700_000_000;
    const T1: i64 = 1_700_050_000;
    const T2: i64 = 1_700_100_000;

    fn provider() -> browserid_core::PublicKey {
        browserid_core::KeyPair::generate().public_key()
    }

    #[test]
    fn synthetic_chain_validates_against_its_own_root_only() {
        let root = SyntheticRoot::generate();
        let key = provider();
        let ev = root.browserid_chain("example.test", &browserid_txt(&key), T0, T2);

        let p = verify_issuer_evidence(&ev, "example.test", &root.anchors(), Some(T1)).unwrap();
        assert_eq!(p.keys.keys(), [key.clone()]);
        assert_eq!((p.anchor, p.inception, p.expiration), (EvidenceAnchor::DnsRoot, T0, T2));

        // Default anchors pin no bar: no real chain qualifies.
        assert!(verify_issuer_evidence(&ev, "example.test", &TrustAnchors::default(), Some(T1)).is_err());
        // Another root, another domain.
        assert!(verify_issuer_evidence(&ev, "example.test", &SyntheticRoot::generate().anchors(), Some(T1)).is_err());
        assert!(verify_issuer_evidence(&ev, "other.test", &root.anchors(), Some(T1)).is_err());

        let f = dnssec_proof_freshness(&ev, "example.test", &root.anchors(), Some(T1)).unwrap();
        assert_eq!((f.inception, f.expiration, f.record_expiration), (T0, T2, T2));
        assert_eq!(f.key_tags.len(), 1);
    }

    #[test]
    fn dns_root_v1_payload_round_trips_into_anchors() {
        let root = SyntheticRoot::generate();
        let keys = TrustAnchors::parse_dns_root(&root.dns_root_v1(100, Some(200))).unwrap();
        assert_eq!(keys.len(), 1);
        let anchors = TrustAnchors::default().with_dns_root(keys);
        assert_eq!(anchors.root_anchors_at(Some(150)), vec![root.ds()]);
        assert!(anchors.root_anchors_at(Some(99)).is_empty());
        assert!(anchors.root_anchors_at(Some(201)).is_empty());
        assert_eq!(TrustAnchors::parse_bar(&dnssec_bar_v1()).unwrap(), bar());
    }

    #[test]
    fn a_real_chain_below_the_bar_is_refused() {
        let key = provider();
        let rec = browserid_txt(&key);
        // A P-256 zone under an ML-DSA root, and an all-P-256 chain.
        let root = SyntheticRoot::generate();
        let mixed = ChainSpec::new("example.test", &rec).window(T0, T2).p256_zones().build(&root);
        assert!(matches!(
            verify_issuer_evidence(&mixed, "example.test", &root.anchors(), Some(T1)),
            Err(AttributionError::BelowBar(ALG_ECDSA_P256))
        ));
        let old = SyntheticRoot::generate_p256();
        let ev = ChainSpec::new("example.test", &rec).window(T0, T2).p256_zones().build(&old);
        assert!(matches!(
            verify_issuer_evidence(&ev, "example.test", &old.anchors(), Some(T1)),
            Err(AttributionError::BelowBar(ALG_ECDSA_P256))
        ));
        // The bar is dated: before it is in force nothing qualifies either.
        let later = TrustAnchors::default()
            .with_dns_root(vec![root.root_ksk(0, None)])
            .with_bar(vec![BarEntry { algorithms: vec![ALG_MLDSA44], valid_from: T2 }]);
        let good = root.browserid_chain("example.test", &rec, T0, T2);
        assert!(matches!(
            verify_issuer_evidence(&good, "example.test", &later, Some(T1)),
            Err(AttributionError::BelowBar(ALG_MLDSA44))
        ));
    }

    #[test]
    fn attester_evidence_validates_only_under_a_pinned_attester_key() {
        let attester = SyntheticRoot::generate();
        let key = provider();
        let ev = attester.attester_evidence("example.test", &browserid_txt(&key), T0, T2);
        let p = verify_issuer_evidence(&ev, "example.test", &attester.attester_anchors(), Some(T1)).unwrap();
        assert_eq!(p.anchor, EvidenceAnchor::Attester);
        assert_eq!(p.keys.keys(), [key]);

        // The same key pinned as the DNS root does not make attester evidence valid.
        assert!(matches!(
            verify_issuer_evidence(&ev, "example.test", &attester.anchors(), Some(T1)),
            Err(AttributionError::NoActiveAttesterAnchor(_))
        ));
        // Nor does relabelling it as real-root evidence help under attester anchors.
        let mut relabelled = Evidence::parse(&ev).unwrap();
        relabelled.anchor = EvidenceAnchor::DnsRoot;
        assert!(verify_issuer_evidence(&relabelled.encode(), "example.test", &attester.attester_anchors(), Some(T1)).is_err());
    }

    #[test]
    fn evidence_keys_must_be_issuer_keys_in_the_record() {
        let root = SyntheticRoot::generate();
        let (a, b) = (provider(), provider());
        let ev = root.browserid_chain("example.test", &browserid_txt(&a), T0, T2);
        let with = |keys: Vec<browserid_core::PublicKey>| {
            let mut e = Evidence::parse(&ev).unwrap();
            e.keys = keys;
            verify_issuer_evidence(&e.encode(), "example.test", &root.anchors(), Some(T1))
        };
        assert!(matches!(with(vec![b.clone()]), Err(AttributionError::BadEvidenceKeys(_))));
        assert!(matches!(with(vec![a.clone(), b]), Err(AttributionError::BadEvidenceKeys(_))));
        assert!(matches!(with(Vec::new()), Err(AttributionError::BadEvidenceKeys(_))));
        assert!(with(vec![a]).is_ok());

        // Two keys in the record (rotation overlap): either or both may be carried.
        let (k1, k2) = (provider(), provider());
        let rec = browserid_record(&[k1.clone(), k2.clone()]);
        let ev2 = root.browserid_chain("example.test", &rec, T0, T2);
        let p = verify_issuer_evidence(&ev2, "example.test", &root.anchors(), Some(T1)).unwrap();
        assert_eq!(p.keys.keys().len(), 2);
        let mut one = Evidence::parse(&ev2).unwrap();
        one.keys = vec![k2];
        assert!(verify_issuer_evidence(&one.encode(), "example.test", &root.anchors(), Some(T1)).is_ok());
    }

    #[test]
    fn the_latch_and_the_freshness_table() {
        let root = SyntheticRoot::generate();
        let attester = SyntheticRoot::generate();
        let anchors = root.anchors().with_attester(vec![attester.root_ksk(0, None)]);
        let rec = browserid_txt(&provider());
        let real = root.browserid_chain("example.test", &rec, T0, T2);
        let att = attester.attester_evidence("example.test", &rec, T0, T2 + 500);

        // Latch: attester evidence is refused while a real proof in the slot is live.
        assert!(matches!(
            check_not_latched(EvidenceAnchor::Attester, Some(&real), "example.test", T1),
            Err(AttributionError::Latched(t)) if t == T2
        ));
        assert!(check_not_latched(EvidenceAnchor::Attester, Some(&real), "example.test", T2 + 1).is_ok());
        assert!(check_not_latched(EvidenceAnchor::Attester, Some(&att), "example.test", T1).is_ok());
        assert!(check_not_latched(EvidenceAnchor::Attester, None, "example.test", T1).is_ok());
        assert!(check_not_latched(EvidenceAnchor::DnsRoot, Some(&real), "example.test", T1).is_ok());

        let f = |ev: &[u8], at| dnssec_proof_freshness(ev, "example.test", &anchors, Some(at)).unwrap();
        let (fr, fa) = (f(&real, T1), f(&att, T1));
        // attester -> dns-root: always. dns-root -> attester: only once expired.
        assert!(check_dnssec_refresh_monotonic(&fr, &fa, T1).is_ok());
        assert!(check_dnssec_refresh_monotonic(&fa, &fr, T1).is_err());
        assert!(check_dnssec_refresh_monotonic(&fa, &fr, T2 + 1).is_ok());
        // attester -> attester: expiration not lower.
        let older = f(&attester.attester_evidence("example.test", &rec, T0, T2), T1);
        assert!(check_dnssec_refresh_monotonic(&older, &fa, T1).is_err());
        assert!(check_dnssec_refresh_monotonic(&fa, &older, T1).is_ok());
        assert!(check_dnssec_refresh_monotonic(&fa, &fa, T1).is_ok());
    }
}
