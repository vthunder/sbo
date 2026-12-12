//! SBO attribution verifier for the **device-cert model** (browserid-ng v0.5).
//!
//! This is the additive counterpart to [`crate::attribution`]'s legacy
//! `Auth-Cert` / `Auth-Evidence` path. Instead of a single BrowserID
//! certificate binding the SBO signing key to an email, the device model
//! presents a 4-object bundle
//! (`access_cert ~ assertion ~ warrant ~ config_cert`, see
//! `browserid_core::device::AccessPresentation`) whose issuer key is still
//! rooted in the same DNSSEC `_browserid.<iss>` evidence this crate already
//! validates offline.
//!
//! # Algorithm
//!
//! 1. Parse the bundle into an [`AccessPresentation`].
//! 2. Validate `auth_evidence` (RFC 9102 DNSSEC proof) offline against the
//!    pinned IANA root and extract the `_browserid.<iss>` provider key hashes
//!    plus the proof's RRSig window — exactly as the legacy path does, reusing
//!    [`crate::attribution::extract_provider_key`]. `iss` is the access cert's
//!    issuer.
//! 3. Check `inclusion_time` lies within the DNSSEC window (replay-deterministic
//!    clock, matching the legacy verifier).
//! 4. Authority: the identity's email domain == `iss` (primary IdP path), OR
//!    `iss` is a pinned broker (fallback path) — same rule as the legacy path.
//! 5. Delegate the cryptographic + structural join to
//!    [`AccessPresentation::verify`], resolving the (single) IdP key from the
//!    DNSSEC-proven provider key. `verify` enforces
//!    `config_cert.iss == access_cert.iss` (privilege-escalation fix), all four
//!    signatures, expiries, and the `(identity, holder∈matcher, audience)` join. Since
//!    the resolver only ever returns the DNSSEC-proven key, the config cert
//!    issuer binding is transitively bound to the DNSSEC-proven provider.
//! 6. Bind the SBO signing key: the access cert's certified `access-key` MUST
//!    equal the SBO `public_key` argument (the key that signs the SBO envelope),
//!    mirroring the legacy `KeyMismatch` check.
//!
//! ## Window / clock note
//!
//! Verification is **replay-deterministic end to end**: the DNSSEC windows are
//! pinned to `inclusion_time` (step 3), and the presentation's own expiries
//! (cert/assertion/warrant) are evaluated via `verify_at` at the write's
//! **authoring instant** — `authored_at` (the HLC-bounded claimed authoring
//! time, in seconds) when the caller supplies one, else `inclusion_time`.
//! This is what lets a node replaying a block years later agree with a node
//! that validated it live: the 5-minute assertion is judged as of when the
//! write was authored, not as of whoever's wall clock. Callers MUST only pass
//! an `authored_at` already validated against the Content Spec ordering bound
//! (`T_b − W ≤ authored ≤ T_b + ε`) — the daemon's HLC gate runs before
//! attribution — so the instant cannot be back-dated beyond `W` to resurrect
//! an expired credential.
//!
//! # A managed agent's seven objects
//!
//! The bundle is read by type ([`ChainPresentation`]). With no link it is the
//! four objects above and takes the path above unchanged. With one link
//! (`access_cert ~ assertion ~ agent_record ~ manager_config_cert ~
//! registration ~ manager_grant ~ owner_config_cert`, browserid §5)
//! [`verify_chain_attribution_with_provider_keys`] verifies it:
//!
//! - a proof is needed for **every** signer: the agent's issuer, the
//!   manager's issuer, the owner's issuer, and the **registry** that signed
//!   the registration ([`presentation_issuers`]). The registry is the host of
//!   the registration's `status.uri` (browserid §6.3), and its keys are the
//!   ones `_browserid.<host>` publishes, proven by the same `dnssec.v2`
//!   evidence as any issuer's. So the registration's signature verifies on
//!   replay with no network;
//! - the author is the **agent** and the grantor is the **owner**;
//! - the scopes are the **agent record's**, never the manager grant's wider
//!   ones;
//! - the agent record and the manager's config cert are held to inclusion
//!   time like the other certs. A registration has no expiry.

use browserid_core::chain::ChainPresentation;
use browserid_core::device::{AccessPresentation, Holder, VerifiedAccess};

use crate::attribution::{extract_provider_key_with_anchors, AttributionError, TrustAnchors};

/// A successful device-model attribution: the SBO `key` speaks for `email`
/// (via the opaque `holder`), the warrant grants `scopes` for the write's audience, valid
/// within `[valid_from, valid_until]` (inclusive, UNIX seconds — the
/// intersection of the DNSSEC proof window and the access cert window).
#[derive(Debug, Clone)]
pub struct DeviceAttribution {
    /// The EFFECTIVE author — whom the write is attributed to and whose
    /// ownership it can satisfy (Authorization Spec, "On-behalf writes"): the
    /// **grantee** (the agent acting as itself) unless the warrant carries
    /// `as:<grantor>`, in which case the **grantor** (an on-behalf write).
    pub email: String,
    /// The ACTOR of record: the warrant grantee == the access cert identity (the
    /// identity that minted the access cert and signs the SBO envelope).
    /// Provenance — equals `email` except under `as:`.
    pub grantee: String,
    /// The warrant grantor — who delegated. Equals `grantee` for a self-grant;
    /// the delegating user for a delegated grant. Provenance — equals `email`
    /// only under `as:`.
    pub grantor: String,
    /// Which of the grantee's holders is acting (opaque, broker-assigned).
    /// Advisory — authorization keys off `email`/owner, not this.
    pub holder: Holder,
    /// The SBO Public-Key string (base64url) — equals the access cert's key.
    pub key: String,
    /// The warrant's granted scopes (`<dimension>:<value>`; caller enforces).
    pub scopes: Vec<String>,
    /// The grantor's issuer (the config cert's `iss`) — vouches for `grantor`.
    pub issuer: String,
    /// The grantee/actor's issuer (the access cert's `iss`) — vouches for
    /// `grantee`. Equals `issuer` for a self-grant; may differ for a
    /// cross-issuer delegated grant.
    pub grantee_issuer: String,
    /// Start of the validity window (UNIX seconds, inclusive).
    pub valid_from: i64,
    /// End of the validity window (UNIX seconds, inclusive).
    pub valid_until: i64,
    /// The full verified result from browserid-core, carrying the three
    /// revocation status refs the caller MUST check fail-closed
    /// (access → IdP, config → IdP, warrant → broker). For a managed agent
    /// those three are not all there is: see [`presentation_status_refs`].
    pub verified: VerifiedAccess,
}

/// The domains whose `_browserid` keys a presentation's verification needs,
/// distinct, in order: the actor's issuer (the access cert's), the manager's
/// issuer (its config cert's), the owner's issuer (the root config cert's),
/// and the registry that signed the registration (its `iss`, the host of its
/// `status.uri`). Four objects name the first and third only. Read from
/// unverified claims.
pub fn presentation_issuers(pres: &ChainPresentation) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |d: &str| {
        if !out.iter().any(|o| o == d) {
            out.push(d.to_string());
        }
    };
    push(&pres.access_cert.claims().iss);
    for l in &pres.links {
        push(&l.config_cert.claims().iss);
    }
    push(&pres.config_cert.claims().iss);
    for l in &pres.links {
        push(&l.registration.claims().iss);
    }
    out
}

/// The revocation status refs a presentation's chain objects carry — labeled,
/// each with the DOMAIN whose DNSSEC-published key signs that status list
/// (spec §6.3): the access cert's list is signed by its issuing IdP, the
/// config cert's by ITS IdP, and the warrant's by the broker registry at the
/// ref URI's host. A parse-only projection — no verification — for callers
/// that already verified the presentation and must run the fail-closed status
/// checks at a NON-consensus enforcement point (the daemon's submit gate:
/// replay validation is deterministic against inclusion time and must not
/// consult live revocation state, so the checks run where wall-clock
/// enforcement is sound). The authority is what the checker resolves a
/// DNSSEC-proven key for — support documents deliberately carry NO key (a
/// TLS-served key is a downgrade vector; the `_browserid` record is the sole
/// root). `None` if the presentation does not parse.
///
/// A managed agent's seven objects carry two more (browserid §6.3), each
/// treated as its counterpart is: the **manager's config cert** like the
/// owner's (its list is its issuer's), and the **registration** like the
/// warrant (its bit is on the warrant's list, at the registry the ref's URI
/// names). The agent record carries the registration's ref and has no bit of
/// its own.
pub fn presentation_status_refs(
    presentation: &str,
) -> Option<Vec<(&'static str, browserid_core::StatusRef, String)>> {
    let pres = ChainPresentation::parse(presentation).ok()?;
    // The registry a ref's URI names. A malformed URI surfaces a ref the
    // checker cannot resolve, so it fails closed rather than being skipped.
    let registry = |r: &browserid_core::StatusRef| uri_host(&r.uri).unwrap_or_default().to_string();
    let mut refs = Vec::new();
    if let Some(r) = &pres.access_cert.claims().status {
        refs.push((STATUS_ACCESS_CERT, r.clone(), pres.access_cert.claims().iss.clone()));
    }
    for l in &pres.links {
        if let Some(r) = &l.config_cert.claims().status {
            refs.push((STATUS_MANAGER_CONFIG_CERT, r.clone(), l.config_cert.claims().iss.clone()));
        }
        let r = &l.registration.claims().status;
        refs.push((STATUS_REGISTRATION, r.clone(), registry(r)));
    }
    if let Some(r) = &pres.config_cert.claims().status {
        refs.push((STATUS_CONFIG_CERT, r.clone(), pres.config_cert.claims().iss.clone()));
    }
    if let Some(r) = &pres.warrant.claims().status {
        refs.push((STATUS_WARRANT, r.clone(), registry(r)));
    }
    Some(refs)
}

/// The labels [`presentation_status_refs`] gives its refs.
pub const STATUS_ACCESS_CERT: &str = "access cert";
pub const STATUS_CONFIG_CERT: &str = "config cert";
pub const STATUS_WARRANT: &str = "warrant";
pub const STATUS_MANAGER_CONFIG_CERT: &str = "manager config cert";
pub const STATUS_REGISTRATION: &str = "registration";

/// Is this ref's list the registry's (the URI names the authority), not an
/// issuer's own? True for a warrant's and a registration's.
pub fn status_ref_is_registry(label: &str) -> bool {
    label == STATUS_WARRANT || label == STATUS_REGISTRATION
}

/// The host of an `https://…` status URI (port stripped) — the domain whose
/// `_browserid` record roots the list's signing key.
fn uri_host(uri: &str) -> Option<&str> {
    let rest = uri.strip_prefix("https://").or_else(|| uri.strip_prefix("http://"))?;
    let host = rest.split('/').next()?.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

/// Verify a device-model attribution end-to-end, validating the DNSSEC proof
/// offline against the hardcoded IANA root. See the module docs for the
/// algorithm. `inclusion_time` is in UNIX seconds.
///
/// - `public_key`: the SBO signing key (base64url) that signs the envelope; must
///   equal the access cert's certified `access-key`.
/// - `presentation`: the `access_cert~assertion~warrant~config_cert` bundle,
///   or a managed agent's seven objects (module docs).
/// - `get_evidence(domain)`: the `dnssec.v2` evidence for `_browserid.<domain>`,
///   asked for every domain in [`presentation_issuers`].
/// - `expected_audience`: the write's audience (an `sbo+raw://` reference — the
///   authorization layer checks it identifies this database).
pub fn verify_device_attribution(
    public_key: &str,
    presentation: &str,
    get_evidence: impl Fn(&str) -> Option<Vec<u8>>,
    expected_audience: &str,
    inclusion_time: i64,
    authored_at: Option<i64>,
    anchors: &TrustAnchors,
) -> Result<DeviceAttribution, AttributionError> {
    // Parse the bundle by type so we know which issuers' TXT records to look for.
    let chain = ChainPresentation::parse(presentation)
        .map_err(|e| AttributionError::BadCertificate(e.to_string()))?;

    // Prove each DISTINCT issuer's provider key + RRSig window from its DNSSEC
    // evidence: the grantee's issuer (the access cert) and — when a delegated
    // grant crosses issuers — the grantor's issuer (the config cert); for a
    // managed agent also the manager's issuer and the registry. The proofs
    // are self-authenticating; anyone may post them on-chain ahead of the write.
    let mut proven: Vec<(String, browserid_core::IssuerKeys, i64, i64)> = Vec::new();
    for iss in presentation_issuers(&chain) {
        let evidence = get_evidence(&iss)
            .ok_or_else(|| AttributionError::MissingIssuerEvidence(iss.clone()))?;
        let (key, inception, expiration) =
            extract_provider_key_with_anchors(&evidence, &iss, anchors, Some(inclusion_time))?;
        proven.push((iss, key, inception, expiration));
    }

    match chain.as_access_presentation() {
        Some(pres) => verify_device_attribution_with_provider_keys(
            public_key,
            pres,
            &proven,
            expected_audience,
            inclusion_time,
            authored_at,
            anchors,
        ),
        None => verify_chain_attribution_with_provider_keys(
            public_key,
            &chain,
            &proven,
            expected_audience,
            inclusion_time,
            authored_at,
            anchors,
        ),
    }
}

/// The offline core of [`verify_device_attribution`]: everything after the
/// DNSSEC proof has yielded the provider key + window. Split out (mirroring the
/// legacy `verify_attribution_with_provider_key`) so the join logic is
/// unit-testable without a real, unforgeable DNSSEC proof — the DNSSEC-dependent
/// extraction is covered by an `#[ignore]`d live test.
/// Same-issuer convenience wrapper (one DNSSEC-proven provider key covering both
/// the access and config certs). Used by tests and as-you callers; delegates to
/// the general multi-issuer core.
#[allow(clippy::too_many_arguments)]
pub fn verify_device_attribution_with_provider_key(
    public_key: &str,
    pres: AccessPresentation,
    provider_key: &browserid_core::PublicKey,
    inception: i64,
    expiration: i64,
    expected_audience: &str,
    inclusion_time: i64,
    authored_at: Option<i64>,
    anchors: &TrustAnchors,
) -> Result<DeviceAttribution, AttributionError> {
    let iss = pres.access_cert.claims().iss.clone();
    let proven = vec![(iss, browserid_core::IssuerKeys::from(provider_key.clone()), inception, expiration)];
    verify_device_attribution_with_provider_keys(
        public_key,
        pres,
        &proven,
        expected_audience,
        inclusion_time,
        authored_at,
        anchors,
    )
}

/// The offline core: everything after DNSSEC proofs have yielded a provider key +
/// window for each distinct issuer in the presentation (`proven`, keyed by issuer
/// domain). Resolves the grantee (access) and grantor (config) issuer keys
/// independently — a delegated grant may cross issuers — and enforces the
/// grantor/grantee authority and window bindings.
pub fn verify_device_attribution_with_provider_keys(
    public_key: &str,
    pres: AccessPresentation,
    proven: &[(String, browserid_core::IssuerKeys, i64, i64)],
    expected_audience: &str,
    inclusion_time: i64,
    authored_at: Option<i64>,
    anchors: &TrustAnchors,
) -> Result<DeviceAttribution, AttributionError> {
    let ac = pres.access_cert.claims();
    let grantee = ac.identity.clone();
    let grantee_iss = ac.iss.clone();
    let grantor = pres.warrant.claims().grantor.clone();
    let grantor_iss = pres.config_cert.claims().iss.clone();

    // inclusion_time must lie within EVERY proof's DNSSEC (RRSig) window.
    for (_iss, _key, inception, expiration) in proven {
        if inclusion_time < *inception || inclusion_time > *expiration {
            return Err(AttributionError::EvidenceWindowMismatch {
                time: inclusion_time,
                from: *inception,
                until: *expiration,
            });
        }
    }

    // Authority (domain-binding) for BOTH identities: the attributed identity
    // (grantor) must be served by the config cert's issuer, and the actor
    // (grantee) by the access cert's issuer — or that issuer is a pinned broker.
    // The grantor check is what makes the cross-issuer split safe: issuer X can
    // only attribute to an identity in a domain it is authoritative for.
    // Domain membership follows the one identity rule (Q5 / D54): a malformed
    // reference (`a@x@evil`, no `@`) is in no domain, and the domain compares
    // as a lowercase A-label.
    let check_authority = |identity: &str, iss: &str| -> Result<(), AttributionError> {
        let domain = crate::identity::domain_of(identity).unwrap_or_default();
        if !crate::identity::in_domain(identity, iss) && !anchors.is_broker(iss) {
            return Err(AttributionError::IssuerNotAuthorized {
                iss: iss.to_string(),
                domain: domain.to_string(),
            });
        }
        Ok(())
    };
    check_authority(&grantor, &grantor_iss)?;
    check_authority(&grantee, &grantee_iss)?;

    // Crypto + structural join, resolving each cert's issuer key from the
    // DNSSEC-proven set (access under its iss, config under ITS iss). Only proven
    // issuers resolve, so a rogue-IdP cert cannot be verified.
    // Replay-deterministic clock (module docs): never the wall clock. The
    // ASSERTION is the one object judged at the write's authoring instant (it
    // lives five minutes and cannot survive batching latency); `verify_at`
    // takes a single instant, so it runs at `authored_at` and the longer-lived
    // certs and warrant are additionally held to the block's INCLUSION time
    // below (Q9 (a) / D22: a back-dated authoring instant, however far `W`
    // reaches, cannot resurrect an expired cert or warrant).
    let at = authored_at.unwrap_or(inclusion_time);
    if pres.access_cert.is_expired_at(inclusion_time) {
        return Err(AttributionError::DevicePresentation("access cert expired at inclusion time".into()));
    }
    if pres.config_cert.is_expired_at(inclusion_time) {
        return Err(AttributionError::DevicePresentation("config cert expired at inclusion time".into()));
    }
    if pres.warrant.is_expired_at(inclusion_time) {
        return Err(AttributionError::DevicePresentation("warrant expired at inclusion time".into()));
    }
    let verified = pres
        .verify_at(expected_audience, at, |q_iss| {
            proven
                .iter()
                .find(|(i, ..)| i == q_iss)
                .map(|(_, key, ..)| key.clone())
                .ok_or_else(|| {
                    browserid_core::Error::InvalidCertificate(format!(
                        "no DNSSEC-proven key for issuer '{q_iss}'"
                    ))
                })
        })
        .map_err(|e| AttributionError::DevicePresentation(e.to_string()))?;

    // SBO signing-key binding: the envelope's `Public-Key` and the access
    // cert's key are the same key, identifier and bytes. `public_key` is the
    // on-chain `<identifier>:<hex>` form (the browserid typed form is accepted
    // from callers that hold it); the canonical `key` returned is the typed
    // form.
    let cert_key = ac.access_key.to_typed();
    if public_key != ac.access_key.to_chain() && public_key != cert_key {
        return Err(AttributionError::KeyMismatch);
    }

    // Window = intersection of every proof window and the access cert window.
    let mut valid_from = ac.iat;
    let mut valid_until = ac.exp;
    for (_iss, _key, inception, expiration) in proven {
        valid_from = valid_from.max(*inception);
        valid_until = valid_until.min(*expiration);
    }
    if valid_from > valid_until {
        return Err(AttributionError::EmptyWindow);
    }

    // Effective author (Authorization Spec, "On-behalf writes"): the agent by
    // default; `as:<grantor>` selects the grantor, and MUST name exactly the
    // grantor, appear at most once, and travel with a `path:` scope (guardrail
    // 1: impersonation is never repository-wide).
    let email = effective_author(&grantor, &grantee, &verified.scopes)?;

    Ok(DeviceAttribution {
        email,
        grantee,
        grantor,
        holder: ac.holder.clone(),
        key: cert_key,
        scopes: verified.scopes.clone(),
        issuer: verified.issuer.clone(),
        grantee_issuer: grantee_iss,
        valid_from,
        valid_until,
        verified,
    })
}

/// The offline core for a managed agent's seven objects (module docs): what
/// [`verify_device_attribution_with_provider_keys`] is for four. `proven`
/// holds a key + window for each domain in [`presentation_issuers`]; the
/// registry's entry, keyed by the registration's `iss`, is what the
/// registration's signature verifies under.
///
/// A deterministic function of its arguments: no clock, no network.
pub fn verify_chain_attribution_with_provider_keys(
    public_key: &str,
    chain: &ChainPresentation,
    proven: &[(String, browserid_core::IssuerKeys, i64, i64)],
    expected_audience: &str,
    inclusion_time: i64,
    authored_at: Option<i64>,
    anchors: &TrustAnchors,
) -> Result<DeviceAttribution, AttributionError> {
    let [link] = chain.links.as_slice() else {
        return Err(AttributionError::DevicePresentation(
            "expected exactly one link between the actor and the root".into(),
        ));
    };
    let ac = chain.access_cert.claims();
    let agent = ac.identity.clone();
    let agent_iss = ac.iss.clone();
    let owner = chain.warrant.claims().grantor.clone();
    let owner_iss = chain.config_cert.claims().iss.clone();
    let manager = link.record.claims().manager.clone();
    let manager_iss = link.config_cert.claims().iss.clone();

    // inclusion_time must lie within EVERY proof's DNSSEC (RRSig) window.
    for (_iss, _key, inception, expiration) in proven {
        if inclusion_time < *inception || inclusion_time > *expiration {
            return Err(AttributionError::EvidenceWindowMismatch {
                time: inclusion_time,
                from: *inception,
                until: *expiration,
            });
        }
    }

    // Authority for all three identities, by the rule of the four-object
    // path: each is served by the issuer of the cert that speaks for it, or
    // that issuer is a pinned broker. (The registry needs no such rule: its
    // keys are the ones its own host publishes, asked for by that host.)
    let check_authority = |identity: &str, iss: &str| -> Result<(), AttributionError> {
        let domain = crate::identity::domain_of(identity).unwrap_or_default();
        if !crate::identity::in_domain(identity, iss) && !anchors.is_broker(iss) {
            return Err(AttributionError::IssuerNotAuthorized {
                iss: iss.to_string(),
                domain: domain.to_string(),
            });
        }
        Ok(())
    };
    check_authority(&owner, &owner_iss)?;
    check_authority(&manager, &manager_iss)?;
    check_authority(&agent, &agent_iss)?;

    // Everything with an expiry that outlives the assertion is held to the
    // block's INCLUSION time (Q9 (a) / D22), as on the four-object path; the
    // agent record and the manager's config cert join the list. A
    // registration has no expiry.
    let expired = |what: &str| AttributionError::DevicePresentation(format!("{what} expired at inclusion time"));
    if chain.access_cert.is_expired_at(inclusion_time) {
        return Err(expired("access cert"));
    }
    if link.record.is_expired_at(inclusion_time) {
        return Err(expired("agent record"));
    }
    if link.config_cert.is_expired_at(inclusion_time) {
        return Err(expired("manager config cert"));
    }
    if chain.warrant.is_expired_at(inclusion_time) {
        return Err(expired("warrant"));
    }
    if chain.config_cert.is_expired_at(inclusion_time) {
        return Err(expired("config cert"));
    }

    // Crypto + joins at the authoring instant. Only proven domains resolve:
    // an issuer's certs under its own proven keys, the registration under
    // the proven keys of the host of its `status.uri`.
    let at = authored_at.unwrap_or(inclusion_time);
    let proven_keys = |domain: &str, what: &str| {
        proven
            .iter()
            .find(|(i, ..)| i == domain)
            .map(|(_, key, ..)| key.clone())
            .ok_or_else(|| {
                browserid_core::Error::InvalidCertificate(format!(
                    "no DNSSEC-proven key for {what} '{domain}'"
                ))
            })
    };
    let verified = chain
        .verify_at(
            expected_audience,
            at,
            |iss| proven_keys(iss, "issuer"),
            |registry_host, _status_uri| proven_keys(registry_host, "registry"),
        )
        .map_err(|e| AttributionError::DevicePresentation(e.to_string()))?;

    // SBO signing-key binding, as on the four-object path.
    let cert_key = ac.access_key.to_typed();
    if public_key != ac.access_key.to_chain() && public_key != cert_key {
        return Err(AttributionError::KeyMismatch);
    }

    let mut valid_from = ac.iat;
    let mut valid_until = ac.exp;
    for (_iss, _key, inception, expiration) in proven {
        valid_from = valid_from.max(*inception);
        valid_until = valid_until.min(*expiration);
    }
    if valid_from > valid_until {
        return Err(AttributionError::EmptyWindow);
    }

    // The author is the agent. A managed agent never writes in the owner's
    // name: core refuses a manager grant that carries `as:`, and a record's
    // scopes are all in its parent. Stated here too, so it does not rest on
    // that inference.
    let scopes = verified.access.scopes.clone();
    if scopes.iter().any(|s| s.starts_with("as:")) {
        return Err(AttributionError::InvalidAsScope(
            "an agent record cannot carry an as: scope".into(),
        ));
    }

    Ok(DeviceAttribution {
        email: agent.clone(),
        grantee: agent,
        grantor: owner,
        holder: ac.holder.clone(),
        key: cert_key,
        // The innermost record's: the agent record's, not the manager grant's.
        scopes,
        issuer: owner_iss,
        grantee_issuer: agent_iss,
        valid_from,
        valid_until,
        verified: verified.access,
    })
}

/// Who a write under this warrant is authored by: the grantee (agent) unless
/// the scopes carry `as:<grantor>`. Rejects a malformed `as:` (wrong identity,
/// repeated, or without a `path:` scope).
pub fn effective_author(
    grantor: &str,
    grantee: &str,
    scopes: &[String],
) -> Result<String, AttributionError> {
    let as_values: Vec<&str> = scopes
        .iter()
        .filter_map(|s| s.strip_prefix("as:"))
        .collect();
    match as_values.as_slice() {
        [] => Ok(grantee.to_string()),
        [who] => {
            if *who != grantor {
                return Err(AttributionError::InvalidAsScope(format!(
                    "as:{who} does not name the warrant grantor ({grantor})"
                )));
            }
            if !scopes.iter().any(|s| s.starts_with("path:")) {
                return Err(AttributionError::InvalidAsScope(
                    "an as: warrant must also carry a path: scope".into(),
                ));
            }
            Ok(grantor.to_string())
        }
        _ => Err(AttributionError::InvalidAsScope(
            "at most one as: scope per warrant".into(),
        )),
    }
}

#[cfg(test)]
mod tests;
