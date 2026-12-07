//! Policy evaluation

use crate::message::{Message, Id};
use crate::crypto::PublicKey;
use super::types::{Policy, ActionType, AttestedSource, Identity};
use super::path::PolicyVars;

/// Resolves an [`AttestedSource`] against on-chain attestations for the acting
/// user: returns `true` when an in-force `attestation.v1` of `type` (by `by`,
/// when given) exists whose subject resolves to the requester's controller.
/// Supplied by the caller (the daemon, with state + inclusion time); pure
/// tests pass a stub.
pub type AttestedCheck<'a> = dyn Fn(&AttestedSource) -> bool + 'a;

/// Resolves the signing key of an on-chain object, for
/// `require_payload_signed_by` (audit 2026-11 D24): given the issuer object's
/// container path and id (e.g. `/sys/domains/` + `example.com`), returns the
/// public key that object publishes (a `domain.v1` object's verified JWT
/// `public_key`), or `None` when there is no such object or it carries no
/// usable key. Supplied by the caller with state access; a lookup that always
/// answers `None` makes every `require_payload_signed_by` restriction deny.
pub type SignerKeyLookup<'a> = dyn Fn(&crate::message::Path, &Id) -> Option<PublicKey> + 'a;

/// Result of policy evaluation
#[derive(Debug)]
pub enum PolicyResult {
    Allowed,
    Denied(String),
}

/// Evaluate a policy for an action.
///
/// `vars` carries the literal-reference policy variables (`$owner`/`$user`/
/// `$email`/`$name`) the caller resolved from the message + identity graph.
/// Undefined variables fail closed (see [`PolicyVars`]). `signer_is_owner` is the
/// caller's L2 determination that the signer controls `vars.owner` (what a
/// `to: owner` grant requires).
///
/// This form has no on-chain signer-key lookup, so a
/// `require_payload_signed_by` restriction DENIES under it (fail closed). A
/// caller with state access uses [`evaluate_with`].
#[allow(clippy::too_many_arguments)]
pub fn evaluate(
    policy: &Policy,
    actor: &Id,
    action: ActionType,
    target_path: &str,
    vars: &PolicyVars,
    signer_is_owner: bool,
    is_attested: &AttestedCheck,
    message: &Message,
    primary_domain: Option<&str>,
) -> PolicyResult {
    evaluate_with(policy, actor, action, target_path, vars, signer_is_owner, is_attested, &|_, _| None, message, primary_domain)
}

/// [`evaluate`] with a [`SignerKeyLookup`] for `require_payload_signed_by`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_with(
    policy: &Policy,
    actor: &Id,
    action: ActionType,
    target_path: &str,
    vars: &PolicyVars,
    signer_is_owner: bool,
    is_attested: &AttestedCheck,
    signer_key: &SignerKeyLookup,
    message: &Message,
    primary_domain: Option<&str>,
) -> PolicyResult {
    evaluate_with_dnssec(policy, actor, action, target_path, vars, signer_is_owner, is_attested, signer_key, message, primary_domain, None)
}

/// What a `dnssec_proof` restriction validates against: the pinned trust
/// anchors (`/sys/trust/dns-root`) and the write's inclusion time (audit
/// 2026-11 D6). `None` in [`evaluate`] means the library's default anchors.
#[derive(Debug, Clone, Copy)]
pub struct DnssecContext<'a> {
    pub anchors: &'a crate::attribution::TrustAnchors,
    pub at: Option<i64>,
}

/// [`evaluate_with`] plus an explicit DNSSEC anchor context.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_with_dnssec(
    policy: &Policy,
    actor: &Id,
    action: ActionType,
    target_path: &str,
    vars: &PolicyVars,
    signer_is_owner: bool,
    is_attested: &AttestedCheck,
    signer_key: &SignerKeyLookup,
    message: &Message,
    primary_domain: Option<&str>,
    dnssec: Option<&DnssecContext>,
) -> PolicyResult {
    tracing::debug!(
        "Policy eval: actor={}, action={:?}, path={}, vars={:?}",
        actor, action, target_path, vars
    );

    // 1. Check deny list first
    for pattern in &policy.deny {
        if pattern.matches(&crate::message::Path::parse(target_path).unwrap(), vars) {
            return PolicyResult::Denied(format!("Path denied by pattern: {:?}", pattern));
        }
    }

    // Get actor's signing key for key-based identity matching
    let actor_key = message.signing_key.to_string();

    // 2. Find matching grant
    let mut grant_debug = Vec::new();
    let granted = policy.grants.iter().any(|grant| {
        let path_parsed = crate::message::Path::parse(target_path).unwrap();
        let path_matches = grant.on.matches(&path_parsed, vars);
        // An absent `id` matches any id, so pre-existing policies are unchanged.
        let id_matches = grant.id.as_ref().is_none_or(|p| p.matches(message.id.as_str(), vars));
        let action_matches = grant.can.iter().any(|granted| action_covered_by(*granted, action));
        let identity_match = identity_matches(&grant.to, actor, &actor_key, vars.owner, signer_is_owner, is_attested, &policy.roles, primary_domain, &mut Vec::new());

        grant_debug.push(format!(
            "  grant to={:?} can={:?} on={:?} id={:?} -> path:{} id:{} action:{} identity:{}",
            grant.to, grant.can, grant.on, grant.id,
            path_matches, id_matches, action_matches, identity_match
        ));

        path_matches && id_matches && action_matches && identity_match
    });

    if !granted {
        tracing::debug!("Grant evaluation:\n{}", grant_debug.join("\n"));
        return PolicyResult::Denied("No matching grant".to_string());
    }

    // 3. Check restrictions
    for restriction in &policy.restrictions {
        let path_matches = restriction.on.matches(&crate::message::Path::parse(target_path).unwrap(), vars);
        let id_matches = restriction.id.as_ref().is_none_or(|p| p.matches(message.id.as_str(), vars));
        if path_matches && id_matches {
            if let Some(reason) = check_requirements(&restriction.require, message, is_attested, signer_key, dnssec) {
                return PolicyResult::Denied(reason);
            }
        }
    }

    PolicyResult::Allowed
}

/// Whether a granted action covers a requested action. `post` is shorthand for
/// `create` + `update` (Policy Spec §Actions), so a `post` grant authorizes both
/// `create` and `update` requests; `*` covers everything. The daemon only ever
/// requests `Create`/`Update`/`Delete`/`Transfer` (it maps a `post` envelope to
/// `create` or `update` by object existence), so the `post`⇒{create,update}
/// expansion is what makes community `can: ["post"]` grants work.
pub fn action_covered_by(granted: ActionType, requested: ActionType) -> bool {
    // `govern` is meta-authority: only an explicit `govern` grant covers it.
    // Crucially `*` does NOT — otherwise `to: admin can:[*]` (and any broad
    // wildcard grant) would silently confer the power to install policies, which
    // is exactly the capture vector we are closing. Governance must always be
    // granted by name.
    if requested == ActionType::Govern {
        return granted == ActionType::Govern;
    }
    granted == ActionType::All
        || granted == requested
        || (granted == ActionType::Post
            && matches!(requested, ActionType::Create | ActionType::Update))
}

/// Extract namespace owner from path (first component)
/// e.g., "/alice/nfts/" -> Some("alice"), "/sys/names/" -> Some("sys")
pub fn extract_namespace_owner(path: &str) -> Option<String> {
    path.trim_start_matches('/')
        .split('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// Check if message satisfies requirements, returns Some(reason) if not satisfied
fn check_requirements(
    require: &super::types::Requirements,
    message: &Message,
    is_attested: &AttestedCheck,
    signer_key: &SignerKeyLookup,
    dnssec: Option<&DnssecContext>,
) -> Option<String> {
    // Attestation conditions: the acting user must (not) be the in-force
    // subject of the named attestation.
    if let Some(source) = &require.attested {
        if !is_attested(source) {
            return Some(format!(
                "Acting user is not the in-force subject of attestation '{}'{}",
                source.type_,
                source.by.as_deref().map(|b| format!(" by {b}")).unwrap_or_default()
            ));
        }
    }
    if let Some(source) = &require.not_attested {
        if is_attested(source) {
            return Some(format!(
                "Acting user is the in-force subject of disallowed attestation '{}'{}",
                source.type_,
                source.by.as_deref().map(|b| format!(" by {b}")).unwrap_or_default()
            ));
        }
    }

    // Check max_size
    if let Some(max_size) = require.max_size {
        if let Some(ref payload) = message.payload {
            if payload.len() > max_size {
                return Some(format!(
                    "Payload size {} exceeds max_size {}",
                    payload.len(),
                    max_size
                ));
            }
        }
    }

    // Check payload-field conditions
    if !require.fields.is_empty() {
        if let Some(reason) = check_fields(&require.fields, message.payload.as_deref()) {
            return Some(reason);
        }
    }

    // Check content_type
    if let Some(ref required_type) = require.content_type {
        match &message.content_type {
            Some(actual_type) if actual_type == required_type => {}
            Some(actual_type) => {
                return Some(format!(
                    "Content type '{}' does not match required '{}'",
                    actual_type, required_type
                ));
            }
            None => {
                return Some(format!("Missing content type, required '{}'", required_type));
            }
        }
    }

    // Check schema
    if let Some(ref required_schema) = require.schema {
        let actual_schema = message.content_schema.as_deref();

        let matches = match required_schema {
            super::types::SchemaRequirement::Single(s) => {
                actual_schema == Some(s.as_str())
            }
            super::types::SchemaRequirement::Any { any } => {
                actual_schema.map_or(false, |a| any.iter().any(|s| s == a))
            }
        };

        if !matches {
            return Some(format!(
                "Schema {:?} does not match required {:?}",
                actual_schema, required_schema
            ));
        }
    }

    // Check require_payload_signed_by: the payload JWT's issuer maps to an
    // object at the required path pattern AND the JWT verifies under that
    // object's published key (audit 2026-11 D24).
    if let Some(ref signed_by) = require.require_payload_signed_by {
        if let Some(reason) = check_payload_signed_by(signed_by, message, signer_key) {
            return Some(reason);
        }
    }

    // Check dnssec_proof: the payload must be a valid RFC 9102 DNSSEC proof for
    // the domain this object is named after. For a `/sys/dnssec/<domain>` write
    // the object id IS `<domain>` (the write path is the container `/sys/dnssec/`
    // plus the id leaf). This is what makes the object self-authorizing — the
    // payload proves its own authority, so an unprivileged grant is safe.
    // Domain-binding is intrinsic: the proof must carry `_browserid.<domain>` for
    // this exact id, so a valid proof for a *different* domain is rejected.
    if require.dnssec_proof {
        if let Some(reason) = check_dnssec_proof(message, dnssec) {
            return Some(reason);
        }
    }

    None
}

/// Verify the payload is a valid RFC 9102 DNSSEC proof bound to the object's id
/// (the `<domain>` of a `/sys/dnssec/<domain>` object).
fn check_dnssec_proof(message: &Message, dnssec: Option<&DnssecContext>) -> Option<String> {
    let domain = message.id.as_str();
    if domain.is_empty() {
        return Some("dnssec_proof: object id (domain) is empty".to_string());
    }

    let payload = match message.payload.as_ref() {
        Some(p) => p,
        None => return Some("dnssec_proof: missing payload (expected RFC 9102 proof)".to_string()),
    };

    let default_anchors = crate::attribution::TrustAnchors::default();
    let (anchors, at) = match dnssec {
        Some(d) => (d.anchors, d.at),
        None => (&default_anchors, None),
    };
    match crate::attribution::verify_dnssec_proof_for_domain_with_anchors(payload, domain, anchors, at) {
        // Valid evidence at the inclusion time: the chain's RRSIG window
        // contains it (Authorization Spec, DNSSEC Evidence, condition 1).
        // With no inclusion time the window cannot be judged here; the
        // attribution that later uses the evidence judges it then.
        Ok((inception, expiration)) => match at {
            Some(t) if t < inception || t > expiration => Some(format!(
                "dnssec_proof: proof for '{domain}' is outside its validity window at this block's time ({inception}..{expiration}, now {t})"
            )),
            _ => None,
        },
        Err(e) => Some(format!("dnssec_proof: invalid proof for '{}': {}", domain, e)),
    }
}

/// `require_payload_signed_by`: the payload is an identity JWT whose issuer
/// names an on-chain signing object at the required path pattern, and the JWT's
/// signature verifies under the key that object publishes. Fails closed at
/// every step: no payload, not a JWT, a self-signed or unknown issuer, an
/// issuer outside the pattern, no such object, or a signature that does not
/// verify under its key is a denial — so `iss: domain:<d>` written by any other
/// key no longer satisfies the restriction (audit 2026-11 D24 / W6-3).
fn check_payload_signed_by(
    signed_by: &super::types::RequirePayloadSignedBy,
    message: &Message,
    signer_key: &SignerKeyLookup,
) -> Option<String> {
    let Some(payload) = message.payload.as_ref() else {
        return Some("require_payload_signed_by: missing payload (expected JWT)".to_string());
    };

    let token = match std::str::from_utf8(payload) {
        Ok(t) => t,
        Err(_) => return Some("Payload is not valid UTF-8 (expected JWT)".to_string()),
    };

    // Decode (unverified) to learn the issuer.
    let claims = match crate::jwt::decode_identity_claims(token) {
        Ok(c) => c,
        Err(e) => return Some(format!("Failed to decode JWT: {}", e)),
    };

    // Map the issuer to its signing object.
    let Some((container, id)) = issuer_to_object(&claims.iss) else {
        return Some(format!(
            "Issuer '{}' does not reference an external signing object",
            claims.iss
        ));
    };
    let issuer_path = format!("{}{}/", container, id);

    // The issuer object must sit under the required pattern.
    let pattern = super::path::PathPattern::new(&signed_by.path);
    let issuer_path_parsed = match crate::message::Path::parse(&issuer_path) {
        Ok(p) => p,
        Err(_) => return Some(format!("Invalid issuer path: {}", issuer_path)),
    };
    if !pattern.matches(&issuer_path_parsed, &PolicyVars::default()) {
        return Some(format!(
            "Issuer path '{}' does not match required pattern '{}'",
            issuer_path, signed_by.path
        ));
    }

    // Load the issuer's key and verify the JWT under it.
    let (Ok(container), Ok(id)) = (crate::message::Path::parse(&container), Id::new(&id)) else {
        return Some(format!("Invalid issuer path: {}", issuer_path));
    };
    let Some(key) = signer_key(&container, &id) else {
        return Some(format!("Issuer object '{}' not found or has no signing key", issuer_path));
    };
    if let Err(e) = crate::jwt::verify_domain_certified_identity(token, &key) {
        return Some(format!(
            "Payload JWT does not verify under the key of '{}': {}",
            issuer_path, e
        ));
    }

    None
}

/// Map a JWT issuer to its signing object `(container path, id)`.
///
/// - `domain:example.com` → (`/sys/domains/`, `example.com`)
/// - `self` or anything else → `None` (no external signing object)
fn issuer_to_object(issuer: &str) -> Option<(String, String)> {
    let domain = issuer.strip_prefix("domain:")?;
    if domain.is_empty() || domain.contains('/') {
        return None;
    }
    Some(("/sys/domains/".to_string(), domain.to_string()))
}

#[allow(clippy::too_many_arguments)]
/// Canonicalize a grant's identity *name reference* to the form the actor is
/// canonicalized to, so resolution-based matching (Policy Spec §Identity
/// references) can be a single string compare.
///
/// `resolve_creator` canonicalizes a signer with a `/sys/names/<local>` claim on
/// a primary-domain repo to the email `<local>@<primary_domain>`. So a bare
/// grant name `"sys"` must canonicalize the *same way* to match that actor:
/// - With a primary domain and a bare name (no `@`) → `<name>@<primary_domain>`.
///   This makes `to: "sys"` ≡ `to: "sys@mingo.place"` for the party who claims
///   `/sys/names/sys` (Policy Spec: a name and the email that controls it
///   resolve to the same controller).
/// - An already email-qualified reference (`"sys@mingo.place"`, or a user's
///   `"dan@gmail.com"`) is left verbatim — we never re-domain it. This keeps a
///   foreign `@domain` distinct: `to: "sys"` (→ `sys@mingo.place`) does NOT
///   match a `dan@gmail.com` signer, and bare `to: "dan"` does NOT match a
///   browserid-attributed `dan@gmail.com`.
/// - With no primary domain (chain-only / multi-domain repos) a bare name stays
///   bare — we don't invent a domain — so literal name matching is preserved.
///
/// Comparison follows the one identity rule (Q5): the domain compares as a
/// lowercase A-label, the local part byte-exact; a bare name compares
/// byte-exact (`identity::identity_eq`).
fn canonical_name_ref(name: &str, primary_domain: Option<&str>) -> String {
    match primary_domain {
        Some(domain) if !name.contains('@') => format!("{}@{}", name, domain),
        _ => crate::identity::canonical(name).unwrap_or_else(|| name.to_string()),
    }
}

/// Whether a grant name matches the actor under the Q5 rule.
fn grant_name_matches(name: &str, actor: &str, primary_domain: Option<&str>) -> bool {
    crate::identity::identity_eq(&canonical_name_ref(name, primary_domain), actor)
}

/// Does the actor match `identity`? Role resolution is BOUNDED (audit 2026-11
/// D10 / Q17 (a)): `path` is the stack of roles being resolved, so a role that
/// is already on it (a cycle) does not match, and resolution deeper than
/// [`super::validate::MAX_ROLE_DEPTH`] references — counting `any` nesting —
/// does not match either. Both terminate with a denial rather than recursing
/// without limit; a parsed policy never reaches them (the validation pass
/// rejects cycles and over-deep chains), but a policy built by other means may.
#[allow(clippy::too_many_arguments)]
fn identity_matches<'p>(
    identity: &'p Identity,
    actor: &Id,
    actor_key: &str,
    owner: Option<&str>,
    signer_is_owner: bool,
    is_attested: &AttestedCheck,
    roles: &'p std::collections::HashMap<String, Vec<Identity>>,
    primary_domain: Option<&str>,
    path: &mut Vec<&'p str>,
) -> bool {
    let nested = |members: &'p [Identity], path: &mut Vec<&'p str>| -> bool {
        if path.len() >= super::validate::MAX_ROLE_DEPTH {
            tracing::warn!("Policy role resolution exceeded depth {}; not matched", super::validate::MAX_ROLE_DEPTH);
            return false;
        }
        members.iter().any(|m| identity_matches(m, actor, actor_key, owner, signer_is_owner, is_attested, roles, primary_domain, path))
    };
    match identity {
        Identity::Name(name) => {
            match name.as_str() {
                "*" => true,
                // The `owner` identity is satisfied when the signer speaks for
                // the object's resolved controller (key match for key-rooted
                // owners, browserid attribution for email-rooted owners),
                // computed by the caller via L2 — not a creator-name string
                // compare, which would never match an email-rooted owner.
                "owner" => signer_is_owner,
                // Resolution-based matching: canonicalize the grant name to the
                // primary-domain email form (the same form `resolve_creator`
                // canonicalizes the actor to) before comparing, so a bare name,
                // its controlling email, and the actor all identify one party.
                _ => grant_name_matches(name, actor.as_str(), primary_domain),
            }
        }
        Identity::Key { key } => {
            // A key names its algorithm: the full `<identifier>:<hex>` strings
            // are compared, so a bare hex string matches nothing.
            key == actor_key
        }
        Identity::Role { role } => {
            let Some(members) = roles.get(role) else { return false };
            if path.iter().any(|r| *r == role.as_str()) {
                tracing::warn!("Policy role '{}' references itself (cycle); not matched", role);
                return false;
            }
            path.push(role.as_str());
            let matched = nested(members, path);
            path.pop();
            matched
        }
        Identity::Attested { attested } => is_attested(attested),
        Identity::Any { any } => {
            // An `any` level counts toward the depth bound like a role level.
            path.push("");
            let matched = nested(any, path);
            path.pop();
            matched
        }
    }
}

/// Evaluate payload-field conditions. Fails closed at every step: a missing
/// payload, a payload that is not JSON, a pointer that resolves to nothing, or a
/// value that is not readable as the compared type is a DENIAL.
fn check_fields(fields: &[super::types::FieldCondition], payload: Option<&[u8]>) -> Option<String> {
    let Some(bytes) = payload else {
        return Some("Payload-field condition on a message with no payload".to_string());
    };
    let doc: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => return Some(format!("Payload is not JSON, required by a field condition: {e}")),
    };
    for cond in fields {
        let Some(value) = doc.pointer(&cond.pointer) else {
            return Some(format!("Payload has no value at '{}'", cond.pointer));
        };
        if let Some(expected) = &cond.eq {
            if value != expected {
                return Some(format!(
                    "Payload value at '{}' is {value}, required to equal {expected}",
                    cond.pointer
                ));
            }
        }
        if cond.min.is_some() || cond.max.is_some() {
            let Some(n) = as_number(value) else {
                return Some(format!(
                    "Payload value at '{}' is {value}, which is not a number",
                    cond.pointer
                ));
            };
            if let Some(min) = cond.min {
                if !(n >= min) {
                    return Some(format!("Payload value at '{}' is {n}, below the minimum {min}", cond.pointer));
                }
            }
            if let Some(max) = cond.max {
                if !(n <= max) {
                    return Some(format!("Payload value at '{}' is {n}, above the maximum {max}", cond.pointer));
                }
            }
        }
    }
    None
}

/// A JSON number, or a string holding one. Money is carried as a decimal STRING
/// in several schemas (`"0.01"`), so a numeric string is read as a number rather
/// than rejected. Non-finite values are refused so a NaN can never pass a
/// comparison by default.
fn as_number(v: &serde_json::Value) -> Option<f64> {
    let n = match v {
        serde_json::Value::Number(n) => n.as_f64()?,
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    n.is_finite().then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ContentHash, Signature, SigningKey};
    use crate::message::{Action, ObjectType, Path};

    fn signed_msg() -> Message {
        let key = SigningKey::generate();
        let payload = b"{}".to_vec();
        let mut msg = Message {
            action: Action::Post,
            path: Path::parse("/alice/posts/").unwrap(),
            id: Id::new("p1").unwrap(),
            object_type: ObjectType::Object,
            signing_key: key.public_key(),
            signature: Signature::parse(&"0".repeat(128)).unwrap(),
            content_type: Some("application/json".to_string()),
            content_hash: Some(ContentHash::sha256(&payload)),
            payload: Some(payload),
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
        msg.sign(&key);
        msg
    }

    fn owner_grant_policy() -> Policy {
        serde_json::from_value(serde_json::json!({
            "grants": [{"to": "owner", "can": ["*"], "on": "/$owner/**"}]
        }))
        .unwrap()
    }

    #[test]
    fn owner_grant_honors_signer_is_owner_not_actor_string() {
        let policy = owner_grant_policy();
        let msg = signed_msg();
        // The actor (a key-hex creator id) never string-equals the owner
        // "alice"; authorization must come from signer_is_owner.
        let actor = Id::new("e_deadbeef").unwrap();
        let no_attest = |_: &AttestedSource| false;

        // signer_is_owner = true → the `owner` grant applies → allowed.
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/alice/posts/", &PolicyVars { owner: Some("alice"), ..Default::default() }, true, &no_attest, &msg, None),
            PolicyResult::Allowed
        ));
        // signer_is_owner = false → no matching grant → denied.
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/alice/posts/", &PolicyVars { owner: Some("alice"), ..Default::default() }, false, &no_attest, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    #[test]
    fn owner_grant_works_for_email_owner_via_signer_is_owner() {
        // An email-rooted owner: `$owner` substitutes the email into the path
        // pattern, and signer_is_owner carries the attribution result. The old
        // `owner == actor` compare could never match an email owner.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "owner", "can": ["*"], "on": "/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_ephemeral").unwrap();
        let no_attest = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/alice/posts/", &PolicyVars { owner: Some("alice@example.com"), ..Default::default() }, true, &no_attest, &msg, None),
            PolicyResult::Allowed
        ));
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/alice/posts/", &PolicyVars { owner: Some("alice@example.com"), ..Default::default() }, false, &no_attest, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    #[test]
    fn post_grant_covers_create_and_update_not_delete() {
        // `post` is shorthand for create + update; a `post` grant must authorize
        // both (the daemon maps a `post` envelope to Create/Update by existence),
        // but must NOT authorize delete.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["post"], "on": "/public/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();
        let no_attest = |_: &AttestedSource| false;

        for action in [ActionType::Create, ActionType::Update, ActionType::Post] {
            assert!(
                matches!(
                    evaluate(&policy, &actor, action, "/public/p1/", &PolicyVars::default(), false, &no_attest, &msg, None),
                    PolicyResult::Allowed
                ),
                "post grant should cover {action:?}"
            );
        }
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Delete, "/public/p1/", &PolicyVars::default(), false, &no_attest, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    #[test]
    fn wildcard_and_post_do_not_confer_govern() {
        // Governance is meta-authority: neither `*` nor `post` nor `create`
        // covers a `govern` request — only an explicit `govern` grant does.
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();
        let no = |_: &AttestedSource| false;

        for cans in [vec!["*"], vec!["post"], vec!["create", "update", "delete", "transfer"]] {
            let policy: Policy = serde_json::from_value(serde_json::json!({
                "grants": [{"to": "*", "can": cans, "on": "/**"}]
            })).unwrap();
            assert!(
                matches!(
                    evaluate(&policy, &actor, ActionType::Govern, "/communities/x/", &PolicyVars::default(), false, &no, &msg, None),
                    PolicyResult::Denied(_)
                ),
                "grant {cans:?} must NOT confer govern"
            );
        }

        // An explicit govern grant authorizes it.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["govern"], "on": "/communities/**"}]
        })).unwrap();
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Govern, "/communities/x/", &PolicyVars::default(), false, &no, &msg, None),
            PolicyResult::Allowed
        ));
        // ...and a govern grant does not leak into ordinary content actions.
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/communities/x/", &PolicyVars::default(), false, &no, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    #[test]
    fn create_grant_does_not_imply_update() {
        // The create/update split must stay asymmetric: a bare `create` grant
        // (first-come-first-served) must not confer update rights.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/sys/names/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();
        let no_attest = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/sys/names/alice/", &PolicyVars::default(), false, &no_attest, &msg, None),
            PolicyResult::Allowed
        ));
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Update, "/sys/names/alice/", &PolicyVars::default(), false, &no_attest, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    #[test]
    fn attested_role_and_conditions_use_the_closure() {
        // A grant to an attestation-defined role.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "roles": { "mod": [{"attested": {"type": "role:moderator", "by": "c@x.org"}}] },
            "grants": [{"to": {"role": "mod"}, "can": ["post"], "on": "/**"}],
            "restrictions": [{"on": "/**", "require": {"not_attested": {"type": "ban"}}}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();

        // Attested as a moderator and not banned → allowed.
        let mod_not_banned = |s: &AttestedSource| s.type_ == "role:moderator";
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Post, "/space/", &PolicyVars::default(), false, &mod_not_banned, &msg, None),
            PolicyResult::Allowed
        ));

        // Not attested as a moderator → no grant matches → denied.
        let none = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Post, "/space/", &PolicyVars::default(), false, &none, &msg, None),
            PolicyResult::Denied(_)
        ));

        // Moderator but banned → grant matches but the not_attested restriction blocks.
        let mod_and_banned = |_: &AttestedSource| true;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Post, "/space/", &PolicyVars::default(), false, &mod_and_banned, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    // --- Phase 1: four-variable literal-reference model ---------------------

    #[test]
    fn u_container_owner_grant_uses_declared_owner_not_path() {
        // The /u/<id>/ layout: `/u/$owner/**` must match when $owner is the
        // declared owner (de-circularized — segment 0 is the container "u").
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "owner", "can": ["*"], "on": "/u/$owner/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();
        let no = |_: &AttestedSource| false;

        // declared owner + signer controls it → allowed under /u/<owner>/.
        let vars = PolicyVars { owner: Some("alice@mingo.place"), ..Default::default() };
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/posts/", &vars, true, &no, &msg, None),
            PolicyResult::Allowed
        ));
        // no declared owner → $owner undefined → fails closed (NOT derived as "u").
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/posts/", &PolicyVars::default(), true, &no, &msg, None),
            PolicyResult::Denied(_)
        ));
        // owner declared but path is someone else's namespace → no path match.
        let vars_bob = PolicyVars { owner: Some("bob@mingo.place"), ..Default::default() };
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/posts/", &vars_bob, true, &no, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    #[test]
    fn email_variable_fails_closed_when_absent() {
        // `/u/$email/**` restricts the namespace to email-rooted identities; a
        // key-only signer (no email) must be denied (the literal `$email` token
        // matches no real segment).
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/u/$email/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();
        let no = |_: &AttestedSource| false;

        let with_email = PolicyVars { email: Some("alice@mingo.place"), ..Default::default() };
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/x/", &with_email, false, &no, &msg, None),
            PolicyResult::Allowed
        ));
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/x/", &PolicyVars::default(), false, &no, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    fn dnssec_msg(domain: &str, payload: Vec<u8>) -> Message {
        let key = SigningKey::generate();
        let mut msg = Message {
            action: Action::Post,
            path: Path::parse("/sys/dnssec/").unwrap(),
            id: Id::new(domain).unwrap(),
            object_type: ObjectType::Object,
            signing_key: key.public_key(),
            signature: Signature::parse(&"0".repeat(128)).unwrap(),
            content_type: Some("application/octet-stream".to_string()),
            content_hash: Some(ContentHash::sha256(&payload)),
            payload: Some(payload),
            owner: None,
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
        msg.sign(&key);
        msg
    }

    fn self_authorizing_dnssec_policy() -> Policy {
        // The default /sys/dnssec/* policy: anyone may write, but the payload
        // must be a valid DNSSEC proof for the object's domain id.
        serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create", "update"], "on": "/sys/dnssec/**"}],
            "restrictions": [{
                "on": "/sys/dnssec/**",
                "require": {
                    "schema": "dnssec.v2",
                    "content_type": "application/octet-stream",
                    "dnssec_proof": true
                }
            }]
        }))
        .unwrap()
    }

    #[test]
    fn dnssec_proof_grant_matches_container_path() {
        // The write target is the container `/sys/dnssec/` (id is the leaf), so
        // the `/sys/dnssec/**` grant+restriction must fire on it. With an invalid
        // proof payload the restriction denies — proving both that the grant let
        // an unprivileged signer through AND that the dnssec_proof guard ran.
        let policy = self_authorizing_dnssec_policy();
        let msg = dnssec_msg("mingo.place", b"not-a-valid-rfc9102-proof".to_vec());
        let actor = Id::new("e_anon").unwrap();
        let no = |_: &AttestedSource| false;
        match evaluate(&policy, &actor, ActionType::Create, "/sys/dnssec/", &PolicyVars::default(), false, &no, &msg, None) {
            PolicyResult::Denied(r) => assert!(r.contains("dnssec_proof"), "expected dnssec_proof denial, got: {r}"),
            PolicyResult::Allowed => panic!("invalid proof must be denied"),
        }
    }

    #[test]
    fn dnssec_proof_requires_payload() {
        // A dnssec_proof restriction with no payload is denied (can't prove authority).
        let require: super::super::types::Requirements = serde_json::from_value(serde_json::json!({
            "dnssec_proof": true
        }))
        .unwrap();
        let mut msg = dnssec_msg("mingo.place", vec![]);
        msg.payload = None;
        let no = |_: &AttestedSource| false;
        assert!(check_requirements(&require, &msg, &no, &|_, _| None, None).is_some());
    }

    #[test]
    fn dnssec_proof_absent_by_default_is_noop() {
        // Requirements without dnssec_proof set must not invoke the proof check
        // (the field defaults to false and round-trips out of serialization).
        let require: super::super::types::Requirements = serde_json::from_value(serde_json::json!({
            "schema": "post.v1"
        }))
        .unwrap();
        assert!(!require.dnssec_proof);
    }

    #[test]
    fn user_variable_substitutes_signer_canonical_id() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/u/$user/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("e_x").unwrap();
        let no = |_: &AttestedSource| false;
        let vars = PolicyVars { user: Some("alice@mingo.place"), ..Default::default() };
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/x/", &vars, false, &no, &msg, None),
            PolicyResult::Allowed
        ));
        // Different user than the path namespace → denied.
        let vars_other = PolicyVars { user: Some("bob@mingo.place"), ..Default::default() };
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/u/alice@mingo.place/x/", &vars_other, false, &no, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    // --- Resolution-based identity matching (Policy Spec §Identity references) --

    /// A grant to a bare name matches an actor canonicalized to the
    /// primary-domain email — the name and the email resolve to one controller.
    #[test]
    fn bare_name_matches_primary_domain_email_actor() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "sys", "can": ["*"], "on": "/sys/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("sys@mingo.place").unwrap();
        let no = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/sys/x/", &PolicyVars::default(), false, &no, &msg, Some("mingo.place")),
            PolicyResult::Allowed
        ));
    }

    /// The email form of the same reference keeps matching the email actor.
    #[test]
    fn email_name_matches_email_actor() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "sys@mingo.place", "can": ["*"], "on": "/sys/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("sys@mingo.place").unwrap();
        let no = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/sys/x/", &PolicyVars::default(), false, &no, &msg, Some("mingo.place")),
            PolicyResult::Allowed
        ));
    }

    /// Security: a bare name resolves ONLY to the primary domain. It must NOT
    /// match a signer attributed to a foreign email-provider domain.
    #[test]
    fn bare_name_does_not_match_foreign_domain_actor() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "dan", "can": ["*"], "on": "/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("dan@gmail.com").unwrap();
        let no = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/dan/x/", &PolicyVars::default(), false, &no, &msg, Some("mingo.place")),
            PolicyResult::Denied(_)
        ));
    }

    /// The key form still matches by public key (the live checkpointer grant).
    #[test]
    fn key_form_still_matches_by_pubkey() {
        let key = SigningKey::generate();
        let mut msg = signed_msg();
        msg.signing_key = key.public_key();
        msg.sign(&key);
        let key_str = key.public_key().to_string();
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": {"key": key_str}, "can": ["*"], "on": "/**"}]
        }))
        .unwrap();
        let actor = Id::new("checkpointer@mingo.place").unwrap();
        let no = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/x/", &PolicyVars::default(), false, &no, &msg, Some("mingo.place")),
            PolicyResult::Allowed
        ));
    }

    /// A role whose member is a bare name matches an email-form actor — the
    /// `roles.admin: ["sys"]` case that regressed.
    #[test]
    fn role_bare_name_member_matches_email_actor() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "roles": { "admin": ["sys"] },
            "grants": [{"to": {"role": "admin"}, "can": ["*"], "on": "/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("sys@mingo.place").unwrap();
        let no = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/x/", &PolicyVars::default(), false, &no, &msg, Some("mingo.place")),
            PolicyResult::Allowed
        ));
    }

    /// No primary domain (chain-only repo): a bare name stays literal — it
    /// matches a bare-name actor and does not spuriously gain a domain.
    #[test]
    fn no_primary_domain_keeps_bare_name_literal() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "sys", "can": ["*"], "on": "/sys/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let no = |_: &AttestedSource| false;

        let actor_bare = Id::new("sys").unwrap();
        assert!(matches!(
            evaluate(&policy, &actor_bare, ActionType::Create, "/sys/x/", &PolicyVars::default(), false, &no, &msg, None),
            PolicyResult::Allowed
        ));
        // Without a primary domain, an email-form actor is a different party.
        let actor_email = Id::new("sys@mingo.place").unwrap();
        assert!(matches!(
            evaluate(&policy, &actor_email, ActionType::Create, "/sys/x/", &PolicyVars::default(), false, &no, &msg, None),
            PolicyResult::Denied(_)
        ));
    }

    /// `*` and `any` are unaffected by the primary-domain threading.
    #[test]
    fn wildcard_and_any_unaffected() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": {"any": ["*"]}, "can": ["*"], "on": "/**"}]
        }))
        .unwrap();
        let msg = signed_msg();
        let actor = Id::new("anybody@elsewhere.com").unwrap();
        let no = |_: &AttestedSource| false;
        assert!(matches!(
            evaluate(&policy, &actor, ActionType::Create, "/x/", &PolicyVars::default(), false, &no, &msg, Some("mingo.place")),
            PolicyResult::Allowed
        ));
    }

    // ---- object-id matching + payload-field conditions (bean sbo-pu34) ----

    /// A message at `/agreements/a1/` with id `id` and the given JSON payload.
    fn agreement_msg(id: &str, payload: serde_json::Value) -> Message {
        let key = SigningKey::generate();
        let payload = serde_json::to_vec(&payload).unwrap();
        let mut msg = Message {
            action: Action::Post,
            path: Path::parse("/agreements/a1/").unwrap(),
            id: Id::new(id).unwrap(),
            object_type: ObjectType::Object,
            signing_key: key.public_key(),
            signature: Signature::parse(&"0".repeat(128)).unwrap(),
            content_type: Some("application/json".to_string()),
            content_hash: Some(ContentHash::sha256(&payload)),
            payload: Some(payload),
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
        msg.sign(&key);
        msg
    }

    fn eval(policy: &Policy, msg: &Message) -> PolicyResult {
        let actor = Id::new("e_x").unwrap();
        let yes = |_: &AttestedSource| true;
        evaluate(policy, &actor, ActionType::Create, "/agreements/a1/", &PolicyVars::default(), false, &yes, msg, None)
    }

    /// The contribution floor browserid-pay needs: pin `fn`, floor both operands.
    fn contribution_floor_policy() -> Policy {
        serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/agreements/**"}],
            "restrictions": [{
                "on": "/agreements/*/",
                "id": "proposal",
                "require": { "fields": [
                    { "pointer": "/contribution/fn", "eq": "max" },
                    { "pointer": "/contribution/amount", "min": 0.01 },
                    { "pointer": "/contribution/percentage", "min": 0.01 }
                ]}
            }]
        }))
        .unwrap()
    }

    fn proposal(amount: &str, percentage: f64) -> serde_json::Value {
        serde_json::json!({ "contribution": { "fn": "max", "amount": amount, "percentage": percentage } })
    }

    #[test]
    fn restriction_id_scopes_the_requirement_to_one_object() {
        let policy = contribution_floor_policy();
        // A proposal below the floor is denied...
        assert!(matches!(eval(&policy, &agreement_msg("proposal", proposal("0.01", 0.001))), PolicyResult::Denied(_)));
        // ...but an acceptance in the SAME container is untouched, though it
        // carries no contribution at all. Without id matching this would fail.
        assert!(matches!(eval(&policy, &agreement_msg("acceptance", serde_json::json!({"v": 1}))), PolicyResult::Allowed));
    }

    #[test]
    fn contribution_floor_admits_and_refuses() {
        let policy = contribution_floor_policy();
        assert!(matches!(eval(&policy, &agreement_msg("proposal", proposal("0.01", 0.01))), PolicyResult::Allowed));
        assert!(matches!(eval(&policy, &agreement_msg("proposal", proposal("0.50", 1.0))), PolicyResult::Allowed));
        // Below the floor on either operand.
        assert!(matches!(eval(&policy, &agreement_msg("proposal", proposal("0.00", 0.01))), PolicyResult::Denied(_)));
        assert!(matches!(eval(&policy, &agreement_msg("proposal", proposal("0.01", 0.0))), PolicyResult::Denied(_)));
    }

    #[test]
    fn pinning_fn_stops_the_min_dodge() {
        // Without the `fn` == "max" condition a proposer could pick min() and
        // pay the smaller of the two. The pin refuses it.
        let policy = contribution_floor_policy();
        let dodge = serde_json::json!({ "contribution": { "fn": "min", "amount": "0.01", "percentage": 0.01 } });
        assert!(matches!(eval(&policy, &agreement_msg("proposal", dodge)), PolicyResult::Denied(_)));
    }

    #[test]
    fn field_conditions_fail_closed() {
        let policy = contribution_floor_policy();
        // Missing the pointer entirely.
        assert!(matches!(eval(&policy, &agreement_msg("proposal", serde_json::json!({"v": 1}))), PolicyResult::Denied(_)));
        // Present but not a number.
        let bad = serde_json::json!({ "contribution": { "fn": "max", "amount": "free", "percentage": 0.01 } });
        assert!(matches!(eval(&policy, &agreement_msg("proposal", bad)), PolicyResult::Denied(_)));
        // Null.
        let nul = serde_json::json!({ "contribution": { "fn": "max", "amount": null, "percentage": 0.01 } });
        assert!(matches!(eval(&policy, &agreement_msg("proposal", nul)), PolicyResult::Denied(_)));
    }

    #[test]
    fn non_json_payload_is_denied_not_skipped() {
        let policy = contribution_floor_policy();
        let mut msg = agreement_msg("proposal", serde_json::json!({}));
        msg.payload = Some(b"not json at all".to_vec());
        assert!(matches!(eval(&policy, &msg), PolicyResult::Denied(_)));
    }

    #[test]
    fn money_as_a_decimal_string_compares_as_a_number() {
        // Money is carried as decimal strings in these schemas; a string that
        // holds a number must compare, or the whole use case fails.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/agreements/**"}],
            "restrictions": [{"on": "/agreements/*/", "id": "proposal",
                "require": {"fields": [{"pointer": "/fees/adjudicator", "max": 5.0}]}}]
        })).unwrap();
        let ok = serde_json::json!({ "fees": { "adjudicator": "4.50" } });
        let over = serde_json::json!({ "fees": { "adjudicator": "5.01" } });
        assert!(matches!(eval(&policy, &agreement_msg("proposal", ok)), PolicyResult::Allowed));
        assert!(matches!(eval(&policy, &agreement_msg("proposal", over)), PolicyResult::Denied(_)));
    }

    #[test]
    fn grant_id_narrows_authority_and_absent_id_still_matches_everything() {
        // Same language on grants: only `listing` may be created here.
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/agreements/**", "id": "listing"}]
        })).unwrap();
        assert!(matches!(eval(&policy, &agreement_msg("listing", serde_json::json!({}))), PolicyResult::Allowed));
        assert!(matches!(eval(&policy, &agreement_msg("proposal", serde_json::json!({}))), PolicyResult::Denied(_)));

        // A policy written before `id` existed keeps its exact meaning.
        let legacy: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/agreements/**"}]
        })).unwrap();
        assert!(matches!(eval(&legacy, &agreement_msg("proposal", serde_json::json!({}))), PolicyResult::Allowed));
        assert!(matches!(eval(&legacy, &agreement_msg("anything-at-all", serde_json::json!({}))), PolicyResult::Allowed));
    }

    #[test]
    fn absent_id_round_trips_out_of_serialization() {
        // `skip_serializing_if` keeps an untouched policy byte-identical.
        let json = serde_json::json!({"grants": [{"to": "*", "can": ["create"], "on": "/a/**"}], "restrictions": []});
        let policy: Policy = serde_json::from_value(json.clone()).unwrap();
        let back = serde_json::to_value(&policy).unwrap();
        assert!(back["grants"][0].get("id").is_none(), "absent id must not serialize: {back}");
    }
}
