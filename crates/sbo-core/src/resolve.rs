//! Pure identity resolution for SBO.
//!
//! This module implements the resolution rules from the SBO Identity
//! Specification as a self-contained, pure function. It has no dependency on
//! the state DB, the daemon, or attribution; the caller supplies a lookup
//! closure for `/sys/names/<name>` records and (for [`is_authorized`]) the
//! result of any attribution check.

use std::collections::HashSet;

/// The party that controls an object, after resolving its Owner reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Controller {
    /// Email-rooted: authorized via attribution (browserid cert + DNSSEC).
    Email(String),
    /// Key-rooted: authorized by a direct signature from this public key.
    Key(String),
    /// No controller (e.g. the reference was a delete sentinel).
    None,
    /// Could not resolve (cycle, missing record, or hop limit exceeded).
    Unresolved,
}

/// What a `/sys/names/<name>` record resolves to, for the lookup closure.
#[derive(Debug, Clone)]
pub enum NameRecord {
    /// Key-rooted name record (`identity.v1` with a public_key).
    KeyRooted(String), // the public_key string
    /// Email-rooted name record (`identity.email.v1`); carries its Owner
    /// reference to recurse on.
    EmailRooted(String), // the Owner reference (an email or another name)
}

/// Default maximum resolution hops.
pub const DEFAULT_HOP_LIMIT: u32 = 16;

/// Whether a reference is a bare public key (an algorithm-prefixed key string,
/// e.g. `mldsa44:<hex>`) rather than an email or a name.
fn is_key_reference(reference: &str) -> bool {
    reference
        .split_once(':')
        .is_some_and(|(alg, _)| crate::crypto::Algorithm::from_name(alg).is_some())
}

/// Resolve an identity reference to its controlling party.
///
/// `lookup` fetches a `/sys/names/<name>` record by name (returns `None` if
/// absent).
///
/// Resolution rules (from the Identity spec):
/// - `"null:"` resolves to [`Controller::None`].
/// - A reference containing `'@'` is a bare email and resolves to
///   [`Controller::Email`] (per spec, `@` always denotes a
///   browserid-attributable identity).
/// - A bare key (`mldsa44:<hex>`, `rsa3072-pss-sha256:<hex>`) is not an identity
///   reference and resolves to [`Controller::Unresolved`] (Q6: no bare-key
///   owners; the genesis `sys` record is validated structurally instead).
/// - A reference containing `':'` or `'/'` (and not matching the above) is a
///   cross-repo reference, which is out of scope for this single-repo version
///   and resolves to [`Controller::Unresolved`].
/// - Otherwise the reference is a local name and is looked up:
///   - missing record -> [`Controller::Unresolved`];
///   - key-rooted -> [`Controller::Key`];
///   - email-rooted -> recurse on its Owner reference.
///
/// Cycles (a name revisited during resolution) and exceeding `hop_limit`
/// both yield [`Controller::Unresolved`].
pub fn resolve_controller<F>(
    reference: &str,
    lookup: &F,
    hop_limit: u32,
    primary_domain: Option<&str>,
) -> Controller
where
    F: Fn(&str) -> Option<NameRecord>,
{
    let mut visited: HashSet<String> = HashSet::new();
    let mut current = reference.to_string();
    let mut hops: u32 = 0;

    loop {
        // null sentinel: no controller.
        if current == "null:" {
            return Controller::None;
        }

        // Bare email: a browserid-attributable identity — UNLESS this repo is
        // authoritative for the email's domain and a `/sys/names/<local>` record
        // exists. That record is the identity's on-chain control policy and
        // **wins over browserid** (the sovereignty upgrade): resolve through it.
        // Outside the primary domain (or with no record) the email stays
        // browserid-rooted, exactly as before.
        //
        // The one identity rule (Q5 / D13 / D54, `sbo_types::identity`):
        // exactly one `@`, both parts non-empty, domain compared as a lowercase
        // A-label, local part byte-exact. A malformed reference (`a@b@c`,
        // `@x`, `a@`) is no identity at all and resolves to nothing; the
        // controller we return carries the canonical (lowercase-domain) form
        // so two spellings of one identity compare equal.
        if current.contains('@') {
            let canonical = match crate::identity::canonical(&current) {
                Some(c) => c,
                None => return Controller::Unresolved,
            };
            current = canonical;
            let local: Option<String> = match primary_domain {
                Some(pd) if crate::identity::in_domain(&current, pd) => {
                    crate::identity::split(&current).ok().map(|(l, _)| l.to_string())
                }
                _ => None,
            };
            if let Some(local) = local {
                {
                    match lookup(&local) {
                        // A key-rooted record is the identity's on-chain control
                        // policy and wins over browserid (the sovereignty upgrade):
                        // resolve through it to the pinned key.
                        Some(NameRecord::KeyRooted(_)) => {
                            current = local;
                            continue;
                        }
                        // Email-rooted back to this SAME canonical email: the record
                        // merely affirms browserid auth for `<local>@<domain>`. Follow-
                        // ing it would loop email→local→email forever (→ Unresolved),
                        // so terminate here at the browserid email controller.
                        Some(NameRecord::EmailRooted(ref o)) if crate::identity::identity_eq(o, &current) => {
                            return Controller::Email(current);
                        }
                        // Email-rooted to a DIFFERENT owner (e.g. an external parent
                        // email): follow the indirection.
                        Some(NameRecord::EmailRooted(_)) => {
                            current = local;
                            continue;
                        }
                        // No record: a plain browserid-attributable email.
                        None => {}
                    }
                }
            }
            return Controller::Email(current);
        }

        // Bare public key (algorithm-prefixed): NOT an identity reference
        // (Identity Spec §Owner References, audit 2026-11 Q6 / sbo-yd72). A
        // key-only owner has no record to rotate, recover, transfer or govern,
        // so an explicit `Owner`/`Creator`/`New-Owner` carrying one resolves
        // to nothing. Key-rooted *names* still resolve to their key below.
        // Checked before the cross-repo rule only to give the dedicated
        // outcome a clear home; both are `Unresolved`.
        if is_key_reference(&current) {
            return Controller::Unresolved;
        }

        // Cross-repo references are out of scope for this single-repo version.
        // TODO: cross-repo resolution (e.g. `avail:mainnet:13/alice`, `sbo://...`).
        if current.contains(':') || current.contains('/') {
            return Controller::Unresolved;
        }

        // Otherwise it is a local name requiring a lookup hop.
        if hops >= hop_limit {
            return Controller::Unresolved;
        }
        hops += 1;

        // Cycle detection: revisiting a name is unresolvable.
        if !visited.insert(current.clone()) {
            return Controller::Unresolved;
        }

        match lookup(&current) {
            None => return Controller::Unresolved,
            Some(NameRecord::KeyRooted(key)) => return Controller::Key(key),
            Some(NameRecord::EmailRooted(owner_ref)) => {
                // Indirection: continue resolving the owner reference.
                current = owner_ref;
            }
        }
    }
}

/// Whether a message signed by `signer_key`, with `attributed_email` (`Some(email)`
/// if the message carried a valid Auth-Cert attributing `signer_key` to that email
/// at inclusion time, else `None`), is authorized for an object whose Owner resolved
/// to `controller`.
///
/// Rules:
/// - [`Controller::Key`]: authorized iff `signer_key` equals the key.
/// - [`Controller::Email`]: authorized iff `attributed_email == Some(email)`.
/// - [`Controller::None`] / [`Controller::Unresolved`]: not authorized.
///   An object with no resolvable controller is not authorized here; whether a
///   delete/no-owner object should be treated specially is the caller's concern.
pub fn is_authorized(
    controller: &Controller,
    signer_key: &str,
    attributed_email: Option<&str>,
) -> bool {
    match controller {
        Controller::Key(k) => signer_key == k,
        Controller::Email(e) => attributed_email.is_some_and(|a| crate::identity::identity_eq(a, e)),
        Controller::None | Controller::Unresolved => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup_from(map: HashMap<String, NameRecord>) -> impl Fn(&str) -> Option<NameRecord> {
        move |name: &str| map.get(name).cloned()
    }

    #[test]
    fn bare_email_resolves_to_email() {
        let lookup = lookup_from(HashMap::new());
        assert_eq!(
            resolve_controller("alice@example.com", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Email("alice@example.com".to_string())
        );
    }

    #[test]
    fn null_resolves_to_none() {
        let lookup = lookup_from(HashMap::new());
        assert_eq!(
            resolve_controller("null:", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::None
        );
    }

    // --- Phase 3: primary-domain email→name sovereignty override -----------

    // A `/sys/names/<local>` record email-rooted to its OWN canonical
    // `<local>@<domain>` must terminate at that browserid email — NOT self-loop
    // to Unresolved. (mingo-w41d: without this, no email-rooted handle resolves
    // on a domain repo, and it can never authorize its own writes.)
    #[test]
    fn primary_domain_email_rooted_to_self_resolves_to_email_not_loop() {
        let mut map = HashMap::new();
        map.insert(
            "attestor".to_string(),
            NameRecord::EmailRooted("attestor@mingo.place".to_string()),
        );
        let lookup = lookup_from(map);
        // Starting from the email form.
        assert_eq!(
            resolve_controller("attestor@mingo.place", &lookup, DEFAULT_HOP_LIMIT, Some("mingo.place")),
            Controller::Email("attestor@mingo.place".to_string())
        );
        // And from the bare local name.
        assert_eq!(
            resolve_controller("attestor", &lookup, DEFAULT_HOP_LIMIT, Some("mingo.place")),
            Controller::Email("attestor@mingo.place".to_string())
        );
    }

    // Email-rooted to a DIFFERENT (external parent) email still follows through.
    #[test]
    fn primary_domain_email_rooted_to_external_parent_follows_through() {
        let mut map = HashMap::new();
        map.insert(
            "attestor".to_string(),
            NameRecord::EmailRooted("svc@sandmill.org".to_string()),
        );
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("attestor@mingo.place", &lookup, DEFAULT_HOP_LIMIT, Some("mingo.place")),
            Controller::Email("svc@sandmill.org".to_string())
        );
    }

    #[test]
    fn primary_domain_email_resolves_through_key_record() {
        // /sys/names/alice is key-rooted and mingo.place is the primary domain →
        // alice@mingo.place is controlled by the pinned key (record wins).
        let mut map = HashMap::new();
        map.insert("alice".to_string(), NameRecord::KeyRooted("pk_alice".to_string()));
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("alice@mingo.place", &lookup, DEFAULT_HOP_LIMIT, Some("mingo.place")),
            Controller::Key("pk_alice".to_string())
        );
    }

    #[test]
    fn primary_domain_email_without_record_stays_browserid() {
        let lookup = lookup_from(HashMap::new());
        assert_eq!(
            resolve_controller("alice@mingo.place", &lookup, DEFAULT_HOP_LIMIT, Some("mingo.place")),
            Controller::Email("alice@mingo.place".to_string())
        );
    }

    #[test]
    fn foreign_domain_email_ignores_local_records() {
        // A record for "alice" exists, but the email is at a different domain.
        let mut map = HashMap::new();
        map.insert("alice".to_string(), NameRecord::KeyRooted("pk_alice".to_string()));
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("alice@gmail.com", &lookup, DEFAULT_HOP_LIMIT, Some("mingo.place")),
            Controller::Email("alice@gmail.com".to_string())
        );
    }

    #[test]
    fn no_primary_domain_means_no_override() {
        let mut map = HashMap::new();
        map.insert("alice".to_string(), NameRecord::KeyRooted("pk_alice".to_string()));
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("alice@mingo.place", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Email("alice@mingo.place".to_string())
        );
    }

    #[test]
    fn name_key_rooted_resolves_to_key() {
        let mut map = HashMap::new();
        map.insert("alice".to_string(), NameRecord::KeyRooted("pk_abc".to_string()));
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("alice", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Key("pk_abc".to_string())
        );
    }

    #[test]
    fn name_email_rooted_recurses_to_email() {
        let mut map = HashMap::new();
        map.insert(
            "alice".to_string(),
            NameRecord::EmailRooted("alice@example.com".to_string()),
        );
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("alice", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Email("alice@example.com".to_string())
        );
    }

    #[test]
    fn multi_hop_indirection_resolves_to_email() {
        let mut map = HashMap::new();
        map.insert(
            "nameA".to_string(),
            NameRecord::EmailRooted("nameB".to_string()),
        );
        map.insert(
            "nameB".to_string(),
            NameRecord::EmailRooted("alice@x".to_string()),
        );
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("nameA", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Email("alice@x".to_string())
        );
    }

    #[test]
    fn missing_name_is_unresolved() {
        let lookup = lookup_from(HashMap::new());
        assert_eq!(
            resolve_controller("ghost", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Unresolved
        );
    }

    #[test]
    fn cycle_is_unresolved() {
        let mut map = HashMap::new();
        map.insert(
            "nameA".to_string(),
            NameRecord::EmailRooted("nameB".to_string()),
        );
        map.insert(
            "nameB".to_string(),
            NameRecord::EmailRooted("nameA".to_string()),
        );
        let lookup = lookup_from(map);
        assert_eq!(
            resolve_controller("nameA", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Unresolved
        );
    }

    #[test]
    fn hop_limit_exceeded_is_unresolved() {
        // Build a long chain n0 -> n1 -> ... -> n9 -> alice@x
        let mut map = HashMap::new();
        for i in 0..9 {
            map.insert(
                format!("n{i}"),
                NameRecord::EmailRooted(format!("n{}", i + 1)),
            );
        }
        map.insert("n9".to_string(), NameRecord::EmailRooted("alice@x".to_string()));
        let lookup = lookup_from(map);

        // Small hop limit cannot reach the email.
        assert_eq!(
            resolve_controller("n0", &lookup, 3, None),
            Controller::Unresolved
        );
        // Generous hop limit resolves fully.
        assert_eq!(
            resolve_controller("n0", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Email("alice@x".to_string())
        );
    }

    #[test]
    fn bare_key_is_not_a_reference() {
        // Q6 / sbo-yd72: a raw key is not an identity reference. It resolves to
        // nothing, so a message naming one as its owner is unauthorized.
        let lookup = lookup_from(HashMap::new());
        assert_eq!(
            resolve_controller("mldsa44:deadbeef", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Unresolved
        );
        assert_eq!(
            resolve_controller("bls12-381:abc", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Unresolved
        );
    }

    #[test]
    fn cross_repo_reference_is_unresolved() {
        let lookup = lookup_from(HashMap::new());
        assert_eq!(
            resolve_controller("avail:mainnet:13/alice", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Unresolved
        );
        assert_eq!(
            resolve_controller("repo/alice", &lookup, DEFAULT_HOP_LIMIT, None),
            Controller::Unresolved
        );
    }

    #[test]
    fn is_authorized_key_match() {
        let c = Controller::Key("pk_abc".to_string());
        assert!(is_authorized(&c, "pk_abc", None));
        assert!(!is_authorized(&c, "pk_other", None));
    }

    #[test]
    fn is_authorized_email_attribution() {
        let c = Controller::Email("alice@x".to_string());
        assert!(is_authorized(&c, "anykey", Some("alice@x")));
        assert!(!is_authorized(&c, "anykey", Some("bob@x")));
        assert!(!is_authorized(&c, "anykey", None));
    }

    #[test]
    fn is_authorized_none_and_unresolved_are_false() {
        assert!(!is_authorized(&Controller::None, "k", Some("alice@x")));
        assert!(!is_authorized(&Controller::Unresolved, "k", Some("alice@x")));
    }
}
