//! Read-side abstraction over confirmed (and optionally pending) state.
//!
//! Phase A validated submits against **confirmed** state only (`&StateDb`).
//! Phase B introduces [`StateView`] — the small read surface the validator
//! actually needs — so validation can run against either confirmed state
//! ([`StateDb`]) or confirmed **+ pending** state ([`Overlay`]).
//!
//! The overlay merges the mempool's optimistic tip on top of confirmed state,
//! enabling chained optimistic writes (e.g. `join` → `post` in the same window)
//! to validate before the earlier write has landed in a block. Pending entries
//! win against confirmed values at the same `(path, id)` by the same LWW rule
//! the read-merge uses ([`crate::pending::overlay_wins`]).

use std::collections::HashMap;

use sbo_core::error::DbError;
use sbo_core::message::{Id, Path};
use sbo_core::policy::Policy;
use sbo_core::state::{PolicyEntry, StateDb, StoredObject};

use crate::pending::overlay_wins;

/// The read surface validation depends on. Implemented by [`StateDb`]
/// (confirmed-only) and [`Overlay`] (confirmed + pending).
pub trait StateView {
    /// Fetch the object occupying the globally-unique `(path, id)` slot, if any.
    /// `creator` is an immutable attribute of the returned object, not part of
    /// the key, so this is a point lookup.
    fn get_object(
        &self,
        path: &Path,
        id: &Id,
    ) -> Result<Option<StoredObject>, DbError>;

    /// The write this node has accepted at `(path, id)` and not yet landed,
    /// when the record will put it in place of the confirmed value: the same
    /// creator, and not behind it in the HLC order (with an HLC missing on
    /// either side the record admits the later write; `validate::lww_admits`).
    /// Unlike [`StateView::get_object`] this ignores the read merge's
    /// missing-HLC rule, so use it only for objects that are interchangeable
    /// whoever's copy they are and checked on read, such as issuer evidence.
    /// A confirmed-only view has none.
    fn pending_replacement(&self, _path: &Path, _id: &Id) -> Option<StoredObject> {
        None
    }

    /// Resolve the effective policy governing `path` (nearest ancestor, then root).
    fn resolve_policy(&self, path: &Path) -> Result<Option<Policy>, DbError>;

    /// Resolve the effective policy ENTRY (policy + on-chain content-hash), for
    /// pin validation + pin-aware govern resolution (P2).
    fn resolve_policy_entry(&self, path: &Path) -> Result<Option<PolicyEntry>, DbError>;

    /// Fetch a retained historical policy version by content-hash (P2).
    fn get_policy_version(&self, content_hash: &str) -> Result<Option<Policy>, DbError>;

    /// All objects whose path begins with `path_prefix`.
    fn list_objects_by_path_prefix(&self, path_prefix: &str)
        -> Result<Vec<StoredObject>, DbError>;

    /// All objects carrying the given `Content-Schema`.
    fn list_objects_by_schema(&self, schema: &str) -> Result<Vec<StoredObject>, DbError>;

    /// The name claimed by `pubkey`, if any.
    fn get_name_for_pubkey(&self, pubkey: &str) -> Result<Option<String>, DbError>;
}

impl StateView for StateDb {
    fn get_object(
        &self,
        path: &Path,
        id: &Id,
    ) -> Result<Option<StoredObject>, DbError> {
        StateDb::get_object(self, path, id)
    }

    fn resolve_policy(&self, path: &Path) -> Result<Option<Policy>, DbError> {
        StateDb::resolve_policy(self, path)
    }

    fn resolve_policy_entry(&self, path: &Path) -> Result<Option<PolicyEntry>, DbError> {
        StateDb::resolve_policy_entry(self, path)
    }

    fn get_policy_version(&self, content_hash: &str) -> Result<Option<Policy>, DbError> {
        StateDb::get_policy_version(self, content_hash)
    }

    fn list_objects_by_path_prefix(
        &self,
        path_prefix: &str,
    ) -> Result<Vec<StoredObject>, DbError> {
        StateDb::list_objects_by_path_prefix(self, path_prefix)
    }

    fn list_objects_by_schema(&self, schema: &str) -> Result<Vec<StoredObject>, DbError> {
        StateDb::list_objects_by_schema(self, schema)
    }

    fn get_name_for_pubkey(&self, pubkey: &str) -> Result<Option<String>, DbError> {
        StateDb::get_name_for_pubkey(self, pubkey)
    }
}

/// Confirmed state ([`StateDb`]) with the mempool's pending writes overlaid on
/// top. Built from an owned snapshot of the pending pool so it never holds the
/// pool lock across validation. Additional writes can be [`stage`](Self::stage)d
/// in (used to chain messages within a single submit batch before the pool is
/// mutated).
pub struct Overlay<'a> {
    db: &'a StateDb,
    /// Pending objects keyed by `(path, id)` — at most one per key, matching the
    /// dedup the pool and read views apply.
    pending: HashMap<(String, String), StoredObject>,
}

impl<'a> Overlay<'a> {
    /// Build an overlay over `db` seeded with a snapshot of pending objects.
    pub fn new(db: &'a StateDb, snapshot: Vec<StoredObject>) -> Self {
        let pending = snapshot
            .into_iter()
            .map(|o| ((o.path.to_string(), o.id.as_str().to_string()), o))
            .collect();
        Self { db, pending }
    }

    /// Add (or replace) a pending object, so subsequent reads in the same batch
    /// observe it. A later write at the same `(path, id)` supersedes the earlier.
    pub fn stage(&mut self, obj: StoredObject) {
        let key = (obj.path.to_string(), obj.id.as_str().to_string());
        self.pending.insert(key, obj);
    }

    /// The pending object at `(path, id)`, if any.
    fn pending_at(&self, path: &Path, id: &Id) -> Option<&StoredObject> {
        self.pending
            .get(&(path.to_string(), id.as_str().to_string()))
    }

    /// The policy a pending `policy.v2` object installs at `path`, if one is
    /// pending there AND wins the read merge against whatever is confirmed in
    /// that slot (a losing pending write governs nothing). An unparseable
    /// pending policy is ignored (it could never have passed the submit gate).
    fn pending_policy_at(&self, path: &Path) -> Result<Option<PolicyEntry>, DbError> {
        let path_str = path.to_string();
        for p in self.pending.values() {
            if p.content_schema.as_deref() != Some("policy.v2") || p.path.to_string() != path_str {
                continue;
            }
            let confirmed = self.db.get_object(&p.path, &p.id)?;
            let Some(winner) = merge(Some(p), confirmed) else { continue };
            if winner.object_hash != p.object_hash {
                continue;
            }
            let Ok(policy) = serde_json::from_slice::<Policy>(&p.payload) else { continue };
            return Ok(Some(PolicyEntry {
                policy,
                content_hash: p.content_hash.to_string(),
                block: p.block_number,
            }));
        }
        Ok(None)
    }
}

/// Pick the value that wins between a pending candidate and a confirmed value at
/// the same globally-unique `(path, id)` slot.
///
/// Slot-occupancy (global `(path, id)` uniqueness) governs the merge:
/// - If a **confirmed** object already occupies the slot with a **different
///   creator**, a pending write there is an invalid create (a create into a slot
///   occupied by a different creator's valid object) — it is **superseded**
///   (dropped, not merged), per the create-race resolution rule. The confirmed
///   occupant wins regardless of LWW/HLC.
/// - Otherwise (same creator, i.e. an ordinary update) LWW decides: the pending
///   value overlays when it wins the total order, else confirmed stands.
/// - A pending-only write (empty slot) is the occupant.
fn merge(pending: Option<&StoredObject>, confirmed: Option<StoredObject>) -> Option<StoredObject> {
    match (pending, confirmed) {
        (Some(p), Some(c)) => {
            if p.creator.as_str() != c.creator.as_str() {
                // Slot already occupied by a different creator → pending create
                // is invalid and superseded; the incumbent keeps the slot.
                Some(c)
            } else if overlay_wins(p, &c) {
                Some(p.clone())
            } else {
                Some(c)
            }
        }
        (Some(p), None) => Some(p.clone()),
        (None, c) => c,
    }
}

impl<'a> StateView for Overlay<'a> {
    fn get_object(
        &self,
        path: &Path,
        id: &Id,
    ) -> Result<Option<StoredObject>, DbError> {
        let pending = self.pending_at(path, id);
        let confirmed = self.db.get_object(path, id)?;
        Ok(merge(pending, confirmed))
    }

    fn pending_replacement(&self, path: &Path, id: &Id) -> Option<StoredObject> {
        let p = self.pending_at(path, id)?;
        match self.db.get_object(path, id).ok().flatten() {
            None => Some(p.clone()),
            Some(c) if c.creator.as_str() != p.creator.as_str() => None,
            Some(c) => {
                let both_timed = [&p.hlc, &c.hlc]
                    .iter()
                    .all(|h| h.as_deref().is_some_and(|h| sbo_core::hlc::Hlc::parse(h).is_ok()));
                (!both_timed || overlay_wins(p, &c)).then(|| p.clone())
            }
        }
    }

    fn resolve_policy(&self, path: &Path) -> Result<Option<Policy>, DbError> {
        Ok(self.resolve_policy_entry(path)?.map(|e| e.policy))
    }

    /// Resolve the governing policy THROUGH the overlay (D17 / W2-3,
    /// `sbo-y757`): a `policy.v2` object that is pending at an ancestor and
    /// wins the read merge there governs tip validation, exactly as the tip
    /// read shows it. Content spec §Confirmed vs Tip: both views are computed
    /// by the same rules and differ only in which writes are eligible.
    ///
    /// Same walk as `StateDb::resolve_policy_entry` (nearest ancestor, then the
    /// root at `/sys/policies/`); at each level a pending policy object that
    /// overlays the slot is preferred over the confirmed index entry.
    fn resolve_policy_entry(&self, path: &Path) -> Result<Option<PolicyEntry>, DbError> {
        let root = Path::parse("/sys/policies/").map_err(|e| DbError::Serialization(e.to_string()))?;
        for ancestor in path.ancestors().chain(std::iter::once(root)) {
            if let Some(entry) = self.pending_policy_at(&ancestor)? {
                return Ok(Some(entry));
            }
            if let Some(entry) = self.db.get_policy_entry_at(&ancestor)? {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    fn get_policy_version(&self, content_hash: &str) -> Result<Option<Policy>, DbError> {
        self.db.get_policy_version(content_hash)
    }

    fn list_objects_by_path_prefix(
        &self,
        path_prefix: &str,
    ) -> Result<Vec<StoredObject>, DbError> {
        let confirmed = self.db.list_objects_by_path_prefix(path_prefix)?;
        Ok(merge_list(
            confirmed,
            self.pending
                .values()
                .filter(|o| o.path.to_string().starts_with(path_prefix)),
        ))
    }

    fn list_objects_by_schema(&self, schema: &str) -> Result<Vec<StoredObject>, DbError> {
        let confirmed = self.db.list_objects_by_schema(schema)?;
        Ok(merge_list(
            confirmed,
            self.pending
                .values()
                .filter(|o| o.content_schema.as_deref() == Some(schema)),
        ))
    }

    fn get_name_for_pubkey(&self, pubkey: &str) -> Result<Option<String>, DbError> {
        // Name records live in the names column family, not the object mempool.
        self.db.get_name_for_pubkey(pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbo_core::crypto::ContentHash;
    use tempfile::tempdir;

    fn obj(path: &str, id: &str, creator: &str, hlc: Option<&str>, hash: u8) -> StoredObject {
        StoredObject {
            path: Path::parse(path).unwrap(),
            id: Id::new(id).unwrap(),
            creator: Id::new(creator).unwrap(),
            owner: Id::new("alice").unwrap(),
            content_type: "application/json".to_string(),
            content_hash: ContentHash::sha256(b"{}"),
            payload: b"{}".to_vec(),
            policy_ref: None, related: None,
            content_schema: Some("post.v1".to_string()),
            owner_ref: Some(creator.to_string()),
            block_number: 1,
            inclusion_time: None,
            position: None,
            grantor: None,
            object_hash: [hash; 32],
            hlc: hlc.map(|s| s.to_string()),
            prev: None,
        }
    }

    fn open_db() -> (tempfile::TempDir, StateDb) {
        let dir = tempdir().unwrap();
        let db = StateDb::open(dir.path()).unwrap();
        (dir, db)
    }

    #[test]
    fn pending_replacement_follows_what_the_record_will_admit() {
        let (_dir, db) = open_db();
        // Confirmed without an HLC (an evidence refresh before HLCs): the read
        // merge keeps the confirmed value, but the record will admit the
        // pending write in its place, so it is the replacement.
        let confirmed = obj("/sys/dnssec/", "browserid.me", "sys-node@mingo.place", None, 1);
        db.put_object(&confirmed).unwrap();
        let pending = obj("/sys/dnssec/", "browserid.me", "sys-node@mingo.place", None, 2);
        let overlay = Overlay::new(&db, vec![pending.clone()]);
        assert_eq!(overlay.get_object(&pending.path, &pending.id).unwrap().unwrap().object_hash, [1; 32]);
        assert_eq!(overlay.pending_replacement(&pending.path, &pending.id).unwrap().object_hash, [2; 32]);
        // Another creator cannot take the slot: no replacement.
        let squat = obj("/sys/dnssec/", "browserid.me", "mallory@mingo.place", None, 3);
        assert!(Overlay::new(&db, vec![squat.clone()]).pending_replacement(&squat.path, &squat.id).is_none());
        // Both timed: the HLC order decides.
        let (_dir2, db2) = open_db();
        let timed = obj("/sys/dnssec/", "x.test", "sys-node@mingo.place", Some("20.0"), 4);
        db2.put_object(&timed).unwrap();
        let older = obj("/sys/dnssec/", "x.test", "sys-node@mingo.place", Some("10.0"), 5);
        assert!(Overlay::new(&db2, vec![older.clone()]).pending_replacement(&older.path, &older.id).is_none());
        let newer = obj("/sys/dnssec/", "x.test", "sys-node@mingo.place", Some("30.0"), 6);
        assert_eq!(Overlay::new(&db2, vec![newer.clone()]).pending_replacement(&newer.path, &newer.id).unwrap().object_hash, [6; 32]);
        // Nothing pending, or a confirmed-only view: none.
        assert!(Overlay::new(&db, vec![]).pending_replacement(&pending.path, &pending.id).is_none());
        assert!(db.pending_replacement(&pending.path, &pending.id).is_none());
    }

    #[test]
    fn reads_through_to_confirmed_when_no_pending() {
        let (_dir, db) = open_db();
        let confirmed = obj("/c/x/", "p1", "alice@mingo.place", Some("10.0"), 1);
        db.put_object(&confirmed).unwrap();

        let overlay = Overlay::new(&db, vec![]);
        let got = overlay
            .get_object(&confirmed.path, &confirmed.id)
            .unwrap()
            .unwrap();
        assert_eq!(got.object_hash, [1; 32]);
    }

    #[test]
    fn pending_only_object_is_visible() {
        let (_dir, db) = open_db();
        let pending = obj("/c/x/", "p1", "alice@mingo.place", Some("10.0"), 2);

        let overlay = Overlay::new(&db, vec![pending.clone()]);
        let got = overlay
            .get_object(&pending.path, &pending.id)
            .unwrap()
            .unwrap();
        assert_eq!(got.object_hash, [2; 32]);
    }

    #[test]
    fn pending_wins_over_confirmed_by_lww() {
        let (_dir, db) = open_db();
        let confirmed = obj("/c/x/", "p1", "alice@mingo.place", Some("10.0"), 1);
        db.put_object(&confirmed).unwrap();
        // Pending carries a higher HLC → overlays the confirmed value.
        let pending = obj("/c/x/", "p1", "alice@mingo.place", Some("20.0"), 2);

        let overlay = Overlay::new(&db, vec![pending]);
        let got = overlay
            .get_object(&confirmed.path, &confirmed.id)
            .unwrap()
            .unwrap();
        assert_eq!(got.object_hash, [2; 32], "pending should overlay confirmed");
    }

    #[test]
    fn pending_create_superseded_by_confirmed_different_creator() {
        // Global (path, id) uniqueness + create-race: a slot occupied by a
        // CONFIRMED object of one creator supersedes a PENDING create at the same
        // slot by a DIFFERENT creator — even with a higher HLC — because a create
        // into an occupied slot is invalid. The pending create is dropped, not
        // merged, and the confirmed incumbent keeps the slot.
        let (_dir, db) = open_db();
        let confirmed = obj("/c/x/", "p1", "alice@mingo.place", Some("10.0"), 1);
        db.put_object(&confirmed).unwrap();
        // Bob's pending create carries a higher HLC but must NOT win the slot.
        let pending = obj("/c/x/", "p1", "bob@mingo.place", Some("99.0"), 2);
        let overlay = Overlay::new(&db, vec![pending]);

        let got = overlay
            .get_object(&confirmed.path, &confirmed.id)
            .unwrap()
            .unwrap();
        assert_eq!(got.object_hash, [1; 32], "incumbent creator must keep the slot");
        assert_eq!(got.creator.as_str(), "alice@mingo.place");
    }

    #[test]
    fn pending_policy_governs_tip_validation() {
        // D17 / W2-3: a policy object pending at an ancestor is the policy the
        // overlay resolves, so the tip enforces what the tip shows.
        let (_dir, db) = open_db();
        let root: Policy = serde_json::from_value(serde_json::json!({
            "grants": [{"to": "*", "can": ["create"], "on": "/**"}]
        }))
        .unwrap();
        db.put_policy(&Path::parse("/sys/policies/").unwrap(), &root).unwrap();

        let sub = serde_json::to_vec(&serde_json::json!({ "deny": ["/c/**"], "grants": [] })).unwrap();
        let mut pending = obj("/c/", "policy", "sys", Some("10.0"), 3);
        pending.content_schema = Some("policy.v2".into());
        pending.payload = sub;
        let overlay = Overlay::new(&db, vec![pending]);

        let in_force = overlay.resolve_policy(&Path::parse("/c/x/").unwrap()).unwrap().unwrap();
        assert_eq!(in_force.deny.len(), 1, "the pending sub-policy governs /c/");
        let elsewhere = overlay.resolve_policy(&Path::parse("/d/").unwrap()).unwrap().unwrap();
        assert!(elsewhere.deny.is_empty(), "other paths still resolve to the confirmed root");
    }

    #[test]
    fn confirmed_wins_over_hlc_less_pending() {
        // Q25 (a): with no HLC on either side the confirmed value is
        // authoritative for reads, as it is for reconciliation.
        let (_dir, db) = open_db();
        let confirmed = obj("/c/x/", "p1", "alice@mingo.place", None, 1);
        db.put_object(&confirmed).unwrap();
        let pending = obj("/c/x/", "p1", "alice@mingo.place", None, 2);
        let overlay = Overlay::new(&db, vec![pending]);
        let got = overlay.get_object(&confirmed.path, &confirmed.id).unwrap().unwrap();
        assert_eq!(got.object_hash, [1; 32]);
    }

    #[test]
    fn list_by_schema_merges_confirmed_and_pending() {
        let (_dir, db) = open_db();
        db.put_object(&obj("/c/x/", "p1", "alice@mingo.place", Some("10.0"), 1))
            .unwrap();
        let pending = obj("/c/y/", "p2", "alice@mingo.place", Some("10.0"), 2);

        let overlay = Overlay::new(&db, vec![pending]);
        let listed = overlay.list_objects_by_schema("post.v1").unwrap();
        assert_eq!(listed.len(), 2);
    }

    #[test]
    fn staged_object_chains_within_batch() {
        let (_dir, db) = open_db();
        let mut overlay = Overlay::new(&db, vec![]);

        let path = Path::parse("/c/x/").unwrap();
        let id = Id::new("p1").unwrap();
        assert!(overlay
            .get_object(&path, &id)
            .unwrap()
            .is_none());

        // Stage a write (as the submit loop does between batch messages) — the
        // next read observes it before it ever reaches the pool or a block.
        overlay.stage(obj("/c/x/", "p1", "alice@mingo.place", Some("10.0"), 5));
        let got = overlay
            .get_object(&path, &id)
            .unwrap()
            .unwrap();
        assert_eq!(got.object_hash, [5; 32]);
    }
}

/// Merge pending objects into a confirmed list, keyed by `(path, id)`: a pending
/// object replaces a confirmed one at the same key when it overlays (LWW), and a
/// pending-only object is appended.
fn merge_list<'p, I>(confirmed: Vec<StoredObject>, pending: I) -> Vec<StoredObject>
where
    I: IntoIterator<Item = &'p StoredObject>,
{
    let mut by_key: HashMap<(String, String), StoredObject> = confirmed
        .into_iter()
        .map(|o| ((o.path.to_string(), o.id.as_str().to_string()), o))
        .collect();
    for p in pending {
        let key = (p.path.to_string(), p.id.as_str().to_string());
        match by_key.get(&key) {
            Some(c) if !overlay_wins(p, c) => {}
            _ => {
                by_key.insert(key, p.clone());
            }
        }
    }
    by_key.into_values().collect()
}
