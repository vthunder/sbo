//! Stored object type

use serde::{Deserialize, Serialize};
use crate::crypto::ContentHash;
use crate::message::{Id, Path};

/// An object stored in state
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredObject {
    pub path: Path,
    pub id: Id,
    pub creator: Id,
    pub owner: Id,
    pub content_type: String,
    pub content_hash: ContentHash,
    pub payload: Vec<u8>,
    pub policy_ref: Option<String>,
    /// The object's `Content-Schema` header, if any. Persisted so the resolver
    /// can distinguish a key-rooted `identity.v1` name record from an
    /// email-rooted `identity.email.v1` one without re-parsing the payload blind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_schema: Option<String>,
    /// The object's `Owner` header (the controller reference: a bare email or a
    /// local name), if any. Distinct from `owner` (the signer's public key under
    /// the legacy key-rooted model). This is what L2 attribution authorizes
    /// against for email-rooted objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_ref: Option<String>,
    /// The write's `Related` header (Wire Format Spec §Related Objects), kept so
    /// readers can see an object's declared references without re-fetching and
    /// re-parsing the raw wire. Descriptive only: nothing authorizes on it, and
    /// `ref` is not resolved or checked to exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related: Option<Vec<crate::message::Related>>,
    pub block_number: u64,
    /// The time the record gave this write when it included it (UNIX seconds):
    /// on Avail, the block's `timestamp.set` inherent. It is the time
    /// attribution judged the write's certificates at, and the only time on an
    /// entry that its writer did not choose. `None` for an entry stored before
    /// this field existed, until the record is replayed. Not part of the state
    /// root (the trie leaf is `object_hash`), like `block_number`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_time: Option<i64>,
    /// The write's place among the writes the record included in its block
    /// (0 first), in the order the block carries them: with `block_number`,
    /// the record's order of writes. Readers that act on order ("this came
    /// after that") sort by `(block_number, position)`, never by id. `None` for
    /// an entry stored before this field existed (or from a snapshot), until
    /// the record is replayed. Not part of the state root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u32>,
    /// Whose grant the write was made under, when that is not the author: the
    /// warrant grantor behind an agent's write, as attribution verified it at
    /// inclusion. `None` for a write its author made in its own name. It
    /// describes the latest write to the slot. Recorded for readers; nothing
    /// authorizes on it, and it is not part of the state root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grantor: Option<String>,
    /// SHA-256 hash of the complete raw SBO object bytes (headers + payload)
    /// Used for merkle tree leaf computation in the proof system
    #[serde(default, skip_serializing_if = "is_zero_hash")]
    pub object_hash: [u8; 32],
    /// The object's `HLC` header (the content-layer ordering key), if any.
    /// Persisted so last-writer-wins resolution can compare the current value's
    /// HLC against an incoming write's without re-parsing the wire bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<String>,
    /// The object's `Prev` header (the `object_hash` of the version this write
    /// was based on), if any. Records the causal link for per-object history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
}

fn is_zero_hash(h: &[u8; 32]) -> bool {
    h == &[0u8; 32]
}

impl Serialize for ContentHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        ContentHash::parse(&s).map_err(serde::de::Error::custom)
    }
}
