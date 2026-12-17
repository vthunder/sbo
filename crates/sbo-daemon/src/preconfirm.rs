//! Preconfirmations (bean sbo-9dxd): a daemon's signed promise that a write it
//! accepted will land.
//!
//! `/v1/submit` validates a write against confirmed state plus the pending
//! overlay, keeps it on disk in the submit queue, and serves it at once as
//! pending (`confirmed: false`). The preconfirmation says so under the node's
//! own key (`[node] key_file`): this daemon checked these writes against the
//! repository as of block `checked_at`, and they will be in a final block by
//! `land_by`. A client may act on the other side's write as soon as it reads
//! it pending from a daemon it trusts, and keep the preconfirmation as
//! evidence: one whose writes are not on the record by `land_by` is a broken
//! promise, provable from the signature and the record.
//!
//! It is not a sequencer's word: replay is unchanged, every write is still
//! decided by every client from the bytes, and anyone may still post to the
//! DA layer directly. What a preconfirmation can lose to is a conflicting
//! write that reaches the record another way first.
//!
//! The signed bytes are lines of text, so any client can rebuild them:
//!
//! ```text
//! sbo-preconfirmation-v1
//! repo: <the repository's URI>
//! checked-at: <block>
//! issued-at: <UNIX seconds>
//! land-by: <UNIX seconds>
//! node: <the node's name, or empty>
//! hash: <hex object hash>        (one line per write, in order)
//! ```

use sbo_core::crypto::{PublicKey, Signature, SigningKey};
use serde_json::{json, Value};

/// How long a node gives itself to land what it accepted: a queue wait and
/// finality (~40-60 s each on Avail) with room for retries.
pub const LAND_WITHIN_SECS: i64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preconfirmation {
    pub repo: String,
    /// Hex object hashes of the accepted writes, in order.
    pub hashes: Vec<String>,
    /// The last confirmed block the writes were checked against.
    pub checked_at: u64,
    pub issued_at: i64,
    pub land_by: i64,
    /// The node's name on the repository (`[node] name`), when it has one.
    pub node: Option<String>,
}

impl Preconfirmation {
    /// The bytes that are signed.
    pub fn text(&self) -> String {
        let mut t = format!(
            "sbo-preconfirmation-v1\nrepo: {}\nchecked-at: {}\nissued-at: {}\nland-by: {}\nnode: {}\n",
            self.repo,
            self.checked_at,
            self.issued_at,
            self.land_by,
            self.node.as_deref().unwrap_or("")
        );
        for h in &self.hashes {
            t.push_str(&format!("hash: {h}\n"));
        }
        t
    }

    /// As `/v1/submit` returns it: the fields, the node's public key, and the
    /// signature over [`Self::text`].
    pub fn signed(&self, key: &SigningKey) -> Value {
        let signature = key.sign(self.text().as_bytes());
        json!({
            "v": 1,
            "repo": self.repo,
            "hashes": self.hashes,
            "checked_at": self.checked_at,
            "issued_at": self.issued_at,
            "land_by": self.land_by,
            "node": self.node,
            "public_key": key.public_key().to_string(),
            "signature": hex::encode(&signature.0),
        })
    }

    /// Read one back and check its signature: the preconfirmation and the
    /// key that signed it.
    pub fn verify(v: &Value) -> Result<(Self, PublicKey), String> {
        if v["v"].as_i64() != Some(1) {
            return Err("not a v1 preconfirmation".into());
        }
        let text = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| format!("{k} missing"));
        let num = |k: &str| v[k].as_i64().ok_or_else(|| format!("{k} missing"));
        let p = Self {
            repo: text("repo")?,
            hashes: v["hashes"]
                .as_array()
                .ok_or("hashes missing")?
                .iter()
                .map(|h| h.as_str().map(str::to_string).ok_or("a hash is not a string"))
                .collect::<Result<_, _>>()?,
            checked_at: v["checked_at"].as_u64().ok_or("checked_at missing")?,
            issued_at: num("issued_at")?,
            land_by: num("land_by")?,
            node: v["node"].as_str().map(str::to_string),
        };
        let key = PublicKey::parse(&text("public_key")?).map_err(|e| format!("public_key: {e}"))?;
        let sig = Signature(hex::decode(text("signature")?).map_err(|e| format!("signature: {e}"))?);
        sbo_core::crypto::verify(&key, p.text().as_bytes(), &sig).map_err(|e| format!("signature: {e}"))?;
        Ok((p, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Preconfirmation {
        Preconfirmation {
            repo: "sbo+raw://avail:turing:506/".into(),
            hashes: vec!["ab".repeat(32), "cd".repeat(32)],
            checked_at: 4288129,
            issued_at: 1797541860,
            land_by: 1797541860 + LAND_WITHIN_SECS,
            node: Some("node@sandmill.org".into()),
        }
    }

    #[test]
    fn a_preconfirmation_verifies_under_the_nodes_key_and_nothing_else() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let signed = sample().signed(&key);
        let (back, by) = Preconfirmation::verify(&signed).unwrap();
        assert_eq!(back, sample());
        assert_eq!(by.to_string(), key.public_key().to_string());

        // Any field changed breaks it.
        for (k, v) in [("land_by", json!(1797999999)), ("hashes", json!(["ab".repeat(32)])), ("repo", json!("sbo+raw://avail:turing:507/"))] {
            let mut forged = signed.clone();
            forged[k] = v;
            assert!(Preconfirmation::verify(&forged).is_err(), "{k} changed");
        }
        // The signature does not pass under another key.
        let mut swapped = signed.clone();
        swapped["public_key"] = json!(SigningKey::from_bytes(&[8; 32]).public_key().to_string());
        assert!(Preconfirmation::verify(&swapped).is_err());
    }

    #[test]
    fn the_signed_text_is_plain_lines() {
        assert_eq!(
            sample().text(),
            format!(
                "sbo-preconfirmation-v1\nrepo: sbo+raw://avail:turing:506/\nchecked-at: 4288129\nissued-at: 1797541860\nland-by: 1797542460\nnode: node@sandmill.org\nhash: {}\nhash: {}\n",
                "ab".repeat(32),
                "cd".repeat(32)
            )
        );
    }
}
