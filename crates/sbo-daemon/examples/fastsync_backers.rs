//! Fast-sync backer counting against the live node.
//!
//! Runs the REAL `bootstrap_with_policy` path against da.sandmill.org under a
//! key-pinned policy (the checkpoint authority is just a pinned key, D34):
//!  1. Positive: threshold-1 pinning the sys-checkpointer key must bootstrap as
//!     `RootTrust::SignedCheckpoints{backers:1}` once the node's manifest carries
//!     the signed checkpoint wire; until it does, the result is `Provisional`
//!     (gated, to be confirmed by `start`'s walk-forward).
//!  2. Negative control: pinning an UNKNOWN key must never yield
//!     `SignedCheckpoints` — proving the count is real, not rubber-stamped.
//!
//! Run: cargo run -p sbo-daemon --example fastsync_backers

use sbo_core::state::StateDb;
use sbo_daemon::bootstrap::{bootstrap_with_policy, RootTrust, TrustPolicy};
use std::path::Path;

const NODE: &str = "https://da.sandmill.org";
/// The repository's `sys-checkpointer` key (`mldsa44:<hex>`), from
/// `CHECKPOINTER_KEY`.
fn checkpointer() -> String {
    std::env::var("CHECKPOINTER_KEY").expect("set CHECKPOINTER_KEY to the sys-checkpointer key (mldsa44:<hex>)")
}

/// A well-formed key nobody signs with.
fn unknown() -> String {
    format!("mldsa44:{}", "00".repeat(1312))
}

#[tokio::main]
async fn main() {
    let root = std::env::temp_dir().join("sbo-fastsync-backers");
    run("threshold-1 {sys-checkpointer}", &[&checkpointer()], &root.join("pos"), true).await;
    run("threshold-1 {UNKNOWN}  (SignedCheckpoints must NOT appear)", &[&unknown()], &root.join("neg"), false).await;
}

async fn run(label: &str, keys: &[&str], db_path: &Path, expect_signed: bool) {
    let _ = std::fs::remove_dir_all(db_path);
    let db = StateDb::open(db_path).expect("open temp state db");
    let policy = TrustPolicy::from_config(&keys.iter().map(|k| k.to_string()).collect::<Vec<_>>(), 1).unwrap();
    println!("\n=== {label} ===");
    match bootstrap_with_policy(&db, NODE, &policy).await {
        Ok(r) => {
            println!("  block {} | {} objects | trust {:?}", r.block, r.object_count, r.trust);
            let signed = matches!(r.trust, RootTrust::SignedCheckpoints { .. });
            println!(
                "  => {}",
                match (expect_signed, signed) {
                    (true, true) => "PASS (signed checkpoint by the pinned key counted)",
                    (true, false) => "PROVISIONAL (manifest carried no signed wire; walk-forward will confirm)",
                    (false, false) => "PASS (unknown key never counts)",
                    (false, true) => "UNEXPECTED",
                }
            );
        }
        Err(e) => println!("  ERR: {e}"),
    }
}
