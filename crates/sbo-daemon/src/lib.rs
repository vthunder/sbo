//! SBO Daemon
//!
//! Manages local replicas of SBO repositories, verifying data availability
//! via a light client and syncing object data from Avail RPC nodes.

pub mod config;
pub mod repo;
pub mod lc;
pub mod rpc;
pub mod turbo;
pub mod submit_queue;
pub mod preconfirm;
pub mod sync;
pub mod mirror;
pub mod ipc;
pub mod http;
pub mod validate;
pub mod pending;
pub mod snapshot;
pub mod bootstrap;
pub mod trust;
pub mod state_view;
pub mod status;
pub mod evidence;
pub mod prover;
pub mod local_chain;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Repository error: {0}")]
    Repo(String),

    #[error("Light client error: {0}")]
    LightClient(String),

    #[error("RPC error: {0}")]
    Rpc(String),

    #[error("TurboDA error: {0}")]
    TurboDa(String),

    #[error("Sync error: {0}")]
    Sync(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    #[error("State error: {0}")]
    State(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<sbo_core::uri::UriError> for DaemonError {
    fn from(e: sbo_core::uri::UriError) -> Self {
        DaemonError::Repo(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, DaemonError>;

/// Sanitize a URI into a filesystem-safe directory name
/// e.g., "sbo+raw://avail:turing:506/nft/" -> "avail_turing_506_nft"
pub fn sanitize_uri_for_path(uri: &str) -> String {
    // Remove sbo+raw:// or sbo:// prefix
    let s = uri.strip_prefix("sbo+raw://")
        .or_else(|| uri.strip_prefix("sbo://"))
        .unwrap_or(uri);

    // Replace non-alphanumeric chars with underscores, collapse multiple underscores
    let sanitized: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();

    // Collapse multiple underscores and trim trailing ones
    let mut result = String::new();
    let mut prev_underscore = false;
    for c in sanitized.chars() {
        if c == '_' {
            if !prev_underscore && !result.is_empty() {
                result.push(c);
            }
            prev_underscore = true;
        } else {
            result.push(c);
            prev_underscore = false;
        }
    }

    // Trim trailing underscore
    result.trim_end_matches('_').to_string()
}

/// Compute the repo metadata directory path based on its URI
/// Results in human-readable paths like ~/.sbo/repos/avail_turing_506/
///
/// The directory name is derived from the URI's anchor-independent *identity*
/// (chain+app+path, no `@firstBlock`), so the same logical chain always maps to
/// one directory whether or not the URI currently carries the mutable anchor.
/// Otherwise `avail_turing_506@3545910` and the anchorless form would resolve to
/// different RocksDB dirs and the daemon would re-backfill from genesis on every
/// relink/restart (mingo-stho). Falls back to the raw string if it isn't a
/// parseable raw URI.
pub fn repo_dir_for_uri(uri: &str) -> std::path::PathBuf {
    let sbo_dir = config::Config::sbo_dir();
    let key = sbo_core::uri::SboRawUri::parse(uri)
        .map(|u| u.to_identity_string())
        .unwrap_or_else(|_| uri.to_string());
    sbo_dir.join("repos").join(sanitize_uri_for_path(&key))
}

/// Compute the state DB path for a repo based on its URI
/// Results in paths like ~/.sbo/repos/avail_turing_506/state/
pub fn state_db_path_for_uri(uri: &str) -> std::path::PathBuf {
    repo_dir_for_uri(uri).join("state")
}

/// Process-wide cache of open `StateDb` handles, keyed by state-dir path.
///
/// RocksDB takes an exclusive per-path lock, so a directory must be opened
/// exactly once per process. Both the sync task (writer) and the HTTP/IPC read
/// handlers go through this so they share one handle — no "lock held" races, and
/// reads see the writer's latest state immediately (RocksDB handles are
/// thread-safe for concurrent access).
static STATE_DB_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<sbo_core::state::StateDb>>>,
> = std::sync::OnceLock::new();

/// Open (or reuse) the shared `StateDb` for a state-dir path.
pub fn shared_state_db(
    state_dir: &std::path::Path,
) -> crate::Result<std::sync::Arc<sbo_core::state::StateDb>> {
    let key = state_dir.to_string_lossy().to_string();
    let cache = STATE_DB_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = cache.lock().unwrap();
    if let Some(db) = map.get(&key) {
        return Ok(db.clone());
    }
    std::fs::create_dir_all(state_dir).ok();
    let db = std::sync::Arc::new(
        sbo_core::state::StateDb::open(state_dir)
            .map_err(|e| crate::DaemonError::Repo(format!("Failed to open state db: {}", e)))?,
    );
    map.insert(key, db.clone());
    Ok(db)
}
