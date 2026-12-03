//! IPC Server
//!
//! Unix socket server for CLI communication.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// IPC request from CLI
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd")]
pub enum Request {
    /// Add a new repo (from_block can be negative for relative to chain head)
    RepoAdd {
        display_uri: String,
        resolved_uri: String,
        path: PathBuf,
        from_block: Option<i64>,
        /// Expected genesis hash (`sha256:...`) from the `_sbo` record / `?genesis=`.
        #[serde(default)]
        expected_genesis: Option<String>,
    },
    /// Remove a repo by path
    RepoRemove { path: PathBuf },
    /// Remove a repo by URI
    RepoRemoveByUri { uri: String },
    /// List all repos
    RepoList,
    /// Re-resolve DNS and update chain reference for a repo
    RepoRelink { path: PathBuf },
    /// Get daemon status
    Status,
    /// Submit data via TurboDA
    Submit { repo_path: PathBuf, sbo_path: String, id: String, data: Vec<u8> },
    /// Get an object with optional proof
    GetObject { repo_path: PathBuf, path: String, id: String, with_proof: bool },
    /// List objects in a repo's confirmed state by path prefix or content schema
    /// (exactly one of `prefix`/`schema`).
    ListObjects { repo_path: PathBuf, prefix: Option<String>, schema: Option<String> },
    /// Get a merkle proof for an object (SBOQ format)
    /// Creator is auto-detected from the stored object
    ObjectProof { repo_path: PathBuf, path: String, id: String },
    /// Submit an identity to /sys/names/<name>
    SubmitIdentity {
        /// Chain URI (e.g., sbo+raw://avail:turing:506/)
        uri: String,
        /// Name to claim
        name: String,
        /// Signed wire-format message
        data: Vec<u8>,
        /// Wait for on-chain verification
        wait: bool,
    },
    /// List identities from synced repos
    ListIdentities {
        /// Optional chain URI filter
        uri: Option<String>,
    },
    /// Get a specific identity by URI
    GetIdentity {
        /// Full URI (e.g., sbo+raw://avail:turing:506/sys/names/alice) or just name
        uri: String,
    },
    /// Submit a domain to /sys/domains/<domain_name>
    SubmitDomain {
        /// Chain URI (e.g., sbo+raw://avail:turing:506/)
        uri: String,
        /// Domain name (e.g., example.com)
        domain_name: String,
        /// Signed wire-format message
        data: Vec<u8>,
    },
    /// List domains from synced repos
    ListDomains {
        /// Optional chain URI filter
        uri: Option<String>,
    },
    /// Get a specific domain
    GetDomain {
        /// Full URI (e.g., sbo+raw://avail:turing:506/sys/domains/example.com) or just domain name
        domain: String,
    },
    /// Create a new repo with genesis (sys identity + root policy)
    RepoCreate {
        /// Display URI (what user provided - could be sbo:// or sbo+raw://)
        display_uri: String,
        /// Resolved URI (always sbo+raw://)
        resolved_uri: String,
        /// Local path to sync to
        path: PathBuf,
        /// Genesis payload (sys identity + root policy, wire format)
        genesis_data: Vec<u8>,
    },
    /// Shutdown daemon
    Shutdown,
}

/// IPC response to CLI
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum Response {
    Ok { data: serde_json::Value },
    Error { message: String },
}

impl Response {
    pub fn ok<T: Serialize>(data: T) -> Self {
        Self::Ok {
            data: serde_json::to_value(data).unwrap_or(serde_json::Value::Null),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
        }
    }
}

/// Bind the IPC socket so it never exists at `path` with a wider mode than
/// 0600 (D20 / W5-8, Q22 a). Every command needs only socket access, and
/// `bind` also `listen`s, so a socket briefly left at the umask's mode (0755)
/// could queue another uid's connection that `accept` later serves. Instead
/// the socket is bound inside a fresh owner-only (0700) directory, chmod'ed
/// 0600 there, then renamed into place. The parent is made owner-only too;
/// same-uid callers (the CLI) keep full access.
fn bind_owner_only(path: &std::path::Path) -> crate::Result<UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let err = |what: &str, e: std::io::Error| crate::DaemonError::Ipc(format!("{what}: {e}"));
    // A bare file name binds in the working directory, which is not ours to
    // lock down; only an explicit parent is made owner-only.
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            if let Err(e) = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)) {
                tracing::warn!("could not make {} owner-only: {}", p.display(), e);
            }
            p.to_path_buf()
        }
        _ => PathBuf::from("."),
    };
    // Short names: the staging path must fit sun_path (104 bytes on macOS).
    let staging = parent.join(format!(".ipc{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| err("Failed to create socket staging dir", e))?;
    let staged = staging.join("s");
    let bound = UnixListener::bind(&staged)
        .map_err(|e| err("Failed to bind socket", e))
        .and_then(|l| {
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| err("Failed to chmod socket", e))?;
            std::fs::rename(&staged, path).map_err(|e| err("Failed to move socket into place", e))?;
            Ok(l)
        });
    let _ = std::fs::remove_dir_all(&staging);
    bound
}

/// IPC server
pub struct IpcServer {
    socket_path: PathBuf,
}

impl IpcServer {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Start the IPC server
    pub async fn run<F, Fut>(&self, handler: F) -> crate::Result<()>
    where
        F: Fn(Request) -> Fut + Clone + Send + 'static,
        Fut: std::future::Future<Output = Response> + Send,
    {
        // Remove existing socket
        if self.socket_path.exists() {
            std::fs::remove_file(&self.socket_path)?;
        }

        // Create parent directory
        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = bind_owner_only(&self.socket_path)?;

        tracing::info!("IPC server listening on {}", self.socket_path.display());

        loop {
            let (stream, _) = listener.accept().await?;
            let handler = handler.clone();

            tokio::spawn(async move {
                if let Err(e) = Self::handle_connection(stream, handler).await {
                    tracing::error!("IPC connection error: {}", e);
                }
            });
        }
    }

    async fn handle_connection<F, Fut>(stream: UnixStream, handler: F) -> crate::Result<()>
    where
        F: Fn(Request) -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        while reader.read_line(&mut line).await? > 0 {
            let request: Request = match serde_json::from_str(&line) {
                Ok(req) => req,
                Err(e) => {
                    let resp = Response::error(format!("Invalid request: {}", e));
                    let resp_json = serde_json::to_string(&resp).unwrap();
                    writer.write_all(resp_json.as_bytes()).await?;
                    writer.write_all(b"\n").await?;
                    line.clear();
                    continue;
                }
            };

            let response = handler(request).await;
            let resp_json = serde_json::to_string(&response).unwrap();
            writer.write_all(resp_json.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;

            line.clear();
        }

        Ok(())
    }
}

/// IPC client for CLI
pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Send a request and receive response
    pub async fn request(&self, req: Request) -> crate::Result<Response> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| crate::DaemonError::Ipc(format!(
                "Failed to connect to daemon (is it running?): {}", e
            )))?;

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        // Send request
        let req_json = serde_json::to_string(&req)
            .map_err(|e| crate::DaemonError::Ipc(format!("Failed to serialize request: {}", e)))?;
        writer.write_all(req_json.as_bytes()).await?;
        writer.write_all(b"\n").await?;

        // Read response
        let mut line = String::new();
        reader.read_line(&mut line).await?;

        serde_json::from_str(&line)
            .map_err(|e| crate::DaemonError::Ipc(format!("Failed to parse response: {}", e)))
    }
}
