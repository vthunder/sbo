//! Block synchronization
//!
//! Coordinates LC verification with RPC data fetching and filesystem writes.

use std::collections::HashMap;
use crate::lc::LcManager;
use crate::repo::{Repo, RepoManager};
use crate::rpc::RpcClient;
use crate::validate::{validate_message, message_to_stored_object, ValidationResult};
use sbo_core::state::StateDb;
use sbo_core::{StateTransitionWitness, ObjectWitness, SparseTrie};
use sha2::{Sha256, Digest};

/// Tracking touched objects during block processing for witness generation
#[derive(Debug, Default)]
pub struct TouchedObjects {
    pub creates: Vec<TouchedCreate>,
    pub updates: Vec<TouchedUpdate>,
    pub deletes: Vec<TouchedDelete>,
}

#[derive(Debug, Clone)]
pub struct TouchedCreate {
    pub path_segments: Vec<String>,
    pub new_object_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct TouchedUpdate {
    pub path_segments: Vec<String>,
    pub old_object_hash: [u8; 32],
    pub new_object_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct TouchedDelete {
    pub path_segments: Vec<String>,
    pub old_object_hash: [u8; 32],
}

/// Generate a state transition witness from pre-state trie and touched objects
fn generate_witness(
    pre_trie: &SparseTrie,
    touched: &TouchedObjects,
    prev_state_root: [u8; 32],
) -> StateTransitionWitness {
    let mut witnesses = Vec::new();

    // Generate witnesses for creates (non-existence proofs)
    for create in &touched.creates {
        match pre_trie.generate_nonexistence_proof(&create.path_segments) {
            Ok(nonexistence_proof) => {
                witnesses.push(ObjectWitness::Create {
                    path_segments: create.path_segments.clone(),
                    new_object_hash: create.new_object_hash,
                    nonexistence_proof,
                });
            }
            Err(e) => {
                tracing::warn!("Failed to generate nonexistence proof for {:?}: {:?}",
                    create.path_segments, e);
            }
        }
    }

    // Generate witnesses for updates (inclusion proofs)
    for update in &touched.updates {
        match pre_trie.generate_proof(&update.path_segments) {
            Ok(inclusion_proof) => {
                witnesses.push(ObjectWitness::Update {
                    path_segments: update.path_segments.clone(),
                    old_object_hash: update.old_object_hash,
                    new_object_hash: update.new_object_hash,
                    inclusion_proof,
                });
            }
            Err(e) => {
                tracing::warn!("Failed to generate inclusion proof for update {:?}: {:?}",
                    update.path_segments, e);
            }
        }
    }

    // Generate witnesses for deletes (inclusion proofs)
    for delete in &touched.deletes {
        match pre_trie.generate_proof(&delete.path_segments) {
            Ok(inclusion_proof) => {
                witnesses.push(ObjectWitness::Delete {
                    path_segments: delete.path_segments.clone(),
                    old_object_hash: delete.old_object_hash,
                    inclusion_proof,
                });
            }
            Err(e) => {
                tracing::warn!("Failed to generate inclusion proof for delete {:?}: {:?}",
                    delete.path_segments, e);
            }
        }
    }

    StateTransitionWitness {
        prev_state_root,
        witnesses,
        sibling_hints: Vec::new(), // Sibling hints computed during verification
    }
}

/// Result of processing a block - includes state transition info for prover
#[derive(Debug, Clone)]
pub struct BlockProcessResult {
    /// Number of transactions processed
    pub tx_count: usize,
    /// State root before processing this block (None if no prior state)
    pub pre_state_root: Option<[u8; 32]>,
    /// State root after processing this block
    pub post_state_root: [u8; 32],
    /// Combined block data (all transaction bytes)
    pub block_data: Vec<u8>,
    /// Whether genesis has been processed (state DB has objects)
    pub has_genesis: bool,
    /// State transition witness for zkVM (touched objects with proofs)
    pub state_witness: StateTransitionWitness,
    /// Signed checkpoint/attestation claims observed in this block (for the
    /// fast-sync trust gate). Empty unless such objects appeared.
    pub trust_evidence: Vec<crate::trust::ObservedClaim>,
}

/// Compute transition state root: sha256(prev_root || actions_data)
///
/// This is a simple transition commitment (commits to the sequence of changes).
/// Phase 4 upgrades to merkle state root for object inclusion proofs.
fn compute_transition_root(prev_root: [u8; 32], actions_data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(&prev_root);
    hasher.update(actions_data);
    hasher.finalize().into()
}

/// Verify an SBOP proof against historical state roots
///
/// Returns true if the proof is valid for the given state database.
/// In dev mode, checks that:
/// 1. Block range is valid (block_to >= block_from)
/// 2. State roots exist for the claimed blocks
/// 3. Receipt has DEV: prefix (dev mode format)
///
/// In production, this would verify the ZK proof via RISC Zero.
fn verify_proof(
    sbop: &sbo_core::proof::SbopMessage,
    state_db: &StateDb,
    accept_dev_proofs: bool,
) -> Result<bool, crate::DaemonError> {
    // Basic range validation
    if sbop.block_to < sbop.block_from {
        tracing::warn!(
            "Invalid proof block range: {} > {}",
            sbop.block_from, sbop.block_to
        );
        return Ok(false);
    }

    // Check we have state roots for the claimed blocks
    // Note: get_state_root_at_block(N) returns state AFTER block N was processed
    // So for prev_state_root (state BEFORE block_from), we need block_from - 1
    // For genesis (block_from == 0 or first proof), prev_state_root is the empty root
    #[allow(unused_variables)] // Used in zkvm feature
    let pre_root = if sbop.block_from == 0 {
        Some(sbo_core::empty_root()) // Genesis starts with empty state
    } else {
        state_db.get_state_root_at_block(sbop.block_from - 1)
            .map_err(|e| crate::DaemonError::State(format!("Failed to get pre-state root: {}", e)))?
    };
    let post_root = state_db.get_state_root_at_block(sbop.block_to)
        .map_err(|e| crate::DaemonError::State(format!("Failed to get post-state root: {}", e)))?;

    // If we don't have post state for these blocks yet, we can't verify
    // (pre_root can be None for bootstrap proofs where we start from arbitrary block)
    if post_root.is_none() {
        tracing::debug!(
            "Cannot verify proof: missing post-state root for block {}",
            sbop.block_to
        );
        // Store as unverified - we may be able to verify later
        return Ok(false);
    }

    // Check receipt format based on receipt_kind
    match sbop.receipt_kind.as_str() {
        "composite" | "succinct" | "groth16" => {
            // Dev mode proofs start with "DEV:" and prove nothing: anyone can
            // post one. Only a node configured for dev proofs counts them.
            if sbop.receipt_bytes.starts_with(b"DEV:") {
                if accept_dev_proofs {
                    tracing::debug!("Accepted dev mode proof for blocks {}-{} (prover.dev_mode)", sbop.block_from, sbop.block_to);
                    return Ok(true);
                }
                tracing::warn!("Rejected dev mode proof for blocks {}-{}: prover.dev_mode is off", sbop.block_from, sbop.block_to);
                return Ok(false);
            }

            // Production zkVM proof verification
            #[cfg(feature = "zkvm")]
            {
                match sbo_zkvm::verify_receipt(&sbop.receipt_bytes) {
                    Ok(output) => {
                        // Verify journal claims match our state
                        // The journal contains: prev_state_root, new_state_root, block_number, block_hash

                        // Check block number matches claimed range
                        // Note: For batched proofs, block_number is the starting block
                        if output.block_number != sbop.block_from {
                            tracing::warn!(
                                "Journal block_number {} doesn't match claimed block_from {}",
                                output.block_number, sbop.block_from
                            );
                            return Ok(false);
                        }

                        // Verify state roots match what we computed
                        // Note: For bootstrap proofs (first proof in chain), the prover uses the empty root as
                        // prev_state_root. We accept this if we don't have state at block_from - 1
                        // (meaning we also started syncing from this point).
                        if let Some(our_pre_root) = pre_root {
                            // Allow bootstrap proofs where prev_state_root is the empty root
                            let is_bootstrap_proof = output.prev_state_root == sbo_core::empty_root();
                            if !is_bootstrap_proof && output.prev_state_root != our_pre_root {
                                tracing::warn!(
                                    "Journal prev_state_root {} doesn't match our state {}",
                                    hex::encode(&output.prev_state_root[..8]),
                                    hex::encode(&our_pre_root[..8])
                                );
                                return Ok(false);
                            }
                            if is_bootstrap_proof && our_pre_root != sbo_core::empty_root() {
                                // Bootstrap proof but we have different pre-state
                                // This is acceptable if we're both starting from same point
                                tracing::debug!(
                                    "Bootstrap proof: accepting [0] prev_state_root (our state: {})",
                                    hex::encode(&our_pre_root[..8])
                                );
                            }
                        }

                        if let Some(our_post_root) = post_root {
                            if output.new_state_root != our_post_root {
                                tracing::warn!(
                                    "Journal new_state_root {} doesn't match our state {}",
                                    hex::encode(&output.new_state_root[..8]),
                                    hex::encode(&our_post_root[..8])
                                );
                                return Ok(false);
                            }
                        }

                        tracing::info!(
                            "✓ Verified zkVM proof for blocks {}-{} (state: {} → {})",
                            sbop.block_from, sbop.block_to,
                            hex::encode(&output.prev_state_root[..4]),
                            hex::encode(&output.new_state_root[..4])
                        );
                        return Ok(true);
                    }
                    Err(e) => {
                        tracing::warn!("zkVM proof verification failed: {}", e);
                        return Ok(false);
                    }
                }
            }

            #[cfg(not(feature = "zkvm"))]
            {
                tracing::warn!(
                    "zkVM feature not enabled - cannot verify production proofs (receipt_kind: {})",
                    sbop.receipt_kind
                );
                Ok(false)
            }
        }
        _ => {
            tracing::warn!("Unknown receipt kind: {}", sbop.receipt_kind);
            Ok(false)
        }
    }
}

/// Verified proof output from light mode verification
#[derive(Debug)]
pub struct VerifiedProofOutput {
    pub block_from: u64,
    pub block_to: u64,
    pub prev_state_root: [u8; 32],
    pub new_state_root: [u8; 32],
}

/// Verify an SBOP proof in light mode (cryptographic verification only)
///
/// Unlike verify_proof, this doesn't require existing state roots.
/// It verifies the zkVM receipt cryptographically and extracts the proven state roots.
/// Returns Ok(Some(output)) if verified, Ok(None) if not verifiable, Err on error.
fn verify_proof_light_mode(
    sbop: &sbo_core::proof::SbopMessage,
) -> Result<Option<VerifiedProofOutput>, crate::DaemonError> {
    // Basic range validation
    if sbop.block_to < sbop.block_from {
        tracing::warn!(
            "Invalid proof block range: {} > {}",
            sbop.block_from, sbop.block_to
        );
        return Ok(None);
    }

    // Check receipt format
    match sbop.receipt_kind.as_str() {
        "composite" | "succinct" | "groth16" => {
            // Dev mode proofs start with "DEV:"
            if sbop.receipt_bytes.starts_with(b"DEV:") {
                // Parse dev mode proof format: "DEV:prev_root:new_root"
                // For now, we can't extract state roots from dev mode proofs
                // Just mark as verified with placeholder roots
                tracing::warn!(
                    "Light mode: dev mode proofs don't contain verifiable state roots"
                );
                return Ok(None);
            }

            // Production zkVM proof verification
            #[cfg(feature = "zkvm")]
            {
                match sbo_zkvm::verify_receipt(&sbop.receipt_bytes) {
                    Ok(output) => {
                        // Verify journal claims match SBOP metadata
                        if output.block_number != sbop.block_from {
                            tracing::warn!(
                                "Journal block_number {} doesn't match SBOP block_from {}",
                                output.block_number, sbop.block_from
                            );
                            return Ok(None);
                        }

                        tracing::info!(
                            "✓ Light mode: verified zkVM proof for blocks {}-{} (state: {} → {})",
                            sbop.block_from, sbop.block_to,
                            hex::encode(&output.prev_state_root[..4]),
                            hex::encode(&output.new_state_root[..4])
                        );

                        return Ok(Some(VerifiedProofOutput {
                            block_from: sbop.block_from,
                            block_to: sbop.block_to,
                            prev_state_root: output.prev_state_root,
                            new_state_root: output.new_state_root,
                        }));
                    }
                    Err(e) => {
                        tracing::warn!("Light mode: zkVM proof verification failed: {}", e);
                        return Ok(None);
                    }
                }
            }

            #[cfg(not(feature = "zkvm"))]
            {
                tracing::warn!(
                    "Light mode: zkVM feature not enabled - cannot verify production proofs"
                );
                Ok(None)
            }
        }
        _ => {
            tracing::warn!("Light mode: unknown receipt kind: {}", sbop.receipt_kind);
            Ok(None)
        }
    }
}

/// Synchronization engine
/// Strip Avail's app-data framing to recover the exact submitted SBO bytes.
///
/// Avail stores submitted data as a SCALE `Compact<u32>(len)` prefix followed by
/// the payload, padded to DA cell boundaries. We strip the prefix and truncate
/// to `len` so the wire parser sees neither the prefix nor the trailing zero
/// padding. Falls back to locating the `SBO-Version:` marker, then to the raw
/// bytes, if the framing isn't recognized.
fn extract_sbo_payload(data: &[u8]) -> Vec<u8> {
    const MAGIC: &[u8] = b"SBO-Version:";
    if data.starts_with(MAGIC) {
        return data.to_vec();
    }
    if let Some((len, prefix)) = decode_compact_u32(data) {
        let len = len as usize;
        if let Some(end) = prefix.checked_add(len) {
            if end <= data.len() && data[prefix..].starts_with(MAGIC) {
                return data[prefix..end].to_vec();
            }
        }
    }
    if let Some(pos) = data.windows(MAGIC.len()).position(|w| w == MAGIC) {
        return data[pos..].to_vec();
    }
    data.to_vec()
}

/// Decode a SCALE compact-encoded u32 at the start of `data`, returning
/// `(value, bytes_consumed)`. Supports the 1/2/4-byte modes (big-integer mode is
/// not expected for app-data lengths).
fn decode_compact_u32(data: &[u8]) -> Option<(u32, usize)> {
    let b0 = *data.first()?;
    match b0 & 0b11 {
        0b00 => Some(((b0 >> 2) as u32, 1)),
        0b01 => {
            let v = u16::from_le_bytes([*data.first()?, *data.get(1)?]) as u32;
            Some((v >> 2, 2))
        }
        0b10 => {
            let v = u32::from_le_bytes([
                *data.first()?, *data.get(1)?, *data.get(2)?, *data.get(3)?,
            ]);
            Some((v >> 2, 4))
        }
        _ => None,
    }
}

pub struct SyncEngine {
    lc: LcManager,
    rpc: RpcClient,
    verbose_raw: bool,
    verbose_rpc_decode: bool,
    /// Light mode: only process SBOP proofs, skip state transitions
    light_mode: bool,
    /// RPC-only mode: no light client available, so skip the LC data-availability
    /// gate and trust the full-node RPC for block data. Still real DA (the turing
    /// chain), just without light-client sampling — a dev/demo fallback. Run
    /// avail-light for production-grade availability verification.
    rpc_only: bool,
    /// StateDb instances per repo URI (shared process-wide handles)
    state_dbs: HashMap<String, std::sync::Arc<StateDb>>,
    /// Mempool overlay shared with the HTTP/IPC read path. When a write
    /// confirms, its shadow is evicted here (reconciliation).
    pending: crate::pending::SharedPending,
    /// Count "DEV:" receipts as verified (prover.dev_mode). Off by default:
    /// a dev receipt is not a proof, and anyone can post one.
    accept_dev_proofs: bool,
}

impl SyncEngine {
    pub fn new(lc: LcManager, rpc: RpcClient, verbose_raw: bool, verbose_rpc_decode: bool, light_mode: bool, rpc_only: bool, pending: crate::pending::SharedPending) -> Self {
        Self { lc, rpc, verbose_raw, verbose_rpc_decode, light_mode, rpc_only, state_dbs: HashMap::new(), pending, accept_dev_proofs: false }
    }

    /// Accept "DEV:" receipts as verified; for nodes running a dev-mode prover.
    pub fn with_dev_proofs(mut self, on: bool) -> Self {
        self.accept_dev_proofs = on;
        self
    }

    /// Get or open StateDb for a repo by URI
    /// State is stored in ~/.sbo/state/<sanitized_uri>/ for human-readable paths
    fn get_state_db(&mut self, uri: &str) -> crate::Result<&StateDb> {
        if !self.state_dbs.contains_key(uri) {
            // Use the shared process-wide handle so the sync task and the HTTP/
            // IPC read handlers don't open the same RocksDB path twice.
            let state_path = crate::state_db_path_for_uri(uri);
            let state_db = crate::shared_state_db(&state_path)?;
            self.state_dbs.insert(uri.to_string(), state_db);
        }
        Ok(self.state_dbs.get(uri).unwrap().as_ref())
    }

    /// Process a single block for all repos
    /// Returns BlockProcessResult with transaction count and state transition info
    pub async fn process_block(
        &mut self,
        block_number: u64,
        repos: &mut RepoManager,
    ) -> crate::Result<BlockProcessResult> {
        // 1. Verify block is available via LC (DAS) — unless RPC-only mode, where
        // no light client is running and we trust the full-node RPC for data.
        if !self.rpc_only {
            if !self.lc.is_block_available(block_number).await? {
                tracing::warn!("Block {} not available (DAS failed)", block_number);
                // TODO: Raise alarm
                return Err(crate::DaemonError::Sync(format!(
                    "Block {} DAS verification failed",
                    block_number
                )));
            }
        }

        // 2. Get all app_ids we're following
        let app_ids = repos.followed_app_ids();
        if app_ids.is_empty() {
            return Ok(BlockProcessResult {
                tx_count: 0,
                pre_state_root: None,
                post_state_root: sbo_core::empty_root(),
                block_data: Vec::new(),
                has_genesis: false,
                state_witness: StateTransitionWitness::default(),
                trust_evidence: Vec::new(),
            });
        }

        // 2a. Capture pre-state root before processing (for prover)
        // We use the first repo's URI as representative (all should have same state)
        let first_uri = repos.followed_app_ids()
            .iter()
            .flat_map(|&app_id| repos.get_by_app_id(app_id))
            .next()
            .map(|r| r.uri.to_string());

        // Collect all unique repo URIs upfront
        let all_uris: Vec<String> = app_ids
            .iter()
            .flat_map(|&app_id| repos.get_by_app_id(app_id))
            .map(|r| r.uri.to_string())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        // Open ALL state_dbs BEFORE processing (so write_object can track touched objects)
        for uri in &all_uris {
            if let Err(e) = self.get_state_db(uri) {
                tracing::warn!("Failed to open state DB for {}: {}", uri, e);
            }
        }

        // Capture pre-state root and build trie for proof generation
        // IMPORTANT: pre_state_root MUST be computed from the trie, not from the database
        // The trie is the authoritative source - proofs are generated against it
        let pre_trie = if let Some(ref uri) = first_uri {
            // Make sure state_db is opened for first_uri (might not be in all_uris)
            if let Err(e) = self.get_state_db(uri) {
                tracing::warn!("Failed to open state DB for first_uri {}: {}", uri, e);
            }
            if let Some(db) = self.state_dbs.get(uri) {
                // Build trie from existing objects for generating proofs
                let objects = db.get_all_objects_for_trie().unwrap_or_default();
                tracing::debug!(
                    "Building pre_trie from {} objects for uri {}",
                    objects.len(), uri
                );
                let mut trie = SparseTrie::new();
                for (segments, hash) in objects {
                    trie.insert(segments, hash);
                }
                trie
            } else {
                tracing::warn!("No state_db found for first_uri: {}", uri);
                SparseTrie::new()
            }
        } else {
            tracing::warn!("No first_uri found");
            SparseTrie::new()
        };

        // Compute pre_state_root from the trie - this is the authoritative source
        // Proofs are generated against pre_trie, so witness.prev_state_root must match
        let pre_state_root = pre_trie.root_hash();
        tracing::debug!(
            "pre_trie.root_hash() = {}",
            hex::encode(&pre_state_root[..8])
        );
        let pre_state_root_opt = if pre_state_root == sbo_core::empty_root() { None } else { Some(pre_state_root) };

        // Track touched objects for witness generation
        let mut touched_objects = TouchedObjects::default();
        // Trust evidence: signed checkpoint/attestation claims observed this block,
        // captured from the raw wire message (which still carries the signing key —
        // the stored object does not). The tail loop feeds these to the TrustGate.
        let mut trust_evidence: Vec<crate::trust::ObservedClaim> = Vec::new();
        // Genesis bookkeeping for this block (Genesis Spec §Failure): the hash
        // of the genesis submission accepted per repo, and the anchors to
        // record for repos followed without a known hash.
        let mut genesis_accepted: HashMap<String, String> = HashMap::new();
        let mut genesis_to_record: Vec<(String, String)> = Vec::new();

        tracing::debug!("Processing block {} for app_ids {:?}", block_number, app_ids);

        // 3. Fetch block data for each app_id via RPC
        let rpc_block_data = self.rpc.fetch_block_data_multi(block_number, &app_ids).await?;

        // Track transaction count and collect raw data for prover
        let mut tx_count = 0;
        let mut raw_block_data: Vec<u8> = Vec::new();
        // The block's inclusion time, kept as the record's "now" once the
        // block is processed. The same for every app in the block.
        let mut head_time: Option<i64> = None;

        // 4. Process each transaction
        // Each write's place in the block, in the order the block carries
        // them (StoredObject::position): counted over every SBO message.
        let mut block_position: u32 = 0;
        for data in rpc_block_data {
            tx_count += data.transactions.len();
            // The block's DA inclusion time, used by the L2 attribution layer.
            let block_timestamp = data.timestamp;
            head_time = head_time.or(block_timestamp);
            for tx in data.transactions {
                // Collect raw transaction data for prover
                raw_block_data.extend_from_slice(&tx.data);
                // Find repos that match this app_id
                let matching_repos = repos.get_by_app_id(tx.app_id);

                // Log submission discovery (verbose only)
                if self.verbose_rpc_decode {
                    tracing::info!(
                        "[{}/{}] Received {} bytes for app {}",
                        block_number,
                        tx.index,
                        tx.data.len(),
                        tx.app_id
                    );
                }

                // Check if this is an SBOP (proof) message
                if sbo_core::proof::is_sbop_message(&tx.data) {
                    // Debug: show first and last bytes to diagnose parse failures (verbose only)
                    if self.verbose_rpc_decode {
                        let first_bytes: Vec<u8> = tx.data.iter().take(50).copied().collect();
                        let last_bytes: Vec<u8> = tx.data.iter().rev().take(50).rev().copied().collect();
                        tracing::info!(
                            "[{}/{}] SBOP data: len={}, first 50: {:?}, last 50: {:02x?}",
                            block_number, tx.index, tx.data.len(),
                            String::from_utf8_lossy(&first_bytes),
                            last_bytes
                        );
                    }
                    match sbo_core::proof::parse_sbop(&tx.data) {
                        Ok(sbop) => {
                            tracing::info!(
                                "[{}/{}] SBOP proof blocks {}-{} ({})",
                                block_number,
                                tx.index,
                                sbop.block_from,
                                sbop.block_to,
                                sbop.receipt_kind
                            );

                            // Verify and store proof for each matching repo
                            let matching_repos = repos.get_by_app_id(tx.app_id);
                            let light_mode = self.light_mode; // Copy to avoid borrow checker issues
                            let accept_dev_proofs = self.accept_dev_proofs;
                            for repo in matching_repos {
                                let resolved_uri = repo.uri.to_string();
                                let display_uri = &repo.display_uri;
                                if let Ok(state_db) = self.get_state_db(&resolved_uri) {
                                    // In light mode: use cryptographic verification and store proven state roots
                                    // In normal mode: verify against existing computed state
                                    let verified = if light_mode {
                                        match verify_proof_light_mode(&sbop) {
                                            Ok(Some(output)) => {
                                                // Store the proven state root from the verified proof
                                                if let Err(e) = state_db.record_state_root(
                                                    output.block_to,
                                                    output.new_state_root
                                                ) {
                                                    tracing::warn!(
                                                        "Failed to store proven state root for {}: {}",
                                                        display_uri, e
                                                    );
                                                } else {
                                                    tracing::info!(
                                                        "Light mode: stored proven state root {} at block {} for {}",
                                                        hex::encode(&output.new_state_root[..4]),
                                                        output.block_to,
                                                        display_uri
                                                    );
                                                }
                                                true
                                            }
                                            Ok(None) => false,
                                            Err(e) => {
                                                tracing::warn!(
                                                    "Light mode verification error for {}: {}",
                                                    display_uri, e
                                                );
                                                false
                                            }
                                        }
                                    } else {
                                        // Normal mode: verify against existing state
                                        match verify_proof(&sbop, state_db, accept_dev_proofs) {
                                            Ok(v) => v,
                                            Err(e) => {
                                                tracing::warn!(
                                                    "Failed to verify proof for {}: {}",
                                                    display_uri, e
                                                );
                                                false
                                            }
                                        }
                                    };

                                    let stored_proof = sbo_core::state::StoredProof {
                                        block_from: sbop.block_from,
                                        block_to: sbop.block_to,
                                        receipt_kind: sbop.receipt_kind.clone(),
                                        receipt_bytes: sbop.receipt_bytes.clone(),
                                        received_at_block: block_number,
                                        verified,
                                    };
                                    if let Err(e) = state_db.put_proof(&stored_proof) {
                                        tracing::warn!(
                                            "Failed to store proof for {}: {}",
                                            display_uri, e
                                        );
                                    } else {
                                        let status = if verified { "verified" } else { "unverified" };
                                        tracing::info!(
                                            "Stored {} SBOP proof for {} (blocks {}-{})",
                                            status, display_uri, sbop.block_from, sbop.block_to
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                "[{}/{}] SBOP parse failed: {}",
                                block_number,
                                tx.index,
                                e
                            );
                        }
                    }
                    continue; // Don't try to parse as SBO message
                }

                // In light mode, only process SBOP proofs - skip SBO message execution
                if self.light_mode {
                    tracing::debug!(
                        "[{}/{}] Light mode: skipping SBO message (proofs only)",
                        block_number,
                        tx.index
                    );
                    continue;
                }

                // Avail returns the app data lane as a SCALE `Compact<u32>(len)`
                // length prefix followed by the payload, padded to cell
                // boundaries. Strip the prefix and truncate to the declared
                // length so parse_batch sees exactly the submitted bytes (no
                // prefix, no trailing zero padding).
                let payload = extract_sbo_payload(&tx.data);

                // Parse SBO messages (may be a batch with multiple messages)
                // Each message is kept with the exact bytes it was parsed from:
                // the daemon verifies, hashes and stores those bytes, never a
                // reserialization (Q32 (c), Q35 (a)).
                let messages = match sbo_core::wire::parse_batch_raw(&payload) {
                    Ok(msgs) => {
                        if msgs.len() > 1 {
                            tracing::debug!(
                                "[{}/{}] Parsed batch of {} messages",
                                block_number,
                                tx.index,
                                msgs.len()
                            );
                        }
                        msgs
                    }
                    Err(e) => {
                        // Use debug level - non-SBO data on this app_id is expected
                        tracing::debug!(
                            "[{}/{}] → parse:✗ ({})",
                            block_number,
                            tx.index,
                            e
                        );
                        continue;
                    }
                };

                let tx_base = block_position;
                block_position = block_position.saturating_add(messages.len() as u32);
                for repo in matching_repos {
                    // Bootstrap gate (Genesis Spec §Bootstrap Window, §Failure;
                    // Q7 (a), Q33 (b)). While the repo has no root policy the
                    // only thing that can be applied is the mode-object prefix
                    // of a structurally valid genesis submission at the anchor
                    // block; every other message is invalid. The prefix is
                    // applied here, and the rest of the submission falls
                    // through to ordinary validation under the root policy it
                    // just installed. A halt is a hard error from this block.
                    let skip = match self.genesis_gate(
                        repo,
                        block_number,
                        block_timestamp,
                        &payload,
                        &messages,
                        &mut genesis_accepted,
                        &mut genesis_to_record,
                        &mut touched_objects,
                    )? {
                        Some(prefix_len) => prefix_len,
                        None => continue,
                    };
                    for (i, (msg, raw)) in messages.iter().enumerate().skip(skip) {
                        let position = tx_base.saturating_add(i as u32);
                        // The signature covers the received header block (minus
                        // the Signature line) as it was sent, not a reconstruction.
                        if let Err(e) = sbo_core::message::verify_received(msg, raw) {
                            tracing::warn!(
                                "[{}/{}] {:?} {}{} → sig:✗ ({})",
                                block_number, tx.index, msg.action, msg.path, msg.id, e
                            );
                            continue;
                        }

                        // Check path prefix filter
                        if let Some(ref prefix) = repo.uri.path {
                            if !msg.path.to_string().starts_with(prefix) {
                                continue;
                            }
                        }

                        // Get state DB for this repo (keyed by resolved URI)
                        let resolved_uri = repo.uri.to_string();
                        let state_db = match self.get_state_db(&resolved_uri) {
                            Ok(db) => db,
                            Err(e) => {
                                tracing::error!("Failed to open state DB for {}: {}", repo.display_uri, e);
                                continue;
                            }
                        };

                        // Fast-sync trust evidence is SIGNATURE-rooted, and must be
                        // captured independently of L2 write-authorization: a
                        // fast-synced node lacks the full genesis policy chain to
                        // L2-validate a `/sys/checkpoints` write ("No applicable
                        // policy found"), yet trust rests only on a PINNED KEY having
                        // signed the `(block, root)` claim, observed in a DA block.
                        // The gate's anchor-binding (height + root match) prevents a
                        // replayed old claim from counting. So verify the signature
                        // here and emit evidence regardless of the L2 outcome below.
                        if let Some(claim) = crate::trust::claim_from_message(msg) {
                            if sbo_core::message::verify_message(msg).is_ok() {
                                // Keep the signed checkpoint wire so this node's
                                // sync-point manifest can carry it (D26).
                                if claim.kind == crate::trust::ClaimKind::Checkpoint {
                                    if let Err(e) = crate::trust::save_checkpoint_wire(
                                        &resolved_uri,
                                        msg.id.as_str(),
                                        &sbo_core::wire::serialize(msg),
                                    ) {
                                        tracing::warn!("could not retain checkpoint wire {}: {e}", msg.id.as_str());
                                    }
                                }
                                trust_evidence.push(claim);
                            }
                        }

                        // Validate message against state. The L2 attribution
                        // layer checks attribution windows against the DA block's
                        // inclusion time (from its `timestamp.set` inherent).
                        let l2 = crate::validate::L2Context::for_block(block_timestamp, state_db)
                            .with_db(repo.uri.clone(), repo.expected_genesis.clone());
                        match validate_message(msg, state_db, &repo.path, &l2) {
                            ValidationResult::Valid { creator } => {
                                // Condensed success log: [block/tx] Action path/id by creator → sig:✓ state:✓ applied
                                tracing::info!(
                                    "[{}/{}] {:?} {}{} by {} → sig:✓ state:✓ applied",
                                    block_number,
                                    tx.index,
                                    msg.action,
                                    msg.path,
                                    msg.id,
                                    creator
                                );
                            }
                            ValidationResult::Invalid { stage, reason } => {
                                // Condensed failure log: [block/tx] Action path/id → stage:✗ (reason)
                                tracing::warn!(
                                    "[{}/{}] {:?} {}{} → {}:✗ ({})",
                                    block_number,
                                    tx.index,
                                    msg.action,
                                    msg.path,
                                    msg.id,
                                    stage,
                                    reason
                                );
                                continue;
                            }
                        }

                        // Log raw data if verbose
                        if self.verbose_raw {
                            let wire_data: &[u8] = raw;
                            match std::str::from_utf8(wire_data) {
                                Ok(s) => {
                                    tracing::info!("  --- Wire format ---");
                                    for line in s.lines().take(30) {
                                        tracing::info!("  | {}", line);
                                    }
                                    let line_count = s.lines().count();
                                    if line_count > 30 {
                                        tracing::info!("  | ... ({} more lines)", line_count - 30);
                                    }
                                    tracing::info!("  -------------------");
                                }
                                Err(_) => {
                                    tracing::info!("  (binary data, {} bytes)", wire_data.len());
                                }
                            }
                        }

                        // Write to filesystem and update state. Pass the same
                        // L2 context so creator derivation (attributed-email)
                        // matches what validation used.
                        self.write_object(repo, msg, raw, block_number, Some(position), &l2, &mut touched_objects)?;
                    }
                }
            }
        }

        // 4b. Genesis outcome for this block (Genesis Spec §Failure). A repo
        // whose anchor block this is must have left its bootstrap window; a
        // repo followed without a hash records the genesis it just accepted.
        for repo in app_ids.iter().flat_map(|&app_id| repos.get_by_app_id(app_id)) {
            if repo.uri.first_block != Some(block_number) {
                continue;
            }
            let uri = repo.uri.to_string();
            let present = self
                .state_dbs
                .get(&uri)
                .map(|db| crate::validate::root_policy_present(db.as_ref()))
                .unwrap_or(false);
            if !present {
                let expected = repo
                    .expected_genesis
                    .as_deref()
                    .map(|h| format!(" matching the expected genesisHash {h}"))
                    .unwrap_or_default();
                tracing::error!(
                    "GENESIS FAILED for repo {}: no submission in anchor block {} validates as a genesis{}; halting sync",
                    repo.display_uri, block_number, expected
                );
                return Err(crate::DaemonError::Sync(format!(
                    "no valid genesis at anchor block {block_number} for {}{expected}",
                    repo.display_uri
                )));
            }
        }
        for (id, hash) in genesis_to_record {
            if let Err(e) = repos.set_expected_genesis(&id, Some(hash.clone())) {
                tracing::warn!("Failed to record genesis {} for repo {}: {}", hash, id, e);
            } else {
                tracing::info!("Recorded genesis identity for repo {}: @{} {}", id, block_number, hash);
            }
        }

        // 5. Update head for all repos with these app_ids
        let paths_to_update: Vec<_> = app_ids
            .iter()
            .flat_map(|&app_id| repos.get_by_app_id(app_id))
            .map(|r| r.path.clone())
            .collect();

        for path in paths_to_update {
            repos.update_head(&path, block_number, head_time)?;
        }

        // 6. Compute and record trie state root for each repo
        // Collect unique URIs for ALL repos we're syncing (not just ones with transactions)
        let uris: std::collections::HashSet<_> = app_ids
            .iter()
            .flat_map(|&app_id| repos.get_by_app_id(app_id))
            .map(|r| r.uri.to_string())
            .collect();

        for uri in &uris {
            // Ensure state_db is opened for ALL repos we're syncing
            if let Err(e) = self.get_state_db(uri) {
                tracing::warn!("Failed to open state DB for {}: {}", uri, e);
                continue;
            }
        }

        // Track the post-state root and genesis status for the result
        let mut post_state_root = sbo_core::empty_root();
        let mut has_genesis = false;

        for uri in uris {
            if let Some(state_db) = self.state_dbs.get(&uri) {
                // Check if genesis has been processed (any objects exist)
                has_genesis = state_db.has_objects().unwrap_or(false);

                // Compute trie state root from all objects
                let new_root = match state_db.compute_trie_state_root() {
                    Ok(root) => root,
                    Err(e) => {
                        tracing::warn!("Failed to compute trie root for {}: {}", uri, e);
                        // Fall back to transition root
                        let prev_root = state_db.get_state_root_at_block(block_number.saturating_sub(1))
                            .unwrap_or(None)
                            .unwrap_or(sbo_core::empty_root());
                        let actions_data = block_number.to_le_bytes();
                        compute_transition_root(prev_root, &actions_data)
                    }
                };

                // Capture for result
                post_state_root = new_root;

                // Only record state root if it changed (optimization)
                let should_record = match state_db.get_latest_state_root() {
                    Ok(Some((_, prev_root))) => prev_root != new_root,
                    _ => true, // No previous root, always record
                };

                if should_record {
                    if let Err(e) = state_db.record_state_root(block_number, new_root) {
                        tracing::warn!("Failed to record state root for {}: {}", uri, e);
                    } else {
                        tracing::debug!(
                            "Recorded trie state root for {} at block {}: {}",
                            uri, block_number, hex::encode(&new_root[..8])
                        );
                    }
                }

                // ALWAYS record the last processed block (needed for "future block" check)
                if let Err(e) = state_db.set_last_block(block_number) {
                    tracing::warn!("Failed to set last block for {}: {}", uri, e);
                }
            }
        }

        // Generate state transition witness from pre_trie and touched_objects
        // Use pre_state_root (computed from trie) - this matches what proofs are generated against
        let state_witness = generate_witness(&pre_trie, &touched_objects, pre_state_root);

        Ok(BlockProcessResult {
            tx_count,
            pre_state_root: pre_state_root_opt,
            post_state_root,
            block_data: raw_block_data,
            has_genesis,
            state_witness,
            trust_evidence,
        })
    }

    /// The bootstrap gate for one submission of one repo. Returns
    /// `Ok(Some(n))` when the first `n` messages have been consumed (`0` when
    /// the repo is past genesis and the whole submission is ordinary),
    /// `Ok(None)` when the submission must be skipped entirely (the repo is in
    /// its bootstrap window and this is not its genesis), and `Err` when sync
    /// must halt (a second valid genesis at an anchor with no known hash, or
    /// data past an anchor that never produced a genesis).
    #[allow(clippy::too_many_arguments)]
    fn genesis_gate(
        &mut self,
        repo: &Repo,
        block_number: u64,
        block_timestamp: Option<i64>,
        payload: &[u8],
        messages: &[(sbo_core::message::Message, &[u8])],
        genesis_accepted: &mut HashMap<String, String>,
        genesis_to_record: &mut Vec<(String, String)>,
        touched: &mut TouchedObjects,
    ) -> crate::Result<Option<usize>> {
        let resolved_uri = repo.uri.to_string();
        let (bootstrap, l2) = {
            let state_db = self.get_state_db(&resolved_uri).map_err(|e| {
                crate::DaemonError::Sync(format!("Failed to open state DB for {}: {}", repo.display_uri, e))
            })?;
            (
                !crate::validate::root_policy_present(state_db),
                crate::validate::L2Context::for_block(block_timestamp, state_db)
                    .with_db(repo.uri.clone(), repo.expected_genesis.clone()),
            )
        };
        let msgs: Vec<sbo_core::message::Message> = messages.iter().map(|(m, _)| m.clone()).collect();

        if !bootstrap {
            // Past genesis. At the anchor block with no known hash, a SECOND
            // structurally valid genesis submission makes the anchor ambiguous:
            // halt rather than guess (URI spec rule). With a known hash the
            // others are ordinary submissions and fail on occupied slots.
            if let Some(accepted) = genesis_accepted.get(&repo.id) {
                if repo.expected_genesis.is_none()
                    && sbo_core::Genesis::validate_at(&msgs, block_timestamp, &crate::validate::genesis_anchors(&l2.anchors)).is_ok()
                {
                    let hash = sbo_core::ContentHash::sha256(payload).to_string();
                    if &hash != accepted {
                        tracing::error!(
                            "GENESIS AMBIGUOUS for repo {} at block {}: two valid genesis submissions ({} and {}) and no genesisHash to choose by; halting sync",
                            repo.display_uri, block_number, accepted, hash
                        );
                        return Err(crate::DaemonError::Sync(format!(
                            "ambiguous genesis at block {block_number} for {}",
                            repo.display_uri
                        )));
                    }
                }
            }
            return Ok(Some(0));
        }

        // In the bootstrap window: nothing before the anchor is valid, and
        // data past an anchor that produced no genesis means the repo has none.
        match repo.uri.first_block {
            Some(anchor) if block_number < anchor => return Ok(None),
            Some(anchor) if block_number > anchor => {
                tracing::error!(
                    "GENESIS FAILED for repo {}: block {} is past anchor {} and no genesis was applied; halting sync",
                    repo.display_uri, block_number, anchor
                );
                return Err(crate::DaemonError::Sync(format!(
                    "no genesis at anchor {anchor} for {}", repo.display_uri
                )));
            }
            _ => {}
        }

        let info = match sbo_core::Genesis::validate_at(&msgs, block_timestamp, &crate::validate::genesis_anchors(&l2.anchors)) {
            Ok(info) => info,
            Err(e) => {
                if sbo_core::Genesis::is_candidate(&msgs) {
                    tracing::warn!(
                        "[{}] genesis candidate for {} rejected: {}",
                        block_number, repo.display_uri, e
                    );
                } else {
                    tracing::debug!(
                        "[{}] submission for {} is not a genesis ({}); nothing is valid before the root policy",
                        block_number, repo.display_uri, e
                    );
                }
                return Ok(None);
            }
        };

        // genesisHash covers the submission bytes as included (Q35 (a)).
        let hash = sbo_core::ContentHash::sha256(payload).to_string();
        if let Some(expected) = repo.expected_genesis.as_deref() {
            if expected != hash {
                tracing::warn!(
                    "[{}] valid genesis submission for {} has hash {} but the expected genesisHash is {}; not the genesis",
                    block_number, repo.display_uri, hash, expected
                );
                return Ok(None);
            }
        }

        // Apply the mode-object prefix structurally. The mode objects are
        // created by and owned by `sys` (self-certifying; Identity Spec §Owner
        // References): the stored creator is the sys identity the JWT names
        // and the owner reference is the `sys` name record.
        let sys_creator = sbo_core::message::Id::new(&info.sys_identity)
            .map_err(|e| crate::DaemonError::Sync(format!("genesis sys identity is not an id: {e}")))?;
        let sys_owner = sbo_core::message::Id::new("sys").expect("sys is a valid id");
        for (msg, raw) in messages.iter().take(info.prefix_len) {
            let mut m = msg.clone();
            if m.creator.is_none() {
                m.creator = Some(sys_creator.clone());
            }
            if m.owner.is_none() {
                m.owner = Some(sys_owner.clone());
            }
            tracing::info!(
                "[{}] GENESIS {:?} {}{} → structural:✓ applied",
                block_number, m.action, m.path, m.id
            );
            self.write_object(repo, &m, raw, block_number, None, &l2, touched)?;
        }
        tracing::warn!(
            "GENESIS accepted for repo {} at block {}: {:?}, sys {}, genesisHash {}",
            repo.display_uri, block_number, info.mode, info.sys_identity, hash
        );
        genesis_accepted.insert(repo.id.clone(), hash.clone());
        if repo.expected_genesis.is_none() {
            genesis_to_record.push((repo.id.clone(), hash));
        }
        Ok(Some(info.prefix_len))
    }

    /// Compute the on-disk mirror path for an object at `(path, id)` in `repo`
    /// (collision-free layout, see `crate::mirror`).
    fn object_file_path(repo: &Repo, path: &sbo_core::message::Path, id: &str) -> std::path::PathBuf {
        crate::mirror::object_file(&repo.path, path, id)
    }

    /// Apply a `transfer` (move / rename / re-own) or `delete` to state + mirror.
    /// These relocate or remove an existing object rather than writing the action
    /// envelope as content. Per the spec the object's `creator` is invariant; a
    /// move re-homes the existing `(path, creator, id)` leaf with the same object
    /// hash, updating `owner_ref` iff a `New-Owner` is given. Delete (Action or
    /// `New-Owner: null:`) removes the leaf.
    fn apply_transfer_or_delete(
        &mut self,
        repo: &Repo,
        msg: &sbo_core::message::Message,
        l2: &crate::validate::L2Context,
        touched: &mut TouchedObjects,
    ) -> crate::Result<()> {
        use sbo_core::message::Action;
        let uri = repo.uri.to_string();
        let state_db = match self.state_dbs.get(&uri) {
            Some(db) => db.clone(),
            None => return Ok(()),
        };
        // Locate the target object the same way validation did: by (path, id),
        // preferring the signer's own, else the sole object there. The object's
        // own creator (invariant across the move) keys the trie leaves.
        let existing = match crate::validate::resolve_transfer_target(msg, state_db.as_ref(), l2) {
            Ok(Some(o)) => o,
            Ok(None) => {
                tracing::debug!("transfer/delete of missing object {}{}; skipping", msg.path, msg.id);
                return Ok(());
            }
            Err(e) => return Err(crate::DaemonError::Repo(format!("state read failed: {}", e))),
        };

        let src_segs = StateDb::object_to_segments(&msg.path, &msg.id);
        let src_file = Self::object_file_path(repo, &msg.path, msg.id.as_str());
        let src_is_name = msg.path.to_string().starts_with("/sys/names/");

        let (new_owner, new_path, new_id) = match &msg.action {
            Action::Transfer { new_owner, new_path, new_id } => (
                new_owner.as_ref().map(|o| o.as_str().to_string()),
                new_path.clone(),
                new_id.as_ref().map(|i| i.as_str().to_string()),
            ),
            _ => (None, None, None),
        };
        let is_delete = matches!(msg.action, Action::Delete) || new_owner.as_deref() == Some("null:");

        if is_delete {
            touched.deletes.push(TouchedDelete {
                path_segments: src_segs,
                old_object_hash: existing.object_hash,
            });
            state_db
                .delete_object(&msg.path, &msg.id)
                .map_err(|e| crate::DaemonError::Repo(format!("delete_object failed: {}", e)))?;
            let _ = std::fs::remove_file(&src_file);
            if src_is_name {
                let _ = state_db.delete_name_claim(&msg.signing_key.to_string());
            }
            // A deleted policy must leave the policy index with it, exactly as a
            // deleted name claim leaves the name index. Otherwise the ancestor
            // walk keeps resolving a policy that is no longer there, every later
            // write under that path is denied `No matching grant`, and the path
            // is unrecoverable (mingo-hpli). Deleting a policy means "inherit
            // the parent", never "deny everything, permanently".
            if existing.content_schema.as_deref() == Some("policy.v2") {
                if let Err(e) = state_db.delete_policy_at(&msg.path) {
                    tracing::warn!("Failed to drop policy index at {}: {}", msg.path, e);
                } else {
                    tracing::info!("Dropped policy index at {} (policy deleted)", msg.path);
                }
            }
            if let Ok(mut pool) = self.pending.write() {
                pool.reconcile_applied(&existing);
            }
            tracing::info!("Deleted object {}{}", msg.path, msg.id);
            return Ok(());
        }

        // Move / rename / re-own. Creator and object bytes (hence object_hash) are
        // preserved; only path/id/owner_ref may change.
        let dest_path = new_path.clone().unwrap_or_else(|| msg.path.clone());
        let dest_id = match &new_id {
            Some(s) => sbo_core::message::Id::new(s)
                .map_err(|e| crate::DaemonError::Repo(format!("invalid New-ID: {}", e)))?,
            None => msg.id.clone(),
        };

        let mut moved = existing.clone();
        moved.path = dest_path.clone();
        moved.id = dest_id.clone();
        if let Some(no) = &new_owner {
            moved.owner_ref = Some(no.clone());
        }

        let dest_segs = StateDb::object_to_segments(&dest_path, &dest_id);
        touched.deletes.push(TouchedDelete {
            path_segments: src_segs,
            old_object_hash: existing.object_hash,
        });
        touched.creates.push(TouchedCreate {
            path_segments: dest_segs,
            new_object_hash: moved.object_hash,
        });

        state_db
            .delete_object(&msg.path, &msg.id)
            .map_err(|e| crate::DaemonError::Repo(format!("delete_object failed: {}", e)))?;
        state_db
            .put_object(&moved)
            .map_err(|e| crate::DaemonError::Repo(format!("put_object failed: {}", e)))?;

        // Move the mirror file (carry the original object's wire bytes). The
        // mirror is best-effort (Q24): a failure here is logged, never fatal.
        let dest_file = Self::object_file_path(repo, &dest_path, dest_id.as_str());
        let moved_ok = dest_file
            .parent()
            .map(std::fs::create_dir_all)
            .unwrap_or(Ok(()))
            .and_then(|_| std::fs::rename(&src_file, &dest_file));
        if let Err(e) = moved_ok {
            tracing::warn!("Could not move mirror file {} -> {}: {}", src_file.display(), dest_file.display(), e);
        }

        // Keep the name-claim index consistent if a name record moved.
        if src_is_name {
            let _ = state_db.delete_name_claim(&msg.signing_key.to_string());
        }
        if dest_path.to_string().starts_with("/sys/names/") {
            let _ = state_db.put_name_claim(&msg.signing_key.to_string(), dest_id.as_str());
        }

        if let Ok(mut pool) = self.pending.write() {
            pool.reconcile_applied(&moved);
        }
        tracing::info!(
            "Transferred {}{} -> {}{}{}",
            msg.path, msg.id, dest_path, dest_id,
            new_owner.as_deref().map(|o| format!(" (owner={})", o)).unwrap_or_default()
        );
        Ok(())
    }

    /// Write an SBO object to the filesystem and update state
    /// `raw` is the message exactly as included on chain; `object_hash` is
    /// `sha256(raw)` (State Commitment §Object Hash, decision Q35 (a)).
    fn write_object(
        &mut self,
        repo: &Repo,
        msg: &sbo_core::message::Message,
        raw: &[u8],
        block_number: u64,
        position: Option<u32>,
        l2: &crate::validate::L2Context,
        touched: &mut TouchedObjects,
    ) -> crate::Result<()> {
        // Transfer and delete relocate/remove an existing object rather than
        // writing the action envelope as content; handle them separately.
        if matches!(
            msg.action,
            sbo_core::message::Action::Transfer { .. } | sbo_core::message::Action::Delete
        ) {
            return self.apply_transfer_or_delete(repo, msg, l2, touched);
        }

        // The bytes as included on chain: hashed for the trie and written to
        // the mirror unchanged ("bytes in, bytes out").
        let wire_data: &[u8] = raw;
        let object_hash = sbo_core::sha256(wire_data);

        // Check if object exists and track the touch operation
        let uri = repo.uri.to_string();
        if let Some(state_db) = self.state_dbs.get(&uri) {
            // Build path segments for witness tracking. Identity is globally unique
            // on `(path, id)` — creator is an object attribute, not a trie segment.
            let path_segments = StateDb::object_to_segments(&msg.path, &msg.id);
            // Point lookup for the object occupying this slot, if any.
            let existing = state_db.get_object(&msg.path, &msg.id).ok().flatten();

            // Last-writer-wins by HLC (Content Spec §Conflict Resolution): an
            // HLC-bearing write that loses the total order against the current
            // HLC-bearing value is suppressed — it does not touch the trie, the
            // filesystem, or state — so LWW is independent of inclusion order.
            if !matches!(msg.action, sbo_core::message::Action::Delete)
                && !crate::validate::lww_admits(msg, existing.as_ref(), &object_hash)
            {
                tracing::debug!(
                    "LWW: write {}{} (HLC {:?}) does not win over current value; suppressed",
                    msg.path, msg.id, msg.hlc
                );
                return Ok(());
            }

            if matches!(msg.action, sbo_core::message::Action::Delete) {
                // Delete operation
                if let Some(old_obj) = existing {
                    // A deleted policy must leave the policy index with it.
                    // Otherwise the ancestor walk keeps resolving a policy that
                    // is no longer there, every later write under that path is
                    // denied `No matching grant`, and the path is unrecoverable
                    // (mingo-hpli). Deleting a policy means "inherit the
                    // parent", never "deny everything, permanently".
                    if old_obj.content_schema.as_deref() == Some("policy.v2") {
                        if let Err(e) = state_db.delete_policy_at(&msg.path) {
                            tracing::warn!("Failed to drop policy index at {}: {}", msg.path, e);
                        } else {
                            tracing::info!("Dropped policy index at {} (policy deleted)", msg.path);
                        }
                    }
                    touched.deletes.push(TouchedDelete {
                        path_segments: path_segments.clone(),
                        old_object_hash: old_obj.object_hash,
                    });
                }
            } else if let Some(old_obj) = existing {
                // Update operation (object existed)
                touched.updates.push(TouchedUpdate {
                    path_segments: path_segments.clone(),
                    old_object_hash: old_obj.object_hash,
                    new_object_hash: object_hash,
                });
            } else {
                // Create operation (object didn't exist)
                touched.creates.push(TouchedCreate {
                    path_segments: path_segments.clone(),
                    new_object_hash: object_hash,
                });
            }
        }

        // Filesystem mirror (best-effort, Q24): the state DB and trie are
        // authoritative; a mirror failure is logged and never aborts the
        // block (D58). Layout is collision-free (`crate::mirror`).
        match crate::mirror::write_object(&repo.path, &msg.path, msg.id.as_str(), &wire_data) {
            Ok(file_path) => tracing::debug!(
                "Wrote object {}{} to {}",
                msg.path,
                msg.id,
                file_path.display()
            ),
            Err(e) => tracing::warn!(
                "Mirror write failed for {}{} under {} (state still applied): {}",
                msg.path,
                msg.id,
                repo.path.display(),
                e
            ),
        }

        // Update state DB (keyed by URI)
        let uri = repo.uri.to_string();
        let state_db = self.state_dbs.get(&uri).map(|a| a.as_ref());
        let state_view = state_db.map(|d| d as &dyn crate::state_view::StateView);
        if let Some(mut stored_obj) = message_to_stored_object(msg, block_number, state_view, object_hash, l2) {
            stored_obj.position = position;
            // Reconcile the mempool overlay: this write is now confirmed, so
            // drop its (or any superseded) shadow at the same (path, id).
            if let Ok(mut pool) = self.pending.write() {
                pool.reconcile_applied(&stored_obj);
            }
            if let Some(db) = state_db {
                // Capture the OLD policy's pin BEFORE overwriting the object, so
                // the pin-refcount bookkeeping below can release a replaced pin
                // (P2 history retention).
                let old_pin: Option<sbo_core::policy::PolicyPin> = if msg.content_schema.as_deref() == Some("policy.v2") {
                    db.get_object(&msg.path, &msg.id).ok().flatten()
                        .and_then(|o| serde_json::from_slice::<sbo_core::policy::Policy>(&o.payload).ok())
                        .and_then(|p| p.pin)
                } else {
                    None
                };

                if let Err(e) = db.put_object(&stored_obj) {
                    tracing::warn!("Failed to update state DB: {}", e);
                }

                // If this is a name claim at /sys/names/, index pubkey -> name
                if msg.path.to_string().starts_with("/sys/names/") {
                    let pubkey = msg.signing_key.to_string();
                    let name = msg.id.as_str();
                    if let Err(e) = db.put_name_claim(&pubkey, name) {
                        tracing::warn!("Failed to index name claim: {}", e);
                    } else {
                        tracing::info!("Indexed name claim: {} -> {}", name, pubkey);
                    }
                }

                // If this is a policy object (Content-Schema: policy.v2), index it
                if msg.content_schema.as_deref() == Some("policy.v2") {
                    if let Some(ref payload) = msg.payload {
                        match serde_json::from_slice::<sbo_core::policy::Policy>(payload) {
                            Ok(policy) => {
                                // Index the version under the hash computed over
                                // the body — never the claimed header value — so
                                // child pins (P2) resolve to the policy that was
                                // actually written (audit 2026-11 D1 / WS8 P1b).
                                let content_hash = sbo_core::crypto::ContentHash::sha256(payload).to_string();
                                if let Err(e) = db.put_policy_at(&msg.path, &policy, &content_hash, block_number) {
                                    tracing::warn!("Failed to index policy at {}: {}", msg.path, e);
                                } else {
                                    tracing::info!("Indexed policy at {}", msg.path);
                                }
                                // P2 pin refcount bookkeeping: retain the pinned
                                // ancestor version while some live policy pins it,
                                // GC when unreferenced.
                                let new_pin = policy.pin.clone();
                                if new_pin != old_pin {
                                    if let Some(pin) = &new_pin {
                                        // The pinned version is the current latest
                                        // ancestor (validation enforced this) — read
                                        // it from the policies index to retain it.
                                        if let Ok(Some(entry)) = db.resolve_policy_entry(
                                            &sbo_core::message::Path::parse(&pin.ancestor).unwrap_or_else(|_| msg.path.clone())
                                        ) {
                                            if let Err(e) = db.pin_incref(&pin.hash, &entry.policy) {
                                                tracing::warn!("pin_incref failed: {}", e);
                                            }
                                        } else if let Err(e) = db.pin_incref(&pin.hash, &policy) {
                                            tracing::warn!("pin_incref fallback failed: {}", e);
                                        }
                                    }
                                    if let Some(pin) = &old_pin {
                                        if let Err(e) = db.pin_decref(&pin.hash) {
                                            tracing::warn!("pin_decref failed: {}", e);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!("Failed to parse policy.v2 at {}: {}", msg.path, e);
                            }
                        }
                    }
                }

                // Domain self-certification (Identity Spec Rule 4) is enforced in
                // `validate_message` (AUDIT-2026-11 D7): a `domain.v1` whose evidence
                // fails never reaches this apply path.
                if msg.content_schema.as_deref() == Some("domain.v1") {
                    tracing::info!("Domain {} applied at block {}", msg.id.as_str(), block_number);
                }
            }
        }

        Ok(())
    }

    /// Run the sync loop
    pub async fn run(&mut self, repos: &mut RepoManager) -> crate::Result<()> {
        let mut block_rx = self.lc.subscribe_blocks();

        tracing::info!("Starting sync loop");

        loop {
            // Wait for new block notification
            if block_rx.changed().await.is_err() {
                break;
            }

            let latest_block = *block_rx.borrow();

            // Find minimum head across all repos
            let min_head = repos
                .list()
                .map(|r| r.head)
                .min()
                .unwrap_or(latest_block);

            // Process blocks from min_head to latest
            for block_num in (min_head + 1)..=latest_block {
                if let Err(e) = self.process_block(block_num, repos).await {
                    tracing::error!("Failed to process block {}: {}", block_num, e);
                    // Continue with next block
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod dev_proof_tests {
    use super::*;

    fn dev_sbop() -> sbo_core::proof::SbopMessage {
        sbo_core::proof::SbopMessage {
            version: "0.1".into(),
            block_from: 1,
            block_to: 1,
            receipt_kind: "composite".into(),
            receipt_bytes: b"DEV:anyone-can-write-this".to_vec(),
        }
    }

    #[test]
    fn a_dev_receipt_is_not_verified_unless_dev_proofs_are_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(dir.path()).unwrap();
        // State exists for the claimed blocks, so only the receipt decides.
        db.record_state_root(0, [1u8; 32]).unwrap();
        db.record_state_root(1, [2u8; 32]).unwrap();
        assert!(!verify_proof(&dev_sbop(), &db, false).unwrap());
        assert!(verify_proof(&dev_sbop(), &db, true).unwrap());
    }
}
