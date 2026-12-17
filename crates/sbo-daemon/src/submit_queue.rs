//! Finality-gated batched DA submission (bean sbo-hy4r).
//!
//! # Why
//!
//! TurboDA submits through a *pool* of accounts / multithreaded workers and
//! cannot be pinned to a single account, so two independent `submit_raw` calls
//! can land in **different** blocks in an order unrelated to the order we called
//! them. That reorders a node's own writes on-chain: a write that was valid at
//! submit-time because its dependency was pending-visible (e.g. a post whose
//! group membership was staged in the same window) can be applied *before* that
//! dependency in canonical block order and get disregarded ("No matching
//! grant").
//!
//! # The fix
//!
//! Decouple accept-and-stage (synchronous, optimistic — unchanged) from
//! DA-submit (background, batched, finality-gated). Accepted writes are pushed —
//! **in submission order** — onto an ordered queue. A single background
//! scheduler drains the whole queue into ONE ordered batch (the exact
//! multi-message concatenation format `sbo_core::wire::parse_batch` splits back
//! into ordered messages — the same format genesis uses), submits it, and then
//! BARRIERS on that submission finalizing on-chain before draining the next
//! batch. One batch in flight at a time ⇒ this node's submission order == its
//! on-chain order. Writes submitted together in one finality window land in the
//! SAME batch ⇒ the SAME block ⇒ dependency ordering is preserved.
//!
//! Writes from other nodes/clients may still interleave *between* our batches —
//! that is acceptable; the guarantee is only about a single node not reordering
//! its own dependent writes.
//!
//! # Durability (bean sbo-9dxd: preconfirmations)
//!
//! An accepted write is a promise to its writer (the daemon answers it with a
//! signed preconfirmation), so the queue is kept on disk when it is opened
//! with a directory ([`SubmitQueue::open`]): each entry is written before
//! `enqueue` returns and removed only once its batch is final. On start the
//! entries still on disk are queued again, in order, and resubmitted. A batch
//! that was submitted but not seen final before a crash is submitted again:
//! the same message twice is harmless on replay (the second is not newer).
//!
//! Each entry carries the object hashes of the writes in it, so the daemon can
//! say where a write is ([`SubmitQueue::status`]) and keep its pending overlay
//! entry until the batch is final ([`crate::pending::PendingPool::mark_landed`]).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, Notify};

/// Where a write accepted by this daemon is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteStatus {
    /// Waiting for a batch.
    Queued,
    /// In a batch sent to the DA layer, not yet final.
    Submitted { submission_id: String },
    /// In a final block.
    Landed { block: Option<u64>, at: i64 },
}

/// One accepted write (or a node refresh) waiting to be submitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedEntry {
    /// Order of acceptance; also the entry's file name on disk.
    pub seq: u64,
    pub app_id: Option<u32>,
    pub wire: Vec<u8>,
    /// Object hashes (sha256 of each message's bytes) of the writes in `wire`.
    pub hashes: Vec<[u8; 32]>,
}

/// A batch drained from the queue: the concatenated wire, and what is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub app_id: Option<u32>,
    pub bytes: Vec<u8>,
    pub seqs: Vec<u64>,
    pub hashes: Vec<[u8; 32]>,
}

/// How long a landed write's status is remembered.
const LANDED_KEPT_SECS: i64 = 3600;

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Ordered DA submission queue: accepted writes' wire bytes in submission order.
///
/// Strict FIFO (a `VecDeque`, never a map) — order is the whole point. Each
/// entry is one accepted write's *wire bytes*, which may itself be a multi-
/// message batch; because the batch format is plain concatenation, draining and
/// concatenating entries yields a single valid `parse_batch` payload whose
/// messages come back out in enqueue order.
pub struct SubmitQueue {
    /// Entries in submission order; each names its DA target (`app_id`), so a
    /// node that follows several databases batches per target while keeping
    /// each target's submission order.
    inner: Mutex<VecDeque<QueuedEntry>>,
    /// Wakes the scheduler when the queue transitions from empty → non-empty, so
    /// the idle case awaits instead of busy-spinning.
    notify: Notify,
    /// Where entries are kept until their batch is final (`None`: memory only).
    dir: Option<PathBuf>,
    next_seq: AtomicU64,
    /// Where each accepted write is, by object hash.
    status: std::sync::Mutex<HashMap<[u8; 32], WriteStatus>>,
    /// Told when a batch is final, so its writes' overlay entries can go.
    pending: std::sync::Mutex<Option<crate::pending::SharedPending>>,
}

impl SubmitQueue {
    /// A queue in memory only (tests, tools).
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            dir: None,
            next_seq: AtomicU64::new(1),
            status: Default::default(),
            pending: Default::default(),
        })
    }

    /// A queue kept in `dir`. Entries already there (accepted before a
    /// restart, not yet final) are queued again in their order.
    pub fn open(dir: &Path) -> std::io::Result<Arc<Self>> {
        std::fs::create_dir_all(dir)?;
        let mut entries = Vec::new();
        for f in std::fs::read_dir(dir)? {
            let path = f?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("entry") {
                continue;
            }
            match read_entry(&path) {
                Ok(e) => entries.push(e),
                Err(e) => tracing::error!("submit queue: {} cannot be read, left in place: {e}", path.display()),
            }
        }
        entries.sort_by_key(|e| e.seq);
        let next = entries.last().map(|e| e.seq + 1).unwrap_or(1);
        let status = entries.iter().flat_map(|e| e.hashes.iter().map(|h| (*h, WriteStatus::Queued))).collect();
        if !entries.is_empty() {
            tracing::info!("submit queue: {} accepted write(s) from before the restart are queued again", entries.len());
        }
        Ok(Arc::new(Self {
            inner: Mutex::new(entries.into()),
            notify: Notify::new(),
            dir: Some(dir.to_path_buf()),
            next_seq: AtomicU64::new(next),
            status: std::sync::Mutex::new(status),
            pending: Default::default(),
        }))
    }

    /// The pending overlay, told when a batch is final.
    pub fn set_pending(&self, pending: crate::pending::SharedPending) {
        *self.pending.lock().unwrap() = Some(pending);
    }

    /// What is queued now, in order (to stage it again after a restart).
    pub async fn entries(&self) -> Vec<QueuedEntry> {
        self.inner.lock().await.iter().cloned().collect()
    }

    /// Where the write with this object hash is, if this daemon accepted it.
    pub fn status(&self, hash: &[u8; 32]) -> Option<WriteStatus> {
        self.status.lock().unwrap().get(hash).cloned()
    }

    /// Enqueue one accepted write's wire bytes at the tail (submission order).
    pub async fn enqueue(&self, wire: Vec<u8>) {
        self.enqueue_for(None, wire).await
    }

    /// Enqueue a write destined for the database on `app_id` (`None` = the
    /// default target).
    pub async fn enqueue_for(&self, app_id: Option<u32>, wire: Vec<u8>) {
        if let Err(e) = self.enqueue_write(app_id, wire, Vec::new()).await {
            tracing::error!("submit queue: an entry could not be kept on disk: {e}");
        }
    }

    /// Enqueue an accepted write and the object hashes of its messages. When
    /// the queue is kept on disk, the entry is written before this returns:
    /// an error means it was not queued.
    pub async fn enqueue_write(&self, app_id: Option<u32>, wire: Vec<u8>, hashes: Vec<[u8; 32]>) -> std::io::Result<()> {
        let mut q = self.inner.lock().await;
        let entry = QueuedEntry { seq: self.next_seq.fetch_add(1, AtomicOrdering::SeqCst), app_id, wire, hashes };
        if let Some(dir) = &self.dir {
            write_entry(dir, &entry)?;
        }
        {
            let mut status = self.status.lock().unwrap();
            for h in &entry.hashes {
                status.insert(*h, WriteStatus::Queued);
            }
        }
        q.push_back(entry);
        drop(q);
        // notify_one stores a permit if no waiter is parked, so a wakeup racing
        // an enqueue is never lost.
        self.notify.notify_one();
        Ok(())
    }

    fn submitted(&self, batch: &Batch, submission_id: &str) {
        let mut status = self.status.lock().unwrap();
        for h in &batch.hashes {
            status.insert(*h, WriteStatus::Submitted { submission_id: submission_id.to_string() });
        }
    }

    /// A batch is final: its writes have landed, its entries leave the disk,
    /// and their overlay entries may go once replay has applied them.
    fn finished(&self, batch: &Batch, block: Option<u64>) {
        let now = now_secs();
        {
            let mut status = self.status.lock().unwrap();
            for h in &batch.hashes {
                status.insert(*h, WriteStatus::Landed { block, at: now });
            }
            status.retain(|_, s| !matches!(s, WriteStatus::Landed { at, .. } if now - *at > LANDED_KEPT_SECS));
        }
        if let Some(pending) = self.pending.lock().unwrap().as_ref() {
            if let Ok(mut pool) = pending.write() {
                pool.mark_landed(&batch.hashes, now);
            }
        }
        if let Some(dir) = &self.dir {
            for seq in &batch.seqs {
                let _ = std::fs::remove_file(entry_path(dir, *seq));
            }
        }
    }

    /// Drain the head run of the queue — every leading write bound for the
    /// same DA target, in order — into one batch payload: the ordered
    /// concatenation of their wire bytes. Returns `(app_id, batch)`, or `None`
    /// if empty. Writes for another target stay queued for the next batch, so
    /// each target's submission order is preserved.
    ///
    /// The result is a valid multi-message batch: `parse_batch` splits it back
    /// into the same messages in the same order (see the round-trip unit test).
    pub async fn drain_batch(&self) -> Option<Batch> {
        let mut q = self.inner.lock().await;
        let target = q.front()?.app_id;
        let mut batch = Batch { app_id: target, bytes: Vec::new(), seqs: Vec::new(), hashes: Vec::new() };
        while q.front().is_some_and(|e| e.app_id == target) {
            let e = q.pop_front().expect("front exists");
            batch.bytes.extend_from_slice(&e.wire);
            batch.seqs.push(e.seq);
            batch.hashes.extend(e.hashes);
        }
        Some(batch)
    }

    /// Current queued entry count (not byte size). For tests/metrics.
    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.is_empty()
    }

    /// Await the next enqueue notification (used by the scheduler's idle wait).
    async fn wait(&self) {
        self.notify.notified().await;
    }
}

fn entry_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(format!("{seq:020}.entry"))
}

/// On disk: one JSON line (`seq`, `app_id`, `hashes` in hex), then the wire.
fn write_entry(dir: &Path, e: &QueuedEntry) -> std::io::Result<()> {
    let header = serde_json::json!({
        "seq": e.seq,
        "app_id": e.app_id,
        "hashes": e.hashes.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    let mut bytes = serde_json::to_vec(&header).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    bytes.extend_from_slice(&e.wire);
    let path = entry_path(dir, e.seq);
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

fn read_entry(path: &Path) -> std::io::Result<QueuedEntry> {
    let bytes = std::fs::read(path)?;
    let bad = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, why.to_string());
    let nl = bytes.iter().position(|b| *b == b'\n').ok_or_else(|| bad("no header line"))?;
    let header: serde_json::Value = serde_json::from_slice(&bytes[..nl]).map_err(|e| bad(&e.to_string()))?;
    let seq = header["seq"].as_u64().ok_or_else(|| bad("no seq"))?;
    let app_id = header["app_id"].as_u64().map(|a| a as u32);
    let mut hashes = Vec::new();
    for h in header["hashes"].as_array().ok_or_else(|| bad("no hashes"))? {
        let raw = hex::decode(h.as_str().unwrap_or_default()).map_err(|e| bad(&e.to_string()))?;
        hashes.push(raw.try_into().map_err(|_| bad("a hash is not 32 bytes"))?);
    }
    Ok(QueuedEntry { seq, app_id, wire: bytes[nl + 1..].to_vec(), hashes })
}

/// Result of polling a DA submission's on-chain status for the finality barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityStatus {
    /// True once the submission is finalized on-chain (state `Finalized` with a
    /// concrete block number).
    pub finalized: bool,
    /// The finalizing block number, when known.
    pub block_number: Option<u64>,
}

/// The two DA operations the scheduler needs, factored behind a trait so the
/// loop is testable with a fake submitter (no network). `TurboDaClient`
/// implements it below.
pub trait DaSubmitter: Send + Sync + 'static {
    /// Submit a batch, returning its submission id on success.
    fn submit_batch(
        &self,
        app_id: Option<u32>,
        data: &[u8],
    ) -> impl std::future::Future<Output = Result<String, String>> + Send;

    /// Poll a submission's on-chain finality status.
    fn poll_status(
        &self,
        submission_id: &str,
    ) -> impl std::future::Future<Output = Result<FinalityStatus, String>> + Send;
}

/// Timing knobs for the scheduler. Defaults are production values; tests inject
/// tiny durations so the finality barrier runs fast.
#[derive(Debug, Clone, Copy)]
pub struct SchedulerConfig {
    /// How often to poll `poll_status` while waiting for finalization.
    pub poll_interval: Duration,
    /// Initial retry backoff after a failed submit.
    pub initial_backoff: Duration,
    /// Cap on the (doubling) submit-retry backoff.
    pub max_backoff: Duration,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            // ~6s between finality polls; Avail blocks are ~20s and finality lags
            // a few blocks, so a batch typically finalizes in ~40–60s.
            poll_interval: Duration::from_secs(6),
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(60),
        }
    }
}

/// Background batch scheduler loop. Runs until `shutdown` is notified (or the
/// task is aborted). Invariant: at most ONE batch is in flight — the single
/// serialization point that guarantees batch N's block < batch N+1's block.
///
/// Steps, repeated:
///  1. Drain the whole queue into one ordered batch (idle-wait if empty).
///  2. Submit it (retry with backoff on error — never drop or advance).
///  3. BARRIER: poll until finalized on-chain, then loop. Everything enqueued
///     during the barrier goes out in the next batch.
pub async fn run_scheduler<S: DaSubmitter>(
    queue: Arc<SubmitQueue>,
    submitter: S,
    config: SchedulerConfig,
    shutdown: Arc<Notify>,
) {
    loop {
        // (1) Get the next batch, idling on the notify while empty (no spin).
        let batch = loop {
            if let Some(b) = queue.drain_batch().await {
                break b;
            }
            tokio::select! {
                _ = queue.wait() => {}
                _ = shutdown.notified() => return,
            }
        };

        // (2)+(3) Submit and barrier on finality. If shutdown fires mid-batch we
        // drop this (un-confirmed) batch and exit — the client re-submits on
        // non-confirmation (see the durability note at the top of this module).
        tokio::select! {
            _ = submit_and_await_finalized(&queue, &submitter, &batch, &config) => {}
            _ = shutdown.notified() => return,
        }
    }
}

/// Submit one batch and block until it is finalized on-chain. Retries submit
/// errors with doubling backoff and treats poll errors as transient (keeps
/// polling) — never advances until finalization is observed.
async fn submit_and_await_finalized<S: DaSubmitter>(
    queue: &SubmitQueue,
    submitter: &S,
    batch: &Batch,
    config: &SchedulerConfig,
) {
    // Submit, retrying forever with backoff until accepted.
    let mut backoff = config.initial_backoff;
    let submission_id = loop {
        match submitter.submit_batch(batch.app_id, &batch.bytes).await {
            Ok(id) => {
                tracing::info!(
                    "DA batch submitted ({} bytes), submission_id={id}; awaiting finality",
                    batch.bytes.len()
                );
                queue.submitted(batch, &id);
                break id;
            }
            Err(e) => {
                tracing::error!("DA batch submit failed: {e}; retrying in {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(config.max_backoff);
            }
        }
    };

    // Barrier: poll until finalized. Poll errors are transient — keep polling.
    loop {
        tokio::time::sleep(config.poll_interval).await;
        match submitter.poll_status(&submission_id).await {
            Ok(status) if status.finalized => {
                tracing::info!(
                    "DA batch {submission_id} finalized in block {:?}",
                    status.block_number
                );
                queue.finished(batch, status.block_number);
                return;
            }
            Ok(_) => { /* not finalized yet — keep waiting */ }
            Err(e) => {
                tracing::warn!("DA status poll for {submission_id} failed: {e}; will retry");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TurboDaClient adapter
// ---------------------------------------------------------------------------

impl DaSubmitter for crate::turbo::TurboDaClient {
    async fn submit_batch(
        &self,
        app_id: Option<u32>,
        data: &[u8],
    ) -> Result<String, String> {
        self.submit_raw_for(app_id, data)
            .await
            .map(|r| r.submission_id)
            .map_err(|e| e.to_string())
    }

    async fn poll_status(&self, submission_id: &str) -> Result<FinalityStatus, String> {
        let v = self
            .get_submission_status(submission_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(parse_finality(&v))
    }
}

/// Extract finality from a TurboDA `GET /v1/submission/{id}` JSON body.
///
/// Observed shape (matches genesis-submission polling): a `state` string that
/// reads `"Finalized"` once on-chain, with a non-null `block_number`. We treat
/// the submission as final only when BOTH hold. Fields are also looked up under
/// a `data` wrapper defensively, since some TurboDA responses nest the payload.
fn parse_finality(v: &serde_json::Value) -> FinalityStatus {
    // TurboDA `GET /v1/get_submission_info?submission_id=<id>` returns:
    //   { "state": "Finalized", "data": { "block_number": <n>, ... }, ... }
    // `state` is TOP-LEVEL; `block_number` is nested under `data`. Read each from
    // its real location, with defensive fallbacks to the other level in case the
    // service ever moves them.
    let state = v
        .get("state")
        .and_then(|s| s.as_str())
        .or_else(|| v.get("data").and_then(|d| d.get("state")).and_then(|s| s.as_str()));
    let block_number = v
        .get("data")
        .and_then(|d| d.get("block_number"))
        .and_then(|b| b.as_u64())
        .or_else(|| v.get("block_number").and_then(|b| b.as_u64()))
        .or_else(|| {
            v.get("data")
                .and_then(|d| d.get("blockNumber"))
                .and_then(|b| b.as_u64())
        });
    let finalized = matches!(state, Some(s) if s.eq_ignore_ascii_case("finalized"))
        && block_number.is_some();
    FinalityStatus {
        finalized,
        block_number,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A minimal, valid SBO 0.6 wire message with a distinct ID and body, so we
    // can assert parse_batch round-trips the batch back into ordered messages.
    fn wire_msg(id: &str, body: &str) -> Vec<u8> {
        // The parser checks Content-Hash against the payload (audit D1).
        let content_hash = sbo_core::crypto::ContentHash::sha256(body.as_bytes()).to_string();
        let pk = format!("mldsa44:{}", "ab".repeat(1312));
        let sig = "cd".repeat(2420);
        format!(
            "SBO-Version: 0.6\n\
Action: post\n\
Path: /test/\n\
ID: {id}\n\
Type: object\n\
Content-Type: application/json\n\
Content-Length: {}\n\
Content-Hash: {content_hash}\n\
Public-Key: {pk}\n\
Signature: {sig}\n\
\n\
{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn drain_batch_preserves_order_and_round_trips_parse_batch() {
        let q = SubmitQueue::new();
        // Enqueue N messages in a known order.
        let ids = ["first", "second", "third", "fourth"];
        for (i, id) in ids.iter().enumerate() {
            q.enqueue(wire_msg(id, &format!("{{\"n\":{i}}}"))).await;
        }
        assert_eq!(q.len().await, 4);

        // Drain the whole queue into one batch.
        let batch = q.drain_batch().await.expect("non-empty").bytes;
        assert!(q.is_empty().await, "drain must empty the queue");

        // The batch is the exact multi-message format parse_batch splits: the
        // messages come back out in the SAME order they were enqueued.
        let messages = sbo_core::wire::parse_batch(&batch).expect("batch parses");
        let got: Vec<&str> = messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(got, ids, "parse_batch order must match enqueue order");
    }

    #[tokio::test]
    async fn drain_batch_returns_none_when_empty() {
        let q = SubmitQueue::new();
        assert!(q.drain_batch().await.is_none());
    }

    #[tokio::test]
    async fn multi_message_entries_concatenate_into_one_batch() {
        // An entry may itself be a batch of >1 message (a single /v1/submit body
        // with join+post). Draining across entries must still yield one ordered
        // batch that round-trips.
        let q = SubmitQueue::new();
        let mut entry_a = wire_msg("a1", "{\"x\":1}");
        entry_a.extend_from_slice(&wire_msg("a2", "{\"x\":2}")); // 2-message entry
        q.enqueue(entry_a).await;
        q.enqueue(wire_msg("b1", "{\"y\":1}")).await;

        let batch = q.drain_batch().await.unwrap().bytes;
        let messages = sbo_core::wire::parse_batch(&batch).unwrap();
        let ids: Vec<&str> = messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["a1", "a2", "b1"]);
    }

    /// Fake submitter that records batches and finalizes after `polls_until_final`
    /// status polls, so we can drive the scheduler without a network.
    struct FakeSubmitter {
        submitted: Arc<Mutex<Vec<Vec<u8>>>>,
        polls: Arc<AtomicUsize>,
        polls_until_final: usize,
        /// Notified once the first batch has finalized (so the test can proceed).
        finalized_once: Arc<Notify>,
    }

    impl DaSubmitter for FakeSubmitter {
        async fn submit_batch(
        &self,
        _app_id: Option<u32>,
        data: &[u8],
    ) -> Result<String, String> {
            self.submitted.lock().await.push(data.to_vec());
            Ok("fake-submission".to_string())
        }
        async fn poll_status(&self, _submission_id: &str) -> Result<FinalityStatus, String> {
            let n = self.polls.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= self.polls_until_final {
                self.finalized_once.notify_one();
                Ok(FinalityStatus { finalized: true, block_number: Some(100) })
            } else {
                Ok(FinalityStatus { finalized: false, block_number: None })
            }
        }
    }

    #[tokio::test]
    async fn scheduler_drains_and_barriers_on_finality() {
        let q = SubmitQueue::new();
        // Enqueue two entries BEFORE the scheduler runs: they must drain into a
        // single batch (one batch at a time), in order.
        q.enqueue(wire_msg("m1", "{\"a\":1}")).await;
        q.enqueue(wire_msg("m2", "{\"a\":2}")).await;

        let submitted = Arc::new(Mutex::new(Vec::new()));
        let finalized_once = Arc::new(Notify::new());
        let fake = FakeSubmitter {
            submitted: submitted.clone(),
            polls: Arc::new(AtomicUsize::new(0)),
            polls_until_final: 3, // must poll 3× before advancing (barrier holds)
            finalized_once: finalized_once.clone(),
        };
        let shutdown = Arc::new(Notify::new());
        // Fast timings so the 3-poll barrier completes quickly.
        let cfg = SchedulerConfig {
            poll_interval: Duration::from_millis(5),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
        };
        let handle = tokio::spawn(run_scheduler(q.clone(), fake, cfg, shutdown.clone()));

        // Wait until the first batch finalized.
        finalized_once.notified().await;
        shutdown.notify_waiters();
        let _ = handle.await;

        // Exactly one batch was submitted, containing both messages in order.
        let batches = submitted.lock().await;
        assert_eq!(batches.len(), 1, "both entries drain into ONE batch");
        let messages = sbo_core::wire::parse_batch(&batches[0]).unwrap();
        let ids: Vec<&str> = messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["m1", "m2"]);
    }

    #[test]
    fn parse_finality_matches_finalized_state() {
        // The REAL TurboDA shape: `state` top-level, `block_number` nested in `data`.
        let finalized = serde_json::json!({
            "state": "Finalized",
            "data": { "block_number": 42 }
        });
        assert_eq!(
            parse_finality(&finalized),
            FinalityStatus { finalized: true, block_number: Some(42) }
        );

        // Pending (block_number null under data) → not final.
        let pending = serde_json::json!({ "state": "Pending", "data": { "block_number": null } });
        assert!(!parse_finality(&pending).finalized);

        // Finalized state but no block number yet → not final (conservative).
        let no_block = serde_json::json!({ "state": "Finalized", "data": {} });
        assert!(!parse_finality(&no_block).finalized);

        // Defensive fallback: everything nested under `data`.
        let nested = serde_json::json!({ "data": { "state": "finalized", "block_number": 7 } });
        assert_eq!(parse_finality(&nested).block_number, Some(7));
        assert!(parse_finality(&nested).finalized);
    }

    #[tokio::test]
    async fn drain_batch_splits_runs_per_da_target_in_order() {
        let q = SubmitQueue::new();
        q.enqueue_for(Some(506), b"a".to_vec()).await;
        q.enqueue_for(Some(506), b"b".to_vec()).await;
        q.enqueue_for(Some(530), b"c".to_vec()).await;
        q.enqueue_for(Some(506), b"d".to_vec()).await;
        let next = |b: Option<Batch>| b.map(|b| (b.app_id, b.bytes));
        assert_eq!(next(q.drain_batch().await), Some((Some(506), b"ab".to_vec())));
        assert_eq!(next(q.drain_batch().await), Some((Some(530), b"c".to_vec())));
        assert_eq!(next(q.drain_batch().await), Some((Some(506), b"d".to_vec())));
        assert!(q.drain_batch().await.is_none());
    }

    /// An accepted write is a promise: kept on disk until its batch is final,
    /// queued again (in order, with its hashes) when the daemon starts.
    #[tokio::test]
    async fn the_queue_outlives_a_restart_until_the_batch_is_final() {
        let dir = tempfile::tempdir().unwrap();
        let (h1, h2) = ([1u8; 32], [2u8; 32]);
        {
            let q = SubmitQueue::open(dir.path()).unwrap();
            q.enqueue_write(Some(506), b"one".to_vec(), vec![h1]).await.unwrap();
            q.enqueue_write(Some(506), b"two".to_vec(), vec![h2]).await.unwrap();
            assert_eq!(q.status(&h1), Some(WriteStatus::Queued));
        }
        // A restart: both come back, in order.
        let q = SubmitQueue::open(dir.path()).unwrap();
        let got = q.entries().await;
        assert_eq!(got.iter().map(|e| e.wire.as_slice()).collect::<Vec<_>>(), [b"one".as_slice(), b"two"]);
        assert_eq!(got[1].hashes, vec![h2]);
        assert_eq!(q.status(&h2), Some(WriteStatus::Queued));
        // New entries number after them.
        q.enqueue_write(Some(506), b"three".to_vec(), vec![]).await.unwrap();
        assert!(q.entries().await[2].seq > got[1].seq);

        // Submitted, then final: the entries leave the disk and the writes have landed.
        let batch = q.drain_batch().await.unwrap();
        assert_eq!(batch.bytes, b"onetwothree".to_vec());
        q.submitted(&batch, "sub-1");
        assert_eq!(q.status(&h1), Some(WriteStatus::Submitted { submission_id: "sub-1".into() }));
        q.finished(&batch, Some(77));
        assert!(matches!(q.status(&h1), Some(WriteStatus::Landed { block: Some(77), .. })));
        assert!(SubmitQueue::open(dir.path()).unwrap().entries().await.is_empty());
    }
}
