//! A local chain: a directory that stands in for Avail, for development and
//! rehearsals. No light client, no RPC node, no TurboDA key.
//!
//! Enabled by `[local_chain] dir = "..."` in the config or `SBO_LOCAL_CHAIN`.
//! The light client manager, the RPC client and the TurboDA client then read
//! and write this directory instead of the network; nothing above them
//! changes, so sync, validation, the submit queue and the HTTP API run the
//! same code as on Avail.
//!
//! **It is not a chain.** There is no consensus, no data availability proof
//! and no signature on a block: whoever can write the directory writes
//! history. Never point a production daemon at one.
//!
//! How it works:
//!
//! - Time is cut into slots of `block_time_ms` from the moment the directory
//!   was created (`chain.json`). The head is the last finished slot. Nothing
//!   produces blocks: a block exists because its slot has passed.
//! - A submission is appended to the block of the *next* slot
//!   (`blocks/<n>.json`), so a block at or below the head never changes.
//!   A block with no file is empty.
//! - A block's timestamp is the end of its slot. That is the inclusion time
//!   attribution uses, as on Avail.
//! - Several processes may share the directory (two daemons, a genesis
//!   tool): every read and write holds an exclusive lock on `lock`.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde::{Deserialize, Serialize};

use sbo_rpc::{AppTransaction, BlockData};

/// `[local_chain]` in the daemon config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalChainConfig {
    /// The chain's directory. Created if absent.
    pub dir: PathBuf,
    /// Slot length for a chain this daemon creates. An existing chain keeps
    /// the length it was created with.
    #[serde(default = "default_block_time_ms")]
    pub block_time_ms: u64,
}

fn default_block_time_ms() -> u64 {
    1000
}

impl LocalChainConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into(), block_time_ms: default_block_time_ms() }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Meta {
    /// UNIX milliseconds at which slot 1 began.
    genesis_ms: u64,
    block_time_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredBlock {
    transactions: Vec<StoredTx>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredTx {
    app_id: u32,
    /// base64 (standard, padded).
    data: String,
}

/// A handle on a local chain directory. Cheap to clone; holds no state.
#[derive(Debug, Clone)]
pub struct LocalChain {
    dir: PathBuf,
    meta: Meta,
}

fn err(what: &str, e: impl std::fmt::Display) -> crate::DaemonError {
    crate::DaemonError::Rpc(format!("local chain: {what}: {e}"))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl LocalChain {
    /// Open the chain at `cfg.dir`, creating it if it does not exist.
    pub fn open(cfg: &LocalChainConfig) -> crate::Result<Self> {
        if cfg.block_time_ms == 0 {
            return Err(crate::DaemonError::Config("[local_chain] block_time_ms must be above 0".into()));
        }
        std::fs::create_dir_all(cfg.dir.join("blocks")).map_err(|e| err("create directory", e))?;
        let _guard = lock(&cfg.dir)?;
        let meta_path = cfg.dir.join("chain.json");
        let meta = if meta_path.exists() {
            let bytes = std::fs::read(&meta_path).map_err(|e| err("read chain.json", e))?;
            serde_json::from_slice::<Meta>(&bytes).map_err(|e| err("parse chain.json", e))?
        } else {
            let meta = Meta { genesis_ms: now_ms(), block_time_ms: cfg.block_time_ms };
            write_atomic(&meta_path, &serde_json::to_vec_pretty(&meta).expect("meta serializes"))?;
            meta
        };
        if meta.block_time_ms == 0 {
            return Err(err("chain.json", "block_time_ms is 0"));
        }
        Ok(Self { dir: cfg.dir.clone(), meta })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn block_time_ms(&self) -> u64 {
        self.meta.block_time_ms
    }

    /// The head as of `at_ms`: the number of finished slots.
    fn head_at(&self, at_ms: u64) -> u64 {
        at_ms.saturating_sub(self.meta.genesis_ms) / self.meta.block_time_ms
    }

    /// The latest block. Every block at or below it is final.
    pub fn head(&self) -> u64 {
        self.head_at(now_ms())
    }

    /// Block `n`'s timestamp in UNIX seconds: the end of its slot.
    pub fn timestamp(&self, n: u64) -> i64 {
        ((self.meta.genesis_ms + n * self.meta.block_time_ms) / 1000) as i64
    }

    fn block_path(&self, n: u64) -> PathBuf {
        self.dir.join("blocks").join(format!("{n}.json"))
    }

    fn read_block(&self, n: u64) -> crate::Result<StoredBlock> {
        match std::fs::read(self.block_path(n)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| err(&format!("parse block {n}"), e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoredBlock::default()),
            Err(e) => Err(err(&format!("read block {n}"), e)),
        }
    }

    /// Append `data` for `app_id` to the next block. Returns the submission
    /// id, `local-<block>-<index>`.
    pub fn submit(&self, app_id: u32, data: &[u8]) -> crate::Result<String> {
        let _guard = lock(&self.dir)?;
        // The head is read under the lock, and readers hold the same lock:
        // nobody can read block `n` before this write is complete.
        let n = self.head() + 1;
        let mut block = self.read_block(n)?;
        let index = block.transactions.len();
        block.transactions.push(StoredTx {
            app_id,
            data: base64::engine::general_purpose::STANDARD.encode(data),
        });
        write_atomic(&self.block_path(n), &serde_json::to_vec(&block).expect("block serializes"))?;
        Ok(format!("local-{n}-{index}"))
    }

    /// Block `n`'s data for the watched apps. A block above the head is an
    /// error, as it is on a real node.
    pub fn block(&self, n: u64, watched_app_ids: &[u32]) -> crate::Result<BlockData> {
        let _guard = lock(&self.dir)?;
        let head = self.head();
        if n > head {
            return Err(err("fetch", format!("block {n} is above the head ({head})")));
        }
        let stored = self.read_block(n)?;
        let mut transactions = Vec::new();
        for (index, tx) in stored.transactions.iter().enumerate() {
            if !watched_app_ids.contains(&tx.app_id) {
                continue;
            }
            let data = base64::engine::general_purpose::STANDARD
                .decode(&tx.data)
                .map_err(|e| err(&format!("block {n} transaction {index}"), e))?;
            transactions.push(AppTransaction { app_id: tx.app_id, index: index as u32, data });
        }
        Ok(BlockData { block_number: n, transactions, timestamp: Some(self.timestamp(n)) })
    }

    /// A submission's status, in the shape TurboDA reports it: `Finalized`
    /// with a block number once the block is at or below the head.
    pub fn submission_status(&self, submission_id: &str) -> crate::Result<serde_json::Value> {
        let n = submission_id
            .strip_prefix("local-")
            .and_then(|rest| rest.split_once('-'))
            .and_then(|(n, _)| n.parse::<u64>().ok())
            .ok_or_else(|| crate::DaemonError::TurboDa(format!("local chain: no such submission: {submission_id}")))?;
        Ok(if n <= self.head() {
            serde_json::json!({ "state": "Finalized", "data": { "block_number": n } })
        } else {
            serde_json::json!({ "state": "Pending", "data": {} })
        })
    }
}

/// The directory's exclusive lock, held until the returned file is dropped.
fn lock(dir: &Path) -> crate::Result<File> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .map_err(|e| err("open lock", e))?;
    file.lock().map_err(|e| err("lock", e))?;
    Ok(file)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| err("write", e))?;
    std::fs::rename(&tmp, path).map_err(|e| err("write", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain whose clock the test controls, by moving its genesis.
    fn chain(dir: &Path, block_time_ms: u64) -> LocalChain {
        LocalChain::open(&LocalChainConfig { dir: dir.to_path_buf(), block_time_ms }).unwrap()
    }

    fn aged(mut c: LocalChain, slots: u64) -> LocalChain {
        c.meta.genesis_ms = now_ms() - slots * c.meta.block_time_ms - c.meta.block_time_ms / 2;
        c
    }

    #[test]
    fn a_submission_lands_in_the_next_block_and_is_final_once_that_slot_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let c = aged(chain(tmp.path(), 60_000), 4);
        assert_eq!(c.head(), 4);

        let id = c.submit(530, b"hello").unwrap();
        assert_eq!(id, "local-5-0");
        assert_eq!(c.submit(506, b"other app").unwrap(), "local-5-1");
        assert_eq!(c.submission_status(&id).unwrap()["state"], "Pending");
        assert!(c.block(5, &[530]).is_err(), "a block above the head is not readable");

        let c = aged(c, 5);
        assert_eq!(c.head(), 5);
        let status = c.submission_status(&id).unwrap();
        assert_eq!(status["state"], "Finalized");
        assert_eq!(status["data"]["block_number"], 5);

        let b = c.block(5, &[530]).unwrap();
        assert_eq!(b.transactions.len(), 1, "only the watched app's data");
        assert_eq!(b.transactions[0].data, b"hello");
        assert_eq!(b.transactions[0].index, 0);
        assert_eq!(c.block(5, &[506]).unwrap().transactions[0].index, 1, "the index is the position in the block");
        assert_eq!(c.block(5, &[530, 506]).unwrap().transactions.len(), 2);
    }

    #[test]
    fn an_empty_block_has_a_timestamp_and_no_data() {
        let tmp = tempfile::tempdir().unwrap();
        let c = aged(chain(tmp.path(), 2_000), 10);
        let b = c.block(3, &[1]).unwrap();
        assert!(b.transactions.is_empty());
        assert_eq!(b.timestamp, Some(c.timestamp(3)));
        assert_eq!(c.timestamp(4) - c.timestamp(3), 2, "timestamps advance by the block time");
    }

    #[test]
    fn reopening_keeps_the_chain_it_was_created_with() {
        let tmp = tempfile::tempdir().unwrap();
        let first = chain(tmp.path(), 5_000);
        let again = chain(tmp.path(), 1);
        assert_eq!(again.block_time_ms(), 5_000);
        assert_eq!(again.meta.genesis_ms, first.meta.genesis_ms);
    }

    #[test]
    fn a_finished_block_never_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let c = aged(chain(tmp.path(), 60_000), 2);
        c.submit(1, b"a").unwrap(); // block 3
        let c = aged(c, 3);
        let before = c.block(3, &[1]).unwrap().transactions.len();
        c.submit(1, b"b").unwrap(); // block 4, not 3
        assert_eq!(c.block(3, &[1]).unwrap().transactions.len(), before);
    }

    /// The three chain-facing clients, configured the way `Config::load`
    /// leaves them: what one submits, the others see once the slot passes.
    #[tokio::test]
    async fn the_daemons_clients_read_and_write_the_local_chain() {
        use crate::submit_queue::DaSubmitter;
        let tmp = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::default();
        config.local_chain = Some(LocalChainConfig { dir: tmp.path().to_path_buf(), block_time_ms: 40 });
        config.turbo_da.app_id = Some(7);
        config.propagate_local_chain();

        let turbo = crate::turbo::TurboDaClient::new(config.turbo_da.clone());
        let mut rpc = crate::rpc::RpcClient::new(config.rpc.clone(), false, false, false);
        let lc = crate::lc::LcManager::new(config.light_client.clone());

        assert_eq!(config.turbo_da.api_key_for(Some(7)), Ok("local-chain"), "no credentials are needed");
        let id = turbo.submit_batch(None, b"default app").await.unwrap();
        turbo.submit_batch(Some(9), b"another app").await.unwrap();
        let block: u64 = id.split('-').nth(1).unwrap().parse().unwrap();

        let mut status = turbo.poll_status(&id).await.unwrap();
        for _ in 0..100 {
            if status.finalized {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            status = turbo.poll_status(&id).await.unwrap();
        }
        assert!(status.finalized);
        assert_eq!(status.block_number, Some(block));

        assert!(rpc.get_finalized_head().await.unwrap() >= block);
        let lc_status = lc.status().await.unwrap();
        assert_eq!(lc_status.network, "local");
        assert!(lc.is_block_available(block).await.unwrap());
        assert!(lc_status.available_last >= block);

        let per_app = rpc.fetch_block_data_multi(block, &[7, 9]).await.unwrap();
        assert_eq!(per_app[0].transactions[0].data, b"default app");
        assert_eq!(per_app[1].transactions[0].data, b"another app");
        assert!(per_app[0].timestamp.is_some());
        assert_eq!(rpc.get_block_app_ids(block, &[9, 11]).await.unwrap(), vec![9]);
    }

    #[test]
    fn a_bad_submission_id_or_block_time_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let c = chain(tmp.path(), 1_000);
        assert!(c.submission_status("abc").is_err());
        assert!(LocalChain::open(&LocalChainConfig { dir: tmp.path().join("x"), block_time_ms: 0 }).is_err());
    }
}
