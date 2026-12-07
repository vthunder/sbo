//! TurboDA Client
//!
//! Submits data to Avail via TurboDA for fast preconfirmations (~250ms).

use crate::config::TurboDaConfig;
use serde::{Deserialize, Serialize};

/// Submission result from TurboDA
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionResult {
    pub submission_id: String,
}

/// Pending submission tracking
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSubmission {
    pub submission_id: String,
    pub app_id: u32,
    pub data_hash: String,
    pub submitted_at: u64,
}

/// TurboDA client for fast submissions
pub struct TurboDaClient {
    config: TurboDaConfig,
    http_client: reqwest::Client,
}

impl TurboDaClient {
    pub fn new(config: TurboDaConfig) -> Self {
        Self {
            config,
            http_client: reqwest::Client::new(),
        }
    }

    /// Submit raw data to TurboDA with the default credentials.
    pub async fn submit_raw(&self, data: &[u8]) -> crate::Result<SubmissionResult> {
        self.submit_raw_for(None, data).await
    }

    /// Submit raw data for the database on `app_id` (`None` = the default
    /// target), selecting that app's credentials (`TurboDaConfig::api_key_for`).
    pub async fn submit_raw_for(&self, app_id: Option<u32>, data: &[u8]) -> crate::Result<SubmissionResult> {
        if let Some(local) = &self.config.local {
            // No credentials on a local chain; the app id must be known, since
            // there is no API key to imply it.
            let app_id = app_id.or(self.config.app_id).ok_or_else(|| {
                crate::DaemonError::TurboDa("local chain: no app id for this submission (set [turbo_da] app_id)".into())
            })?;
            let submission_id = crate::local_chain::LocalChain::open(local)?.submit(app_id, data)?;
            tracing::info!("Submitted {} bytes to the local chain for app {}: {}", data.len(), app_id, submission_id);
            return Ok(SubmissionResult { submission_id });
        }
        let api_key = self
            .config
            .api_key_for(app_id)
            .map_err(crate::DaemonError::TurboDa)?;

        let url = format!("{}/v1/submit_raw_data", self.config.endpoint);

        // Compute data hash for tracking
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(data);
        let data_hash = hex::encode(&hasher.finalize()[..16]);

        tracing::info!(
            "Submitting {} bytes to TurboDA (hash: {})",
            data.len(),
            data_hash
        );
        tracing::debug!("TurboDA endpoint: {}", url);
        tracing::debug!("Data hex (first 200 bytes): {}", hex::encode(&data[..std::cmp::min(200, data.len())]));

        let resp = self
            .http_client
            .post(&url)
            .header("x-api-key", api_key)
            .header("Content-Type", "application/octet-stream")
            .body(data.to_vec())
            .send()
            .await
            .map_err(|e| crate::DaemonError::TurboDa(format!("Request failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(crate::DaemonError::TurboDa(format!(
                "Submission failed ({}): {}",
                status, body
            )));
        }

        let result: SubmissionResult = resp
            .json()
            .await
            .map_err(|e| crate::DaemonError::TurboDa(format!("Failed to parse response: {}", e)))?;

        tracing::info!("Submitted! submission_id: {}", result.submission_id);

        Ok(result)
    }

    /// Submit a proof (SBOP message) to Avail via TurboDA
    /// Returns the submission ID on success
    pub async fn submit_proof(&self, sbop_data: Vec<u8>) -> crate::Result<String> {
        tracing::info!("Submitting SBOP proof ({} bytes) to TurboDA", sbop_data.len());
        let result = self.submit_raw(&sbop_data).await?;
        Ok(result.submission_id)
    }

    /// Check submission status
    pub async fn get_submission_status(&self, submission_id: &str) -> crate::Result<serde_json::Value> {
        if let Some(local) = &self.config.local {
            return crate::local_chain::LocalChain::open(local)?.submission_status(submission_id);
        }
        let api_key = self.config.api_key.as_ref().ok_or_else(|| {
            crate::DaemonError::TurboDa("TurboDA API key not configured".to_string())
        })?;

        let url = format!(
            "{}/v1/get_submission_info?submission_id={}",
            self.config.endpoint, submission_id
        );

        let resp = self
            .http_client
            .get(&url)
            .header("x-api-key", api_key)
            .send()
            .await
            .map_err(|e| crate::DaemonError::TurboDa(format!("Request failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(crate::DaemonError::TurboDa(format!(
                "Status check failed ({}): {}",
                status, body
            )));
        }

        resp.json()
            .await
            .map_err(|e| crate::DaemonError::TurboDa(format!("Failed to parse response: {}", e)))
    }
}
