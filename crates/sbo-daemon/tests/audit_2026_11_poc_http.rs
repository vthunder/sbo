//! Security audit 2026-11, WS8 — PoC for W5-1 (D38, High), after the fix
//! (sbo-b4cx) and the 2026-12-07 revision of decision Q15.
//!
//! The finding: a page on any web origin could `POST /v1/submit` to a daemon
//! bound on `0.0.0.0`, with no limit, and the daemon also sent the
//! Private-Network header that lets a public page reach a loopback server.
//!
//! What holds now, in public mode: the Private-Network header is never
//! sent, and submits from one source are bounded by the per-source limit.
//! Who may submit is no longer restricted (Q15 was first "allowlisted origin
//! or bearer"; agents submit with neither, so it became rate limits alone):
//! a foreign page's write reaches `submit()` like anyone's, and is judged
//! there.
//!
//! In-process: axum router from `create_router_with` in public mode, a mock
//! `RepoApi` that counts `submit()` calls, no network. Backs
//! `docs/security-audit-2026-11-ws8-pocs.md`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
#[allow(unused_imports)]
use http_body_util::BodyExt;
use tokio::sync::RwLock;
use tower::ServiceExt;

use sbo_daemon::http::{
    create_router_with, ApiError, HttpOptions, ListSelector, ObjectView, RepoApi, StateRootView,
    SubmitResultView,
};

/// A mock node that counts how many times `submit()` is invoked and what bytes
/// it was handed — standing in for the TurboDA spend, which we never perform.
#[derive(Default)]
struct SpendCounter {
    submits: AtomicUsize,
    last_len: AtomicUsize,
}

/// The deployed shape: public mode, with a small submit budget so the bound
/// is quick to reach.
fn public_router(state: Arc<RwLock<SpendCounter>>) -> axum::Router {
    let mut options = HttpOptions::public();
    options.limits.spends_per_minute = SPEND_BUDGET;
    create_router_with(state, options)
}

const SPEND_BUDGET: u32 = 3;

#[async_trait::async_trait]
impl RepoApi for SpendCounter {
    fn get_object(&self, _: Option<&str>, _: &str, _: &str, _: bool) -> Result<ObjectView, ApiError> {
        Err(ApiError::not_found("n/a"))
    }
    fn get_object_raw(&self, _: Option<&str>, _: &str, _: &str) -> Result<Option<Vec<u8>>, ApiError> {
        Ok(None)
    }
    fn list_objects(&self, _: Option<&str>, _: &ListSelector) -> Result<Vec<ObjectView>, ApiError> {
        Ok(vec![])
    }
    fn state_root(&self, _: Option<&str>) -> Result<StateRootView, ApiError> {
        Err(ApiError::not_found("n/a"))
    }
    async fn submit(&self, _: Option<&str>, data: Vec<u8>) -> Result<SubmitResultView, ApiError> {
        // This is the point past which the node would validate, stage and pay
        // TurboDA. We only count it.
        self.submits.fetch_add(1, Ordering::SeqCst);
        self.last_len.store(data.len(), Ordering::SeqCst);
        Ok(SubmitResultView {
            hashes: vec![],
            preconfirmation: None,
            submission_id: String::new(),
            accepted: true,
            pending: true,
            hash: "poc".into(),
            evidence_refreshed: vec![],
        })
    }
}

/// The preflight for a cross-origin `POST /v1/submit` never carries the
/// Private-Network header, whatever the origin.
#[tokio::test]
async fn poc_w5_1_preflight_never_sends_the_private_network_header() {
    let state = Arc::new(RwLock::new(SpendCounter::default()));
    let resp = public_router(state)
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/v1/submit")
                .header("origin", "https://evil.example")
                .header("access-control-request-method", "POST")
                .header("access-control-request-private-network", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.headers().get("access-control-allow-private-network").is_none(),
        "the Private-Network header is what let a public page reach a loopback node",
    );
}

/// A foreign page's submits reach `submit()`, but only up to the per-source
/// budget: the rest answer 429 and spend nothing.
#[tokio::test]
async fn poc_w5_1_a_flood_from_one_source_is_bounded() {
    let state = Arc::new(RwLock::new(SpendCounter::default()));
    let router = public_router(state.clone());
    let mut served = 0;
    let mut limited = 0;
    for _ in 0..(SPEND_BUDGET * 4) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/submit")
                    .header("origin", "https://evil.example")
                    .header("content-type", "application/octet-stream")
                    .body(Body::from(b"SBO-Version: 0.6\n".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        match resp.status() {
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            _ => served += 1,
        }
    }
    assert_eq!(served, SPEND_BUDGET, "the budget is the number of submits served");
    assert_eq!(limited, SPEND_BUDGET * 3);
    assert_eq!(state.read().await.submits.load(Ordering::SeqCst), SPEND_BUDGET as usize);
}
