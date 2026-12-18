//! Preconfirmations end to end (bean sbo-9dxd): the real daemon binary on a
//! throwaway local chain. A write accepted at `/v1/submit` is answered with a
//! promise signed by the node key, is served pending at once, survives the
//! daemon being killed before its batch is final, and lands.
//!
//! Blocks are slow here (`BLOCK_MS`) so the kill happens while the write is
//! still waiting for finality.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sbo_core::crypto::{ContentHash, Signature, SigningKey};
use sbo_core::message::{Action, Id, Message, ObjectType, Path};
use sbo_daemon::preconfirm::Preconfirmation;
use serde_json::Value;

const APP: u32 = 9539;
const URI: &str = "sbo+raw://local:preconfirm-e2e:9539/";
const BLOCK_MS: u64 = 8000;

enum KeepOrTemp {
    Kept(PathBuf),
    Temp(tempfile::TempDir),
}

impl KeepOrTemp {
    fn path(&self) -> &FsPath {
        match self {
            KeepOrTemp::Kept(p) => p,
            KeepOrTemp::Temp(t) => t.path(),
        }
    }
}

struct Node {
    root: PathBuf,
    port: u16,
    child: Option<Child>,
}

impl Node {
    fn config(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sbo-daemon"));
        c.env("HOME", self.root.join("home")).arg("--config").arg(self.config());
        c
    }

    fn start(&mut self) {
        let log = std::fs::File::create(self.root.join(format!("daemon-{}.log", Instant::now().elapsed().as_nanos()))).unwrap();
        let child = self
            .cmd()
            .args(["start", "--foreground"])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("the daemon starts");
        self.child = Some(child);
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_file(self.root.join("daemon.sock"));
        let _ = std::fs::remove_file(self.root.join("daemon.pid"));
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.kill();
    }
}

async fn wait_for<T, F, Fut>(what: &str, secs: u64, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn get(url: String) -> Option<(u16, Value)> {
    let r = reqwest::Client::new().get(url).timeout(Duration::from_secs(5)).send().await.ok()?;
    let status = r.status().as_u16();
    Some((status, r.json().await.unwrap_or(Value::Null)))
}

fn post_write(key: &SigningKey, id: &str) -> Vec<u8> {
    let payload = br#"{"hello":"preconfirmed"}"#;
    let mut msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/e2e/").unwrap(),
        id: Id::new(id).unwrap(),
        object_type: ObjectType::Object,
        signing_key: key.public_key(),
        signature: Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(ContentHash::sha256(payload)),
        payload: Some(payload.to_vec()),
        owner: Some(Id::new("sys").unwrap()),
        creator: None,
        content_encoding: None,
        content_schema: None,
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None,
        extra_headers: Vec::new(),
    };
    msg.sign(key);
    sbo_core::wire::serialize(&msg)
}

fn setup(root: &FsPath, sys: &SigningKey, node_seed: [u8; 32]) -> Node {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("repos")).unwrap();
    std::fs::write(root.join("node-key.json"), serde_json::json!({ "secret_key": hex::encode(node_seed) }).to_string()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("node-key.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let r = root.display();
    std::fs::write(
        root.join("config.toml"),
        format!(
            r#"[daemon]
socket_path = "{r}/daemon.sock"
pid_file = "{r}/daemon.pid"
repos_dir = "{r}/repos"
repos_index = "{r}/repos.json"
default_repo = "{URI}"

[light_client]
network = "local"
http_port = 7007

[rpc]
endpoints = []
timeout_secs = 5

[local_chain]
dir = "{r}/chain"
block_time_ms = {BLOCK_MS}

[turbo_da]
endpoint = "unused"
app_id = {APP}

[node]
key_file = "{r}/node-key.json"

[http]
bind = "127.0.0.1:{port}"
"#
        ),
    )
    .unwrap();
    let node = Node { root: root.to_path_buf(), port, child: None };

    // The genesis, on the local chain; the repository starts there.
    std::fs::write(root.join("genesis.wire"), sbo_core::presets::genesis(sys)).unwrap();
    let out = node
        .cmd()
        .args(["local-chain", "submit", "--app-id", &APP.to_string()])
        .arg(root.join("genesis.wire"))
        .output()
        .unwrap();
    assert!(out.status.success(), "local-chain submit: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    let block: u64 = text
        .split("in block ")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("a block in: {text}"));
    std::fs::write(
        root.join("repos.json"),
        serde_json::json!([{
            "id": "preconfirm-e2e",
            "uri": { "chain": { "namespace": "local", "reference": "preconfirm-e2e" }, "app_id": APP, "first_block": block, "path": null,
                     "query": { "genesis": null, "as_of": null, "content_hash": null, "content_type": null, "content_schema": null, "encoding": null, "size": null, "extra": {} } },
            "display_uri": URI,
            "path": format!("{r}/repos/e2e"),
            "head": block - 1,
            "created_at": 0,
            "expected_genesis": null,
        }])
        .to_string(),
    )
    .unwrap();
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_write_is_preconfirmed_survives_a_kill_and_lands() {
    let dir = tempfile::tempdir().unwrap();
    if std::env::var_os("KEEP").is_some() {
        eprintln!("kept: {}", dir.path().display());
    }
    let dir = if std::env::var_os("KEEP").is_some() { KeepOrTemp::Kept(dir.keep()) } else { KeepOrTemp::Temp(dir) };
    let sys = SigningKey::from_bytes(&[11; 32]);
    let node_seed = [12; 32];
    let mut node = setup(dir.path(), &sys, node_seed);
    node.start();
    let enc = |s: &str| s.replace('+', "%2B").replace(':', "%3A").replace('/', "%2F");
    let obj_url = node.url(&format!("/v1/object?repo={}&path=%2Fsys%2Fe2e%2F&id=one", enc(URI)));

    // The genesis has been applied: the sys name resolves.
    let names = node.url(&format!("/v1/object?repo={}&path=%2Fsys%2Fnames%2F&id=sys", enc(URI)));
    wait_for("the genesis", 120, || {
        let u = names.clone();
        async move { (get(u).await?.0 == 200).then_some(()) }
    })
    .await;

    // Submit: accepted, answered with a promise signed by the node key.
    let wire = post_write(&sys, "one");
    let hash = hex::encode(sbo_core::sha256(&wire));
    let r = reqwest::Client::new()
        .post(node.url(&format!("/v1/submit?repo={}", enc(URI))))
        .body(wire)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body: Value = r.json().await.unwrap();
    assert!(status.is_success(), "submit: {status} {body}");
    assert_eq!(body["hashes"], serde_json::json!([hash]));
    let (pre, by) = Preconfirmation::verify(&body["preconfirmation"]).expect("a valid preconfirmation");
    assert_eq!(by.to_string(), SigningKey::from_bytes(&node_seed).public_key().to_string());
    assert_eq!(pre.hashes, vec![hash.clone()]);
    assert_eq!(pre.repo, URI);
    assert!(pre.land_by > pre.issued_at);

    // Served pending at once, and the node knows where it is.
    let (s, o) = get(obj_url.clone()).await.unwrap();
    assert_eq!((s, o["confirmed"].as_bool()), (200, Some(false)), "{o}");
    let sub_url = node.url(&format!("/v1/submission?hash={hash}"));
    let (s, w) = get(sub_url.clone()).await.unwrap();
    assert_eq!(s, 200, "{w}");
    assert!(["queued", "submitted"].contains(&w["state"].as_str().unwrap()), "{w}");

    // Killed before the batch is final: the write is on disk, and after a
    // restart it is pending again at once and still lands.
    node.kill();
    let queued = std::fs::read_dir(dir.path().join("home/.sbo/submit-queue")).unwrap().count();
    assert!(queued >= 1, "the accepted write is kept on disk");
    node.start();
    let health = node.url("/health");
    wait_for("the daemon again", 60, || {
        let u = health.clone();
        async move { get(u).await.map(|_| ()) }
    })
    .await;
    let (s, o) = get(obj_url.clone()).await.unwrap();
    assert_eq!((s, o["confirmed"].as_bool()), (200, Some(false)), "pending again after the restart: {o}");

    let landed = wait_for("the write to land", 120, || {
        let u = obj_url.clone();
        async move {
            let (s, o) = get(u).await?;
            (s == 200 && o["confirmed"].as_bool() == Some(true)).then_some(o)
        }
    })
    .await;
    assert!(landed["block"].as_u64().is_some());
    // Replay can confirm the write a little before the queue's own finality
    // check (every few seconds) marks it landed.
    let w = wait_for("the status to say landed", 30, || {
        let u = sub_url.clone();
        async move {
            let (_, w) = get(u).await?;
            (w["state"] == "landed").then_some(w)
        }
    })
    .await;
    assert!(w["block"].as_u64().is_some(), "{w}");
    let qdir = dir.path().join("home/.sbo/submit-queue");
    wait_for("the queue to empty", 30, || {
        let d = qdir.clone();
        async move { (std::fs::read_dir(d).unwrap().count() == 0).then_some(()) }
    })
    .await;
}

/// The record's order inside a block is served: two writes accepted one after
/// the other land in that order by `(block, position)`, whatever their ids say.
#[tokio::test]
async fn writes_land_in_the_order_accepted_and_say_their_place() {
    let dir = tempfile::tempdir().unwrap();
    let sys = SigningKey::from_bytes(&[11; 32]);
    let mut node = setup(dir.path(), &sys, [12; 32]);
    node.start();
    let enc = |s: &str| s.replace('+', "%2B").replace(':', "%3A").replace('/', "%2F");
    let names = node.url(&format!("/v1/object?repo={}&path=%2Fsys%2Fnames%2F&id=sys", enc(URI)));
    wait_for("the genesis", 120, || {
        let u = names.clone();
        async move { (get(u).await?.0 == 200).then_some(()) }
    })
    .await;
    // "zz" first, then "aa", in one submission so they share a block:
    // sorting by id would put them the wrong way round.
    let mut batch = post_write(&sys, "zz");
    batch.extend(post_write(&sys, "aa"));
    let r = reqwest::Client::new()
        .post(node.url(&format!("/v1/submit?repo={}", enc(URI))))
        .body(batch)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "submit");
    let mut placed = Vec::new();
    for id in ["zz", "aa"] {
        let u = node.url(&format!("/v1/object?repo={}&path=%2Fsys%2Fe2e%2F&id={id}", enc(URI)));
        let o = wait_for("the write to land", 120, || {
            let u = u.clone();
            async move {
                let (s, o) = get(u).await?;
                (s == 200 && o["confirmed"].as_bool() == Some(true)).then_some(o)
            }
        })
        .await;
        let place = (o["block"].as_u64().unwrap(), o["position"].as_u64().expect("a confirmed entry says its place"));
        placed.push(place);
    }
    assert_eq!(placed[0].0, placed[1].0, "one submission, one block: {placed:?}");
    assert!(placed[0].1 < placed[1].1, "first in the submission, first in the block: {placed:?}");
}
