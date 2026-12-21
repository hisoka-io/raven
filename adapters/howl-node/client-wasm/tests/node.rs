//! The client against a node driven in-process: private reads by handle and inline, slot order,
//! key identity, sizes, refusals, and the answers the package's offline tests read.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

#[path = "../../../howl/indexer/tests/support/mod.rs"]
mod chain;
#[path = "../../node/tests/support/mod.rs"]
mod support;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chain::Run;
use howl_client_wasm::{HowlBatch, HowlClient};
use howl_indexer::{sealed_words, RawLog, TOPIC_NEW_PRIVATE_MEMO};
use howl_node::engine::Engine;
use howl_node::follow::{Follower, Step};
use howl_node::http::{router, Served};
use howl_node::NodeConfig;
use howl_wire::{Answer, Body, Notes, LADDER};
use raven_inspire::{PackingKeySource, SeededQueryBatch};
use raven_inspire_session::SessionStoreLimits;
use support::{extend, scalar, FakeChain, Http, LeanTree};

/// The wallet's recorded history and `blocks` blocks of ten notes after it.
struct Notebook {
    run: Run,
    logs: Vec<RawLog>,
    head: u64,
    /// The cell each leaf is served in.
    cells: Vec<Vec<u8>>,
}

/// The cell of a leaf, written from its log alone.
fn cell_of(index: usize, log: &RawLog) -> Vec<u8> {
    let sealed = sealed_words(log);
    let mut cell = vec![0u8; 256];
    if sealed > 0 {
        cell[0] = 2;
        cell[1] = u8::from(log.topics[0] == TOPIC_NEW_PRIVATE_MEMO);
        cell[2..6].copy_from_slice(&u32::try_from(index).expect("u32").to_be_bytes());
        cell[6..22].copy_from_slice(&log.topics[2][..16]);
        let words = &log.data[log.data.len() - 32 * sealed..];
        cell[22..22 + words.len()].copy_from_slice(words);
    }
    cell
}

impl Notebook {
    fn new(blocks: u64) -> Self {
        let run = Run::recorded();
        let mut logs = run.logs.clone();
        let mut tree = LeanTree::default();
        for log in logs.iter().filter(|log| howl_indexer::inserts_leaf(log)) {
            let leaf = log.topics.get(2).copied();
            tree.insert(scalar(
                &leaf.unwrap_or_else(|| log.data[..32].try_into().expect("32")),
            ));
        }
        let more = extend(run.config.pool, &mut tree, run.head + 1, blocks, 10, 0x0c11);
        logs.extend(more.logs);
        let cells = logs
            .iter()
            .filter(|log| howl_indexer::inserts_leaf(log))
            .enumerate()
            .map(|(index, log)| cell_of(index, log))
            .collect();
        Self {
            run,
            logs,
            head: more.last_block,
            cells,
        }
    }

    fn first_block(&self) -> u64 {
        self.run.doc["keystore_block"].as_u64().expect("block")
    }
}

struct TestNode {
    follower: Follower<FakeChain>,
    engine: Arc<Engine>,
    http: Http,
}

impl TestNode {
    async fn start(dir: &std::path::Path, notebook: &Notebook, set: u16) -> Self {
        let config = NodeConfig {
            data_dir: dir.to_path_buf(),
            chain_id: notebook.run.config.chain_id,
            pool: notebook.run.config.pool,
            keystore: chain::address(notebook.run.doc["keystore"].as_str().expect("keystore")),
            deployment_block: notebook.first_block(),
            max_range: 40,
            sessions: SessionStoreLimits {
                max_sessions: 64,
                ttl: Duration::from_secs(3_600),
            },
            param_set: set,
            seed: Some([7; 32]),
        };
        let chain = FakeChain::new(
            notebook.run.config.pool,
            notebook.first_block(),
            notebook.logs.clone(),
            notebook.head,
        );
        let (follower, engine) = howl_node::open(&config, chain).expect("open");
        let http = Http(router(Served::new(Arc::clone(&engine), 4)));
        let mut node = Self {
            follower,
            engine,
            http,
        };
        node.catch_up().await;
        node
    }

    async fn catch_up(&mut self) {
        for _ in 0..5_000 {
            let step = self.follower.step().await.expect("step");
            howl_node::publish(&self.follower, &self.engine, &step).expect("publish");
            if matches!(step, Step::Idle { .. }) {
                return;
            }
        }
        panic!("the follower never settled");
    }

    async fn raw(&self, path: &str) -> Vec<u8> {
        let (status, body) = self.http.get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        body
    }
}

/// A node over 160 leaves on set 1, and what it follows.
async fn small_node(dir: &std::path::Path) -> (Notebook, TestNode) {
    small_node_set(dir, howl_wire::PARAM_SET_D2048_CELL256).await
}

async fn small_node_set(dir: &std::path::Path, set: u16) -> (Notebook, TestNode) {
    let notebook = Notebook::new(14);
    assert_eq!(notebook.cells.len(), 160);
    let node = TestNode::start(dir, &notebook, set).await;
    (notebook, node)
}

async fn client(node: &TestNode) -> HowlClient {
    HowlClient::from_params(&node.raw("/howl/v1/params").await).expect("client")
}

async fn register(node: &TestNode, client: &mut HowlClient) {
    let (status, body) = node
        .http
        .post("/howl/v1/session", client.session_body_rust().to_vec())
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    client.install_session_rust(&body).expect("install");
}

/// Cells at `positions`, read in batches of at most 16 through `client`, or without one through
/// a new client per batch with the key inline.
async fn read(
    node: &TestNode,
    client: Option<&HowlClient>,
    positions: &[u32],
    n: u64,
) -> Vec<Vec<u8>> {
    let mut cells = Vec::new();
    for chunk in positions.chunks(16) {
        let fresh;
        let client = match client {
            Some(client) => client,
            None => {
                fresh = self::client(node).await;
                &fresh
            }
        };
        let batch = client.build_batch_rust(chunk, n).expect("batch");
        let (status, body) = node
            .http
            .post("/howl/v1/notes", batch.body_rust().to_vec())
            .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let opened = client.open_notes_rust(&batch, &body).expect("open");
        cells.extend(opened.chunks(256).map(<[u8]>::to_vec));
    }
    cells
}

#[tokio::test(flavor = "multi_thread")]
async fn every_recorded_row_opens_by_handle_and_inline() {
    for set in [
        howl_wire::PARAM_SET_D2048_CELL256,
        howl_wire::PARAM_SET_D2048_CELL256_P16,
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (notebook, node) = small_node_set(dir.path(), set).await;
        let notes = notebook.run.doc["notes"].as_array().expect("notes");
        let positions: Vec<u32> = (1..=u32::try_from(notes.len()).expect("u32")).collect();
        let mut by_handle = client(&node).await;
        assert_eq!(by_handle.param_set(), set, "the set the node names");
        register(&node, &mut by_handle).await;
        assert!(by_handle.holds_session());
        for reader in [Some(&by_handle), None] {
            let cells = read(&node, reader, &positions, 160).await;
            for (note, cell) in notes.iter().zip(&cells) {
                let sealed: Vec<u8> = note["sealed"]
                    .as_array()
                    .expect("sealed")
                    .iter()
                    .flat_map(|w| chain::word(w.as_str().expect("word")))
                    .collect();
                assert_eq!(
                    cell[22..22 + sealed.len()],
                    sealed,
                    "{}",
                    note["leaf_index"]
                );
                assert_eq!(
                    cell[6..22],
                    chain::word(note["leaf"].as_str().expect("leaf"))[..16]
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_ladder_step_reads_every_slot_count() {
    every_ladder_step(howl_wire::PARAM_SET_D2048_CELL256).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn set_2_every_ladder_step_reads_every_slot_count() {
    every_ladder_step(howl_wire::PARAM_SET_D2048_CELL256_P16).await;
}

async fn every_ladder_step(set: u16) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (notebook, node) = small_node_set(dir.path(), set).await;
    let n = 160;
    let mut reader = client(&node).await;
    register(&node, &mut reader).await;
    for real in 1..=16u32 {
        // the newest rows and the first note: both ends of the table
        let positions: Vec<u32> = (0..real)
            .map(|i| if i == 0 { 1 } else { 160 - i })
            .collect();
        let cells = read(&node, Some(&reader), &positions, n).await;
        for (p, cell) in positions.iter().zip(&cells) {
            assert_eq!(*cell, notebook.cells[*p as usize], "{real}: {p}");
        }
    }
}

fn batch_of(body: &[u8]) -> SeededQueryBatch {
    bincode::deserialize(&body[4..]).expect("batch decodes")
}

#[tokio::test(flavor = "multi_thread")]
async fn real_positions_sit_in_random_slots_among_pads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, node) = small_node(dir.path()).await;
    let mut reader = client(&node).await;
    register(&node, &mut reader).await;
    let trials = 480;
    let mut hits = [0u32; 16];
    let mut shards = HashMap::new();
    for _ in 0..trials {
        let batch = reader.build_batch_rust(&[42], 5_000).expect("batch");
        assert_eq!(batch.real_slots().len(), 1);
        hits[batch.real_slots()[0] as usize] += 1;
        let decoded = batch_of(batch.body_rust());
        assert_eq!(decoded.queries().len(), 1);
        let batch = reader
            .build_batch_rust(&[42, 43, 44, 45, 46, 47, 48, 49, 50], 5_000)
            .expect("batch");
        let decoded = batch_of(batch.body_rust());
        assert_eq!(decoded.queries().len(), 16);
        for query in decoded.queries() {
            assert!(query.shard_id <= 2, "pads stay inside the table");
            *shards.entry(query.shard_id).or_insert(0u32) += 1;
        }
    }
    // pads are drawn over the whole table
    assert_eq!(hits[0], trials);
    assert_eq!(shards.len(), 3, "{shards:?}");

    // One real position among 16: every slot must carry it at times, and none most of them.
    let mut slots = [0u32; 16];
    for _ in 0..trials {
        let batch = reader
            .build_batch_rust(&[7, 8, 9, 10, 11, 12, 13, 14, 15], 160)
            .expect("batch");
        slots[batch.real_slots()[0] as usize] += 1;
    }
    let expected = trials / 16;
    for (slot, count) in slots.iter().enumerate() {
        assert!(
            *count > expected / 3 && *count < expected * 3,
            "slot {slot}: {count} of {trials}: {slots:?}"
        );
    }
}

fn inline_key(body: &[u8]) -> Vec<u8> {
    match batch_of(body).packing_key() {
        PackingKeySource::Inline(keys) => bincode::serialize(keys).expect("keys"),
        PackingKeySource::Registered(_) => panic!("expected the key inline"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_holds_one_secret_and_one_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, node) = small_node(dir.path()).await;
    let mut a = client(&node).await;
    let b = client(&node).await;
    let key = a.session_body_rust().to_vec();
    assert_eq!(key, a.session_body_rust(), "a retry resends the same bytes");
    assert_ne!(
        key,
        b.session_body_rust(),
        "a new client draws a new secret"
    );
    // An inline batch carries exactly the key the session would upload, and a client sends
    // it inline once, with no second request and no session after it.
    let mut c = client(&node).await;
    let c_key = c.session_body_rust().to_vec();
    let batch = c.build_batch_rust(&[1, 2, 3], 160).expect("batch");
    assert_eq!(inline_key(batch.body_rust()), c_key[4..]);
    assert!(
        c.build_batch_rust(&[1], 160).is_err(),
        "a second inline batch"
    );
    let (_, session) = node.http.post("/howl/v1/session", c_key.clone()).await;
    assert!(
        c.install_session_rust(&session).is_err(),
        "a session after an inline batch"
    );
    register(&node, &mut a).await;
    let batch = a.build_batch_rust(&[1], 160).expect("batch");
    assert!(matches!(
        batch_of(batch.body_rust()).packing_key(),
        PackingKeySource::Registered(_)
    ));
    let (_, session) = node.http.post("/howl/v1/session", key.clone()).await;
    assert!(
        a.install_session_rust(&session).is_err(),
        "a client takes one session"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_sent_again_asks_for_the_same_rows_in_the_same_slots() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (notebook, node) = small_node(dir.path()).await;
    let mut first = client(&node).await;
    register(&node, &mut first).await;
    let positions = [9u32, 120, 33];
    let batch = first.build_batch_rust(&positions, 160).expect("batch");
    let targets = batch.targets();
    let slots: Vec<usize> = batch.real_slots().iter().map(|s| *s as usize).collect();
    assert_eq!(targets.len(), 4);
    let shards = |b: &HowlBatch| -> Vec<_> {
        batch_of(b.body_rust())
            .queries()
            .iter()
            .map(|q| q.shard_id)
            .collect()
    };

    // a new session, as after the node dropped the first one
    let mut second = client(&node).await;
    register(&node, &mut second).await;
    let again = second
        .build_batch_at_rust(&targets, &slots, 160)
        .expect("same plan");
    assert_eq!(again.targets(), targets);
    assert_eq!(again.real_slots(), batch.real_slots());
    assert_eq!(shards(&again), shards(&batch));
    let (status, body) = node
        .http
        .post("/howl/v1/notes", again.body_rust().to_vec())
        .await;
    assert_eq!(status, StatusCode::OK);
    let cells = second.open_notes_rust(&again, &body).expect("open");
    for (p, cell) in positions.iter().zip(cells.chunks(256)) {
        assert_eq!(cell, notebook.cells[*p as usize], "{p}");
    }
    // control: a fresh build draws its own pads and order
    let differs = (0..32).any(|_| {
        let fresh = second.build_batch_rust(&positions, 160).expect("batch");
        fresh.targets() != targets || fresh.real_slots() != batch.real_slots()
    });
    assert!(differs, "fresh batches never moved");

    for (bad_targets, bad_slots, why) in [
        (&targets[..3], &slots[..], "not a ladder step"),
        (&targets[..], &[0, 0, 1][..], "repeated slot"),
        (&targets[..], &[0, 1, 4][..], "slot outside"),
        (&targets[..], &[][..], "no real slot"),
    ] {
        assert!(
            second
                .build_batch_at_rust(bad_targets, bad_slots, 160)
                .is_err(),
            "{why}"
        );
    }
    assert!(
        second.build_batch_at_rust(&targets, &slots, 100).is_err(),
        "a target past the table"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sizes_on_the_wire() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, node) = small_node(dir.path()).await;
    let mut reader = client(&node).await;
    assert_eq!(reader.session_body_rust().len(), 46_256);
    register(&node, &mut reader).await;
    let mut sizes = Vec::new();
    for step in LADDER {
        let positions = vec![3u32; step];
        let handle = reader.build_batch_rust(&positions, 160).expect("batch");
        let carried = client(&node)
            .await
            .build_batch_rust(&positions, 160)
            .expect("batch");
        let (status, answer) = node
            .http
            .post("/howl/v1/notes", handle.body_rust().to_vec())
            .await;
        assert_eq!(status, StatusCode::OK);
        sizes.push((
            step,
            handle.body_rust().len(),
            carried.body_rust().len(),
            answer.len(),
        ));
    }
    // per slot 15,477 B up and 9,874 B down; 24 B of batch framing up, 66 B of header and
    // count down; inline adds the 46,244 B key
    let expected: Vec<(usize, usize, usize, usize)> = LADDER
        .iter()
        .map(|&s| {
            (
                s,
                24 + 15_477 * s,
                24 + 46_244 + 15_477 * s,
                64 + 2 + (4 + 9_870) * s,
            )
        })
        .collect();
    assert_eq!(sizes, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, node) = small_node(dir.path()).await;
    let reader = client(&node).await;
    assert!(reader.build_batch_rust(&[], 160).is_err(), "empty");
    assert!(
        reader.build_batch_rust(&[1; 17], 160).is_err(),
        "past the cap"
    );
    assert!(
        reader.build_batch_rust(&[160], 160).is_err(),
        "past the table"
    );
    assert!(reader.build_batch_rust(&[0], 0).is_err(), "empty table");

    let batch = reader.build_batch_rust(&[1, 2, 3], 160).expect("batch");
    let (_, good) = node
        .http
        .post("/howl/v1/notes", batch.body_rust().to_vec())
        .await;
    let answer = Answer::decode(&good).expect("answer");
    assert!(reader.open_notes_rust(&batch, &good).is_ok(), "control");

    let Body::Notes(notes) = &answer.body else {
        panic!("notes");
    };
    let short = Answer {
        body: Body::Notes(Notes {
            responses: notes.responses[..3].to_vec(),
        }),
        ..answer.clone()
    };
    assert!(
        reader.open_notes_rust(&batch, &short.encode()).is_err(),
        "count"
    );
    let behind = Answer {
        leaf_count: 3,
        ..answer.clone()
    };
    assert!(
        reader.open_notes_rust(&batch, &behind.encode()).is_err(),
        "behind"
    );
    let stale = Answer {
        body: Body::Stale,
        ..answer.clone()
    };
    let refused = reader
        .open_notes_rust(&batch, &stale.encode())
        .expect_err("stale");
    assert!(refused.contains("behind"), "{refused}");
    let other_set = Answer {
        param_set: 2,
        ..answer.clone()
    };
    assert!(
        reader.open_notes_rust(&batch, &other_set.encode()).is_err(),
        "set"
    );
    // every slot, since only the slots of the positions asked for are opened
    let mut tampered = notes.responses.clone();
    for response in &mut tampered {
        response.push(0);
    }
    let trailing = Answer {
        body: Body::Notes(Notes {
            responses: tampered,
        }),
        ..answer
    };
    assert!(
        reader.open_notes_rust(&batch, &trailing.encode()).is_err(),
        "trailing byte"
    );

    let params = node.raw("/howl/v1/params").await;
    let mut decoded = Answer::decode(&params).expect("params");
    let Body::Params(p) = &mut decoded.body else {
        panic!("params");
    };
    p.entry_bytes = 512;
    assert!(
        HowlClient::from_params(&decoded.encode()).is_err(),
        "cell size"
    );
    let Body::Params(p) = &mut decoded.body else {
        panic!("params");
    };
    p.entry_bytes = 256;
    p.ladder_cap = 32;
    assert!(
        HowlClient::from_params(&decoded.encode()).is_err(),
        "ladder cap"
    );
    let Body::Params(p) = &mut decoded.body else {
        panic!("params");
    };
    p.ladder_cap = 4;
    let capped = HowlClient::from_params(&decoded.encode()).expect("a smaller cap is fine");
    assert!(
        capped.build_batch_rust(&[1; 5], 160).is_err(),
        "pads past the node's cap"
    );
    let (_, not_params) = node
        .http
        .post(
            "/howl/v1/session",
            client(&node).await.session_body_rust().to_vec(),
        )
        .await;
    assert!(HowlClient::from_params(&not_params).is_err(), "route");
}

/// The answers the package's offline tests decode, as a node serves them. With
/// `HOWL_CLIENT_WRITE_FIXTURES=1` the files are written; otherwise they must match.
#[tokio::test(flavor = "multi_thread")]
async fn the_package_fixtures_are_what_the_node_serves() {
    let dir = tempfile::tempdir().expect("tempdir");
    let notebook = Notebook::new(0);
    let node = TestNode::start(
        dir.path(),
        &notebook,
        howl_wire::PARAM_SET_D2048_CELL256_P16,
    )
    .await;
    let unknown = format!(
        "/howl/v1/logs?since=5&hash=0x{}&contracts=0x{}",
        "00".repeat(32),
        "00".repeat(8)
    );
    for (file, route, status) in [
        ("params.bin", "/howl/v1/params", StatusCode::OK),
        ("logs.bin", "/howl/v1/logs", StatusCode::OK),
        ("stale.bin", unknown.as_str(), StatusCode::CONFLICT),
    ] {
        let (got, body) = node.http.get(route).await;
        assert_eq!(got, status, "{route}");
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sdk/tests/fixtures")
            .join(file);
        if std::env::var("HOWL_CLIENT_WRITE_FIXTURES").is_ok_and(|v| v == "1") {
            std::fs::write(&path, &body).expect("write");
        }
        let held = std::fs::read(&path).expect("fixture; HOWL_CLIENT_WRITE_FIXTURES=1 writes them");
        assert_eq!(held, body, "{file}");
    }
}

fn set_2_batch_of(body: &[u8]) -> howl_wire::P16Batch {
    assert_eq!(body[..4], [0, 2, 0, 2], "version 2, set 2");
    howl_wire::P16Batch::decode(&body[4..]).expect("set-2 batch decodes")
}

#[tokio::test(flavor = "multi_thread")]
async fn set_2_sizes_on_the_wire_and_one_key_per_client() {
    use howl_wire::KeySource;
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, node) = small_node_set(dir.path(), howl_wire::PARAM_SET_D2048_CELL256_P16).await;
    let mut reader = client(&node).await;
    let key = reader.session_body_rust().to_vec();
    assert_eq!(key.len(), 4 + 15_394);
    assert_eq!(key[4..6], [0, 2], "the key names key-mask version 2");
    assert_eq!(
        key,
        reader.session_body_rust(),
        "a retry resends the same bytes"
    );
    let other = client(&node).await.session_body_rust().to_vec();
    assert_ne!(key, other, "a new client draws a new secret");
    assert_ne!(
        key[6..38],
        other[6..38],
        "a new client draws a new key-mask seed"
    );
    register(&node, &mut reader).await;
    let mut sizes = Vec::new();
    for step in LADDER {
        let positions = vec![3u32; step];
        let handle = reader.build_batch_rust(&positions, 160).expect("batch");
        let decoded = set_2_batch_of(handle.body_rust());
        assert!(matches!(decoded.key, KeySource::Session(_)));
        assert_eq!(decoded.queries.len(), step);
        let carried_by = client(&node).await;
        let carried = carried_by.build_batch_rust(&positions, 160).expect("batch");
        // the inline key is the one the session would upload
        match set_2_batch_of(carried.body_rust()).key {
            KeySource::Inline(k) => assert_eq!(k, carried_by.session_body_rust()[4..]),
            KeySource::Session(_) => panic!("expected the key inline"),
        }
        assert!(
            carried_by.build_batch_rust(&[1], 160).is_err(),
            "a second inline batch"
        );
        let (status, answer) = node
            .http
            .post("/howl/v1/notes", handle.body_rust().to_vec())
            .await;
        assert_eq!(status, StatusCode::OK);
        sizes.push((
            step,
            handle.body_rust().len(),
            carried.body_rust().len(),
            answer.len(),
        ));
    }
    // per slot 7,460 B up (shard and query) and 9,212 B down; 15 B of batch framing up by
    // handle, 15,401 B of framing and key with the key inline; 66 B of header and count down
    let expected: Vec<(usize, usize, usize, usize)> = LADDER
        .iter()
        .map(|&s| {
            (
                s,
                15 + 7_460 * s,
                4 + 1 + 15_394 + 2 + 7_460 * s,
                64 + 2 + (4 + 9_208) * s,
            )
        })
        .collect();
    assert_eq!(sizes, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn set_2_pads_cover_the_table_and_the_real_slot_moves() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, node) = small_node_set(dir.path(), howl_wire::PARAM_SET_D2048_CELL256_P16).await;
    let mut reader = client(&node).await;
    register(&node, &mut reader).await;
    let trials = 480u32;
    let mut shards = HashMap::new();
    let mut slots = [0u32; 16];
    for _ in 0..trials {
        let batch = reader
            .build_batch_rust(&[42, 43, 44, 45, 46, 47, 48, 49, 4_500], 5_000)
            .expect("batch");
        for query in set_2_batch_of(batch.body_rust()).queries {
            assert!(query.shard <= 2, "pads stay inside the table");
            *shards.entry(query.shard).or_insert(0u32) += 1;
        }
        let batch = reader
            .build_batch_rust(&[7, 8, 9, 10, 11, 12, 13, 14, 15], 160)
            .expect("batch");
        slots[batch.real_slots()[0] as usize] += 1;
    }
    assert_eq!(shards.len(), 3, "{shards:?}");
    // Pearson's statistic against a uniform spread, held to the upper 1e-6 point of chi-square
    // with 15 degrees of freedom, so a uniform sampler fails once in a million runs.
    let expected = f64::from(trials) / 16.0;
    let stat: f64 = slots
        .iter()
        .map(|&c| (f64::from(c) - expected).powi(2) / expected)
        .sum();
    assert!(
        stat < 56.49,
        "chi-square {stat:.2} over {trials}: {slots:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_reads_under_the_set_its_node_names_and_no_other() {
    let one = tempfile::tempdir().expect("tempdir");
    let two = tempfile::tempdir().expect("tempdir");
    let (_, set_1) = small_node_set(one.path(), howl_wire::PARAM_SET_D2048_CELL256).await;
    let (_, set_2) = small_node_set(two.path(), howl_wire::PARAM_SET_D2048_CELL256_P16).await;
    let mut c1 = client(&set_1).await;
    let mut c2 = client(&set_2).await;
    assert_eq!((c1.param_set(), c2.param_set()), (1, 2));

    // A body of one set is refused by a node of the other: by its prefix, or for a set-1 key
    // by its size first.
    for (node, body, refusal) in [
        (
            &set_1,
            c2.session_body_rust().to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            &set_2,
            c1.session_body_rust().to_vec(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, _) = node.http.post("/howl/v1/session", body).await;
        assert_eq!(status, refusal);
    }
    // A session answer from a node of the other set is not installed.
    let (_, other) = set_1
        .http
        .post("/howl/v1/session", c1.session_body_rust().to_vec())
        .await;
    assert!(c2.install_session_rust(&other).is_err());
    register(&set_2, &mut c2).await;
    register(&set_1, &mut c1).await;
    // A notes answer of the other set does not open, even with the right count.
    let b1 = c1.build_batch_rust(&[5], 160).expect("batch");
    let b2 = c2.build_batch_rust(&[5], 160).expect("batch");
    let (_, a1) = set_1
        .http
        .post("/howl/v1/notes", b1.body_rust().to_vec())
        .await;
    let (_, a2) = set_2
        .http
        .post("/howl/v1/notes", b2.body_rust().to_vec())
        .await;
    assert!(c1.open_notes_rust(&b1, &a1).is_ok(), "control, set 1");
    assert!(c2.open_notes_rust(&b2, &a2).is_ok(), "control, set 2");
    assert!(c2.open_notes_rust(&b2, &a1).is_err());
    assert!(c1.open_notes_rust(&b1, &a2).is_err());
    assert!(
        c2.open_notes_rust(&b1, &a2).is_err(),
        "a batch of the other set"
    );
    // The same response bytes under set 1's header id are refused before decoding.
    let mut relabelled = a2.clone();
    relabelled[3] = 1;
    assert!(c2.open_notes_rust(&b2, &relabelled).is_err());
    // A set-2 response one byte short.
    let decoded = Answer::decode(&a2).expect("answer");
    let Body::Notes(notes) = &decoded.body else {
        panic!("notes")
    };
    let short = Answer {
        body: Body::Notes(Notes {
            responses: vec![notes.responses[0][1..].to_vec()],
        }),
        ..decoded.clone()
    };
    assert!(c2.open_notes_rust(&b2, &short.encode()).is_err());

    // A set-2 params answer names a key-mask version this client knows, and nothing else.
    let params = set_2.raw("/howl/v1/params").await;
    let with_crs = |crs: Vec<u8>| {
        let mut answer = Answer::decode(&params).expect("params");
        if let Body::Params(p) = &mut answer.body {
            p.crs = crs;
        }
        answer.encode()
    };
    assert!(HowlClient::from_params(&with_crs(vec![0, 2])).is_ok());
    for crs in [vec![], vec![1], vec![0, 0], vec![0, 1, 0]] {
        assert!(
            HowlClient::from_params(&with_crs(crs.clone())).is_err(),
            "{crs:?}"
        );
    }
    // Version 1, the mask every key shared, is refused like any version this client does not build.
    for crs in [vec![0, 1], vec![0, 3], vec![1, 0]] {
        let refused = HowlClient::from_params(&with_crs(crs.clone()))
            .err()
            .unwrap_or_else(|| panic!("{crs:?} accepted"));
        assert!(refused.contains("key-mask version"), "{refused}");
    }
    // Another parameter set is refused outright.
    let mut set_3 = params.clone();
    set_3[3] = 3;
    assert!(HowlClient::from_params(&set_3).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn set_2_reads_every_shard_as_set_1_does() {
    let notebook = Notebook::new(500);
    let total = notebook.cells.len() as u64;
    assert!(total > 2 * 2_048, "three shards");
    let mut nodes = Vec::new();
    let mut dirs = Vec::new();
    for set in [
        howl_wire::PARAM_SET_D2048_CELL256,
        howl_wire::PARAM_SET_D2048_CELL256_P16,
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        nodes.push(TestNode::start(dir.path(), &notebook, set).await);
        dirs.push(dir);
    }
    // both ends of every shard, and leaves inside each
    let positions: Vec<u32> = vec![
        0, 5, 159, 2_047, 2_048, 2_049, 3_000, 4_095, 4_096, 4_097, 5_000,
    ]
    .into_iter()
    .chain([u32::try_from(total - 1).expect("u32")])
    .collect();
    let mut reads = Vec::new();
    for node in &nodes {
        let mut reader = client(node).await;
        register(node, &mut reader).await;
        reads.push(read(node, Some(&reader), &positions, total).await);
    }
    assert_eq!(reads[0].len(), positions.len());
    assert_eq!(reads[1], reads[0], "set 2's cells are set 1's");
    for (p, cell) in positions.iter().zip(&reads[1]) {
        assert_eq!(*cell, notebook.cells[*p as usize], "leaf {p}");
    }
}
