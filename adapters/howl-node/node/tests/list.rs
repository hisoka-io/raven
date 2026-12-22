//! The public list against the chain it was read from: a full run of Howl's contracts with a
//! settlement module and a keystore failover, read through the routes.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

#[path = "../../../howl/indexer/tests/support/mod.rs"]
mod chain;
mod support;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chain::{address, Run};
use howl_indexer::{named_contract, sealed_words, RawLog, TOPIC_KEYSTORE_FAILOVER};
use howl_node::chain::{BlockLog, ChainError};
use howl_node::engine::Engine;
use howl_node::follow::{FollowError, Follower, Step};
use howl_node::http::{router, Served};
use howl_node::list::LogList;
use howl_node::NodeConfig;
use howl_wire::list::{seal, ListLog, LogPage, Position};
use howl_wire::{Answer, Body, Kind};
use raven_inspire_session::SessionStoreLimits;
use support::{FakeChain, Http};

struct Node {
    follower: Follower<FakeChain>,
    engine: Arc<Engine>,
    http: Http,
}

fn keystore(run: &Run) -> [u8; 20] {
    address(run.doc["keystore"].as_str().expect("keystore"))
}

impl Node {
    fn open(dir: &std::path::Path, run: &Run, chain: FakeChain) -> Self {
        Self::walking(dir, run, chain, howl_node::follow::WALK_BLOCKS)
    }

    fn walking(dir: &std::path::Path, run: &Run, chain: FakeChain, walk_blocks: u64) -> Self {
        let config = NodeConfig {
            data_dir: dir.to_path_buf(),
            chain_id: run.config.chain_id,
            pool: run.config.pool,
            keystore: keystore(run),
            deployment_block: run.config.deployment_block,
            max_range: 40,
            sessions: SessionStoreLimits {
                max_sessions: 4,
                ttl: Duration::from_secs(60),
            },
            param_set: howl_wire::PARAM_SET_D2048_CELL256_P16,
            seed: None,
        };
        let tuning = howl_node::Tuning {
            walk_blocks,
            ..howl_node::Tuning::default()
        };
        let (follower, engine) = howl_node::open_with(&config, chain, tuning).expect("open");
        let http = Http(router(Served::new(Arc::clone(&engine), 2)));
        Self {
            follower,
            engine,
            http,
        }
    }

    async fn step(&mut self) -> Step {
        let step = self.follower.step().await.expect("step");
        howl_node::publish(&self.follower, &self.engine, &step).expect("publish");
        step
    }

    async fn catch_up(&mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        for _ in 0..2_000 {
            let step = self.step().await;
            let idle = matches!(step, Step::Idle { .. });
            steps.push(step);
            if idle {
                return steps;
            }
        }
        panic!("never idle: {:?}", steps.last());
    }

    async fn page(&self, since: Option<Position>) -> LogPage {
        let Body::Logs(page) = self.http.answer(&path(since)).await.body else {
            panic!("logs body");
        };
        page
    }

    /// The whole list, page by page.
    async fn list(&self) -> Vec<ListLog> {
        let (mut since, mut out) = (None, Vec::new());
        loop {
            let page = self.page(since).await;
            out.extend(page.logs);
            if page.through == self.engine.view().block {
                return out;
            }
            since = Some(page.position);
        }
    }
}

fn path(since: Option<Position>) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    since.map_or_else(
        || "/howl/v1/logs".to_owned(),
        |p| {
            format!(
                "/howl/v1/logs?since={}&hash=0x{}&contracts=0x{}",
                p.block,
                hex(&p.hash),
                hex(&p.contracts)
            )
        },
    )
}

/// What an address filter over the contracts of `run` returns from `logs`, without the sealed
/// words of the pool's notes.
fn expected(run: &Run, logs: &[RawLog]) -> Vec<ListLog> {
    let mut held = vec![run.config.pool, keystore(run)];
    for log in logs.iter().filter(|log| log.address == run.config.pool) {
        held.extend(named_contract(log).expect("well formed"));
    }
    let mut out: Vec<ListLog> = logs
        .iter()
        .filter(|log| held.contains(&log.address))
        .map(|log| {
            let sealed = if log.address == run.config.pool {
                sealed_words(log)
            } else {
                0
            };
            let public = log.data.len() - 32 * sealed;
            ListLog {
                block: log.block_number,
                log_index: log.log_index,
                address: log.address,
                topics: log.topics.clone(),
                data: log.data[..public].to_vec(),
                sealed: sealed as u8,
                seal: if sealed > 0 {
                    seal(&log.data[public..])
                } else {
                    [0; 16]
                },
            }
        })
        .collect();
    out.sort_by_key(|log| (log.block, log.log_index));
    out
}

fn fake(run: &Run, head: u64) -> FakeChain {
    FakeChain::new(
        run.config.pool,
        run.config.deployment_block,
        run.logs.clone(),
        head,
    )
}

fn up_to(run: &Run, block: u64) -> Vec<RawLog> {
    let mut logs = run.logs.clone();
    logs.retain(|log| log.block_number <= block);
    logs
}

/// The keystore the pool fails over to.
fn successor(run: &Run) -> [u8; 20] {
    run.logs
        .iter()
        .find(|log| log.topics[0] == TOPIC_KEYSTORE_FAILOVER)
        .and_then(|log| named_contract(log).expect("well formed"))
        .expect("a successor")
}

fn failover_block(run: &Run) -> u64 {
    run.logs
        .iter()
        .find(|log| log.topics[0] == TOPIC_KEYSTORE_FAILOVER)
        .expect("a failover")
        .block_number
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_is_every_log_of_every_contract_the_pool_names_at_every_head() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.config.deployment_block);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    for head in run.config.deployment_block..=run.head {
        chain.set_head(head);
        node.catch_up().await;
        assert_eq!(
            node.list().await,
            expected(&run, &up_to(&run, head)),
            "head {head}"
        );
    }
    // The successor logged before the pool failed over to it, so this list was read back.
    let named: Vec<_> = run.doc["named"].as_array().expect("named").iter().collect();
    assert_eq!(named.len(), 2);

    let fresh_dir = tempfile::tempdir().expect("tempdir");
    let mut fresh = Node::open(fresh_dir.path(), &run, chain);
    fresh.catch_up().await;
    assert_eq!(fresh.list().await, node.list().await, "read in one go");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_position_reads_on_unless_a_contract_named_since_logged_before_it() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.config.deployment_block);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    let failover = failover_block(&run);
    // The successor logged long before the pool failed over to it.
    let successor = successor(&run);
    let early = quiet_log(&run, successor, run.config.deployment_block + 60);
    chain.add_logs(vec![early.clone()]);
    let logs = [run.logs.clone(), vec![early]].concat();
    let mut positions = Vec::new();
    for head in run.config.deployment_block..=run.head {
        chain.set_head(head);
        node.catch_up().await;
        let page = node.page(None).await;
        assert_eq!(page.through, head);
        let last = page.logs.last().expect("a log");
        assert_eq!(page.position.block, last.block);
        positions.push((head, page.position, page.logs));
    }
    // Long after every mark of those blocks is gone.
    chain.set_head(run.head + 600);
    node.catch_up().await;
    let whole = node.list().await;
    let named: Vec<(u64, u64)> = {
        let naming = logs
            .iter()
            .filter(|log| log.address == run.config.pool)
            .filter_map(|log| Some((named_contract(log).ok()??, log.block_number)));
        naming
            .map(|(address, block)| {
                let first = logs
                    .iter()
                    .filter(|log| log.address == address)
                    .map(|log| log.block_number)
                    .min();
                (first.unwrap_or(u64::MAX), block)
            })
            .collect()
    };
    assert!(
        named
            .iter()
            .any(|(first, block)| first < block && *block == failover),
        "no contract logged before it was named"
    );
    let (mut on, mut again) = (0, 0);
    for (head, position, held) in positions {
        let missed = named
            .iter()
            .any(|(first, named)| *first <= position.block && head < *named);
        let (status, body) = node.http.get(&path(Some(position))).await;
        if missed {
            assert_eq!(status, StatusCode::CONFLICT, "position {position:?}");
            assert_eq!(Answer::decode(&body).expect("stale").body, Body::Stale);
            again += 1;
        } else {
            assert_eq!(status, StatusCode::OK, "position {position:?}");
            let Body::Logs(page) = Answer::decode(&body).expect("page").body else {
                panic!("logs");
            };
            assert_eq!([held, page.logs].concat(), whole, "position {position:?}");
            on += 1;
        }
    }
    assert!(on > 10 && again > 0, "{on} read on, {again} start again");

    // Another block's hash, another set of contracts, a block with no log and one past the list.
    let good = node.page(None).await.position;
    let other = |change: fn(&mut Position)| {
        let mut position = good;
        change(&mut position);
        path(Some(position))
    };
    for path in [
        other(|p| p.hash[0] ^= 1),
        other(|p| p.contracts[0] ^= 1),
        other(|p| p.block += 1),
        other(|p| p.block = u64::MAX),
        other(|p| p.block = 0),
    ] {
        let (status, _) = node.http.get(&path).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
    }
    for query in [
        "since=5",
        "hash=0x00",
        "since=5&hash=0x00",
        "since=5&hash=0x00&contracts=0x00",
        "since=x&hash=y&contracts=z",
    ] {
        let (status, _) = node.http.get(&format!("/howl/v1/logs?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_reads_the_list_back_before_it_serves_one() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    let whole = node.list().await;
    drop(node);

    let mut node = Node::open(dir.path(), &run, chain.clone());
    let (status, _) = node.http.get("/howl/v1/logs").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _) = node.http.get("/howl/v1/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let mut reads = 0;
    loop {
        match node.step().await {
            Step::Listed { done: false, .. } => reads += 1,
            Step::Listed { done: true, .. } => break,
            other => panic!("{other:?}"),
        }
        let (status, _) = node.http.get("/howl/v1/logs").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "a partial list");
    }
    assert!(reads > 1, "the ranges are not cut");
    assert!(matches!(node.step().await, Step::Idle { .. }));
    assert_eq!(node.list().await, whole);
    let (status, _) = node.http.get("/howl/v1/ready").await;
    assert_eq!(status, StatusCode::OK);
    drop(node);

    // Logs that no longer give the table's leaves: the table is read again from the chain.
    let mut altered = run.logs.clone();
    let note = altered
        .iter()
        .rposition(|log| sealed_words(log) > 0)
        .expect("a note");
    altered[note].topics[2][31] ^= 1;
    chain.add_logs(vec![altered[note].clone()]);
    let mut node = Node::open(dir.path(), &run, chain);
    let steps = node.catch_up().await;
    assert!(
        steps
            .iter()
            .any(|step| matches!(step, Step::Rewound { block: None, .. })),
        "{steps:?}"
    );
    assert_eq!(node.list().await, expected(&run, &altered));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorganisation_cuts_the_list_and_the_contracts_it_named() {
    let run = Run::live();
    let failover = failover_block(&run);
    for from in [failover, failover - 3, run.head - 1] {
        let dir = tempfile::tempdir().expect("tempdir");
        let chain = fake(&run, run.config.deployment_block);
        let mut node = Node::open(dir.path(), &run, chain.clone());
        // A mark per block, so the table goes back exactly below the fork.
        for head in run.config.deployment_block..=run.head {
            chain.set_head(head);
            node.catch_up().await;
        }
        let tip = node.page(None).await;

        // The fork holds nothing after its start; the logs come back later, one block on.
        chain.fork(from, Vec::new());
        chain.set_head(run.head + 1);
        node.catch_up().await;
        let kept = up_to(&run, from - 1);
        assert_eq!(node.list().await, expected(&run, &kept), "fork at {from}");
        let (status, _) = node.http.get(&path(Some(tip.position))).await;
        assert_eq!(status, StatusCode::CONFLICT, "a position on the old fork");

        let shift = run.head + 2 - from;
        let moved: Vec<RawLog> = run
            .logs
            .iter()
            .filter(|log| log.block_number >= from)
            .map(|log| RawLog {
                block_number: log.block_number + shift,
                ..log.clone()
            })
            .collect();
        chain.add_logs(moved.clone());
        chain.set_head(run.head + shift);
        node.catch_up().await;
        assert_eq!(
            node.list().await,
            expected(&run, &[kept, moved].concat()),
            "fork at {from}, logs again"
        );
    }
}

/// A keystore log: nothing in the pool's count or roots tells when one is missing.
fn quiet_log(run: &Run, address: [u8; 20], block: u64) -> RawLog {
    let like = run
        .logs
        .iter()
        .find(|log| log.address == keystore(run))
        .expect("a keystore log");
    RawLog {
        block_number: block,
        log_index: 900,
        address,
        ..like.clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_range_backend_behind_the_tip_loses_no_log_after_a_restart() {
    let run = Run::live();
    let note = run
        .logs
        .iter()
        .rfind(|log| sealed_words(log) > 0)
        .expect("a note")
        .block_number;
    for lag in [2, 40] {
        let dir = tempfile::tempdir().expect("tempdir");
        let quiet = quiet_log(&run, keystore(&run), run.head + 1);
        let logs = [run.logs.clone(), vec![quiet]].concat();
        let head = run.head + 2;
        let chain = fake(&run, head);
        chain.add_logs(logs.clone());
        let mut node = Node::open(dir.path(), &run, chain.clone());
        node.catch_up().await;
        assert_eq!(node.list().await, expected(&run, &logs));
        let rows = node.engine.view().leaf_count;
        drop(node);

        chain.lag_ranges(lag);
        assert!(lag == 2 || head - lag < note, "no note in the lag");
        let mut node = Node::open(dir.path(), &run, chain);
        let steps = node.catch_up().await;
        assert!(
            !steps.iter().any(|s| matches!(s, Step::Rewound { .. })),
            "lag {lag}: the table was thrown away: {steps:?}"
        );
        assert_eq!(node.list().await, expected(&run, &logs), "lag {lag}");
        assert_eq!(node.engine.view().leaf_count, rows);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_that_refuses_most_calls_is_followed_and_read_back() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    // First with nothing held, then with the table held and the list to read back. A step may
    // make 20 calls, and the blocks near the head alone take over 128.
    for start in ["fresh", "restarted"] {
        let mut node = Node::open(dir.path(), &run, chain.clone());
        let mut refused = 0;
        for steps in 0.. {
            assert!(steps < 100, "{start}: not at the head after {steps} steps");
            // A while in which nothing is answered costs nothing already read.
            chain.allow_calls(0);
            for _ in 0..20 {
                assert!(node.follower.step().await.is_err());
            }
            chain.allow_calls(20);
            match node.follower.step().await {
                Ok(step) => {
                    howl_node::publish(&node.follower, &node.engine, &step).expect("publish");
                    if matches!(step, Step::Idle { .. }) {
                        break;
                    }
                }
                Err(FollowError::Chain(ChainError::Rpc { .. })) => refused += 1,
                Err(e) => panic!("{start}: {e}"),
            }
        }
        assert!(refused > 0, "{start}: no call was refused");
        assert_eq!(node.list().await, expected(&run, &run.logs), "{start}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_answer_at_the_tip_is_read_again_after_a_refused_call() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    let tip = run.head + 1;
    let quiet = quiet_log(&run, keystore(&run), tip);
    chain.add_logs(vec![quiet.clone()]);
    chain.set_head(tip);
    chain.answer_empty_once(tip);
    // The table's last block, the head, the tip's header and its logs; the count is refused.
    chain.allow_calls(4);
    let step = node.follower.step().await;
    assert!(matches!(step, Err(FollowError::Chain(_))), "{step:?}");
    chain.allow_all_calls();
    node.catch_up().await;
    let logs = [run.logs.clone(), vec![quiet]].concat();
    assert_eq!(node.list().await, expected(&run, &logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_that_failed_its_check_is_read_again_whatever_ended_the_step() {
    let run = Run::live();
    let mut noted: Vec<u64> = run
        .logs
        .iter()
        .filter(|log| log.address == run.config.pool && howl_indexer::inserts_leaf(log))
        .map(|log| log.block_number)
        .collect();
    noted.dedup();
    let skipped = noted[noted.len() - 3];
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.config.deployment_block);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    // A block at a time, so the next step reads all that is left.
    for head in run.config.deployment_block..skipped {
        chain.set_head(head);
        node.catch_up().await;
    }
    chain.set_head(run.head);
    chain.answer_empty_once(skipped);
    // The table's last block, the head, two calls a block and the count; the next is refused.
    let blocks = usize::try_from(run.head - skipped + 1).expect("blocks");
    assert!(blocks <= 40, "more than one read");
    chain.allow_calls(2 + 2 * blocks + 1);
    let step = node.follower.step().await;
    assert!(matches!(step, Err(FollowError::Chain(_))), "{step:?}");
    chain.allow_all_calls();
    let steps = node.catch_up().await;
    assert!(
        !steps.iter().any(|s| matches!(s, Step::Rewound { .. })),
        "{steps:?}"
    );
    assert_eq!(node.list().await, expected(&run, &run.logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_read_back_short_of_a_note_once_leaves_the_table_as_it_is() {
    let run = Run::live();
    let noted = run
        .logs
        .iter()
        .rfind(|log| {
            log.address == run.config.pool
                && howl_indexer::inserts_leaf(log)
                && log.block_number + 10 < run.head
        })
        .expect("a note")
        .block_number;
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    // Walked from its first block on, so no range read comes between the two reads of the list.
    let mut node = Node::walking(dir.path(), &run, chain.clone(), 1_000);
    node.catch_up().await;
    drop(node);
    chain.answer_empty_once(noted);
    let mut node = Node::walking(dir.path(), &run, chain, 1_000);
    let steps = node.catch_up().await;
    assert!(steps.contains(&Step::Moved), "never short: {steps:?}");
    assert!(
        !steps.iter().any(|s| matches!(s, Step::Rewound { .. })),
        "{steps:?}"
    );
    assert_eq!(node.list().await, expected(&run, &run.logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_range_that_lacked_the_genesis_leaf_once_is_read_again() {
    let run = Run::live();
    let genesis = run
        .logs
        .iter()
        .find(|log| log.address == run.config.pool && howl_indexer::inserts_leaf(log))
        .expect("the genesis leaf")
        .block_number;
    assert!(genesis + howl_node::follow::WALK_BLOCKS < run.head);
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    chain.answer_empty_once(genesis);
    let mut node = Node::open(dir.path(), &run, chain);
    node.catch_up().await;
    assert_eq!(node.list().await, expected(&run, &run.logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_far_behind_costs_neither_the_table_nor_the_list() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    let whole = node.list().await;
    for head in [run.head - 40, 0] {
        for start in ["running", "restarted"] {
            chain.set_head(head);
            if start == "restarted" {
                drop(node);
                node = Node::open(dir.path(), &run, chain.clone());
            }
            for _ in 0..30 {
                let step = node.step().await;
                assert!(matches!(step, Step::Moved), "{start} at {head}: {step:?}");
            }
            chain.set_head(run.head);
            let steps = node.catch_up().await;
            assert!(
                !steps.iter().any(|s| matches!(s, Step::Rewound { .. })),
                "{start} at {head}: {steps:?}"
            );
            assert_eq!(node.list().await, whole, "{start} at {head}");
        }
    }
    // With nothing held, a head below the first block to read is no head to be at.
    let empty = tempfile::tempdir().expect("tempdir");
    chain.set_head(0);
    let mut node = Node::open(empty.path(), &run, chain);
    let step = node.step().await;
    assert!(matches!(step, Step::Moved), "{step:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replica_behind_now_and_then_does_not_keep_the_node_from_the_head() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    for steps in 1.. {
        assert!(steps < 200, "not at the head after {steps} steps");
        chain.allow_calls(20);
        chain.lag_headers(u64::from(steps % 3 == 0));
        match node.follower.step().await {
            Ok(step) => {
                howl_node::publish(&node.follower, &node.engine, &step).expect("publish");
                if matches!(step, Step::Idle { .. }) {
                    break;
                }
            }
            Err(FollowError::Chain(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(node.list().await, expected(&run, &run.logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_header_missing_below_the_head_is_waited_for() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, run.head);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    chain.lag_headers(1);
    let step = node.step().await;
    assert!(matches!(step, Step::Moved), "{step:?}");
    chain.lag_headers(0);
    let steps = node.catch_up().await;
    assert!(
        !steps.iter().any(|s| matches!(s, Step::Rewound { .. })),
        "{steps:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contract_named_at_the_tip_is_read_through_it() {
    let run = Run::live();
    let failover = failover_block(&run);
    let successor = successor(&run);
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = fake(&run, failover - 1);
    let quiet = quiet_log(&run, successor, failover - 1);
    chain.add_logs(vec![quiet.clone()]);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    chain.lag_ranges(2);
    chain.set_head(failover);
    node.catch_up().await;
    let logs = [up_to(&run, failover), vec![quiet]].concat();
    assert_eq!(node.list().await, expected(&run, &logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_that_was_down_is_read_in_full_ranges_again() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let head = run.head + 2_000;
    let chain = fake(&run, head);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    drop(node);

    let mut node = Node::open(dir.path(), &run, chain.clone());
    chain.take_range_reads();
    chain.set_ranges_down(true);
    for _ in 0..20 {
        node.follower.step().await.expect_err("down");
    }
    assert_eq!(chain.take_range_reads(), 20, "one read a step while down");
    chain.set_ranges_down(false);
    node.catch_up().await;
    // 40-block ranges over the whole chain, and once more for the named contracts.
    let reads = chain.take_range_reads();
    assert!(reads < 4 * 2_200 / 40, "{reads} range reads");

    // Refused for its size, a range shrinks and then grows again.
    drop(node);
    chain.cap_logs(20);
    let mut node = Node::open(dir.path(), &run, chain.clone());
    node.catch_up().await;
    assert!(chain.refused_reads() > 0);
    let reads = chain.take_range_reads();
    assert!(reads < 600, "{reads} range reads");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_lost_its_endpoint_stops_serving_the_list() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = Node::open(dir.path(), &run, fake(&run, run.head));
    let mut limits = howl_node::limit::Limits::new(2);
    limits.stale_after = Duration::from_millis(300);
    node.http = Http(router(Served::with_limits(
        Arc::clone(&node.engine),
        limits,
    )));
    node.catch_up().await;
    assert_eq!(node.list().await, expected(&run, &run.logs));
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (status, _) = node.http.get("/howl/v1/logs").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    node.catch_up().await;
    assert_eq!(node.list().await, expected(&run, &run.logs));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_table_below_the_first_block_starts_again() {
    let run = Run::live();
    let dir = tempfile::tempdir().expect("tempdir");
    let first = run.config.deployment_block;
    let mut early = Run::live();
    early.config.deployment_block = 1;
    let chain = fake(&run, first - 5);
    let mut node = Node::open(dir.path(), &early, chain.clone());
    node.catch_up().await;
    drop(node);
    chain.set_head(run.head);
    let mut node = Node::open(dir.path(), &run, chain);
    node.catch_up().await;
    assert_eq!(node.list().await, expected(&run, &run.logs));
}

fn placed(log: &RawLog) -> BlockLog {
    BlockLog {
        log: log.clone(),
        block_hash: [log.block_number as u8; 32],
    }
}

#[test]
fn pages_end_at_blocks_and_join_into_the_list() {
    let run = Run::live();
    let logs: Vec<BlockLog> = run.logs.iter().map(placed).collect();
    let mut list = LogList::new(run.config.pool, keystore(&run), run.config.deployment_block);
    // Twice, backwards, and with a stranger's log.
    let mut stranger = logs[0].clone();
    stranger.log.address = [0xee; 20];
    let mut mixed: Vec<BlockLog> = logs.iter().rev().cloned().collect();
    mixed.extend(logs.clone());
    mixed.push(stranger);
    list.extend(run.head, &mixed).expect("extends");
    let whole = expected(&run, &run.logs);
    let tip = [run.head as u8; 32];
    for limit in [1, 700, 5_000, usize::MAX] {
        let (mut since, mut joined, mut pages) = (None, Vec::new(), 0);
        loop {
            let page = list.page(since, tip, limit);
            assert_eq!(page.logs.last().expect("a log").block, page.position.block);
            joined.extend(page.logs);
            pages += 1;
            assert_eq!(page.through_hash, [page.through as u8; 32]);
            assert!(list.continues(&page.position), "cut at {}", page.through);
            if page.through == run.head {
                break;
            }
            assert_eq!(page.position.block, page.through);
            since = Some(page.position);
        }
        assert_eq!(joined, whole, "limit {limit}");
        assert_eq!(
            pages == 1,
            limit == usize::MAX,
            "limit {limit}: {pages} pages"
        );
    }
    let answer = Answer {
        param_set: 2,
        leaf_count: 1,
        block: run.head,
        root: [0; 32],
        saved_leaf_count: 0,
        body: Body::Logs(list.page(None, tip, usize::MAX)),
    };
    assert_eq!(answer.header().kind, Kind::Logs);
    assert_eq!(Answer::decode(&answer.encode()), Ok(answer));
}
