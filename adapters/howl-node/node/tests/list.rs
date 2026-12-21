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
use howl_node::chain::BlockLog;
use howl_node::engine::Engine;
use howl_node::follow::{Follower, Step};
use howl_node::http::{router, Served};
use howl_node::list::LogList;
use howl_node::NodeConfig;
use howl_wire::list::{ListLog, LogPage};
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
        let (follower, engine) = howl_node::open(&config, chain).expect("open");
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

    async fn page(&self, since: Option<(u64, [u8; 32])>) -> Answer {
        self.http.answer(&path(since)).await
    }

    /// The whole list, page by page.
    async fn list(&self) -> Vec<ListLog> {
        let (mut since, mut out) = (None, Vec::new());
        loop {
            let answer = self.page(since).await;
            let Body::Logs(LogPage {
                through,
                through_hash,
                logs,
            }) = answer.body
            else {
                panic!("logs body");
            };
            out.extend(logs);
            if through == answer.block {
                return out;
            }
            since = Some((through, through_hash));
        }
    }
}

fn path(since: Option<(u64, [u8; 32])>) -> String {
    since.map_or_else(
        || "/howl/v1/logs".to_owned(),
        |(block, hash)| {
            let hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            format!("/howl/v1/logs?since={block}&hash=0x{hash}")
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
            ListLog {
                block: log.block_number,
                log_index: log.log_index,
                address: log.address,
                topics: log.topics.clone(),
                data: log.data[..log.data.len() - 32 * sealed].to_vec(),
                sealed: sealed as u8,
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
    let mut positions = Vec::new();
    for head in run.config.deployment_block..=run.head {
        chain.set_head(head);
        node.catch_up().await;
        let answer = node.page(None).await;
        let Body::Logs(page) = answer.body else {
            panic!("logs");
        };
        assert_eq!((page.through, answer.block), (head, head));
        positions.push((page.through, page.through_hash, page.logs));
    }
    let whole = node.list().await;
    let named: Vec<(u64, u64)> = {
        let successor = run
            .logs
            .iter()
            .filter(|log| log.address == run.config.pool)
            .filter_map(|log| Some((named_contract(log).ok()??, log.block_number)));
        successor
            .map(|(address, block)| {
                let first = run
                    .logs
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
    for (block, hash, held) in positions {
        let missed = named
            .iter()
            .any(|(first, named)| *first <= block && block < *named);
        let (status, body) = node.http.get(&path(Some((block, hash)))).await;
        if missed {
            assert_eq!(status, StatusCode::CONFLICT, "position {block}");
            assert_eq!(Answer::decode(&body).expect("stale").body, Body::Stale);
            again += 1;
        } else {
            assert_eq!(status, StatusCode::OK, "position {block}");
            let Body::Logs(page) = Answer::decode(&body).expect("page").body else {
                panic!("logs");
            };
            assert_eq!([held, page.logs].concat(), whole, "position {block}");
            on += 1;
        }
    }
    assert!(on > 10 && again > 0, "{on} read on, {again} start again");

    // A hash of another block, a block past the list and one before it.
    for (block, hash) in [(run.head, [9; 32]), (run.head + 1, [9; 32]), (0, [9; 32])] {
        let (status, _) = node.http.get(&path(Some((block, hash)))).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    for query in [
        "since=5",
        "hash=0x00",
        "since=5&hash=0x00",
        "since=x&hash=y",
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
    assert_eq!(node.list().await, whole);
    assert!(matches!(node.step().await, Step::Idle { .. }));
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
        let answer = node.page(None).await;
        let Body::Logs(tip) = answer.body else {
            panic!("logs");
        };

        // The fork holds nothing after its start; the logs come back later, one block on.
        chain.fork(from, Vec::new());
        chain.set_head(run.head + 1);
        node.catch_up().await;
        let kept = up_to(&run, from - 1);
        assert_eq!(node.list().await, expected(&run, &kept), "fork at {from}");
        let (status, _) = node
            .http
            .get(&path(Some((tip.through, tip.through_hash))))
            .await;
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
            if let Some(last) = page.logs.last() {
                assert!(last.block <= page.through);
            }
            joined.extend(page.logs);
            pages += 1;
            assert_eq!(page.through_hash, [page.through as u8; 32]);
            assert!(list.continues(page.through, &page.through_hash, &[(run.head, tip)]));
            if page.through == run.head {
                break;
            }
            since = Some(page.through);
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
