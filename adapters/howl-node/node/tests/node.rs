//! The node end to end: a chain followed in-process, read back through the routes.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

#[path = "../../../howl/indexer/tests/support/mod.rs"]
mod chain;
mod support;
#[path = "../../../howl/indexer/tests/support/wallet.rs"]
mod wallet;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chain::{Fixture, Rng};
use howl_indexer::{RawLog, TOPIC_CHECKPOINT_SAVED, TOPIC_LEAF_INSERTED};
use howl_node::engine::Engine;
use howl_node::follow::{Follower, Step};
use howl_node::http::{router, Served};
use howl_node::NodeConfig;
use howl_prefix_feed::{PrefixIndex, Segment};
use howl_record::{decode, CELL_BYTES};
use howl_store::ROWS_PER_SHARD;
use howl_wire::tree::{fold, Node, TreeView, BLOCK_LEAVES};
use howl_wire::{Answer, Body, Kind};
use raven_inspire_session::SessionStoreLimits;
use support::{
    extend, extend_saving, fixture_tree, root_of, scalar, FakeChain, Http, LeanTree, Reader,
};

struct TestNode {
    follower: Follower<FakeChain>,
    engine: Arc<Engine>,
    http: Http,
}

fn config(dir: &std::path::Path, fixture: &Fixture, ttl: Duration) -> NodeConfig {
    NodeConfig {
        data_dir: dir.to_path_buf(),
        chain_id: fixture.chain_id,
        pool: fixture.pool,
        deployment_block: fixture.first_block,
        max_range: 40,
        sessions: SessionStoreLimits {
            max_sessions: 64,
            ttl,
        },
        param_set: howl_wire::PARAM_SET_D2048_CELL256,
        seed: Some([7; 32]),
    }
}

impl TestNode {
    fn start(dir: &std::path::Path, fixture: &Fixture, chain: FakeChain) -> Self {
        Self::start_with(config(dir, fixture, Duration::from_secs(3_600)), chain)
    }

    fn start_with(config: NodeConfig, chain: FakeChain) -> Self {
        Self::start_tuned(config, chain, howl_node::Tuning::default())
    }

    fn start_tuned(config: NodeConfig, chain: FakeChain, tuning: howl_node::Tuning) -> Self {
        let (follower, engine) = howl_node::open_with(&config, chain, tuning).expect("open");
        let http = Http(router(Served::new(Arc::clone(&engine), 4)));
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

    /// Step until the table is at the head; the steps taken.
    async fn catch_up(&mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        loop {
            // A follower that never settles is a defect, not a slow test.
            assert!(
                steps.len() < 5_000,
                "no idle step after {} steps",
                steps.len()
            );
            let step = self.step().await;
            let idle = matches!(step, Step::Idle { .. });
            steps.push(step);
            if idle {
                return steps;
            }
        }
    }

    async fn sync(&self) -> Answer {
        self.http.answer("/howl/v1/sync?since=0&upper=0").await
    }

    /// Step until idle, taking refused steps as retries; the errors seen.
    async fn settle(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        for _ in 0..64 {
            match self.follower.step().await {
                Ok(step) => {
                    howl_node::publish(&self.follower, &self.engine, &step).expect("publish");
                    if matches!(step, Step::Idle { .. }) {
                        return errors;
                    }
                }
                Err(e) => {
                    howl_node::publish_failed(&self.follower, &self.engine, &e).expect("publish");
                    errors.push(e.to_string());
                }
            }
        }
        panic!(
            "no idle step; refused {} times: {:?}",
            errors.len(),
            errors.last()
        );
    }
}

/// Every root the pool saved in `logs`, by the count it covers: `LeafInserted(i)` covers
/// `i + 1` leaves, `CheckpointSaved` names its count.
fn chain_roots(pool: [u8; 20], logs: &[RawLog]) -> HashMap<u64, [u8; 32]> {
    let count = |word: &[u8]| u64::from_be_bytes(word[24..32].try_into().expect("8"));
    logs.iter()
        .filter(|log| log.address == pool)
        .filter_map(|log| match log.topics.first() {
            Some(&TOPIC_LEAF_INSERTED) => Some((
                count(&log.topics[1]) + 1,
                log.data[32..64].try_into().expect("32"),
            )),
            Some(&TOPIC_CHECKPOINT_SAVED) => Some((count(&log.data), log.topics[1])),
            _ => None,
        })
        .collect()
}

/// The path of leaf `index` at count `n`, built only from what the routes return.
async fn path_from_routes(http: &Http, index: u64, n: u64) -> (Node, howl_wire::tree::Path) {
    let block = |b: u64| format!("/howl/v1/block/{b}");
    let Body::Block(own) = http.answer(&block(index / BLOCK_LEAVES)).await.body else {
        panic!("block");
    };
    let Body::Block(tail) = http
        .answer(&block(n.saturating_sub(1) / BLOCK_LEAVES))
        .await
        .body
    else {
        panic!("block");
    };
    let Body::Upper(upper) = http.answer("/howl/v1/upper?since=0").await.body else {
        panic!("upper");
    };
    let own = own.nodes();
    let view = TreeView {
        n,
        upper: &upper.list(),
        tail: &tail.nodes(),
    };
    let path = view.path(index, &own).expect("path");
    (own[(index % BLOCK_LEAVES) as usize], path)
}

fn wallet_positions(
    fixture: &Fixture,
    segment: &howl_wire::PrefixSegment,
) -> Vec<(usize, Vec<u64>)> {
    fixture
        .wallets
        .iter()
        .enumerate()
        .map(|(w, owner)| {
            let mut index = PrefixIndex::new();
            index
                .absorb(&Segment {
                    base: segment.base,
                    next: segment.next,
                    rows: &segment.rows,
                })
                .expect("absorb");
            let tags = wallet::candidate_tags(
                &owner.sk_view,
                owner.self_keys.len() as u64,
                owner.incoming_keys.len() as u64,
            );
            (
                w,
                index.matches(&tags, 0).iter().map(|m| m.position).collect(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn wallets_find_open_and_prove_their_notes_on_the_fixture_chain() {
    let fixture = Fixture::load();
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        fixture.logs.clone(),
        fixture.first_block,
    );
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    let mut head = fixture.first_block;
    while head < fixture.head {
        head = (head + 5).min(fixture.head);
        chain.set_head(head);
        node.catch_up().await;
        // Every answer's reads agree: the feed holds the header's leaf count.
        let sync = node.sync().await;
        let Body::Sync {
            prefixes,
            newest,
            upper,
        } = &sync.body
        else {
            panic!("sync");
        };
        assert_eq!(prefixes.next, sync.leaf_count);
        assert_eq!(upper.next, sync.leaf_count / BLOCK_LEAVES);
        assert_eq!(
            newest.nodes().len() as u64,
            (sync.leaf_count + BLOCK_LEAVES - 1) % BLOCK_LEAVES + 1
        );
        assert_eq!(sync.block, head);
        let view = TreeView {
            n: sync.leaf_count,
            upper: &upper.list(),
            tail: &newest.nodes(),
        };
        assert_eq!(
            view.root().expect("root"),
            sync.root,
            "the header's root is its leaves'"
        );
    }

    let sync = node.sync().await;
    assert_eq!(sync.leaf_count, fixture.leaf_count);
    assert_eq!(sync.root, fixture.root);
    let Body::Sync {
        prefixes, newest, ..
    } = &sync.body
    else {
        panic!("sync");
    };
    assert_eq!(
        prefixes.rows,
        fixture.prefix_feed(),
        "the feed is the fixture's, row for row"
    );
    let commitments: Vec<u8> = fixture.leaves.iter().flat_map(|l| l.commitment).collect();
    assert_eq!(newest.leaves, commitments);

    let roots = chain_roots(fixture.pool, &fixture.logs);
    let mut session = Reader::new(&node.http, 1).await;
    session.register(&node.http).await;
    let mut inline = Reader::new(&node.http, 2).await;
    let mut found = 0;
    for (w, positions) in wallet_positions(&fixture, prefixes) {
        let mut owned: Vec<u64> = fixture.wallets[w]
            .owned_leaves
            .iter()
            .map(|&l| u64::from(l))
            .collect();
        owned.sort_unstable();
        assert_eq!(positions, owned, "{}", fixture.wallets[w].label);
        for chunk in positions.chunks(howl_wire::LADDER_CAP) {
            let (answer, by_handle) = session.fetch(&node.http, chunk, sync.leaf_count).await;
            assert_eq!(answer.leaf_count, sync.leaf_count);
            let (_, by_key) = inline.fetch(&node.http, chunk, sync.leaf_count).await;
            assert_eq!(by_handle, by_key, "both key modes read the same cells");
            for (&position, cell) in chunk.iter().zip(&by_handle) {
                let expected = fixture.leaves[position as usize]
                    .cell
                    .as_ref()
                    .expect("a note");
                assert_eq!(cell, expected, "cell {position}");
                assert_eq!(
                    u64::from(decode(cell).expect("decodes").leaf_index),
                    position
                );
                found += 1;
            }
        }
        let mut rng = Rng(w as u64 + 11);
        for &index in &positions {
            let mut counts = vec![index + 1, fixture.leaf_count];
            counts.push(index + 1 + rng.below(fixture.leaf_count - index));
            for n in counts {
                let (leaf, path) = path_from_routes(&node.http, index, n).await;
                assert_eq!(path.root, roots[&n], "root at {n}");
                assert_eq!(
                    fold(&leaf, index, &path.siblings).expect("fold"),
                    roots[&n],
                    "leaf {index} at {n}"
                );
            }
        }
    }
    assert!(found >= 10, "the fixture's wallets own notes");
}

/// The fixture, then synthetic notes past several blocks and shards.
fn long_chain(
    fixture: &Fixture,
    blocks: u64,
    per_block: u64,
    seed: u64,
) -> (Vec<RawLog>, Vec<Node>, u64) {
    let (mut tree, mut leaves) = fixture_tree(fixture);
    let ext = extend(
        fixture.pool,
        &mut tree,
        fixture.head + 1,
        blocks,
        per_block,
        seed,
    );
    let mut logs = fixture.logs.clone();
    logs.extend(ext.logs);
    leaves.extend(ext.leaves);
    (logs, leaves, ext.last_block)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cold_catch_up_reads_in_frames_and_needs_no_old_state() {
    let fixture = Fixture::load();
    // More leaves than two frames, most of them deeper than the walk.
    let (logs, leaves, last) = long_chain(&fixture, 300, 512, 0xc01d);
    assert!(leaves.len() > 2 * howl_store::MAX_BATCH_ROWS);
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
    chain.keep_state_for(howl_node::follow::WALK_BLOCKS);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    config.max_range = 2_000;
    let mut node = TestNode::start_with(config, chain.clone());
    let steps = node.catch_up().await;
    for step in &steps {
        match step {
            Step::Read { leaves, .. } => {
                assert!(leaves.end - leaves.start <= howl_store::MAX_BATCH_ROWS as u64);
            }
            Step::Idle { .. } => {}
            other => panic!("a cold catch-up stepped {other:?}"),
        }
    }
    // A read past the frame is cut before its roots are checked, and the next one shrinks.
    assert!(
        chain.largest_read() <= 2 * howl_store::MAX_BATCH_ROWS,
        "one read returned {} leaves",
        chain.largest_read()
    );
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

/// Step until a step fails with a gap; the rewinds taken and that error.
async fn until_gap(node: &mut TestNode) -> (usize, howl_node::follow::FollowError) {
    let mut rewinds = 0;
    for _ in 0..200 {
        match node.follower.step().await {
            Ok(step) => {
                howl_node::publish(&node.follower, &node.engine, &step).expect("publish");
                if matches!(step, Step::Rewound { .. }) {
                    rewinds += 1;
                }
            }
            Err(e) => {
                howl_node::publish_failed(&node.follower, &node.engine, &e).expect("publish");
                if matches!(e, howl_node::follow::FollowError::Gap { .. }) {
                    return (rewinds, e);
                }
            }
        }
    }
    panic!("no gap after 200 steps and {rewinds} rewinds");
}

/// The fixture chain and 12 blocks of one leaf each, a root saved every 4, with leaf
/// `fixture.leaf_count + unreadable` emitted under a signature this build does not decode; that
/// note as the pool emitted it, and the leaves.
fn with_unreadable(fixture: &Fixture, unreadable: u64) -> (Vec<RawLog>, RawLog, Vec<Node>, u64) {
    let (mut tree, mut leaves) = fixture_tree(fixture);
    let ext = extend_saving(fixture.pool, &mut tree, fixture.head + 1, 12, 1, 0x9a9, 4);
    let leaf = fixture.leaf_count + unreadable;
    let mut logs = fixture.logs.clone();
    let mut good = None;
    logs.extend(ext.logs.iter().cloned().map(|mut log| {
        if log.topics.len() > 2 && log.topics[1][24..] == leaf.to_be_bytes() {
            good = Some(log.clone());
            log.topics[0] = [0x5a; 32];
        }
        log
    }));
    leaves.extend(ext.leaves);
    (logs, good.expect("the note"), leaves, ext.last_block)
}

/// One step, published whether it read or failed; then the table served is the store's, a prefix
/// of `leaves`.
async fn gap_step(
    node: &mut TestNode,
    leaves: &[Node],
) -> Result<Step, howl_node::follow::FollowError> {
    let step = node.follower.step().await;
    match &step {
        Ok(step) => howl_node::publish(&node.follower, &node.engine, step).expect("publish"),
        Err(e) => howl_node::publish_failed(&node.follower, &node.engine, e).expect("publish"),
    }
    let served = node.sync().await;
    let n = usize::try_from(served.leaf_count).expect("count");
    assert_eq!(
        served.leaf_count,
        node.follower.store().leaf_count(),
        "served vs held"
    );
    assert_eq!(
        served.root,
        root_of(&leaves[..n.min(leaves.len())]),
        "a non-prefix at {n}"
    );
    step
}

/// The table holds fewer than `leaf` leaves and its newest mark is before `block`.
fn stands_before(node: &TestNode, leaf: u64, block: u64) {
    let store = node.follower.store();
    assert!(
        store.leaf_count() < leaf,
        "the table holds {}",
        store.leaf_count()
    );
    let newest = store.marks().last().expect("a mark");
    assert!(
        newest.block < block,
        "the table stands at block {}",
        newest.block
    );
}

/// Stopped at `leaf`, whose note sits in `block`: every step names it, and the table stands
/// before that block with every leaf below the gap.
async fn stopped_before(node: &mut TestNode, leaf: u64, block: u64) {
    use howl_node::follow::FollowError;
    for _ in 0..3 {
        let step = node.follower.step().await;
        assert!(
            matches!(&step, Err(FollowError::Gap { leaf: l, .. }) if *l == leaf),
            "{step:?}"
        );
    }
    let store = node.follower.store();
    assert!(
        store.leaf_count() < leaf,
        "the table holds {}",
        store.leaf_count()
    );
    let newest = store.marks().last().expect("a mark");
    assert!(
        newest.block < block,
        "the table stands at block {}",
        newest.block
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_note_this_build_cannot_read_stops_the_follower_at_its_leaf() {
    use howl_node::follow::FollowError;
    let fixture = Fixture::load();
    // Mid-stream, the next leaf exposes the gap; at the tail, the root saved over it does.
    for unreadable in [5u64, 11] {
        let (logs, good, leaves, last) = with_unreadable(&fixture, unreadable);
        let leaf = fixture.leaf_count + unreadable;
        let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
        let (rewinds, e) = until_gap(&mut node).await;
        assert!(
            matches!(e, FollowError::Gap { leaf: l, .. } if l == leaf),
            "leaf {leaf}: {e}"
        );
        assert!(
            rewinds <= 2,
            "{rewinds} rewinds before the gap stopped the follower"
        );
        stopped_before(&mut node, leaf, good.block_number).await;
        // The log source serves the note: the table follows on, with no restart.
        chain.add_logs(vec![good]);
        assert!(node.settle().await.is_empty());
        assert_eq!(
            (node.sync().await.leaf_count, node.sync().await.root),
            (leaves.len() as u64, root_of(&leaves))
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follower_stopped_at_a_gap_and_restarted_stops_before_it_and_heals_once_served() {
    use howl_node::follow::FollowError;
    let fixture = Fixture::load();
    let (logs, good, leaves, last) = with_unreadable(&fixture, 5);
    let leaf = fixture.leaf_count + 5;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    until_gap(&mut node).await;
    drop(node);
    // After a restart the range starts small and reads up to the note's own block before the
    // next leaf shows the gap: it goes back once, below the leaf's block, and stops there.
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    let (rewinds, e) = until_gap(&mut node).await;
    assert!(
        matches!(e, FollowError::Gap { leaf: l, .. } if l == leaf),
        "{e}"
    );
    assert!(rewinds <= 1, "{rewinds} rewinds after the restart");
    stopped_before(&mut node, leaf, good.block_number).await;
    chain.add_logs(vec![good]);
    assert!(node.settle().await.is_empty());
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follower_stopped_at_a_gap_follows_a_fork_that_gives_the_leaf() {
    let fixture = Fixture::load();
    let (logs, good, leaves, last) = with_unreadable(&fixture, 5);
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs.clone(), last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    until_gap(&mut node).await;
    // The chain reorganises from the note's block onto blocks whose logs this build reads.
    let from = good.block_number;
    let mut fork: Vec<RawLog> = logs
        .iter()
        .filter(|l| l.block_number >= from)
        .cloned()
        .collect();
    for log in &mut fork {
        if (log.block_number, log.log_index) == (good.block_number, good.log_index) {
            *log = good.clone();
        }
    }
    chain.fork(from, fork);
    assert!(node.settle().await.is_empty());
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

/// Step until idle; the rewinds taken and the errors seen.
async fn settle_counting(node: &mut TestNode) -> (usize, Vec<String>) {
    let mut rewinds = 0;
    let mut errors = Vec::new();
    for _ in 0..64 {
        match node.follower.step().await {
            Ok(step) => {
                howl_node::publish(&node.follower, &node.engine, &step).expect("publish");
                match step {
                    Step::Idle { .. } => return (rewinds, errors),
                    Step::Rewound { .. } => rewinds += 1,
                    _ => {}
                }
            }
            Err(e) => {
                howl_node::publish_failed(&node.follower, &node.engine, &e).expect("publish");
                errors.push(e.to_string());
            }
        }
    }
    panic!("no idle step; {rewinds} rewinds, errors {errors:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_block_reads_stop_before_the_gap_and_read_through_it_once_served() {
    use howl_node::follow::FollowError;
    let fixture = Fixture::load();
    let (logs, good, leaves, last) = with_unreadable(&fixture, 5);
    let leaf = fixture.leaf_count + 5;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    // One block a read: a read can end on the leaf below the gap, or on the gap's own block.
    config.max_range = 1;
    let mut node = TestNode::start_with(config, chain.clone());
    let (rewinds, e) = until_gap(&mut node).await;
    assert!(
        matches!(e, FollowError::Gap { leaf: l, .. } if l == leaf),
        "{e}"
    );
    assert!(
        rewinds <= 1,
        "{rewinds} rewinds before the gap stopped the follower"
    );
    stopped_before(&mut node, leaf, good.block_number).await;
    chain.add_logs(vec![good]);
    let (rewinds, errors) = settle_counting(&mut node).await;
    assert_eq!((rewinds, errors), (0, Vec::<String>::new()));
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_an_endpoint_cuts_short_stop_before_the_gap_and_heal_once_served() {
    use howl_node::follow::FollowError;
    let fixture = Fixture::load();
    let (logs, good, leaves, last) = with_unreadable(&fixture, 5);
    let leaf = fixture.leaf_count + 5;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, fixture.head);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    // From here the endpoint answers at most 3 logs a read, so a read from below the gap is cut
    // short of the block that showed it, and may end on the leaf below the gap.
    chain.cap_logs(3);
    chain.set_head(last);
    // Every step: the table serves a prefix of the chain, and a Gap leaves it before the
    // leaf's block.
    let mut gaps = 0;
    for _ in 0..40 {
        if let Err(e) = gap_step(&mut node, &leaves).await {
            assert!(
                matches!(e, FollowError::Gap { leaf: l, .. } if l == leaf),
                "{e}"
            );
            gaps += 1;
            stands_before(&node, leaf, good.block_number);
        }
    }
    assert!(gaps > 0, "the cap never stopped the follower at the gap");
    chain.add_logs(vec![good]);
    node.settle().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

/// The fixture chain with `with_unreadable`'s 12 blocks under `seed`: two seeds give two forks
/// with different notes at the same positions, leaf `fixture.leaf_count + 5` unreadable in both.
fn unreadable_fork(fixture: &Fixture, seed: u64) -> (Vec<RawLog>, Vec<Node>) {
    let (mut tree, mut leaves) = fixture_tree(fixture);
    let ext = extend_saving(fixture.pool, &mut tree, fixture.head + 1, 12, 1, seed, 4);
    let leaf = fixture.leaf_count + 5;
    let logs = ext
        .logs
        .iter()
        .cloned()
        .map(|mut log| {
            if log.topics.len() > 2 && log.topics[1][24..] == leaf.to_be_bytes() {
                log.topics[0] = [0x5a; 32];
            }
            log
        })
        .collect();
    leaves.extend(ext.leaves);
    (logs, leaves)
}

/// A follower that saw the gap at leaf k once, then read from below k with a head on leaf k's
/// own block (or a walk past it with `deep`): it holds k leaves, its newest mark on that block.
async fn cut_on_the_leaf_block(
    dir: &std::path::Path,
    fixture: &Fixture,
    deep: bool,
) -> (TestNode, FakeChain, RawLog, Vec<Node>, u64) {
    let (logs, good, leaves, last) = with_unreadable(fixture, 5);
    let leaf = fixture.leaf_count + 5;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, fixture.head);
    let tuning = if deep {
        shallow()
    } else {
        howl_node::Tuning::default()
    };
    let mut node = TestNode::start_tuned(
        config(dir, fixture, Duration::from_secs(3_600)),
        chain.clone(),
        tuning,
    );
    assert!(node.settle().await.is_empty());
    chain.set_head(last);
    let mut sighted = false;
    for _ in 0..20 {
        if matches!(gap_step(&mut node, &leaves).await, Ok(Step::Rewound { .. })) {
            sighted = true;
            break;
        }
    }
    assert!(sighted, "the gap was never seen");
    chain.set_head(good.block_number + if deep { 2 } else { 0 });
    for _ in 0..6 {
        let _ = gap_step(&mut node, &leaves).await;
        if node.follower.store().leaf_count() == leaf {
            break;
        }
    }
    let newest = *node.follower.store().marks().last().expect("a mark");
    assert_eq!(
        node.follower.store().leaf_count(),
        leaf,
        "precondition: k leaves held"
    );
    assert!(
        newest.block >= good.block_number,
        "precondition: a mark on the leaf's block"
    );
    chain.set_head(last);
    (node, chain, good, leaves, leaf)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_table_on_the_leaf_block_goes_back_below_it_before_the_gap_and_heals_once_served() {
    use howl_node::follow::FollowError;
    let fixture = Fixture::load();
    for deep in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut node, chain, good, leaves, leaf) =
            cut_on_the_leaf_block(dir.path(), &fixture, deep).await;
        let step = gap_step(&mut node, &leaves).await;
        assert!(
            matches!(&step, Err(FollowError::Gap { leaf: l, rewound: Some(_), .. }) if *l == leaf),
            "deep={deep}: {step:?}"
        );
        stands_before(&node, leaf, good.block_number);
        chain.add_logs(vec![good]);
        let (_, errors) = settle_counting(&mut node).await;
        assert!(errors.is_empty(), "deep={deep}: {errors:?}");
        let served = node.sync().await;
        assert_eq!(
            (served.leaf_count, served.root),
            (leaves.len() as u64, root_of(&leaves)),
            "deep={deep}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_with_the_table_on_the_leaf_block_stops_before_it_and_heals_once_served() {
    let fixture = Fixture::load();
    let dir = tempfile::tempdir().expect("tempdir");
    let (node, chain, good, leaves, leaf) =
        cut_on_the_leaf_block(dir.path(), &fixture, false).await;
    drop(node);
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    let (rewinds, _) = until_gap(&mut node).await;
    assert!(rewinds <= 1, "{rewinds} rewinds after the restart");
    stopped_before(&mut node, leaf, good.block_number).await;
    chain.add_logs(vec![good]);
    assert!(node.settle().await.is_empty());
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_dropped_going_back_over_a_gap_are_not_served_after_a_reorg() {
    let fixture = Fixture::load();
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut node, chain, _, leaves, leaf) =
        cut_on_the_leaf_block(dir.path(), &fixture, false).await;
    // Going back over the gap: the step fails, and the table served is the one it went to.
    assert!(gap_step(&mut node, &leaves).await.is_err());
    // The chain reorganises above the table's newest mark onto other notes, leaf k unreadable
    // too: every step serves the new chain's rows, never the dropped ones.
    let from = node.follower.store().marks().last().expect("a mark").block + 1;
    let (fork_logs, fork_leaves) = unreadable_fork(&fixture, 0x0bad);
    chain.fork(
        from,
        fork_logs
            .into_iter()
            .filter(|l| l.block_number >= from)
            .collect(),
    );
    for _ in 0..6 {
        let _ = gap_step(&mut node, &fork_leaves).await;
    }
    assert!(node.sync().await.leaf_count <= leaf);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_that_failed_going_back_over_a_gap_is_read_again_while_the_gap_lasts() {
    let fixture = Fixture::load();
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut node, chain, _, _, leaf) = cut_on_the_leaf_block(dir.path(), &fixture, false).await;
    node.engine.fail_next_refresh();
    let e = node.follower.step().await.expect_err("the gap step");
    assert!(e.rewound().is_some(), "{e}");
    assert!(howl_node::publish_failed(&node.follower, &node.engine, &e).is_err());
    assert!(node.engine.unpublished());
    // The chain reorganises above the table's newest mark, leaf k unreadable there too: the
    // next failed step reads the refused refresh again, and the table served is the store's.
    let from = node.follower.store().marks().last().expect("a mark").block + 1;
    let (fork_logs, fork_leaves) = unreadable_fork(&fixture, 0x0bad);
    chain.fork(
        from,
        fork_logs
            .into_iter()
            .filter(|l| l.block_number >= from)
            .collect(),
    );
    for _ in 0..6 {
        let _ = gap_step(&mut node, &fork_leaves).await;
    }
    assert!(!node.engine.unpublished());
    assert!(node.sync().await.leaf_count <= leaf);
}

#[tokio::test(flavor = "multi_thread")]
async fn under_a_result_cap_every_served_state_is_a_verified_prefix_of_the_chain() {
    let fixture = Fixture::load();
    for cap in [2, 4] {
        let (logs, good, leaves, last) = with_unreadable(&fixture, 5);
        let leaf = fixture.leaf_count + 5;
        let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, fixture.head);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
        node.catch_up().await;
        chain.cap_logs(cap);
        chain.set_head(last);
        // The served count may go back with the table over the gap; each state served is the
        // store's, a prefix of the chain below the gap.
        for _ in 0..40 {
            let _ = gap_step(&mut node, &leaves).await;
            assert!(node.sync().await.leaf_count <= leaf, "cap {cap}");
        }
        chain.add_logs(vec![good]);
        node.settle().await;
        let served = node.sync().await;
        assert_eq!(
            (served.leaf_count, served.root),
            (leaves.len() as u64, root_of(&leaves)),
            "cap {cap}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follower_stopped_at_a_gap_follows_a_fork_that_ends_before_the_leaf() {
    let fixture = Fixture::load();
    let (logs, good, leaves, last) = with_unreadable(&fixture, 5);
    let leaf = fixture.leaf_count + 5;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    until_gap(&mut node).await;
    // The chain reorganises onto empty blocks from the note's: it now holds exactly the leaves
    // below the gap, which the table follows to, the gap gone with the blocks that showed it.
    chain.fork(good.block_number, Vec::new());
    assert!(node.settle().await.is_empty());
    let served = node.sync().await;
    let kept = &leaves[..usize::try_from(leaf).expect("index")];
    assert_eq!((served.leaf_count, served.root), (leaf, root_of(kept)));
}

/// A walk depth of 2 blocks, so short reads are deep and the follower crosses marks with no
/// leaves; the chain is the fixture's, with leaf k at `e1` and leaf k + 1 at `e1 + 6`.
fn lagging_replica(fixture: &Fixture) -> (FakeChain, Vec<RawLog>, Vec<Node>, u64) {
    let (mut tree, mut leaves) = fixture_tree(fixture);
    let e1 = fixture.head + 1;
    let a = extend_saving(fixture.pool, &mut tree, e1, 1, 1, 0x7a1, 1_000);
    let b = extend_saving(fixture.pool, &mut tree, e1 + 6, 1, 1, 0x7a2, 1_000);
    leaves.extend(&a.leaves);
    leaves.extend(&b.leaves);
    let mut later = a.logs;
    later.extend(b.logs);
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        fixture.logs.clone(),
        fixture.head,
    );
    (chain, later, leaves, e1)
}

fn shallow() -> howl_node::Tuning {
    howl_node::Tuning {
        walk_blocks: 2,
        ..howl_node::Tuning::default()
    }
}

/// Behind a lagging replica: a deep read misses leaf k, a second deep read adds a mark with no
/// leaves past leaf k's block, the replica catches up, and leaf k + 1 shows the gap.
async fn drop_then_empty_mark(node: &mut TestNode, chain: &FakeChain, later: Vec<RawLog>, e1: u64) {
    assert!(node.settle().await.is_empty());
    chain.set_head(e1 + 4);
    node.step().await;
    chain.set_head(e1 + 7);
    node.step().await;
    chain.add_logs(later);
    chain.set_head(e1 + 9);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_a_replica_dropped_behind_an_empty_mark_is_read_once_it_is_served() {
    let fixture = Fixture::load();
    let (chain, later, leaves, e1) = lagging_replica(&fixture);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    config.max_range = 40;
    let mut node = TestNode::start_tuned(config, chain.clone(), shallow());
    drop_then_empty_mark(&mut node, &chain, later, e1).await;
    // One rewind, past the empty mark to below the leaf, and the leaf is read.
    let (rewinds, errors) = settle_counting(&mut node).await;
    assert_eq!((rewinds, errors), (1, Vec::<String>::new()));
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_a_replica_dropped_is_read_after_a_restart() {
    let fixture = Fixture::load();
    let (chain, later, leaves, e1) = lagging_replica(&fixture);
    let dir = tempfile::tempdir().expect("tempdir");
    let start = || {
        TestNode::start_tuned(
            config(dir.path(), &fixture, Duration::from_secs(3_600)),
            chain.clone(),
            shallow(),
        )
    };
    let mut node = start();
    drop_then_empty_mark(&mut node, &chain, later, e1).await;
    // One step sees the gap; then the node restarts.
    let _ = node.follower.step().await;
    drop(node);
    let mut node = start();
    assert!(node.settle().await.is_empty());
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_holding_more_than_one_batch_is_cut_at_the_leaves_it_holds() {
    let fixture = Fixture::load();
    // 3,000 empty blocks grow the range to its cap; then 200 blocks of 512 leaves, which one read
    // of an endpoint with no result cap returns whole: 102,400 leaves and 200 saved roots.
    let (mut tree, mut leaves) = fixture_tree(&fixture);
    let ext = extend(
        fixture.pool,
        &mut tree,
        fixture.head + 3_001,
        200,
        512,
        0x5b,
    );
    let mut logs = fixture.logs.clone();
    logs.extend(ext.logs);
    leaves.extend(ext.leaves);
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        logs,
        ext.last_block + 100,
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    config.max_range = 50_000;
    let mut node = TestNode::start_with(config, chain.clone());
    let steps = node.catch_up().await;
    assert!(
        chain.largest_read() > howl_store::MAX_BATCH_ROWS,
        "no read held more than a batch"
    );
    for step in &steps {
        if let Step::Read { leaves, .. } = step {
            assert!(leaves.end - leaves.start <= howl_store::MAX_BATCH_ROWS as u64);
        }
    }
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root, served.saved_leaf_count),
        (leaves.len() as u64, root_of(&leaves), leaves.len() as u64)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dense_blocks_after_a_sparse_stretch_are_read_within_the_endpoints_cap() {
    let fixture = Fixture::load();
    // 3,000 empty blocks grow the range to its cap; then 60 blocks of 512 leaves each.
    let (mut tree, mut leaves) = fixture_tree(&fixture);
    let ext = extend(fixture.pool, &mut tree, fixture.head + 3_001, 60, 512, 0x5a);
    let mut logs = fixture.logs.clone();
    logs.extend(ext.logs);
    leaves.extend(ext.leaves);
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        logs,
        ext.last_block + 100,
    );
    // An endpoint that answers at most 4,104 logs: 8 blocks of 512 leaves and a saved root.
    chain.cap_logs(4_104);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    config.max_range = 50_000;
    let mut node = TestNode::start_with(config, chain.clone());
    node.catch_up().await;
    assert!(chain.refused_reads() > 0, "the cap never bit");
    assert!(chain.largest_read() <= 4_096, "{}", chain.largest_read());
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deployment_block_before_the_pools_code_is_read_as_no_leaves() {
    let fixture = Fixture::load();
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        fixture.logs.clone(),
        fixture.head,
    );
    chain.code_from(fixture.first_block);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    config.deployment_block = fixture.first_block - 40;
    // Every read walked, so the first count is read before the code exists.
    let tuning = howl_node::Tuning {
        walk_blocks: 1_000,
        ..howl_node::Tuning::default()
    };
    let mut node = TestNode::start_tuned(config, chain.clone(), tuning);
    let errors = node.settle().await;
    assert!(errors.is_empty(), "{errors:?}");
    let (_, leaves) = fixture_tree(&fixture);
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
    // With leaves held, no code at the newest block is the chain disagreeing, not a zero.
    chain.code_from(u64::MAX);
    chain.set_head(fixture.head + 1);
    let refused = node
        .follower
        .step()
        .await
        .expect_err("no code under held leaves");
    assert!(refused.to_string().contains("no code"), "{refused}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_walked_read_cut_past_the_walk_reads_no_state_deeper_than_it() {
    let fixture = Fixture::load();
    let walk = howl_node::follow::WALK_BLOCKS;
    // A quiet stretch grows the range past twice the walk; then one leaf in each of 2w - 1 blocks.
    let quiet = 2_000;
    let (mut tree, mut leaves) = fixture_tree(&fixture);
    let first = fixture.head + quiet + 1;
    let ext = extend(fixture.pool, &mut tree, first, 2 * walk - 1, 1, 0xdee9);
    let mut logs = fixture.logs.clone();
    logs.extend(ext.logs);
    leaves.extend(ext.leaves);
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        logs,
        fixture.head + quiet,
    );
    chain.keep_state_for(walk);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    config.max_range = 50_000;
    let mut node = TestNode::start_with(config, chain.clone());
    node.catch_up().await;
    // The endpoint answers at most 100 logs: the whole stretch is halved twice, to 31 blocks,
    // whose end lies 96 blocks below the head.
    chain.cap_logs(100);
    chain.set_head(ext.last_block);
    let step = node.step().await;
    assert_eq!(chain.refused_reads(), 2);
    assert_eq!(
        step,
        Step::Read {
            leaves: fixture.leaves.len() as u64..fixture.leaves.len() as u64 + 31,
            block: first + 30,
        }
    );
    node.catch_up().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_walk_depth_of_zero_still_walks_the_newest_block() {
    let fixture = Fixture::load();
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        fixture.logs.clone(),
        fixture.head,
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let tuning = howl_node::Tuning {
        walk_blocks: 0,
        ..howl_node::Tuning::default()
    };
    let config = config(dir.path(), &fixture, Duration::from_secs(3_600));
    let mut node = TestNode::start_tuned(config, chain.clone(), tuning);
    node.catch_up().await;
    assert!(chain.count_reads() > 0, "no count was ever read");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_folds_to_the_pool_root_at_any_count_across_blocks() {
    let fixture = Fixture::load();
    let (logs, leaves, last) = long_chain(&fixture, 300, 17, 0xb10c);
    let total = leaves.len() as u64;
    assert!(total > 5 * BLOCK_LEAVES && total > 2 * ROWS_PER_SHARD as u64);
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs.clone(), last);
    let mut node = TestNode::start(dir.path(), &fixture, chain);
    node.catch_up().await;
    let sync = node.sync().await;
    assert_eq!(sync.leaf_count, total);
    assert_eq!(
        sync.root,
        root_of(&leaves),
        "the chain's root, folded from scratch"
    );

    // The pool saves roots at block ends; every other count's root is the reference tree's,
    // which agrees with each one the pool saved.
    let mut reference = LeanTree::default();
    let roots: HashMap<u64, [u8; 32]> = (1u64..)
        .zip(&leaves)
        .map(|(n, leaf)| (n, reference.insert(scalar(leaf))))
        .collect();
    for (n, saved) in chain_roots(fixture.pool, &logs) {
        assert_eq!(roots[&n], saved, "the pool's root at {n}");
    }
    let mut rng = Rng(0x9a7);
    let mut checked = 0;
    let boundaries = [1_024, 2_048, 3_072, 4_096, 5_120, total];
    for _ in 0..30 {
        let index = 1 + rng.below(total - 1);
        let mut counts: Vec<u64> = boundaries.iter().copied().filter(|&n| n > index).collect();
        counts.push(index + 1);
        counts.push(index + 1 + rng.below(total - index));
        for n in counts {
            let (leaf, path) = path_from_routes(&node.http, index, n).await;
            assert_eq!(leaf, leaves[index as usize]);
            assert_eq!(path.root, roots[&n], "root at {n}");
            assert_eq!(
                fold(&leaf, index, &path.siblings).expect("fold"),
                roots[&n],
                "leaf {index} at {n}"
            );
            checked += 1;
        }
    }
    // Two counts checked against a root folded from scratch, not the chain's.
    for n in [3_000, total - 1] {
        let (_, path) = path_from_routes(&node.http, 7, n).await;
        assert_eq!(path.root, root_of(&leaves[..n as usize]));
    }
    // A path proves nothing for another leaf, index or count.
    let (leaf, path) = path_from_routes(&node.http, 2_500, 4_000).await;
    assert_ne!(
        fold(&leaves[2_501], 2_500, &path.siblings).expect("fold"),
        roots[&4_000]
    );
    assert_ne!(fold(&leaf, 2_501, &path.siblings).ok(), Some(roots[&4_000]));
    assert_ne!(path.root, roots[&4_001]);
    assert!(checked > 150);

    // Private reads across the shards, against the table's own cells.
    let mut reader = Reader::new(&node.http, 3).await;
    reader.register(&node.http).await;
    let positions = [0, 1, 2_047, 2_048, 2_049, 4_095, 4_096, total - 1];
    let (_, cells) = reader.fetch(&node.http, &positions, total).await;
    for (&position, cell) in positions.iter().zip(&cells) {
        let shard = node
            .follower
            .store()
            .shard((position / 2_048) as u32)
            .expect("shard");
        let row = (position % 2_048) as usize;
        assert_eq!(
            cell.as_slice(),
            &shard.cells[row * CELL_BYTES..(row + 1) * CELL_BYTES],
            "row {position}"
        );
    }
    assert!(
        cells[0].iter().all(|b| *b == 0),
        "row 0 is the genesis filler"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_append_re_encodes_the_newest_shard_alone_and_is_served_at_once() {
    let fixture = Fixture::load();
    let (logs, leaves, last) = long_chain(&fixture, 150, 17, 0xa99);
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, fixture.head);
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let mut reader = Reader::new(&node.http, 4).await;
    reader.register(&node.http).await;
    let mut block = fixture.head;
    let mut reads = 0;
    while block < last {
        block += 1;
        chain.set_head(block);
        let before = node.engine.view();
        let encodes = node.engine.encodes();
        let Step::Read { leaves: added, .. } = node.step().await else {
            panic!("a block was read");
        };
        let after = node.engine.view();
        let first = added.start / ROWS_PER_SHARD as u64;
        let touched = (added.end - 1) / ROWS_PER_SHARD as u64 - first + 1;
        assert_eq!(node.engine.encodes() - encodes, touched, "block {block}");
        for (old, new) in before.shards.iter().zip(&after.shards).take(first as usize) {
            assert!(Arc::ptr_eq(old, new), "a full shard is the same allocation");
        }
        // A row the feed shows is a row a private read returns.
        if block.is_multiple_of(25) || added.end / 2_048 != added.start / 2_048 {
            let sync = node.sync().await;
            assert_eq!(sync.leaf_count, added.end);
            let newest = added.end - 1;
            let (answer, cells) = reader.fetch(&node.http, &[newest], sync.leaf_count).await;
            assert_eq!(answer.leaf_count, added.end);
            let record = decode(&cells[0]).expect("decodes");
            assert_eq!(u64::from(record.leaf_index), newest);
            assert_eq!(record.commitment_prefix, leaves[newest as usize][..16]);
            reads += 1;
        }
    }
    assert!(reads >= 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_resumes_where_the_table_stopped() {
    let fixture = Fixture::load();
    let (logs, _, last) = long_chain(&fixture, 150, 17, 0x7e57);
    let straight_dir = tempfile::tempdir().expect("tempdir");
    let mut straight = TestNode::start(
        straight_dir.path(),
        &fixture,
        FakeChain::new(fixture.pool, fixture.first_block, logs.clone(), last),
    );
    straight.catch_up().await;

    let dir = tempfile::tempdir().expect("tempdir");
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, fixture.head + 70);
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let before = node.sync().await.encode();
    drop(node);
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    assert_eq!(
        node.sync().await.encode(),
        before,
        "the reopened node serves what it served"
    );
    chain.set_head(last);
    node.catch_up().await;
    for path in [
        "/howl/v1/sync?since=0&upper=0",
        "/howl/v1/upper?since=2",
        "/howl/v1/block/3",
        "/howl/v1/prefixes?since=1000",
    ] {
        assert_eq!(
            node.http.get(path).await,
            straight.http.get(path).await,
            "{path}"
        );
    }
}

/// The newest count a root was saved over in `logs` up to block `to`.
fn saved_by(pool: [u8; 20], logs: &[RawLog], to: u64) -> u64 {
    let below: Vec<RawLog> = logs
        .iter()
        .filter(|log| log.block_number <= to)
        .cloned()
        .collect();
    chain_roots(pool, &below).into_keys().max().unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread")]
async fn every_answer_names_the_count_the_newest_saved_root_covers() {
    let fixture = Fixture::load();
    let (tree, base) = fixture_tree(&fixture);
    let mut tree_a = tree.clone();
    // 17 leaves a block, a root saved once 40 wait: the newest leaves are past it.
    let a = extend_saving(
        fixture.pool,
        &mut tree_a,
        fixture.head + 1,
        91,
        17,
        0x5a7e,
        40,
    );
    let mut logs_a = fixture.logs.clone();
    logs_a.extend(a.logs.clone());
    let mut leaves_a = base.clone();
    leaves_a.extend(&a.leaves);
    let saved = saved_by(fixture.pool, &logs_a, a.last_block);
    assert!(saved > base.len() as u64 && saved < leaves_a.len() as u64);

    let dir = tempfile::tempdir().expect("tempdir");
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        logs_a.clone(),
        a.last_block,
    );
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let served = node.sync().await;
    assert_eq!(served.leaf_count, leaves_a.len() as u64);
    assert_eq!(served.root, root_of(&leaves_a));
    assert_eq!(served.saved_leaf_count, saved);
    for path in [
        "/howl/v1/block/0",
        "/howl/v1/upper?since=0",
        "/howl/v1/prefixes?since=0",
    ] {
        assert_eq!(
            node.http.answer(path).await.saved_leaf_count,
            saved,
            "{path}"
        );
    }
    // A path at the saved count folds to the root the pool saved there.
    let (leaf, path) = path_from_routes(&node.http, 300, saved).await;
    assert_eq!(leaf, leaves_a[300]);
    assert_eq!(path.root, chain_roots(fixture.pool, &logs_a)[&saved]);
    drop(node);

    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    assert_eq!(
        node.sync().await.saved_leaf_count,
        saved,
        "kept across a restart"
    );

    // A fork after block 50 of A: the rewind restores the count saved at the mark it keeps.
    let fork_block = fixture.head + 1 + 50;
    let kept = 50 * 17;
    let mut tree_b = tree;
    let mut leaves_b = base.clone();
    for leaf in &a.leaves[..kept] {
        tree_b.insert(scalar(leaf));
        leaves_b.push(*leaf);
    }
    let b = extend_saving(fixture.pool, &mut tree_b, fork_block, 30, 11, 0x5a7f, 40);
    leaves_b.extend(&b.leaves);
    let mut logs_b: Vec<RawLog> = logs_a
        .iter()
        .filter(|l| l.block_number < fork_block)
        .cloned()
        .collect();
    logs_b.extend(b.logs.clone());
    chain.fork(fork_block, b.logs);
    chain.set_head(b.last_block);
    let Step::Rewound {
        block: Some(block), ..
    } = node.step().await
    else {
        panic!("the node notices the reorganisation first");
    };
    let rewound = node.sync().await;
    assert_eq!(
        rewound.saved_leaf_count,
        saved_by(fixture.pool, &logs_a, block)
    );
    assert!(rewound.saved_leaf_count <= rewound.leaf_count);
    node.catch_up().await;
    let after = node.sync().await;
    assert_eq!(after.leaf_count, leaves_b.len() as u64);
    assert_eq!(
        after.saved_leaf_count,
        saved_by(fixture.pool, &logs_b, b.last_block)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorganisation_below_the_tip_rewinds_and_serves_the_new_chain() {
    let fixture = Fixture::load();
    let (tree, base) = fixture_tree(&fixture);
    let mut tree_a = tree.clone();
    let a = extend(fixture.pool, &mut tree_a, fixture.head + 1, 300, 17, 0xaaaa);
    // The fork keeps the first 60 blocks of A and replaces the rest: it crosses back over a
    // sealed shard.
    let fork_block = fixture.head + 1 + 60;
    let kept_logs: Vec<RawLog> = a
        .logs
        .iter()
        .filter(|l| l.block_number < fork_block)
        .cloned()
        .collect();
    let kept = (60 * 17) as usize;
    let mut tree_b = tree;
    let mut leaves_b = base.clone();
    for leaf in &a.leaves[..kept] {
        tree_b.insert(support::scalar(leaf));
        leaves_b.push(*leaf);
    }
    let b = extend(fixture.pool, &mut tree_b, fork_block, 120, 9, 0xbbbb);
    leaves_b.extend(&b.leaves);

    let dir = tempfile::tempdir().expect("tempdir");
    let mut logs_a = fixture.logs.clone();
    logs_a.extend(a.logs.clone());
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs_a, a.last_block);
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let before = node.sync().await;
    assert!(before.leaf_count > 2 * ROWS_PER_SHARD as u64);

    chain.fork(fork_block, b.logs.clone());
    chain.set_head(b.last_block);
    let Step::Rewound {
        leaves: dropped,
        block,
    } = node.step().await
    else {
        panic!("the node notices the reorganisation first");
    };
    // Back to the newest batch end the new chain still has, at or before the fork.
    let at_fork = base.len() as u64 + kept as u64;
    assert!(dropped.start <= at_fork && dropped.end == before.leaf_count);
    assert!(block < Some(fork_block));
    assert!(
        dropped.start < ROWS_PER_SHARD as u64,
        "the cut reopens a sealed shard"
    );
    let rewound = node.sync().await;
    assert_eq!(rewound.leaf_count, dropped.start);
    assert_eq!(rewound.root, root_of(&leaves_b[..dropped.start as usize]));
    node.catch_up().await;
    let after = node.sync().await;
    assert_eq!(after.leaf_count, leaves_b.len() as u64);
    assert_eq!(after.root, root_of(&leaves_b));

    // The same bytes as a node that only ever saw the new chain.
    let mut logs_b = fixture.logs.clone();
    logs_b.extend(kept_logs);
    logs_b.extend(b.logs);
    let fresh_dir = tempfile::tempdir().expect("tempdir");
    let mut fresh = TestNode::start(
        fresh_dir.path(),
        &fixture,
        FakeChain::new(fixture.pool, fixture.first_block, logs_b, b.last_block),
    );
    fresh.catch_up().await;
    for path in [
        "/howl/v1/sync?since=0&upper=0",
        "/howl/v1/block/1",
        "/howl/v1/block/2",
        "/howl/v1/upper?since=0",
    ] {
        assert_eq!(
            node.http.get(path).await,
            fresh.http.get(path).await,
            "{path}"
        );
    }
    for index in 0..node.follower.store().shard_count() {
        assert_eq!(
            node.follower.store().shard(index).expect("shard"),
            fresh.follower.store().shard(index).expect("shard")
        );
    }
    // The rewritten rows are read privately from the new chain.
    let mut reader = Reader::new(&node.http, 5).await;
    let rewritten = [at_fork, at_fork + 1, after.leaf_count - 1];
    let (_, cells) = reader.fetch(&node.http, &rewritten, after.leaf_count).await;
    for (&position, cell) in rewritten.iter().zip(&cells) {
        assert_eq!(
            decode(cell).expect("decodes").commitment_prefix,
            leaves_b[position as usize][..16]
        );
    }

    // A reorganisation that keeps every leaf only moves the table's block back.
    let same: Vec<RawLog> = chain
        .logs_now()
        .into_iter()
        .filter(|l| l.block_number >= b.last_block - 3)
        .collect();
    chain.fork(b.last_block - 3, same);
    let Step::Rewound { leaves: none, .. } = node.step().await else {
        panic!("rewound");
    };
    assert!(none.start <= none.end);
    node.catch_up().await;
    assert_eq!(node.sync().await.encode(), fresh.sync().await.encode());
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_name_the_state_they_were_refused_against() {
    let fixture = Fixture::load();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start_with(
        config(dir.path(), &fixture, Duration::from_secs(2)),
        FakeChain::new(
            fixture.pool,
            fixture.first_block,
            fixture.logs.clone(),
            fixture.head,
        ),
    );
    node.catch_up().await;
    let past = fixture.leaf_count + 1;
    for path in [
        format!("/howl/v1/prefixes?since={past}"),
        "/howl/v1/upper?since=1".to_owned(),
        format!("/howl/v1/sync?since={past}&upper=0"),
        format!(
            "/howl/v1/block/{}",
            fixture.leaf_count.div_ceil(BLOCK_LEAVES)
        ),
    ] {
        let (status, body) = node.http.get(&path).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        let answer = Answer::decode(&body).expect("a stale answer decodes");
        assert_eq!(answer.header().kind, Kind::Stale);
        assert_eq!(answer.leaf_count, fixture.leaf_count);
    }
    let (status, _) = node.http.get("/howl/v1/prefixes?since=x").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut reader = Reader::new(&node.http, 6).await;
    let handle = reader.register(&node.http).await;
    // Three is not a ladder step.
    let config = raven_inspire::params::ShardConfig::for_ring_dim(2048, 256, fixture.leaf_count)
        .expect("config");
    let (_, three) = reader
        .session
        .query_batch(&[1, 2, 3], &config, &mut reader.sampler)
        .expect("batch");
    let (status, _) = node
        .http
        .post(
            "/howl/v1/notes",
            support::request(&bincode::serialize(&three).expect("encode")),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // A shard past the table.
    let wide =
        raven_inspire::params::ShardConfig::for_ring_dim(2048, 256, 3 * 2_048).expect("config");
    let (_, past_shard) = reader
        .session
        .query_batch(&[5_000], &wide, &mut reader.sampler)
        .expect("batch");
    let (status, body) = node
        .http
        .post(
            "/howl/v1/notes",
            support::request(&bincode::serialize(&past_shard).expect("encode")),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        Answer::decode(&body).expect("stale").leaf_count,
        fixture.leaf_count
    );
    // Another wire version or parameter set.
    let mut body = support::request(&bincode::serialize(&three).expect("encode"));
    body[3] = 9;
    assert_eq!(
        node.http.post("/howl/v1/notes", body.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    body[1] = 1;
    assert_eq!(
        node.http.post("/howl/v1/notes", body).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        node.http
            .post("/howl/v1/session", vec![0, 2, 0, 1, 7])
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // A session lives while it is used and lapses a TTL after its last use.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        reader.fetch(&node.http, &[1], fixture.leaf_count).await;
    }
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    let (_, late) = reader.batch(&[1], fixture.leaf_count);
    let (status, body) = node.http.post("/howl/v1/notes", late).await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "handle {handle}: {}",
        String::from_utf8_lossy(&body)
    );
}

/// The fixture, then chain A: `blocks` blocks of `per_block` notes. Chain B keeps A below
/// `fork` and replaces block `fork` on with `b_blocks` blocks of `b_per_block` other notes.
struct Forked {
    logs_a: Vec<RawLog>,
    leaves_a: Vec<Node>,
    a_last: u64,
    b: support::Extension,
    tree_b: support::LeanTree,
    leaves_b: Vec<Node>,
    logs_b: Vec<RawLog>,
}

fn forked(
    fixture: &Fixture,
    blocks: u64,
    per_block: u64,
    fork_after: u64,
    b_blocks: u64,
    b_per_block: u64,
) -> Forked {
    let (tree, base) = fixture_tree(fixture);
    let mut tree_a = tree.clone();
    let a = extend(
        fixture.pool,
        &mut tree_a,
        fixture.head + 1,
        blocks,
        per_block,
        0xa1,
    );
    let fork = fixture.head + 1 + fork_after;
    let kept = (fork_after * per_block) as usize;
    let mut tree_b = tree;
    let mut leaves_b = base.clone();
    for leaf in &a.leaves[..kept] {
        tree_b.insert(support::scalar(leaf));
        leaves_b.push(*leaf);
    }
    let b = extend(fixture.pool, &mut tree_b, fork, b_blocks, b_per_block, 0xb2);
    leaves_b.extend(&b.leaves);
    let mut logs_a = fixture.logs.clone();
    logs_a.extend(a.logs.iter().cloned());
    let mut logs_b = fixture.logs.clone();
    logs_b.extend(a.logs.iter().filter(|l| l.block_number < fork).cloned());
    logs_b.extend(b.logs.iter().cloned());
    let mut leaves_a = base;
    leaves_a.extend(&a.leaves);
    Forked {
        logs_a,
        leaves_a,
        a_last: a.last_block,
        b,
        tree_b,
        leaves_b,
        logs_b,
    }
}

const ROUTES: [&str; 5] = [
    "/howl/v1/sync?since=0&upper=0",
    "/howl/v1/prefixes?since=0",
    "/howl/v1/block/0",
    "/howl/v1/block/1",
    "/howl/v1/upper?since=0",
];

/// The routes and shards of `node` equal those of a node that only ever followed `logs`.
async fn same_as_fresh(node: &TestNode, fixture: &Fixture, logs: Vec<RawLog>, head: u64) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fresh = TestNode::start(
        dir.path(),
        fixture,
        FakeChain::new(fixture.pool, fixture.first_block, logs, head),
    );
    fresh.catch_up().await;
    for path in ROUTES {
        assert_eq!(
            node.http.get(path).await,
            fresh.http.get(path).await,
            "{path}"
        );
    }
    let served = node.engine.view();
    let expected = fresh.engine.view();
    assert_eq!(served.shards.len(), expected.shards.len());
    for (a, b) in served.shards.iter().zip(&expected.shards) {
        assert_eq!(a.digest, b.digest);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorganisation_inside_a_step_is_never_applied() {
    let fixture = Fixture::load();
    // B replaces A's last block with as many other leaves; its next block has no pool logs.
    let f = forked(&fixture, 5, 4, 4, 1, 4);
    let x = f.a_last;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, f.logs_a.clone(), x);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    assert_eq!(node.sync().await.root, root_of(&f.leaves_a));

    // The fork lands after the step's first look at the newest mark.
    chain.fork_on_next_head(x, f.b.logs.clone(), x + 1);
    let step = node.step().await;
    let served = node.sync().await;
    assert!(
        !(served.block > x && served.root == root_of(&f.leaves_a)),
        "{step:?} served the abandoned chain's leaves under block {}",
        served.block
    );
    node.catch_up().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.block),
        (f.leaves_b.len() as u64, x + 1)
    );
    assert_eq!(served.root, root_of(&f.leaves_b));

    // And it keeps following B.
    let mut tree_b = f.tree_b.clone();
    let more = extend(fixture.pool, &mut tree_b, x + 2, 1, 3, 0xc3);
    chain.fork(x + 2, more.logs.clone());
    chain.set_head(x + 2);
    node.catch_up().await;
    let mut leaves = f.leaves_b.clone();
    leaves.extend(&more.leaves);
    assert_eq!(node.sync().await.root, root_of(&leaves));
    let mut logs = f.logs_b.clone();
    logs.extend(more.logs);
    same_as_fresh(&node, &fixture, logs, x + 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_that_disagree_with_the_chain_are_walked_back_past_marks_that_still_match() {
    let fixture = Fixture::load();
    let f = forked(&fixture, 5, 4, 4, 1, 4);
    let x = f.a_last;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, f.logs_a.clone(), x);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;

    // A backend that keeps answering the replaced block's old hash hides the fork, so a mark
    // is written over A's rows under B's next block.
    chain.freeze_hash(x);
    chain.fork(x, f.b.logs.clone());
    chain.set_head(x + 1);
    node.catch_up().await;
    chain.thaw();

    // B's next leaf no longer continues the table's root.
    let mut tree_b = f.tree_b.clone();
    let more = extend(fixture.pool, &mut tree_b, x + 2, 1, 3, 0xc3);
    chain.fork(x + 2, more.logs.clone());
    chain.set_head(x + 2);
    let steps = node.catch_up().await;
    assert!(
        steps.iter().any(|s| matches!(s, Step::Rewound { .. })),
        "{steps:?}"
    );
    let mut leaves = f.leaves_b.clone();
    leaves.extend(&more.leaves);
    assert_eq!(node.sync().await.root, root_of(&leaves));
    let mut logs = f.logs_b.clone();
    logs.extend(more.logs);
    same_as_fresh(&node, &fixture, logs, x + 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backend_behind_the_table_is_waited_for_and_a_shorter_chain_is_not() {
    let fixture = Fixture::load();
    let (logs, leaves, last) = long_chain(&fixture, 30, 9, 0x1a6);
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let at_tip = node.sync().await;
    let encodes = node.engine.encodes();

    // A replica a few blocks behind: the table stays served and nothing is re-encoded.
    chain.set_head(last - 3);
    for _ in 0..3 {
        assert_eq!(node.step().await, Step::Moved);
        assert_eq!(node.sync().await, at_tip);
    }
    chain.set_head(last);
    assert!(matches!(node.step().await, Step::Idle { .. }));
    assert_eq!(node.sync().await, at_tip);
    assert_eq!(node.engine.encodes(), encodes);

    // A chain that stays shorter is followed after a bounded wait.
    chain.set_head(last - 3);
    let mut moved = 0;
    let rewound = loop {
        match node.step().await {
            Step::Moved => moved += 1,
            step => break step,
        }
        assert!(moved <= 64, "the shorter chain is never followed");
    };
    assert!(matches!(rewound, Step::Rewound { .. }), "{rewound:?}");
    node.catch_up().await;
    let shorter = node.sync().await;
    let count = shorter.leaf_count as usize;
    assert!(count < leaves.len() && shorter.block <= last - 3);
    assert_eq!(shorter.root, root_of(&leaves[..count]));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_publishes_carry_nothing_from_the_view_they_were_to_replace() {
    let fixture = Fixture::load();
    // The fork keeps a full block, so a refresh without upper nodes refuses.
    let f = forked(&fixture, 200, 17, 80, 200, 70);
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        f.logs_a.clone(),
        f.a_last,
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;

    chain.fork(fixture.head + 81, f.b.logs.clone());
    chain.set_head(f.b.last_block);
    // Two publishes fail, then the rest succeed.
    for _ in 0..2 {
        let step = node.follower.step().await.expect("step");
        let (Step::Rewound { leaves, .. } | Step::Read { leaves, .. }) = step else {
            panic!("{step:?}");
        };
        assert!(leaves.start >= BLOCK_LEAVES);
        assert!(node
            .engine
            .refresh(node.follower.store(), &[], leaves.start)
            .is_err());
    }
    node.catch_up().await;
    assert_eq!(node.sync().await.root, root_of(&f.leaves_b));
    same_as_fresh(&node, &fixture, f.logs_b.clone(), f.b.last_block).await;

    // A failed publish at the head is retried by the next idle step.
    let mut tree_b = f.tree_b.clone();
    let more = extend(fixture.pool, &mut tree_b, f.b.last_block + 1, 1, 5, 0xc4);
    chain.fork(f.b.last_block + 1, more.logs.clone());
    chain.set_head(f.b.last_block + 1);
    let Step::Read { leaves, .. } = node.follower.step().await.expect("step") else {
        panic!("read");
    };
    assert!(node
        .engine
        .refresh(node.follower.store(), &[], leaves.start)
        .is_err());
    assert!(node.sync().await.leaf_count < leaves.end);
    assert!(matches!(node.step().await, Step::Idle { .. }));
    let mut logs = f.logs_b.clone();
    logs.extend(more.logs);
    same_as_fresh(&node, &fixture, logs, f.b.last_block + 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_skips_the_newest_leaves_the_wallet_holds() {
    let fixture = Fixture::load();
    let (logs, _, last) = long_chain(&fixture, 80, 17, 0x5e1d);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(
        dir.path(),
        &fixture,
        FakeChain::new(fixture.pool, fixture.first_block, logs, last),
    );
    node.catch_up().await;
    let full = node.sync().await;
    let n = full.leaf_count;
    let Body::Sync { newest, .. } = &full.body else {
        panic!("sync");
    };
    let start = u64::from(newest.block_index) * BLOCK_LEAVES;
    assert!(n - start > 5);

    // Nothing new: the header and three empty runs.
    let idle_path = format!(
        "/howl/v1/sync?since={n}&upper={}&held={n}",
        n / BLOCK_LEAVES
    );
    let (status, idle) = node.http.get(&idle_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(idle.len(), 64 + 16 + 16 + 8);
    // Part of the newest block held: only the rest comes.
    for held in [n - 5, start + 1, start, start.saturating_sub(7), 0] {
        let answer = node
            .http
            .answer(&format!("/howl/v1/sync?since=0&upper=0&held={held}"))
            .await;
        let Body::Sync { newest: part, .. } = answer.body else {
            panic!("sync");
        };
        let skip = (held.max(start) - start) as usize * 32;
        assert_eq!(part.block_index, newest.block_index);
        assert_eq!(part.leaves, newest.leaves[skip..], "held {held}");
    }
    // Holding more than the node: the state it holds.
    let (status, body) = node
        .http
        .get(&format!("/howl/v1/sync?since=0&upper=0&held={}", n + 1))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(Answer::decode(&body).expect("stale").leaf_count, n);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorganisation_undone_inside_a_step_is_never_applied() {
    let fixture = Fixture::load();
    // B replaces A's last block with as many other leaves, so the leaf count agrees.
    let f = forked(&fixture, 5, 4, 4, 1, 4);
    let x = f.a_last;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, f.logs_a.clone(), x - 1);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;

    // Block x arrives; the chain is B while the step reads the logs and A for every other read.
    chain.set_head(x);
    chain.fork_for_next_logs(x, f.b.logs.clone());
    let step = node.step().await;
    assert_ne!(
        node.sync().await.root,
        root_of(&f.leaves_b),
        "{step:?} applied the logs of a fork the chain left"
    );
    node.catch_up().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.block),
        (f.leaves_a.len() as u64, x)
    );
    assert_eq!(served.root, root_of(&f.leaves_a));
    same_as_fresh(&node, &fixture, f.logs_a.clone(), x).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shorter_chain_whose_head_block_is_not_ours_is_followed_at_once() {
    let fixture = Fixture::load();
    let (logs, leaves, last) = long_chain(&fixture, 30, 9, 0x5a7);
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs.clone(), last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;

    // The chain drops its last three blocks and replaces the one before them with an empty one.
    let cut = last - 3;
    chain.fork(cut, Vec::new());
    chain.set_head(cut);
    let step = node.step().await;
    assert!(matches!(step, Step::Rewound { .. }), "{step:?}");
    node.catch_up().await;
    let kept: Vec<RawLog> = logs
        .iter()
        .filter(|l| l.block_number < cut)
        .cloned()
        .collect();
    let served = node.sync().await;
    let count = served.leaf_count as usize;
    assert!(count < leaves.len());
    assert_eq!(served.root, root_of(&leaves[..count]));
    same_as_fresh(&node, &fixture, kept, cut).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_that_do_not_link_are_never_applied() {
    let fixture = Fixture::load();
    // B replaces A's block x with as many other leaves; neither chain has pool logs at x + 1.
    let f = forked(&fixture, 5, 4, 4, 1, 4);
    let x = f.a_last;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, f.logs_a.clone(), x - 1);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;

    // The logs and block x's header come from B; block x + 1's header, and all else, from A.
    chain.set_head(x + 1);
    chain.fork_for_next_logs(x, f.b.logs.clone());
    chain.fork_for_next_header(x, x);
    let step = node.step().await;
    assert_ne!(
        node.sync().await.root,
        root_of(&f.leaves_b),
        "{step:?} applied logs under a header that is not its child's parent"
    );
    node.catch_up().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.block),
        (f.leaves_a.len() as u64, x + 1)
    );
    assert_eq!(served.root, root_of(&f.leaves_a));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_read_from_one_fork_under_another_forks_header_is_never_applied() {
    let fixture = Fixture::load();
    let (logs, leaves, last) = long_chain(&fixture, 3, 2, 0xaa1);
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, last);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let mut tree = support::LeanTree::default();
    for leaf in &leaves {
        tree.insert(support::scalar(leaf));
    }

    // Block x is empty on A and holds a note on B. The chain turns to B after the step reads
    // the logs and before it reads x's header.
    let x = last + 1;
    let b = extend(fixture.pool, &mut tree, x, 2, 1, 0xbb);
    chain.set_head(x);
    chain.fork_on_header_of(x, x, b.logs.clone());
    let first = node.follower.step().await;
    if let Ok(step) = &first {
        howl_node::publish(&node.follower, &node.engine, step).expect("publish");
    }
    let served = node.sync().await;
    assert!(
        !(served.block >= x && served.leaf_count == leaves.len() as u64),
        "{first:?} applied A's empty block under B's header"
    );

    chain.set_head(x + 1);
    let errors = node.settle().await;
    let mut want = leaves;
    want.extend(&b.leaves);
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.block, served.root),
        (want.len() as u64, x + 1, root_of(&want)),
        "refused {} times: {:?}",
        errors.len(),
        errors.last()
    );
}

/// Chain A, then a backend that keeps answering A's hash for block `x` while the chain is B,
/// whose block `x` holds one leaf fewer: the table writes a mark over A's rows at `x`.
async fn hidden_fork(
    more_at_next: bool,
) -> (
    TestNode,
    FakeChain,
    Fixture,
    Vec<RawLog>,
    Vec<Node>,
    u64,
    tempfile::TempDir,
) {
    let fixture = Fixture::load();
    let f = forked(&fixture, 5, 4, 4, 1, 3);
    let x = f.a_last;
    let chain = FakeChain::new(fixture.pool, fixture.first_block, f.logs_a.clone(), x);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start(dir.path(), &fixture, chain.clone());
    node.catch_up().await;
    let mut logs = f.logs_b.clone();
    let mut leaves = f.leaves_b.clone();
    let mut fork = f.b.logs.clone();
    if more_at_next {
        let mut tree_b = f.tree_b.clone();
        let more = extend(fixture.pool, &mut tree_b, x + 1, 1, 3, 0xc5);
        fork.extend(more.logs.iter().cloned());
        logs.extend(more.logs);
        leaves.extend(&more.leaves);
    }
    chain.freeze_hash(x);
    chain.fork(x, fork);
    chain.set_head(x + 1);
    (node, chain, fixture, logs, leaves, x, dir)
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_the_next_leaf_does_not_follow_are_walked_back() {
    let (mut node, chain, fixture, logs, leaves, x, _dir) = hidden_fork(true).await;
    // B's next leaf is numbered from B's count, one below the table's.
    let errors = node.settle().await;
    chain.thaw();
    node.settle().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves)),
        "refused {} times: {:?}",
        errors.len(),
        errors.last()
    );
    same_as_fresh(&node, &fixture, logs, x + 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_count_refused_twice_at_the_same_block_is_walked_back() {
    let (mut node, chain, fixture, logs, leaves, x, _dir) = hidden_fork(false).await;
    // Nothing new on B: only the pool's count disagrees with the table.
    let errors = node.settle().await;
    assert!(!errors.is_empty(), "the count was never compared");
    chain.thaw();
    node.settle().await;
    let served = node.sync().await;
    assert_eq!(
        (served.leaf_count, served.root),
        (leaves.len() as u64, root_of(&leaves)),
        "refused {} times: {:?}",
        errors.len(),
        errors.last()
    );
    same_as_fresh(&node, &fixture, logs, x + 1).await;
}

/// A set-2 wallet's private-read half: one fresh secret and its one key.
struct P16Reader {
    client: raven_inspire::special_modulus::Client,
    handle: Option<u64>,
}

impl P16Reader {
    fn new() -> Self {
        let set = raven_inspire::special_modulus::Params::ring2048_cell256();
        Self {
            client: raven_inspire::special_modulus::Client::new(&set).expect("client"),
            handle: None,
        }
    }

    fn request(payload: &[u8]) -> Vec<u8> {
        let mut body = howl_wire::RequestPrefix {
            param_set: howl_wire::PARAM_SET_D2048_CELL256_P16,
        }
        .encode()
        .to_vec();
        body.extend_from_slice(payload);
        body
    }

    async fn register(&mut self, http: &Http) -> u64 {
        let key = self
            .client
            .packing_key()
            .to_bytes(self.client.params())
            .expect("key");
        let (status, body) = http.post("/howl/v1/session", Self::request(&key)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let Body::Session(session) = Answer::decode(&body).expect("session").body else {
            panic!("session");
        };
        self.handle = Some(session.handle);
        session.handle
    }

    /// The batch body for `positions` by handle, padded with row 0 of shard 0.
    fn body(&mut self, positions: &[u64]) -> Vec<u8> {
        let padded = howl_wire::padded_len(positions.len()).expect("ladder");
        let set = self.client.params().clone();
        let queries = (0..padded)
            .map(|i| {
                let p = positions.get(i).copied().unwrap_or(0);
                howl_wire::P16Query {
                    shard: u32::try_from(p / 2_048).expect("shard"),
                    query: self
                        .client
                        .query((p % 2_048) as usize)
                        .expect("query")
                        .to_bytes(&set)
                        .expect("bytes"),
                }
            })
            .collect();
        Self::request(
            &howl_wire::P16Batch {
                key: howl_wire::KeySource::Session(self.handle.expect("registered")),
                queries,
            }
            .encode(),
        )
    }

    /// The records at `positions` and the answer they came in, or the refusal.
    async fn fetch(
        &mut self,
        http: &Http,
        positions: &[u64],
    ) -> Result<(Answer, Vec<Vec<u8>>), (StatusCode, Vec<u8>)> {
        let (status, bytes) = http.post("/howl/v1/notes", self.body(positions)).await;
        if status != StatusCode::OK {
            return Err((status, bytes));
        }
        let answer = Answer::decode(&bytes).expect("answer");
        assert_eq!(answer.param_set, howl_wire::PARAM_SET_D2048_CELL256_P16);
        let Body::Notes(notes) = &answer.body else {
            panic!("notes");
        };
        let set = self.client.params().clone();
        let records = notes
            .responses
            .iter()
            .take(positions.len())
            .map(|r| {
                let response = raven_inspire::special_modulus::Response::from_bytes(&set, r)
                    .expect("response");
                let mut cell = self.client.decode(&response).expect("decode");
                cell.resize(CELL_BYTES, 0);
                cell
            })
            .collect();
        Ok((answer, records))
    }
}

fn set_2(mut config: NodeConfig) -> NodeConfig {
    config.param_set = howl_wire::PARAM_SET_D2048_CELL256_P16;
    config
}

#[tokio::test(flavor = "multi_thread")]
async fn set_2_an_append_re_encodes_the_newest_shard_alone_and_is_served_at_once() {
    let fixture = Fixture::load();
    let (logs, leaves, last) = long_chain(&fixture, 150, 17, 0xa99);
    let dir = tempfile::tempdir().expect("tempdir");
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, fixture.head);
    let mut node = TestNode::start_with(
        set_2(config(dir.path(), &fixture, Duration::from_secs(3_600))),
        chain.clone(),
    );
    node.catch_up().await;
    let mut reader = P16Reader::new();
    reader.register(&node.http).await;
    let mut block = fixture.head;
    let mut reads = 0;
    while block < last {
        block += 1;
        chain.set_head(block);
        let before = node.engine.view();
        let encodes = node.engine.encodes();
        let Step::Read { leaves: added, .. } = node.step().await else {
            panic!("a block was read");
        };
        let after = node.engine.view();
        let first = added.start / ROWS_PER_SHARD as u64;
        let touched = (added.end - 1) / ROWS_PER_SHARD as u64 - first + 1;
        assert_eq!(node.engine.encodes() - encodes, touched, "block {block}");
        for (old, new) in before.shards.iter().zip(&after.shards).take(first as usize) {
            assert!(Arc::ptr_eq(old, new), "a full shard is the same allocation");
        }
        // A row the feed shows is a row a private read returns, and the oldest row still is.
        if block.is_multiple_of(25) || added.end / 2_048 != added.start / 2_048 {
            let sync = node.sync().await;
            assert_eq!(sync.leaf_count, added.end);
            let newest = added.end - 1;
            let (answer, cells) = reader.fetch(&node.http, &[newest, 5]).await.expect("read");
            assert_eq!(answer.leaf_count, added.end);
            let record = decode(&cells[0]).expect("decodes");
            assert_eq!(u64::from(record.leaf_index), newest);
            assert_eq!(record.commitment_prefix, leaves[newest as usize][..16]);
            assert_eq!(Some(&cells[1]), fixture.leaves[5].cell.as_ref());
            reads += 1;
        }
    }
    assert!(reads >= 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn set_2_a_session_lapses_a_ttl_after_its_last_use() {
    let fixture = Fixture::load();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut node = TestNode::start_with(
        set_2(config(dir.path(), &fixture, Duration::from_secs(2))),
        FakeChain::new(
            fixture.pool,
            fixture.first_block,
            fixture.logs.clone(),
            fixture.head,
        ),
    );
    node.catch_up().await;
    let mut reader = P16Reader::new();
    let handle = reader.register(&node.http).await;
    let mut idle = P16Reader::new();
    idle.register(&node.http).await;
    assert_eq!(node.engine.pir().session_count(), 2);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        reader.fetch(&node.http, &[1]).await.expect("in use");
    }
    // the idle session lapsed; the one in use did not
    assert_eq!(node.engine.pir().sweep(), 1);
    assert_eq!(node.engine.pir().session_count(), 1);
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    let (status, body) = reader.fetch(&node.http, &[1]).await.expect_err("lapsed");
    assert_eq!(
        status,
        StatusCode::GONE,
        "handle {handle}: {}",
        String::from_utf8_lossy(&body)
    );
}
