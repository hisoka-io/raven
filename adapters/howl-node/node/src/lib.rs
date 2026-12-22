//! The Howl node: follows a pool on chain, keeps its discovery table, and serves wallets.
//!
//! [`follow::Follower`] reads the pool's logs into the table and the public [`list`] as blocks
//! arrive, [`engine::Engine`] publishes both as one view at a time, and [`http::router`] answers
//! the wire in `howl-wire` from the view.

#![deny(missing_docs)]

pub mod chain;
pub mod check;
pub mod engine;
pub mod follow;
pub mod fresh;
pub mod http;
pub mod limit;
pub mod list;
mod single;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use howl_indexer::IndexerConfig;
use howl_store::NoteStore;
use raven_inspire_session::SessionStoreLimits;

use chain::Chain;
use engine::{Engine, EngineError, Pir};
use follow::{FollowError, Follower, Step};

/// Why the node could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The table could not be opened.
    #[error(transparent)]
    Store(#[from] howl_store::StoreError),
    /// The engine could not be built.
    #[error(transparent)]
    Engine(#[from] EngineError),
    /// The follower could not resume.
    #[error(transparent)]
    Follow(#[from] FollowError),
}

/// What a node serves and where it keeps it.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Directory of the table and the node's key material.
    pub data_dir: PathBuf,
    /// Chain, pool and deployment block.
    pub chain_id: u64,
    /// The pool's address.
    pub pool: [u8; 20],
    /// The keystore the pool was initialised with.
    pub keystore: [u8; 20],
    /// Block the first of the two was deployed in.
    pub deployment_block: u64,
    /// Blocks one logs read asks for at most; a read the endpoint refuses is halved.
    pub max_range: u64,
    /// Seats for sessions, and how long one lives after its last use.
    pub sessions: SessionStoreLimits,
    /// The parameter set of the private reads: `howl_wire::PARAM_SET_D2048_CELL256` or
    /// `howl_wire::PARAM_SET_D2048_CELL256_P16`.
    pub param_set: u16,
    /// Fixes the key material a new directory gets; tests only.
    pub seed: Option<[u8; 32]>,
}

impl NodeConfig {
    /// The indexer's settings: the newest block is read as soon as it exists.
    #[must_use]
    pub const fn indexer(&self) -> IndexerConfig {
        IndexerConfig {
            chain_id: self.chain_id,
            pool: self.pool,
            deployment_block: self.deployment_block,
            finality_depth: 0,
        }
    }
}

/// Settings whose defaults suit most deployments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// The walk depth, at least 1: see [`follow::WALK_BLOCKS`].
    pub walk_blocks: u64,
    /// Threads that answer set-2 queries, shared by every batch in flight.
    pub respond_threads: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            walk_blocks: follow::WALK_BLOCKS,
            respond_threads: std::thread::available_parallelism().map_or(1, usize::from),
        }
    }
}

/// [`open_with`] under the default [`Tuning`].
///
/// # Errors
/// As [`open_with`].
pub fn open<C: Chain>(
    config: &NodeConfig,
    chain: C,
) -> Result<(Follower<C>, Arc<Engine>), StartError> {
    open_with(config, chain, Tuning::default())
}

/// Open the table and the engine, publish the table as it stands, and return the follower
/// that keeps it current.
///
/// # Errors
/// [`StartError`] when the table, the key material or the resume point is unusable.
pub fn open_with<C: Chain>(
    config: &NodeConfig,
    chain: C,
    tuning: Tuning,
) -> Result<(Follower<C>, Arc<Engine>), StartError> {
    let store = NoteStore::open(config.data_dir.join("table"), config.chain_id, config.pool)?;
    let pir = Pir::open(
        &config.data_dir.join("pir"),
        config.param_set,
        config.sessions,
        config.seed,
        tuning.respond_threads,
    )?;
    let follower = Follower::new(
        chain,
        store,
        config.indexer(),
        config.keystore,
        config.max_range,
        tuning.walk_blocks,
    )?;
    let engine = Arc::new(Engine::new(pir));
    engine.refresh(follower.store(), follower.upper(), follower.list(), 0)?;
    Ok((follower, engine))
}

/// Apply one step's outcome to the served view, and record how current it leaves the view.
///
/// # Errors
/// [`EngineError`] when the view cannot be rebuilt; the previous view stays served.
pub fn publish<C: Chain>(
    follower: &Follower<C>,
    engine: &Engine,
    step: &Step,
) -> Result<(), EngineError> {
    match step {
        Step::Read { leaves, .. } | Step::Rewound { leaves, .. } => {
            engine.refresh(
                follower.store(),
                follower.upper(),
                follower.list(),
                leaves.start,
            )?;
        }
        // The rows did not change; the list that goes with them is whole.
        Step::Listed { done: true, .. } => {
            engine.refresh(
                follower.store(),
                follower.upper(),
                follower.list(),
                follower.store().leaf_count(),
            )?;
        }
        // A refresh that failed is retried with the range it was asked for.
        Step::Idle { .. } | Step::Moved | Step::Listed { .. } if engine.unpublished() => {
            engine.refresh(
                follower.store(),
                follower.upper(),
                follower.list(),
                u64::MAX,
            )?;
        }
        Step::Idle { .. } | Step::Moved | Step::Listed { .. } => {}
    }
    let head = follower.head_seen();
    engine
        .freshness()
        .stepped(Instant::now(), head, at_head(step, head));
    Ok(())
}

/// Serve what a failed step left: a step that went back before it failed changed the table, and
/// a refresh refused before is read again.
///
/// # Errors
/// [`EngineError`] when the refresh fails; the next publish, of a step or of a failed step,
/// reads it again.
pub fn publish_failed<C: Chain>(
    follower: &Follower<C>,
    engine: &Engine,
    error: &FollowError,
) -> Result<(), EngineError> {
    engine.freshness().failed();
    if error.rewound().is_some() || engine.unpublished() {
        let from = error.rewound().unwrap_or(u64::MAX);
        engine.refresh(follower.store(), follower.upper(), follower.list(), from)?;
    }
    Ok(())
}

/// Whether `step` left the table at `head`, the head it read.
fn at_head(step: &Step, head: Option<u64>) -> bool {
    match step {
        Step::Idle { .. } => true,
        Step::Read { block, .. } => head.is_some_and(|head| *block >= head),
        Step::Rewound { .. } | Step::Moved | Step::Listed { .. } => false,
    }
}

/// Follow the chain until `stop` is set: back to back while behind the head, and a step every
/// `poll` once at it, so a chain that makes blocks faster than `poll` is read once per `poll`.
/// Runs on the calling thread.
///
/// # Errors
/// When the follower's runtime cannot start, and when the table's storage failed: the table in
/// memory is then ahead of the disk or behind it, and only opening it again tells which.
pub fn follow_until<C: Chain>(
    mut follower: Follower<C>,
    engine: &Engine,
    poll: Duration,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut swept = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let wait = match runtime.block_on(follower.step()) {
            Ok(step) => {
                if let Err(e) = publish(&follower, engine, &step) {
                    tracing::error!(error = %e, "publishing the table failed");
                }
                let current = at_head(&step, follower.head_seen());
                match step {
                    Step::Read { leaves, block } => {
                        let added = leaves.end - leaves.start;
                        if current {
                            if added > 0 {
                                tracing::info!(block, leaves = leaves.end, added, "read");
                            } else {
                                tracing::debug!(block, "read");
                            }
                            poll
                        } else {
                            tracing::info!(block, leaves = leaves.end, added, "read");
                            Duration::ZERO
                        }
                    }
                    Step::Rewound { leaves, block } => {
                        tracing::warn!(
                            ?block,
                            dropped = leaves.end - leaves.start,
                            "chain reorganised; table rewound"
                        );
                        Duration::ZERO
                    }
                    Step::Listed { block, done } => {
                        tracing::info!(block, done, "public list read");
                        Duration::ZERO
                    }
                    Step::Idle { .. } | Step::Moved => poll,
                }
            }
            Err(e) => {
                if let Err(refresh) = publish_failed(&follower, engine, &e) {
                    tracing::error!(error = %refresh, "publishing the table failed");
                }
                if let follow::FollowError::Store(e) = e {
                    return Err(std::io::Error::other(e));
                }
                tracing::warn!(error = %e, "follow step failed; retrying");
                poll
            }
        };
        if swept.elapsed() >= Duration::from_secs(60) {
            engine.pir().sweep();
            swept = Instant::now();
        }
        std::thread::sleep(wait);
    }
    Ok(())
}

/// Stop flag shared between the follower thread and whoever shuts it down.
pub type StopFlag = Arc<AtomicBool>;
