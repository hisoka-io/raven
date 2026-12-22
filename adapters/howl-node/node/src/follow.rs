//! Keeps the table on the chain's newest block, rewinding when the chain reorganises.
//!
//! Each step reads the blocks after the table's last one, up to the head, and appends their
//! leaves with the hash of the final block. Leaves are served as soon as their block is read:
//! every answer names the block it reflects and the wallet decides how deep a block it
//! trusts. A step first compares the hash recorded for the table's last block with the
//! chain's. When they differ the chain reorganised below the tip: the table goes back to the
//! newest recorded block the chain still has, and the step reads on from there. A block the
//! endpoint does not have is no sign of that: it may be a replica behind, or one still syncing.
//! The table then waits, and is not at the head while it does.
//!
//! Within the walk depth of the head a step reads the header of every block it covers, and so does a
//! step that starts less than twice the walk depth below the head and ends within it. The headers
//! must link to each other and to the table's last block. The logs are then read block by block,
//! each by its header's hash: an endpoint that has not indexed a block refuses it by hash, where a
//! range read would answer that it holds no log, and a keystore's log has no count to miss it by.
//! The pool's leaf count is read at the final header's hash. A walked read that the batch or
//! the endpoint cuts to the walk depth or more below the head is read as a deep range instead, so
//! the count is only ever read within the walk depth of the head. Leaves are applied only in order
//! and only if the batch ends exactly at that count, so the leaves applied are all of the walked
//! chain's, whatever the endpoint answered between reads. Before the pool has code its count is
//! zero. Deeper ranges are checked by reading the final block's hash before the logs and on both
//! sides of the table's own check, and every log of the final block must carry that hash. Their
//! count is not read: that needs the state of an old block, which a pruned endpoint no longer has.
//! Every leaf must still follow the table's last and every root the pool saved must be the table's
//! at its count, and the first walked step checks the total count, so a deep range that dropped
//! leaves is refused when the next leaf, root or that count arrives, and the table reads that range
//! again. A saved root the table cannot reproduce, one over fewer leaves than the table holds, or a
//! leaf numbered below the table's next, means the table's rows are not the chain's even where the
//! hashes agree, and the table goes back one more mark; so does a count below the table's refused
//! twice at the same block. A leaf the logs skip, shown by the next leaf, or by a root over it or
//! the count refused twice at the same block, sends the table back to the newest mark below that
//! leaf, which is before the leaf's block, and the next read runs through the block that showed the
//! gap. Met again from there, the gap is in the chain's logs (an event this build cannot read): the
//! step fails with [`FollowError::Gap`] naming the leaf, the table stays before its block, and
//! every later step reads it again, so the table follows on once the logs give the leaf.
//!
//! A read covers as many blocks as fitted one batch of [`MAX_BATCH_ROWS`] leaves last time,
//! doubling while it holds less than half of one, and is cut at the last block that fits before
//! any root is checked. A logs read the endpoint refuses (a range or result cap, an answer past
//! the source's byte limit, a timeout) is halved and read again in the same step, down to one
//! block, and the range then stays at the size that answered for [`HOLD_READS`] reads. What one
//! read holds is thus bounded by the source's answer limit, not by the range times the density.
//! A walk takes two calls a block, and an endpoint that limits its callers may refuse one before
//! the last, or answer from a replica behind: the blocks walked are kept by hash until a step gets
//! past them or their logs fail a check, so the next step walks on from there. The logs of the
//! walk's newest [`REREAD_BLOCKS`] blocks are not kept: a replica may hold a block before it has
//! indexed the block's logs, and no count tells of a keystore log it left out.
//!
//! The same reads feed the public list ([`crate::list`]): every log of the pool, its keystore and
//! the contracts the pool names. When a read names a new contract, that contract's logs are read
//! from the first block on before anything of the read is applied. The table is durable and the list
//! is not, so after a start the list is read again up to the table's last block, and its leaves must
//! be the table's; until then the node follows nothing new and serves no list. Both reads take
//! ranges only up to the walk depth below the head and the blocks after that one by one, by hash.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use howl_indexer::{
    inserts_leaf, Checkpoint, IndexError, Indexer, IndexerConfig, RawLog, TREE_DEPTH,
};
use howl_store::{Mark, NoteStore, StoreError, MAX_BATCH_ROWS};
use howl_wire::tree::{block_node, Node, TreeError, TreeView, BLOCK_LEAVES};

use crate::chain::{BlockLog, Chain, ChainError};
use crate::list::LogList;

/// Why a step failed. The table is left where it was; a later step retries.
#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    /// The chain read failed.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// The logs read did not index.
    #[error(transparent)]
    Index(#[from] IndexError),
    /// A leaf the pool's logs skip, met again from before its block (see the module docs).
    #[error(
        "the pool's logs through block {through} lack leaf {leaf}, read from before its block"
    )]
    Gap {
        /// The first leaf the logs do not give.
        leaf: u64,
        /// A block by which the chain holds more than `leaf` leaves.
        through: u64,
        /// The leaf the table went back to in this step, when it did: what it serves from
        /// there on changed, as after [`Step::Rewound`].
        rewound: Option<u64>,
    },
    /// The table refused.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The tree arithmetic refused.
    #[error(transparent)]
    Tree(#[from] TreeError),
}

impl FollowError {
    /// The leaf the table went back to in the failed step, when it did. The table changed
    /// though the step failed, so whatever serves it must refresh from there.
    #[must_use]
    pub const fn rewound(&self) -> Option<u64> {
        match self {
            Self::Gap { rewound, .. } => *rewound,
            _ => None,
        }
    }
}

/// What one step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The table is at the head.
    Idle {
        /// The head.
        head: u64,
    },
    /// Blocks were read.
    Read {
        /// Leaves added.
        leaves: Range<u64>,
        /// The final block read.
        block: u64,
    },
    /// The chain reorganised and the table went back.
    Rewound {
        /// Leaves dropped.
        leaves: Range<u64>,
        /// The block the table now ends at, `None` when it went back to nothing.
        block: Option<u64>,
    },
    /// The head moved while a range was read; nothing was applied.
    Moved,
    /// The public list was read on after a start.
    Listed {
        /// The last block it now holds.
        block: u64,
        /// Whether that is the table's last block.
        done: bool,
    },
}

/// The default walk depth: blocks below the head within which a step reads the header of every
/// block it covers and the pool's count at the newest. The count is read up to this deep, right
/// after the newest header, so the depth plus the blocks produced while one step runs must lie
/// within the recent state the endpoint keeps (geth keeps 128 blocks by default); a deeper walk
/// needs an endpoint that keeps more. At least one block is always walked. It is not a finality
/// bound on every chain: 64 blocks are two Ethereum epochs, but seconds on a rollup with fast
/// blocks. A reorganisation deeper than the walk is still healed: its leaves fail the root check
/// or the next walked count, and the table goes back.
pub const WALK_BLOCKS: u64 = 64;

/// Reads after a refused logs read during which the range does not grow past the size that
/// answered.
pub const HOLD_READS: u32 = 8;

/// Newest blocks of a walk whose logs the next step reads again when the walk did not end.
pub const REREAD_BLOCKS: u64 = 4;

/// Hashes of read blocks kept to tell a replica behind from a chain that replaced them.
const RECENT_BLOCKS: usize = 256;

/// Blocks a step read and checked, ready to index.
struct Span {
    to: u64,
    /// Hash of each block whose hash the step established, ascending; `to`'s is the last.
    hashes: Vec<(u64, [u8; 32])>,
    logs: Vec<BlockLog>,
    count: Option<u64>,
    /// Whether the read was cut short of its range to fit one batch.
    cut: bool,
}

/// The last block of `from..=to` whose leaves, with every block before it, fit one batch, and
/// whether that is short of `to`. A first block that alone does not fit is kept, for the table
/// to refuse.
fn fit(pool: [u8; 20], from: u64, to: u64, logs: &[BlockLog]) -> (u64, bool) {
    let mut per_block = BTreeMap::new();
    for logged in logs {
        let log = &logged.log;
        if log.address == pool && (from..=to).contains(&log.block_number) && inserts_leaf(log) {
            *per_block.entry(log.block_number).or_insert(0usize) += 1;
        }
    }
    let mut held = 0usize;
    for (&block, &leaves) in &per_block {
        held += leaves;
        if held > MAX_BATCH_ROWS && block > from {
            return (block - 1, true);
        }
    }
    (to, false)
}

/// Leaf `leaf` is missing from logs that, through block `through`, show the chain holds more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Missing {
    leaf: u64,
    through: u64,
}

/// What walks that did not end have read. A block's hash fixes its parent and its logs.
#[derive(Debug, Default)]
struct Walked {
    /// The newest block a walk was to read.
    newest: u64,
    parents: BTreeMap<[u8; 32], [u8; 32]>,
    /// The logs with their block's number.
    logs: BTreeMap<LogsOf, (u64, Vec<BlockLog>)>,
}

impl Walked {
    /// Forget the logs of the newest blocks.
    fn forget_newest(&mut self) {
        let newest = self.newest;
        self.logs
            .retain(|_, (number, _)| number.saturating_add(REREAD_BLOCKS) <= newest);
    }
}

/// A block's hash and the addresses its logs were asked for.
type LogsOf = ([u8; 32], Vec<[u8; 20]>);

/// The table, the indexer that feeds it, and the upper nodes of its full blocks.
#[derive(Debug)]
pub struct Follower<C> {
    chain: C,
    store: NoteStore,
    indexer: Indexer,
    config: IndexerConfig,
    upper: Vec<Node>,
    list: Arc<LogList>,
    /// Blocks one range read for the list alone asks for: halved when refused, doubled when not.
    list_range: u64,
    /// Whether the last list read back did not give the table's leaves.
    list_refused: bool,
    max_range: u64,
    range: u64,
    walk_blocks: u64,
    walked: Walked,
    /// A logs range the endpoint refused, and the reads since.
    refused_range: Option<(u64, u32)>,
    recent: VecDeque<(u64, [u8; 32])>,
    /// The block a step last read from when the pool's count refused its batch.
    refused: Option<u64>,
    /// A leaf the logs skipped, and a block by which the chain holds more leaves, while the table
    /// stands before that leaf's block to read it again.
    gap: Option<Missing>,
    head_seen: Option<u64>,
}

fn nodes(bytes: &[u8]) -> Vec<Node> {
    bytes.as_chunks::<32>().0.to_vec()
}

/// Level-10 nodes of every full block of `store`.
fn upper_of(store: &NoteStore, from: u64) -> Result<Vec<Node>, TreeError> {
    (from..store.leaf_count() / BLOCK_LEAVES)
        .map(|block| {
            let block = store.leaf_block(u32::try_from(block).unwrap_or(u32::MAX));
            block_node(&nodes(block.leaves))
        })
        .collect()
}

impl<C: Chain> Follower<C> {
    /// Follow `config`'s pool and `keystore` on `chain` into `store`, resuming where the table
    /// stopped. The configured deployment block is the earlier of the two contracts'.
    /// `max_range` bounds the blocks one read covers; `walk_blocks` is the walk depth (see
    /// [`WALK_BLOCKS`]), at least 1.
    ///
    /// # Errors
    /// [`FollowError`] when the table's resume point does not reproduce its root.
    pub fn new(
        chain: C,
        store: NoteStore,
        config: IndexerConfig,
        keystore: [u8; 20],
        max_range: u64,
        walk_blocks: u64,
    ) -> Result<Self, FollowError> {
        let indexer = Indexer::resume(config, store.resume_point())?;
        let upper = upper_of(&store, 0)?;
        let max_range = max_range.max(1);
        Ok(Self {
            chain,
            store,
            indexer,
            config,
            upper,
            list: Arc::new(LogList::new(config.pool, keystore, config.deployment_block)),
            list_range: max_range,
            list_refused: false,
            max_range,
            // The density of leaves is unknown until a read: start at one block and double.
            range: 1,
            walk_blocks: walk_blocks.max(1),
            walked: Walked::default(),
            refused_range: None,
            recent: VecDeque::new(),
            refused: None,
            gap: None,
            head_seen: None,
        })
    }

    /// The table.
    #[must_use]
    pub const fn store(&self) -> &NoteStore {
        &self.store
    }

    /// Level-10 nodes of the table's full blocks.
    #[must_use]
    pub fn upper(&self) -> &[Node] {
        &self.upper
    }

    /// The public list, up to the table's last block once it has been read back after a start.
    #[must_use]
    pub const fn list(&self) -> &Arc<LogList> {
        &self.list
    }

    /// The chain read.
    #[must_use]
    pub const fn chain(&self) -> &C {
        &self.chain
    }

    /// The head the last step that got that far read.
    #[must_use]
    pub const fn head_seen(&self) -> Option<u64> {
        self.head_seen
    }

    /// Read on from the table's last block, or go back if the chain reorganised.
    ///
    /// # Errors
    /// [`FollowError`]; the table and the follower stay where they were.
    pub async fn step(&mut self) -> Result<Step, FollowError> {
        let step = self.advance().await;
        let unended = matches!(step, Ok(Step::Moved) | Err(FollowError::Chain(_)));
        let held = self.walked.parents.len() as u64;
        if unended && held <= self.walk_blocks.saturating_mul(4) {
            self.walked.forget_newest();
        } else {
            self.walked = Walked::default();
        }
        step
    }

    async fn advance(&mut self) -> Result<Step, FollowError> {
        if let Some(step) = self.reorganised().await? {
            return Ok(step);
        }
        if let Some(target) = self.store.marks().last().copied() {
            if self.list.through() != Some(target.block) {
                return self.relist(target).await;
            }
        }
        let head = self.chain.head().await?;
        self.head_seen = Some(head);
        let from = self.indexer.next_block();
        if from > head {
            // Below the table's last block, or the first to read, it is the endpoint that is behind.
            return Ok(if from - head == 1 {
                Step::Idle { head }
            } else {
                Step::Moved
            });
        }
        let mut last = from.saturating_add(self.range - 1);
        // A read back over a gap reaches the block that showed it, so it meets the gap again
        // or the leaf.
        if let Some(gap) = self.gap {
            last = last.max(gap.through);
        }
        let walked_to = head.min(last);
        // A deep read ends one walk below the head it read. On a chain that makes a block while
        // a step runs, the next step would start a walk below the new head and read deep again,
        // every step: the table would trail by the walk and the count never be read. Up to twice
        // the walk is walked at once instead, with the count still read within the walk.
        let span = if head - from < self.walk_blocks.saturating_mul(2)
            && head - walked_to < self.walk_blocks
        {
            self.read_walked(from, walked_to, head).await?
        } else {
            self.read_deep(from, (head - self.walk_blocks).min(last))
                .await?
        };
        let span = match span {
            Ok(span) => span,
            Err(step) => return Ok(step),
        };
        let Some(&(_, hash)) = span.hashes.last() else {
            return Ok(Step::Moved);
        };
        let mut listed = span.logs;
        let earlier = match self.read_named(&listed, span.to, hash, head).await? {
            Ok(earlier) => earlier,
            Err(step) => return Ok(step),
        };
        if !earlier.is_empty() {
            // Read after the span's own checks: still that chain, and on the blocks it knows.
            let known: BTreeMap<u64, [u8; 32]> = span.hashes.iter().copied().collect();
            let placed = earlier.iter().all(|logged| {
                known
                    .get(&logged.log.block_number)
                    .is_none_or(|hash| *hash == logged.block_hash)
            });
            if !placed || self.chain.block_hash(span.to).await? != Some(hash) {
                return Ok(Step::Moved);
            }
        }
        let held = self.store.leaf_count();
        let pool_logs: Vec<RawLog> = listed
            .iter()
            .filter(|logged| logged.log.address == self.config.pool)
            .map(|logged| logged.log.clone())
            .collect();
        let batch = match self.indexer.ingest(span.to, &pool_logs, span.count) {
            Ok(batch) => batch,
            Err(e) => {
                self.reset()?;
                self.walked = Walked::default();
                // Logs past a leaf the table never got: the chain holds more than the read gave.
                let gap = match &e {
                    IndexError::LeafOutOfOrder {
                        expected,
                        found,
                        block,
                        ..
                    } if found > expected => Some(Missing {
                        leaf: *expected,
                        through: *block,
                    }),
                    IndexError::GenesisMismatch {
                        block,
                        reason: "leaf 0 is a note",
                        ..
                    } => Some(Missing {
                        leaf: 0,
                        through: *block,
                    }),
                    IndexError::CheckpointAhead { indexed, block, .. } => Some(Missing {
                        leaf: *indexed,
                        through: *block,
                    }),
                    IndexError::LeafCountMismatch { indexed, chain } if chain > indexed => {
                        Some(Missing {
                            leaf: *indexed,
                            through: span.to,
                        })
                    }
                    _ => None,
                };
                if let Some(missing) = gap {
                    let again = self.gap.is_some_and(|gap| gap.leaf == missing.leaf);
                    // Once may be a log index trailing its state; twice at the same block is
                    // the table disagreeing with the chain.
                    let trailing = matches!(
                        e,
                        IndexError::LeafCountMismatch { .. } | IndexError::CheckpointAhead { .. }
                    ) && self.refused.replace(from) != Some(from);
                    if again || !trailing {
                        return self.missing(missing).await;
                    }
                    return Err(e.into());
                }
                // The chain's tree does not continue the table's: rows below the newest mark
                // belong to another fork, whatever the hashes say.
                let walk_back = match e {
                    IndexError::RootMismatch { .. }
                    | IndexError::CheckpointBehind { .. }
                    | IndexError::LeafOutOfOrder { .. } => true,
                    // Once may be a log index trailing its state; twice at the same block is
                    // the table disagreeing with the chain.
                    IndexError::LeafCountMismatch { .. } => {
                        self.refused.replace(from) == Some(from)
                    }
                    _ => false,
                };
                if walk_back {
                    return Ok(match self.reorganised().await? {
                        Some(step) => step,
                        None => self.back_to(self.store.marks().iter().rev().nth(1).copied())?,
                    });
                }
                return Err(e.into());
            }
        };
        if let Err(e) = self.store.append_at(&batch, hash) {
            self.reset()?;
            return Err(e.into());
        }
        listed.extend(earlier);
        Arc::make_mut(&mut self.list).extend(span.to, &listed)?;
        // Grow only while a read holds less than half a batch, so a read rarely overshoots.
        let added = self.store.leaf_count() - held;
        let read = span.to - from + 1;
        let mut grown = self.range.saturating_mul(2).min(self.max_range);
        if let Some((refused, reads)) = self.refused_range {
            if reads < HOLD_READS {
                self.refused_range = Some((refused, reads + 1));
                grown = grown.min((refused / 2).max(1));
            } else {
                self.refused_range = None;
            }
        }
        self.range = if span.cut {
            read
        } else if added.saturating_mul(2) <= MAX_BATCH_ROWS as u64 {
            grown.max(self.range)
        } else {
            self.range
        };
        self.refused = None;
        if self
            .gap
            .is_some_and(|gap| self.store.leaf_count() > gap.leaf)
        {
            self.gap = None;
        }
        self.remember(&span.hashes);
        let mut fresh = upper_of(&self.store, self.upper.len() as u64)?;
        self.upper.append(&mut fresh);
        Ok(Step::Read {
            leaves: held..self.store.leaf_count(),
            block: span.to,
        })
    }

    /// The range end after the endpoint refused the logs of `from..=to`: half of it, down to
    /// one block, where the error stands.
    fn halve(&mut self, from: u64, to: u64, error: ChainError) -> Result<u64, FollowError> {
        let blocks = to - from + 1;
        if blocks == 1 {
            return Err(error.into());
        }
        tracing::debug!(error = %error, blocks, "logs read refused; halving the range");
        self.range = blocks / 2;
        self.refused_range = Some((blocks, 0));
        Ok(from + self.range - 1)
    }

    /// Blocks `from..=to`, settled: the final block is read before the logs and on both sides
    /// of the table's own check, so it descends from the table's last block, and the endpoint
    /// held it when it answered the logs.
    async fn read_deep(&mut self, from: u64, to: u64) -> Result<Result<Span, Step>, FollowError> {
        let mut to = to;
        let mut logs = loop {
            if self.chain.block_hash(to).await?.is_none() {
                return Ok(Err(Step::Moved));
            }
            match self.chain.logs(&self.list.addresses(), from, to).await {
                Ok(logs) => break logs,
                Err(e) if !e.may_fit_smaller() => return Err(e.into()),
                Err(e) => to = self.halve(from, to, e)?,
            }
        };
        let (to, cut) = fit(self.config.pool, from, to, &logs);
        logs.retain(|logged| (from..=to).contains(&logged.log.block_number));
        let Some(hash) = self.chain.block_hash(to).await? else {
            return Ok(Err(Step::Moved));
        };
        if logs
            .iter()
            .any(|logged| logged.log.block_number == to && logged.block_hash != hash)
        {
            return Ok(Err(Step::Moved));
        }
        if let Some(step) = self.reorganised().await? {
            return Ok(Err(step));
        }
        if self.chain.block_hash(to).await? != Some(hash) {
            return Ok(Err(Step::Moved));
        }
        Ok(Ok(Span {
            to,
            hashes: vec![(to, hash)],
            logs,
            count: None,
            cut,
        }))
    }

    /// Blocks `from..=to` near the head: every header read, linked to the next and to the
    /// table's last block, the logs of each block by its header's hash, and the count at `to`'s. A
    /// range cut to the walk depth below `head` or deeper is read by [`Self::read_deep`], which
    /// needs no state.
    async fn read_walked(
        &mut self,
        from: u64,
        to: u64,
        head: u64,
    ) -> Result<Result<Span, Step>, FollowError> {
        let Some(last) = self.chain.header(to).await? else {
            return Ok(Err(Step::Moved));
        };
        self.walked.newest = self.walked.newest.max(to);
        self.walked.parents.insert(last.hash, last.parent);
        let mut hashes = Vec::new();
        let mut hash = last.hash;
        for number in (from..=to).rev() {
            let Some(parent) = self.walk_header(number, hash).await? else {
                return Ok(Err(Step::Moved));
            };
            hashes.push((number, hash));
            hash = parent;
        }
        hashes.reverse();
        let continues = match self.store.marks().last() {
            Some(mark) if mark.block.checked_add(1) == Some(from) => mark.hash == hash,
            _ => true,
        };
        if !continues {
            return Ok(Err(Step::Moved));
        }
        let addresses = self.list.addresses();
        let mut logs = Vec::new();
        for &(number, hash) in &hashes {
            let Some(read) = self.walk_logs(&addresses, number, hash).await? else {
                return Ok(Err(Step::Moved));
            };
            logs.extend(read);
        }
        let (to, cut) = fit(self.config.pool, from, to, &logs);
        if head.saturating_sub(to) >= self.walk_blocks {
            return self.read_deep(from, to).await;
        }
        logs.retain(|logged| logged.log.block_number <= to);
        hashes.retain(|(number, _)| *number <= to);
        let Some(&(_, hash)) = hashes.last() else {
            return Ok(Err(Step::Moved));
        };
        let count = self.count_at(hash, to, &logs).await?;
        Ok(Ok(Span {
            to,
            hashes,
            logs,
            count,
            cut,
        }))
    }

    /// Every log of the contracts `logs` name for the first time, from the first block through
    /// `to`, whose hash is `hash`.
    async fn read_named(
        &mut self,
        logs: &[BlockLog],
        to: u64,
        hash: [u8; 32],
        head: u64,
    ) -> Result<Result<Vec<BlockLog>, Step>, FollowError> {
        let named = self.list.newly_named(logs)?;
        let mut out = Vec::new();
        let mut from = self.list.first_block();
        while !named.is_empty() && from <= to {
            match self.read_listed(&named, from, to, hash, head).await? {
                Ok((last, read)) => {
                    out.extend(read);
                    from = last.saturating_add(1);
                }
                Err(step) => return Ok(Err(step)),
            }
        }
        Ok(Ok(out))
    }

    /// Logs of `addresses` from block `from` on, and the last block read: one range that ends the
    /// walk depth below `head` or deeper, or else every block through `to` by its hash, linked back
    /// from `hash`, which is `to`'s.
    async fn read_listed(
        &mut self,
        addresses: &[[u8; 20]],
        from: u64,
        to: u64,
        hash: [u8; 32],
        head: u64,
    ) -> Result<Result<(u64, Vec<BlockLog>), Step>, FollowError> {
        let deep = to.min(head.saturating_sub(self.walk_blocks));
        if from <= deep {
            loop {
                let last = deep.min(from.saturating_add(self.list_range - 1));
                match self.chain.logs(addresses, from, last).await {
                    Ok(mut logs) => {
                        logs.retain(|logged| (from..=last).contains(&logged.log.block_number));
                        self.list_range = self.list_range.saturating_mul(2).min(self.max_range);
                        return Ok(Ok((last, logs)));
                    }
                    // An endpoint that is down or throttling refuses every size.
                    Err(e) if last == from || !e.may_fit_smaller() => return Err(e.into()),
                    Err(_) => self.list_range = (last - from).div_ceil(2),
                }
            }
        }
        self.walked.newest = self.walked.newest.max(to);
        let mut out = Vec::new();
        let mut expected = hash;
        for number in (from..=to).rev() {
            let Some(parent) = self.walk_header(number, expected).await? else {
                return Ok(Err(Step::Moved));
            };
            let Some(read) = self.walk_logs(addresses, number, expected).await? else {
                return Ok(Err(Step::Moved));
            };
            out.extend(read);
            expected = parent;
        }
        Ok(Ok((to, out)))
    }

    /// The parent of block `number`, whose hash is `hash`; `None` when the chain has another there.
    async fn walk_header(
        &mut self,
        number: u64,
        hash: [u8; 32],
    ) -> Result<Option<[u8; 32]>, ChainError> {
        if let Some(parent) = self.walked.parents.get(&hash) {
            return Ok(Some(*parent));
        }
        let header = self.chain.header(number).await?;
        let Some(header) = header.filter(|header| header.hash == hash) else {
            return Ok(None);
        };
        self.walked.parents.insert(hash, header.parent);
        Ok(Some(header.parent))
    }

    /// Logs of `addresses` in block `number`, whose hash is `hash`; `None` when the answer places
    /// one in another block.
    async fn walk_logs(
        &mut self,
        addresses: &[[u8; 20]],
        number: u64,
        hash: [u8; 32],
    ) -> Result<Option<Vec<BlockLog>>, ChainError> {
        let key = (hash, addresses.to_vec());
        if let Some((_, logs)) = self.walked.logs.get(&key) {
            return Ok(Some(logs.clone()));
        }
        let read = self.chain.block_logs(addresses, hash).await?;
        let placed = read
            .iter()
            .all(|logged| logged.log.block_number == number && logged.block_hash == hash);
        if !placed {
            return Ok(None);
        }
        self.walked.logs.insert(key, (number, read.clone()));
        Ok(Some(read))
    }

    /// Read the list on towards block `target`, the table's last, and check it there.
    async fn relist(&mut self, target: Mark) -> Result<Step, FollowError> {
        let from = self.list.next_block();
        if from > target.block {
            // The table ends before the first block this node is told to read.
            return self.back_to(None);
        }
        let head = self.chain.head().await?;
        let addresses = self.list.addresses();
        let read = self
            .read_listed(&addresses, from, target.block, target.hash, head)
            .await?;
        let (block, mut logs) = match read {
            Ok(read) => read,
            Err(step) => return Ok(step),
        };
        // The contracts a range names are read through the table's end at once, by its hash there.
        match self
            .read_named(&logs, target.block, target.hash, head)
            .await?
        {
            Ok(named) => logs.extend(
                named
                    .into_iter()
                    .filter(|logged| logged.log.block_number <= block),
            ),
            Err(step) => return Ok(step),
        }
        Arc::make_mut(&mut self.list).extend(block, &logs)?;
        if block < target.block {
            return Ok(Step::Listed { block, done: false });
        }
        let table = (0..self.store.leaf_count().div_ceil(BLOCK_LEAVES))
            .flat_map(|block| {
                nodes(
                    self.store
                        .leaf_block(u32::try_from(block).unwrap_or(u32::MAX))
                        .leaves,
                )
            })
            .collect::<Vec<_>>();
        if table.iter().eq(self.list.leaves()) {
            self.list_refused = false;
            return Ok(Step::Listed { block, done: true });
        }
        self.walked = Walked::default();
        // Once may be a read that dropped a log; twice is the table disagreeing with the chain.
        if std::mem::replace(&mut self.list_refused, true) {
            tracing::warn!("the chain's logs do not give the table's leaves; indexing again");
            self.list_refused = false;
            return self.back_to(None);
        }
        tracing::warn!("the list read back does not give the table's leaves; reading it again");
        Arc::make_mut(&mut self.list).rewind(None);
        Ok(Step::Moved)
    }

    /// The pool's count at block `number`, whose hash is `hash`. A pool without code there has
    /// no leaves yet, which holds only while the table has no leaf and `logs` no pool log.
    async fn count_at(
        &self,
        hash: [u8; 32],
        number: u64,
        logs: &[BlockLog],
    ) -> Result<Option<u64>, FollowError> {
        match self.chain.leaf_count(hash).await {
            Err(ChainError::NoCode)
                if self.store.leaf_count() == 0
                    && !logs
                        .iter()
                        .any(|logged| logged.log.address == self.config.pool) =>
            {
                tracing::warn!(block = number, "the pool has no code yet at this block");
                Ok(Some(0))
            }
            other => Ok(other?),
        }
    }

    fn remember(&mut self, hashes: &[(u64, [u8; 32])]) {
        for &(number, hash) in hashes {
            while self.recent.back().is_some_and(|(held, _)| *held >= number) {
                self.recent.pop_back();
            }
            self.recent.push_back((number, hash));
        }
        let excess = self.recent.len().saturating_sub(RECENT_BLOCKS);
        self.recent.drain(..excess);
    }

    /// The hash the table read for block `number`, when it kept one.
    fn read_hash(&self, number: u64) -> Option<[u8; 32]> {
        self.recent
            .iter()
            .rev()
            .find(|(held, _)| *held == number)
            .map(|(_, hash)| *hash)
            .or_else(|| {
                self.store
                    .marks()
                    .iter()
                    .rev()
                    .find(|mark| mark.block == number)
                    .map(|mark| mark.hash)
            })
    }

    fn reset(&mut self) -> Result<(), FollowError> {
        self.indexer = Indexer::resume(self.config, self.store.resume_point())?;
        Ok(())
    }

    /// Go back to the newest mark the chain still has, when it has another block at the newest one.
    /// A block it does not have says nothing: the endpoint may answer from a replica behind the one
    /// the table was read from. Only a head below the table's last block that is not the block read
    /// there shows a shorter chain to be another.
    async fn reorganised(&mut self) -> Result<Option<Step>, FollowError> {
        let marks: Vec<Mark> = self.store.marks().to_vec();
        let Some(newest) = marks.last() else {
            return Ok(None);
        };
        match self.chain.block_hash(newest.block).await? {
            Some(hash) if hash == newest.hash => return Ok(None),
            Some(_) => {}
            None => {
                let head = self.chain.head().await?;
                if head >= newest.block || self.may_be_prefix(&marks, head).await? {
                    return Ok(Some(Step::Moved));
                }
            }
        }
        let mut unknown = false;
        for mark in marks.iter().rev().skip(1) {
            match self.chain.block_hash(mark.block).await? {
                Some(hash) if hash == mark.hash => return self.back_to(Some(*mark)).map(Some),
                Some(_) => {}
                None => unknown = true,
            }
        }
        if unknown {
            return Ok(Some(Step::Moved));
        }
        self.back_to(None).map(Some)
    }

    /// Whether the chain up to `head` may be a prefix of the table's: neither the newest mark at or
    /// below it nor the head, when the table kept that block's hash, is another block.
    async fn may_be_prefix(&self, marks: &[Mark], head: u64) -> Result<bool, FollowError> {
        if let Some(mark) = marks.iter().rev().find(|mark| mark.block <= head) {
            let hash = self.chain.block_hash(mark.block).await?;
            if hash.is_some_and(|hash| hash != mark.hash) {
                return Ok(false);
            }
        }
        let Some(read) = self.read_hash(head) else {
            return Ok(true);
        };
        let hash = self.chain.block_hash(head).await?;
        Ok(hash.is_none_or(|hash| hash == read))
    }

    /// A read that skipped leaf `missing.leaf`: the gap handling of the module docs.
    async fn missing(&mut self, missing: Missing) -> Result<Step, FollowError> {
        let again = self.gap.is_some_and(|gap| gap.leaf == missing.leaf);
        let mut rewound = None;
        if !again || self.store.leaf_count() >= missing.leaf {
            if let Some(step) = self.reorganised().await? {
                return Ok(step);
            }
            let below = self
                .store
                .marks()
                .iter()
                .rev()
                .find(|mark| mark.leaf_count < missing.leaf)
                .copied();
            let step = self.back_to(below)?;
            self.gap = Some(missing);
            if !again {
                return Ok(step);
            }
            rewound = Some(self.store.leaf_count());
        }
        // Seen again, with the table back before the leaf's block: the gap is the logs'.
        self.gap = Some(missing);
        Err(FollowError::Gap {
            leaf: missing.leaf,
            through: missing.through,
            rewound,
        })
    }

    /// Rewind the table to `mark`, or to nothing.
    fn back_to(&mut self, mark: Option<Mark>) -> Result<Step, FollowError> {
        let held = self.store.leaf_count();
        let to = match mark {
            Some(mark) => {
                self.checkpoint_at(mark.leaf_count, mark.saved_leaf_count, Some(mark.block))?
            }
            // Deeper than every mark: index the pool again from its deployment.
            None => self.checkpoint_at(0, 0, None)?,
        };
        self.store.rewind(&to)?;
        Arc::make_mut(&mut self.list).rewind(to.final_block);
        self.recent
            .retain(|(number, _)| Some(*number) <= to.final_block);
        self.upper
            .truncate(usize::try_from(to.leaf_count / BLOCK_LEAVES).unwrap_or(0));
        self.reset()?;
        self.refused = None;
        self.gap = None;
        Ok(Step::Rewound {
            leaves: to.leaf_count..held,
            block: to.final_block,
        })
    }

    /// Where an indexer stood after the first `n` leaves, `saved` of them under a saved root,
    /// at `block`.
    fn checkpoint_at(
        &self,
        n: u64,
        saved: u64,
        block: Option<u64>,
    ) -> Result<Checkpoint, FollowError> {
        let tail = self
            .store
            .leaf_block(u32::try_from(n.saturating_sub(1) / BLOCK_LEAVES).unwrap_or(u32::MAX));
        let tail = nodes(tail.leaves);
        let (side, root) = TreeView {
            n,
            upper: &self.upper,
            tail: &tail,
        }
        .frontier()?;
        let mut frontier = [[0u8; 32]; TREE_DEPTH];
        for (slot, node) in frontier.iter_mut().zip(side) {
            *slot = node;
        }
        Ok(Checkpoint {
            leaf_count: n,
            final_block: block,
            root,
            frontier,
            saved_leaf_count: saved,
        })
    }
}
