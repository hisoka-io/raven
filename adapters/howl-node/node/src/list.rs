//! The public list: every log of the pool, its keystore and each contract the pool names, word for
//! word, minus the sealed words a private row carries.
//!
//! It is held in memory and read again from the chain at start. The list is the same for every
//! caller. A caller that holds it up to a block asks for the rest by that block's number and hash,
//! and is told to start again when that block is no longer the chain's, or when a contract named
//! since has logs the caller could not have seen.

use std::collections::BTreeSet;
use std::sync::Arc;

use howl_indexer::{inserts_leaf, named_contract, sealed_words, IndexError};
use howl_wire::list::{ListLog, LogPage};

use crate::chain::BlockLog;

const WORD: usize = 32;

/// Bytes of logs one answer carries before it is cut at the end of a block.
pub const PAGE_BYTES: usize = 4 << 20;

/// One log of the list and the block it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Hash of the log's block.
    pub block_hash: [u8; 32],
    /// The log without its sealed words.
    pub log: ListLog,
    /// The leaf the log inserts, when it is the pool's and inserts one.
    pub leaf: Option<[u8; 32]>,
}

/// A contract the pool named, and what a caller that stopped before then missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Named {
    address: [u8; 20],
    /// Block of the log that named it first.
    block: u64,
}

/// The list up to one block.
#[derive(Debug, Clone)]
pub struct LogList {
    pool: [u8; 20],
    keystore: [u8; 20],
    first_block: u64,
    /// The last block read, `None` before any.
    through: Option<u64>,
    logs: Vec<Arc<Listed>>,
    named: Vec<Named>,
}

impl LogList {
    /// An empty list of `pool` and `keystore`, whose first log is at `first_block` or later.
    #[must_use]
    pub const fn new(pool: [u8; 20], keystore: [u8; 20], first_block: u64) -> Self {
        Self {
            pool,
            keystore,
            first_block,
            through: None,
            logs: Vec::new(),
            named: Vec::new(),
        }
    }

    /// The last block the list holds, `None` before any.
    #[must_use]
    pub const fn through(&self) -> Option<u64> {
        self.through
    }

    /// The block after the last one held, or the first.
    #[must_use]
    pub fn next_block(&self) -> u64 {
        self.through
            .map_or(self.first_block, |block| block.saturating_add(1))
    }

    /// The first block any log can be on.
    #[must_use]
    pub const fn first_block(&self) -> u64 {
        self.first_block
    }

    /// Every log held, in chain order.
    #[must_use]
    pub fn logs(&self) -> &[Arc<Listed>] {
        &self.logs
    }

    /// The contracts whose logs the list holds: the pool, its keystore and the named ones.
    #[must_use]
    pub fn addresses(&self) -> Vec<[u8; 20]> {
        let mut out = vec![self.pool];
        if self.keystore != self.pool {
            out.push(self.keystore);
        }
        out.extend(self.named.iter().map(|named| named.address));
        out
    }

    /// The contracts `logs` name that the list does not hold yet, each once.
    ///
    /// # Errors
    /// [`IndexError`] when a naming event has another shape than this build knows.
    pub fn newly_named(&self, logs: &[BlockLog]) -> Result<Vec<[u8; 20]>, IndexError> {
        let mut known: BTreeSet<[u8; 20]> = self.addresses().into_iter().collect();
        let mut out = Vec::new();
        for logged in logs.iter().filter(|logged| logged.log.address == self.pool) {
            if let Some(address) = named_contract(&logged.log)? {
                if known.insert(address) {
                    out.push(address);
                }
            }
        }
        Ok(out)
    }

    /// Add `logs`, every log of the list's contracts in the blocks after the last one held through
    /// `through`, with the earlier logs of the contracts they name first. A log supplied twice is
    /// added once, and one of any other contract is left out.
    ///
    /// # Errors
    /// As [`Self::newly_named`]; the list is unchanged then.
    pub fn extend(&mut self, through: u64, logs: &[BlockLog]) -> Result<(), IndexError> {
        let mut named = Vec::new();
        for address in self.newly_named(logs)? {
            for logged in logs.iter().filter(|logged| logged.log.address == self.pool) {
                if named_contract(&logged.log)? == Some(address) {
                    named.push(Named {
                        address,
                        block: logged.log.block_number,
                    });
                }
            }
        }
        named.sort_by_key(|named: &Named| named.block);
        for new in named {
            if self.named.iter().all(|held| held.address != new.address) {
                self.named.push(new);
            }
        }
        self.through = Some(through);
        if logs.is_empty() {
            return Ok(());
        }
        let pool = self.pool;
        let held = self.addresses();
        self.logs.extend(
            logs.iter()
                .filter(|logged| held.contains(&logged.log.address))
                .map(|logged| Arc::new(listed(pool, logged))),
        );
        let at = |listed: &Arc<Listed>| (listed.log.block, listed.log.log_index);
        self.logs.sort_by_key(at);
        self.logs.dedup_by_key(|listed| at(listed));
        Ok(())
    }

    /// Drop every log after `block`, and with it the contracts only such a log named; everything
    /// when `None`.
    pub fn rewind(&mut self, block: Option<u64>) {
        let Some(block) = block.filter(|block| *block >= self.first_block) else {
            *self = Self::new(self.pool, self.keystore, self.first_block);
            return;
        };
        if self.through.is_none_or(|through| through <= block) {
            return;
        }
        self.through = Some(block);
        self.named.retain(|named| named.block <= block);
        let held: BTreeSet<[u8; 20]> = self.addresses().into_iter().collect();
        self.logs
            .retain(|listed| listed.log.block <= block && held.contains(&listed.log.address));
    }

    /// The leaves the listed logs insert, in order.
    pub fn leaves(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.logs.iter().filter_map(|listed| listed.leaf.as_ref())
    }

    /// The first block from which on a position is held whole: a caller that stopped before it lacks
    /// the logs a contract emitted before the pool named it.
    fn whole_from(&self) -> u64 {
        self.named
            .iter()
            .filter(|named| {
                self.logs
                    .iter()
                    .take_while(|listed| listed.log.block < named.block)
                    .any(|listed| listed.log.address == named.address)
            })
            .map(|named| named.block)
            .max()
            .unwrap_or(0)
    }

    /// Whether a caller that holds the list up to `block`, whose hash is `hash`, holds all of it up
    /// to there. `marks` are blocks the table vouches for beside the ones that hold a log.
    #[must_use]
    pub fn continues(&self, block: u64, hash: &[u8; 32], marks: &[(u64, [u8; 32])]) -> bool {
        if self.through.is_none_or(|through| block > through) {
            return false;
        }
        let start = self.logs.partition_point(|listed| listed.log.block < block);
        let on_chain = match self.logs.get(start) {
            Some(listed) if listed.log.block == block => listed.block_hash == *hash,
            _ => marks.contains(&(block, *hash)),
        };
        on_chain
            && self.named.iter().all(|named| {
                named.block <= block
                    || self
                        .logs
                        .iter()
                        .take_while(|listed| listed.log.block <= block)
                        .all(|listed| listed.log.address != named.address)
            })
    }

    /// The logs after block `after` (from the first when `None`), cut at the end of a block once
    /// they pass `limit` bytes, at a block [`Self::continues`] takes up from. `tip` is the hash of the
    /// last block held.
    #[must_use]
    pub fn page(&self, after: Option<u64>, tip: [u8; 32], limit: usize) -> LogPage {
        let through = self.through.unwrap_or(0);
        let start = after.map_or(0, |after| {
            self.logs
                .partition_point(|listed| listed.log.block <= after)
        });
        let rest = self.logs.get(start..).unwrap_or_default();
        let mut page = LogPage {
            through,
            through_hash: tip,
            logs: Vec::new(),
        };
        let whole_from = self.whole_from();
        let mut bytes = 0usize;
        let mut last: Option<&Arc<Listed>> = None;
        for listed in rest {
            if let Some(last) = last.filter(|last| last.log.block != listed.log.block) {
                if bytes >= limit && last.log.block >= whole_from {
                    page.through = last.log.block;
                    page.through_hash = last.block_hash;
                    break;
                }
            }
            bytes += (listed.log.topics.len() * WORD)
                .saturating_add(listed.log.data.len())
                .saturating_add(WORD);
            page.logs.push(listed.log.clone());
            last = Some(listed);
        }
        page
    }
}

fn listed(pool: [u8; 20], logged: &BlockLog) -> Listed {
    let log = &logged.log;
    // Only the pool seals words: another contract's log is listed whole, whatever its topic.
    let sealed = if log.address == pool {
        sealed_words(log)
    } else {
        0
    };
    let public = log.data.len().saturating_sub(sealed * WORD);
    let leaf = (log.address == pool && inserts_leaf(log))
        .then(|| {
            // GenesisSeeded carries its leaf as data, a note event as its second argument.
            if sealed == 0 {
                log.data.get(..WORD).and_then(|word| word.try_into().ok())
            } else {
                log.topics.get(2).copied()
            }
        })
        .flatten();
    Listed {
        block_hash: logged.block_hash,
        log: ListLog {
            block: log.block_number,
            log_index: log.log_index,
            address: log.address,
            topics: log.topics.clone(),
            data: log.data.get(..public).unwrap_or_default().to_vec(),
            sealed: u8::try_from(sealed).unwrap_or(u8::MAX),
        },
        leaf,
    }
}
