//! The public list: every log of the pool, its keystore and each contract the pool names, word for
//! word, minus the sealed words a private row carries.
//!
//! It is held in memory and read again from the chain at start. The list is the same for every
//! caller. A caller that holds part of it asks for the rest by its [`Position`], and is told to
//! start again when that position's block is no longer the chain's, or when a contract named since
//! has logs the caller could not have seen.

use std::collections::BTreeSet;
use std::sync::Arc;

use howl_indexer::{inserts_leaf, named_contract, sealed_words, IndexError};
use howl_wire::list::{seal, ListLog, LogPage, Position, SEAL_BYTES};
use sha2::{Digest, Sha256};

use crate::chain::BlockLog;

const WORD: usize = 32;

/// Bytes of logs one answer carries before it is cut at the end of a block.
pub const PAGE_BYTES: usize = 1 << 20;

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

/// A contract the pool named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Named {
    address: [u8; 20],
    /// Block of the log that named it first.
    block: u64,
    /// Block of its own first log, which may be before it was named.
    first_log: Option<u64>,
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
    /// In the order the pool named them.
    named: Vec<Named>,
}

/// The name of the set of contracts `named` adds to the pool and its keystore.
fn contracts(named: &[Named]) -> [u8; 8] {
    let mut hash = Sha256::new();
    for named in named {
        hash.update(named.address);
    }
    let digest: [u8; 32] = hash.finalize().into();
    let mut out = [0u8; 8];
    out.iter_mut().zip(digest).for_each(|(slot, b)| *slot = b);
    out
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
        let mut named: Vec<(u64, u64, [u8; 20])> = Vec::new();
        let new = self.newly_named(logs)?;
        for logged in logs.iter().filter(|logged| logged.log.address == self.pool) {
            if let Some(address) = named_contract(&logged.log)?.filter(|a| new.contains(a)) {
                named.push((logged.log.block_number, logged.log.log_index, address));
            }
        }
        named.sort_unstable();
        for (block, _, address) in named {
            if self.named.iter().all(|held| held.address != address) {
                self.named.push(Named {
                    address,
                    block,
                    first_log: None,
                });
            }
        }
        for named in &mut self.named {
            named.first_log = logs
                .iter()
                .filter(|logged| logged.log.address == named.address)
                .map(|logged| logged.log.block_number)
                .chain(named.first_log)
                .min();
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
        for named in &mut self.named {
            named.first_log = named.first_log.filter(|first| *first <= block);
        }
    }

    /// The leaves the listed logs insert, in order.
    pub fn leaves(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.logs.iter().filter_map(|listed| listed.leaf.as_ref())
    }

    /// Whether what a caller at `position` holds is the start of this list.
    #[must_use]
    pub fn continues(&self, position: &Position) -> bool {
        let at = self
            .logs
            .partition_point(|listed| listed.log.block < position.block);
        let on_chain = self.logs.get(at).is_some_and(|listed| {
            listed.log.block == position.block && listed.block_hash == position.hash
        });
        // The contracts it read are the first ones named, and the later ones logged nothing yet.
        on_chain
            && (0..=self.named.len()).any(|held| {
                let (read, later) = self.named.split_at(held);
                contracts(read) == position.contracts
                    && later
                        .iter()
                        .all(|named| named.first_log.is_none_or(|first| first > position.block))
            })
    }

    /// The logs after `since` (from the first when `None`), cut at the end of a block once they
    /// pass `limit` bytes. `tip` is the hash of the last block held.
    #[must_use]
    pub fn page(&self, since: Option<Position>, tip: [u8; 32], limit: usize) -> LogPage {
        let start = since.map_or(0, |since| {
            self.logs
                .partition_point(|listed| listed.log.block <= since.block)
        });
        let mut page = LogPage {
            through: self.through.unwrap_or(0),
            through_hash: tip,
            position: Position {
                contracts: contracts(&self.named),
                ..since.unwrap_or_default()
            },
            logs: Vec::new(),
        };
        let mut bytes = 0usize;
        for listed in self.logs.get(start..).unwrap_or_default() {
            if bytes >= limit && listed.log.block != page.position.block {
                page.through = page.position.block;
                page.through_hash = page.position.hash;
                break;
            }
            bytes = bytes
                .saturating_add(listed.log.topics.len() * WORD)
                .saturating_add(listed.log.data.len())
                .saturating_add(WORD);
            page.position.block = listed.log.block;
            page.position.hash = listed.block_hash;
            page.logs.push(listed.log.clone());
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
            seal: if sealed > 0 {
                seal(log.data.get(public..).unwrap_or_default())
            } else {
                [0; SEAL_BYTES]
            },
        },
        leaf,
    }
}
