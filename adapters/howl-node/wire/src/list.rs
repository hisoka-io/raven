//! The public list of a pool's logs, as [`crate::Body::Logs`] carries it.
//!
//! A page is `through u64 | through_hash [32] | position | address_count u16 | addresses |
//! signature_count u16 | signatures | log_count u32 | logs`, and a position is `block u64 |
//! block_hash [32] | contracts [8]`. Each log is `block u64 | log_index u32 | address u16 |
//! signature u16 | topic_count u8 | sealed u8 | data_len u32 | topics | data | seal`, where `address`
//! and `signature` index the two tables, `topics` are the ones after the signature and a log
//! without any topic names signature `0xffff`.
//!
//! `sealed` counts the 32-byte words at the end of the log's data that the page leaves out: the
//! private row of the leaf the log inserts carries them. Nothing else of a log is left out. `seal`
//! is there only for such a log, the first 16 bytes of the SHA-256 of those words, so a row that
//! holds other words than the log is told apart, by its reader and by anyone who compares the list
//! with the chain.

use sha2::{Digest, Sha256};

use crate::{Reader, WireError, Writer};

const NO_SIGNATURE: u16 = u16::MAX;

/// One log, without its sealed words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListLog {
    /// Block the log is in.
    pub block: u64,
    /// Position of the log inside that block, below 2^32.
    pub log_index: u64,
    /// The contract that emitted it.
    pub address: [u8; 20],
    /// Its topics, signature hash first.
    pub topics: Vec<[u8; 32]>,
    /// Its data up to the sealed words.
    pub data: Vec<u8>,
    /// Words of data left out after `data`.
    pub sealed: u8,
    /// [`seal`] of those words; zero when none is left out.
    pub seal: [u8; SEAL_BYTES],
}

/// Bytes of a [`seal`].
pub const SEAL_BYTES: usize = 16;

/// What the list says of the words it leaves out.
#[must_use]
pub fn seal(words: &[u8]) -> [u8; SEAL_BYTES] {
    let digest: [u8; 32] = Sha256::digest(words).into();
    let mut out = [0u8; SEAL_BYTES];
    out.iter_mut().zip(digest).for_each(|(slot, b)| *slot = b);
    out
}

/// How much of the list a caller holds: every log up to a block, of the contracts the pool had
/// named when it read them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Position {
    /// Block of the last log held; zero before any.
    pub block: u64,
    /// That block's hash.
    pub hash: [u8; 32],
    /// Which contracts the logs held are of, as the node names that set.
    pub contracts: [u8; 8],
}

/// Consecutive logs of the list, from the caller's position to `through`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPage {
    /// The last block the page covers. Below the header's block when the list goes on.
    pub through: u64,
    /// Hash of block `through`.
    pub through_hash: [u8; 32],
    /// Where a caller that adds this page to what it holds reads on from, now or much later.
    pub position: Position,
    /// The logs, in chain order.
    pub logs: Vec<ListLog>,
}

fn index_of<T: Copy + PartialEq>(table: &mut Vec<T>, value: T) -> u16 {
    let at = table
        .iter()
        .position(|held| *held == value)
        .unwrap_or_else(|| {
            table.push(value);
            table.len() - 1
        });
    u16::try_from(at).unwrap_or(NO_SIGNATURE)
}

impl LogPage {
    pub(crate) fn write(&self, w: &mut Writer) {
        let (mut addresses, mut signatures) = (Vec::new(), Vec::new());
        let named: Vec<(u16, u16)> = self
            .logs
            .iter()
            .map(|log| {
                (
                    index_of(&mut addresses, log.address),
                    log.topics
                        .first()
                        .map_or(NO_SIGNATURE, |topic| index_of(&mut signatures, *topic)),
                )
            })
            .collect();
        w.u64(self.through);
        w.bytes(&self.through_hash);
        w.u64(self.position.block);
        w.bytes(&self.position.hash);
        w.bytes(&self.position.contracts);
        w.u16(u16::try_from(addresses.len()).unwrap_or(u16::MAX));
        for address in &addresses {
            w.bytes(address);
        }
        w.u16(u16::try_from(signatures.len()).unwrap_or(u16::MAX));
        for signature in &signatures {
            w.bytes(signature);
        }
        w.u32(u32::try_from(self.logs.len()).unwrap_or(u32::MAX));
        for (log, (address, signature)) in self.logs.iter().zip(named) {
            let topics = log.topics.get(1..).unwrap_or_default();
            w.u64(log.block);
            w.u32(u32::try_from(log.log_index).unwrap_or(u32::MAX));
            w.u16(address);
            w.u16(signature);
            w.bytes(&[u8::try_from(topics.len()).unwrap_or(u8::MAX), log.sealed]);
            w.u32(u32::try_from(log.data.len()).unwrap_or(u32::MAX));
            for topic in topics {
                w.bytes(topic);
            }
            w.bytes(&log.data);
            if log.sealed > 0 {
                w.bytes(&log.seal);
            }
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let through = r.u64()?;
        let through_hash = r.array()?;
        let position = Position {
            block: r.u64()?,
            hash: r.array()?,
            contracts: r.array()?,
        };
        let addresses = (0..r.u16()?)
            .map(|_| r.array())
            .collect::<Result<Vec<[u8; 20]>, _>>()?;
        let signatures = (0..r.u16()?)
            .map(|_| r.array())
            .collect::<Result<Vec<[u8; 32]>, _>>()?;
        let mut logs: Vec<ListLog> = Vec::new();
        for _ in 0..r.u32()? {
            let block = r.u64()?;
            let log_index = u64::from(r.u32()?);
            let address = *addresses
                .get(usize::from(r.u16()?))
                .ok_or(WireError::Invalid("a log names an address past the table"))?;
            let mut topics = Vec::new();
            let signature = r.u16()?;
            if signature != NO_SIGNATURE {
                topics.push(
                    *signatures
                        .get(usize::from(signature))
                        .ok_or(WireError::Invalid("a log names a signature past the table"))?,
                );
            }
            let more = r.u8()?;
            let sealed = r.u8()?;
            let data_len = r.u32()?;
            for _ in 0..more {
                topics.push(r.array()?);
            }
            let data = r
                .take(usize::try_from(data_len).unwrap_or(usize::MAX))?
                .to_vec();
            let seal = if sealed > 0 {
                r.array()?
            } else {
                [0; SEAL_BYTES]
            };
            if block > through {
                return Err(WireError::Invalid("a log is past the page's last block"));
            }
            if logs
                .last()
                .is_some_and(|last| (last.block, last.log_index) >= (block, log_index))
            {
                return Err(WireError::Invalid("the page's logs are out of order"));
            }
            logs.push(ListLog {
                block,
                log_index,
                address,
                topics,
                data,
                sealed,
                seal,
            });
        }
        Ok(Self {
            through,
            through_hash,
            position,
            logs,
        })
    }
}
