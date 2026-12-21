//! Whether an endpoint can serve a node: the reads the follower makes, made once, read only.
//!
//! The follower needs the chain id it was given, a pool count read by block hash (EIP-1898) at
//! the head and at the walk depth below it, the logs of the pool and its keystore from the
//! deployment block on, and those of one block by its hash. An endpoint that fails any of these fails the follower's steps later,
//! so the check names which one before a node is started on it.

use howl_indexer::{TOPIC_CHECKPOINT_SAVED, TOPIC_GENESIS_SEEDED};

use crate::chain::{Chain, ChainError, RpcChain};

/// Blocks from the deployment block the logs read asks for at most; halved while refused.
pub const LOGS_WINDOW: u64 = 10_000;

/// What the node would be started with.
#[derive(Debug, Clone, Copy)]
pub struct Expect {
    /// The chain id the node is given.
    pub chain_id: u64,
    /// The pool's address.
    pub pool: [u8; 20],
    /// The keystore the pool was initialised with.
    pub keystore: [u8; 20],
    /// The block the first of the two was deployed in.
    pub deployment_block: u64,
    /// The walk depth the node runs with.
    pub walk_blocks: u64,
}

/// One check's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The check.
    pub name: &'static str,
    /// Whether the endpoint passed it.
    pub ok: bool,
    /// What was read, or why it failed.
    pub detail: String,
}

fn finding(name: &'static str, ok: bool, detail: impl Into<String>) -> Finding {
    Finding {
        name,
        ok,
        detail: detail.into(),
    }
}

/// The pool's count at block `number`, read by that block's hash.
async fn count_by_hash(chain: &RpcChain, number: u64) -> Result<u64, String> {
    let header = chain
        .header(number)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("block {number} unknown to the endpoint"))?;
    match chain.leaf_count(header.hash).await {
        Ok(Some(count)) => Ok(count),
        Ok(None) => Err("no count answered".to_owned()),
        Err(ChainError::NoCode) => Err(format!("the pool has no code at block {number}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Every check, in order; the endpoint is usable when each one is ok.
pub async fn check(chain: &RpcChain, expect: &Expect) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.push(match chain.chain_id().await {
        Ok(id) if id == expect.chain_id => finding("chain_id", true, id.to_string()),
        Ok(id) => finding(
            "chain_id",
            false,
            format!("{id}, the node is given {}", expect.chain_id),
        ),
        Err(e) => finding("chain_id", false, e.to_string()),
    });
    let head = match chain.head().await {
        Ok(head) => head,
        Err(e) => {
            findings.push(finding("head", false, e.to_string()));
            return findings;
        }
    };
    findings.push(finding("head", true, head.to_string()));
    findings.push(match count_by_hash(chain, head).await {
        Ok(count) => finding("call_by_hash", true, format!("leaves={count} at {head}")),
        Err(e) => finding("call_by_hash", false, e),
    });
    let deep = head.saturating_sub(expect.walk_blocks);
    findings.push(match count_by_hash(chain, deep).await {
        Ok(count) => finding(
            "state_at_walk_depth",
            true,
            format!("leaves={count} at {deep}, {} below the head", head - deep),
        ),
        Err(e) => finding("state_at_walk_depth", false, e),
    });
    let addresses = [expect.pool, expect.keystore];
    let by_hash = match chain.header(head).await {
        Ok(Some(header)) => chain.block_logs(&addresses, header.hash).await,
        Ok(None) => Ok(Vec::new()),
        Err(e) => Err(e),
    };
    findings.push(match by_hash {
        Ok(logs) => finding(
            "logs_by_hash",
            true,
            format!("{} logs in block {head}", logs.len()),
        ),
        Err(e) => finding("logs_by_hash", false, e.to_string()),
    });
    findings.extend(logs_from_deployment(chain, expect, head).await);
    findings
}

/// The logs read at the deployment block, and whether the answer kept to the filter.
async fn logs_from_deployment(chain: &RpcChain, expect: &Expect, head: u64) -> Vec<Finding> {
    let from = expect.deployment_block;
    if from > head {
        return vec![finding(
            "logs_from_deployment",
            false,
            format!("the deployment block {from} is past the head {head}"),
        )];
    }
    let addresses = [expect.pool, expect.keystore];
    let mut to = head.min(from.saturating_add(LOGS_WINDOW - 1));
    let logs = loop {
        match chain.logs(&addresses, from, to).await {
            Ok(logs) => break logs,
            Err(e) if to == from => {
                return vec![finding("logs_from_deployment", false, e.to_string())]
            }
            Err(_) => to = from + (to - from) / 2,
        }
    };
    let foreign = logs
        .iter()
        .any(|logged| !addresses.contains(&logged.log.address));
    let holds = |topic: [u8; 32]| {
        logs.iter().any(|logged| {
            logged.log.address == expect.pool && logged.log.topics.first() == Some(&topic)
        })
    };
    let (genesis, root) = (holds(TOPIC_GENESIS_SEEDED), holds(TOPIC_CHECKPOINT_SAVED));
    vec![
        finding(
            "logs_from_deployment",
            true,
            format!("blocks {from}..={to}: {} logs", logs.len()),
        ),
        finding(
            "address_filter",
            !foreign,
            if foreign {
                "the answer holds logs of another address"
            } else {
                "the answer kept to the pool and its keystore"
            },
        ),
        // The pool saves a root over leaf 0 in the transaction that seeds it.
        finding(
            "genesis",
            genesis == root,
            match (genesis, root) {
                (true, true) => "the genesis leaf and the root over it",
                (false, false) => "no genesis leaf in the window",
                _ => "the genesis leaf without its root, or the root without the leaf",
            },
        ),
    ]
}
