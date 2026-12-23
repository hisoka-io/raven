//! The tree arithmetic against a from-scratch fold and against the pool's own insert walk.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use ark_ff::{BigInteger, PrimeField};
use howl_poseidon2::Fr;
use howl_wire::tree::{block_node, fold, Node, TreeError, TreeView, BLOCK_LEAVES, TREE_DEPTH};

fn bytes(value: Fr) -> Node {
    let be = value.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    out
}

fn leaves(count: u64) -> Vec<Node> {
    (1..=count).map(|i| bytes(Fr::from(i * 7919 + 3))).collect()
}

/// The root of `leaves`, pairs hashed with their level, a lone node carried.
fn naive_root(leaves: &[Node]) -> Node {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut nodes: Vec<Fr> = leaves
        .iter()
        .map(|l| Fr::from_be_bytes_mod_order(l))
        .collect();
    let mut level = 0u64;
    while nodes.len() > 1 {
        nodes = nodes
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => howl_poseidon2::hash(&[*l, *r, Fr::from(level)]),
                _ => pair[0],
            })
            .collect();
        level += 1;
    }
    bytes(nodes[0])
}

fn upper(all: &[Node]) -> Vec<Node> {
    all.chunks(BLOCK_LEAVES as usize)
        .filter(|block| block.len() == BLOCK_LEAVES as usize)
        .map(|block| block_node(block).expect("block node"))
        .collect()
}

fn view<'a>(all: &'a [Node], upper: &'a [Node], n: u64) -> TreeView<'a> {
    let tail_start = (n.saturating_sub(1) / BLOCK_LEAVES * BLOCK_LEAVES) as usize;
    TreeView {
        n,
        upper,
        tail: &all[tail_start..],
    }
}

fn block_of(all: &[Node], index: u64) -> &[Node] {
    let start = (index / BLOCK_LEAVES * BLOCK_LEAVES) as usize;
    &all[start..(start + BLOCK_LEAVES as usize).min(all.len())]
}

const COUNTS: [u64; 14] = [
    0, 1, 2, 3, 1_023, 1_024, 1_025, 2_047, 2_048, 2_049, 3_071, 3_072, 4_100, 5_000,
];

#[test]
fn the_root_at_any_count_is_the_from_scratch_fold() {
    let all = leaves(5_000);
    let upper = upper(&all);
    for n in COUNTS {
        assert_eq!(
            view(&all, &upper, n).root().expect("root"),
            naive_root(&all[..n as usize]),
            "n = {n}"
        );
    }
}

#[test]
fn every_path_folds_to_the_root_of_its_count_and_no_other() {
    let all = leaves(5_000);
    let upper = upper(&all);
    let mut state = 0x1234_5678u64;
    let mut next = |bound: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) % bound
    };
    for n in COUNTS.into_iter().filter(|n| *n > 0) {
        let root = naive_root(&all[..n as usize]);
        let mut indices = vec![0, n - 1, n / 2];
        indices.extend((0..6).map(|_| next(n)));
        for index in indices {
            let path = view(&all, &upper, n)
                .path(index, block_of(&all, index))
                .expect("path");
            assert_eq!(path.root, root);
            assert_eq!(
                fold(&all[index as usize], index, &path.siblings),
                Ok(root),
                "{index} at {n}"
            );
            if n > 1 {
                let other = (index + 1) % n;
                assert_ne!(fold(&all[other as usize], index, &path.siblings), Ok(root));
            }
        }
    }
}

#[test]
fn the_newest_leaf_is_a_carried_right_edge_and_the_circuit_rule_holds() {
    let all = leaves(5);
    let path = view(&all, &[], 5).path(4, &all).expect("path");
    // Leaf 4 of five has no sibling at levels 0 and 1, and the subtree of four at level 2.
    assert_eq!(path.siblings[0], [0u8; 32]);
    assert_eq!(path.siblings[1], [0u8; 32]);
    assert_ne!(path.siblings[2], [0u8; 32]);
    assert!(path.siblings[3..].iter().all(|s| *s == [0u8; 32]));
    // Claiming leaf 5 with the same siblings makes it a right child at an empty level.
    assert_eq!(
        fold(&all[4], 5, &path.siblings),
        Err(TreeError::NonCanonicalIndex { index: 5, level: 0 })
    );
}

/// The pool's insert walk over a frontier: an even position parks its node, an odd one
/// hashes with the parked node.
fn insert(side: &mut [Fr; TREE_DEPTH], count: &mut u64, leaf: Fr) -> Node {
    let mut node = leaf;
    let mut index = *count;
    for (level, slot) in side.iter_mut().enumerate() {
        if index & 1 == 0 {
            *slot = node;
            if index == 0 {
                break;
            }
        } else {
            node = howl_poseidon2::hash(&[*slot, node, Fr::from(level as u64)]);
        }
        index >>= 1;
    }
    *count += 1;
    bytes(node)
}

#[test]
fn a_frontier_continues_the_tree_exactly() {
    let all = leaves(5_000);
    let upper = upper(&all);
    for n in [0u64, 1, 2, 1_023, 1_024, 1_025, 2_048, 3_000, 4_095] {
        let (side, root) = view(&all, &upper, n).frontier().expect("frontier");
        assert_eq!(root, naive_root(&all[..n as usize]));
        let mut nodes = [Fr::from(0u64); TREE_DEPTH];
        for (slot, node) in nodes.iter_mut().zip(&side) {
            *slot = Fr::from_be_bytes_mod_order(node);
        }
        let mut count = n;
        for next in n..(n + 70).min(5_000) {
            let root = insert(
                &mut nodes,
                &mut count,
                Fr::from_be_bytes_mod_order(&all[next as usize]),
            );
            assert_eq!(
                root,
                naive_root(&all[..=next as usize]),
                "from {n}, leaf {next}"
            );
        }
    }
}

#[test]
fn short_inputs_are_refused() {
    let all = leaves(3_000);
    let upper = upper(&all);
    assert!(matches!(
        TreeView {
            n: 3_000,
            upper: &upper[..1],
            tail: &all[2_048..]
        }
        .root(),
        Err(TreeError::Missing { .. })
    ));
    assert!(matches!(
        TreeView {
            n: 3_000,
            upper: &upper,
            tail: &all[2_048..2_100]
        }
        .root(),
        Err(TreeError::Missing { .. })
    ));
    assert_eq!(
        view(&all, &upper, 3_000).path(3_000, block_of(&all, 2_999)),
        Err(TreeError::OutOfRange {
            index: 3_000,
            n: 3_000
        })
    );
    assert!(block_node(&[]).is_err());
    assert!(block_node(&all[..1_025]).is_err());
}

// Roots of `leaves` at chosen counts, and one path, from the pool wallet's own `LeanIMT`
// (TypeScript), so the levels above a block are checked against Howl's code.
include!("vectors/wallet_tree.rs");

fn node_hex(text: &str) -> Node {
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex");
    }
    out
}

#[test]
fn roots_and_a_path_above_a_block_match_the_wallets_own_tree() {
    let all = leaves(6_145);
    let upper = upper(&all);
    for (n, root) in WALLET_TREE_ROOTS {
        assert_eq!(
            view(&all, &upper, n).root().expect("root"),
            node_hex(root),
            "{n}"
        );
    }
    let (n, index, siblings) = WALLET_TREE_PATH;
    let path = view(&all, &upper, n)
        .path(index, block_of(&all, index))
        .expect("path");
    assert_eq!(path.siblings, siblings.map(node_hex));
    assert_eq!(
        fold(&all[index as usize], index, &path.siblings).expect("fold"),
        node_hex(WALLET_TREE_ROOTS[WALLET_TREE_ROOTS.len() - 1].1)
    );
}
