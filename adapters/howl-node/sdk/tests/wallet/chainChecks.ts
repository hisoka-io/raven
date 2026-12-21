// The two checks of a list against the pool a wallet's `build` makes, for tests: the pool's leaf
// count, and its newest saved root over the leaves that root covers.

const GET_NEXT_LEAF_INDEX = "0x50e9b925";
const LATEST_CHECKPOINT = "0x907c0f92";

/** The pool's tree at one block, as its contract states it. */
export interface PoolTree {
  readonly nextLeafIndex: number;
  readonly root: bigint;
  /** Leaves `root` covers. */
  readonly savedLeaves: number;
}

/** `eth_call` of `data` at the pool, answered as hex. */
export type Call = (data: string) => Promise<string>;

export async function poolTree(call: Call): Promise<PoolTree> {
  const [count, checkpoint] = await Promise.all([call(GET_NEXT_LEAF_INDEX), call(LATEST_CHECKPOINT)]);
  const word = (i: number): bigint => BigInt(`0x${checkpoint.slice(2 + 64 * i, 66 + 64 * i)}`);
  return { nextLeafIndex: Number(BigInt(count)), root: word(0), savedLeaves: Number(word(1)) };
}

/** `eth_call`s over JSON-RPC at the block named by its hash, so both read one state. */
export function callAt(rpcUrl: string, pool: string, blockHash: string): Call {
  return async (data) => {
    const response = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: pool, data }, { blockHash }] }),
    });
    const { result, error } = (await response.json()) as { result?: string; error?: { message: string } };
    if (result === undefined) throw new Error(`eth_call: ${error?.message ?? response.status}`);
    return result;
  };
}

interface SeededTree {
  insert(leaf: unknown): Promise<{ toBigInt(): bigint }>;
}

/**
 * Throws unless `leaves`, the notes of a history in tree order, are those of `pool`. `seeded` is the
 * wallet's tree holding the genesis leaf alone, and `field` its field element.
 */
export async function checkLeaves(
  leaves: readonly bigint[],
  pool: PoolTree,
  seeded: SeededTree & { getRoot(): { toBigInt(): bigint } },
  field: new (value: bigint) => unknown,
): Promise<void> {
  if (leaves.length + 1 !== pool.nextLeafIndex) {
    throw new Error(`the list holds ${leaves.length + 1} leaves, the pool ${pool.nextLeafIndex}`);
  }
  for (const leaf of leaves.slice(0, pool.savedLeaves - 1)) await seeded.insert(new field(leaf));
  if (seeded.getRoot().toBigInt() !== pool.root) {
    throw new Error(`the list's first ${pool.savedLeaves} leaves do not fold to the pool's saved root`);
  }
}
