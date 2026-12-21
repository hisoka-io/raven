import { RavenHistorySource, type ChainLog, type LogSource, type RavenHistoryOptions } from "../../src/index.js";
import { FakeNode, fakeWasm } from "./fakeNode.js";
import { chainLogs, recorded, sealedWords } from "./vectors.js";

export interface Toy {
  readonly logs: readonly ChainLog[];
  readonly block: number;
}

interface ToyRestore {
  readonly heldApart: { leafIndex: bigint; reason: string }[];
  readonly opened: number[];
}

export const NODE_URL = "http://node.example";
export const POOL = recorded.pool;

/**
 * A wallet that owns the leaves of `chain` and finds each only once it opened the one before, as
 * the change of a spend is found. A row opens when none of its words is missing.
 */
export function toyWallet(chain: readonly number[][], minBlock = 0) {
  const seen: Toy[] = [];
  return {
    seen,
    ask: {
      minBlock,
      async build(source: LogSource, toBlock: number): Promise<Toy> {
        const logs = await source.getLogs({
          address: [recorded.pool.toUpperCase().replace("0X", "0x"), recorded.keystore],
          fromBlock: 0,
          toBlock,
        });
        seen.push({ logs, block: toBlock });
        return { logs, block: toBlock };
      },
      async restore(history: Toy): Promise<ToyRestore> {
        const notes = history.logs.filter((l) => sealedWords(l, POOL) > 0);
        const opened: number[] = [];
        for (const step of chain) {
          const closed = step.filter((leaf) => /^0+$/.test(notes[leaf - 1]!.data.slice(-64 * sealedWords(notes[leaf - 1]!, POOL))));
          opened.push(...step.filter((leaf) => !closed.includes(leaf)));
          if (closed.length > 0) {
            return {
              opened,
              heldApart: [
                ...closed.map((leaf) => ({ leafIndex: BigInt(leaf), reason: "DOES_NOT_OPEN" })),
                { leafIndex: 19n, reason: "PARTIAL_NOTE" },
              ],
            };
          }
        }
        return { opened, heldApart: [] };
      },
    },
  };
}

export const recordedNode = (): FakeNode => new FakeNode(POOL, chainLogs(recorded), recorded.head);

export function sourceOver(node: FakeNode, options: Partial<RavenHistoryOptions> = {}) {
  return new RavenHistorySource<Toy, ToyRestore>({ url: NODE_URL, wasm: fakeWasm, fetch: node.fetch, ...options });
}
