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

const sealedPart = (l: ChainLog): string => l.data.slice(-64 * sealedWords(l, POOL));
const notesOf = (logs: readonly ChainLog[]): ChainLog[] => logs.filter((l) => sealedWords(l, POOL) > 0);
const sealedAt = notesOf(chainLogs(recorded)).map(sealedPart);

/**
 * A wallet that owns the leaves of `chain` and finds each only once it opened the one before, as
 * the change of a spend is found. A row opens to the words the recorded chain holds; one with other
 * words than those is held for `altered`.
 */
export function toyWallet(chain: readonly number[][], minBlock = 0, altered = "DOES_NOT_OPEN") {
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
        const words = notesOf(history.logs).map(sealedPart);
        const opened: number[] = [];
        for (const step of chain) {
          const closed = step.filter((leaf) => words[leaf - 1] !== sealedAt[leaf - 1]);
          opened.push(...step.filter((leaf) => !closed.includes(leaf)));
          if (closed.length > 0) {
            return {
              opened,
              heldApart: [
                ...closed.map((leaf) => ({ leafIndex: BigInt(leaf), reason: /^0+$/.test(words[leaf - 1]!) ? "DOES_NOT_OPEN" : altered })),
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
  return new RavenHistorySource({ url: NODE_URL, wasm: fakeWasm, fetch: node.fetch, ...options });
}
