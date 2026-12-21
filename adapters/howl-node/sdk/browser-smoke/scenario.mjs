// One read of the whole history, run the same way on a page and in an extension's service worker.
import { RavenHistorySource } from "@hisoka-io/raven-howl-client";

/**
 * Reads every log of `input.addresses`, with the private rows of `input.leaves` filled in.
 *
 * @param {{ url: string, addresses: string[], leaves: number[], head: number }} input
 * @param {object} loaded how the wasm is loaded, and the `fetch` to use
 */
export async function readHistory(input, loaded) {
  let bytes = 0;
  const source = new RavenHistorySource({ url: input.url, ...loaded, onExchange: (e) => (bytes += e.bytesUp + e.bytesDown) });
  let asked = false;
  const { history, block } = await source.read({
    minBlock: input.head,
    build: (logs, toBlock) => logs.getLogs({ address: input.addresses, fromBlock: 0, toBlock }),
    restore: async () => {
      const heldApart = asked ? [] : input.leaves.map((leaf) => ({ leafIndex: BigInt(leaf), reason: "DOES_NOT_OPEN" }));
      asked = true;
      return { heldApart };
    },
  });
  source.close();
  return { block, logs: history, bytes, globals: { Buffer: typeof globalThis.Buffer, process: typeof globalThis.process } };
}
