// The package with the real wasm against a running node that follows a local chain. Runs when
// HOWL_NODE_BIN names the node binary and `anvil` is on the PATH.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { RavenHistorySource, type Exchange, type LogSource } from "../src/index.js";
import { LocalChain, NODE_BIN } from "./helpers/chain.js";
import { chainLogs, liveRun, sealedWords, wasm } from "./helpers/vectors.js";

const HALF = 120;
const raw = chainLogs(liveRun);
const addresses = [...new Set(raw.map((l) => l.address))];
const isNote = (l: (typeof raw)[number]) => sealedWords(l, liveRun.pool) > 0;

/** Reads every log, naming as closed every note among `leaves` with no words yet. */
const wallet = (leaves: readonly number[], minBlock: number) => ({
  minBlock,
  build: (logs: LogSource, toBlock: number) => logs.getLogs({ address: addresses, fromBlock: 0, toBlock }),
  restore: async (logs: readonly (typeof raw)[number][]) => ({
    heldApart: logs
      .filter((l) => isNote(l) && leaves.includes(Number(l.topics[1])) && /^0+$/.test(l.data.slice(-320)))
      .map((l) => ({ leafIndex: BigInt(l.topics[1]!), reason: "DOES_NOT_OPEN" })),
  }),
});

describe.skipIf(NODE_BIN === "")("against a running node", () => {
  let chain: LocalChain;

  beforeAll(async () => {
    chain = await LocalChain.start(liveRun);
    await chain.mineTo(HALF);
  });
  afterAll(() => chain?.stop());

  it("rebuilds the chain's own logs, word for word, on both parameter sets, by session and inline", async () => {
    const urls = [await chain.startNode(2), await chain.startNode(1)];
    const seen: Exchange[] = [];
    const sources = urls.flatMap((url) =>
      (["session", "inline"] as const).map(
        (keyMode) => new RavenHistorySource<readonly (typeof raw)[number][], { heldApart: { leafIndex: bigint; reason: string }[] }>({ url, wasm, keyMode, onExchange: (e) => seen.push(e) }),
      ),
    );
    const upTo = (block: number) => raw.filter((l) => l.blockNumber <= block);
    const leaves = (block: number) => upTo(block).filter(isNote).map((l) => Number(l.topics[1]));
    for (const source of sources) {
      const { history, block } = await source.read(wallet(leaves(HALF), HALF));
      expect(block).toBe(HALF);
      expect(history).toEqual(upTo(HALF));
    }
    await chain.mineTo(liveRun.head);
    seen.length = 0;
    for (const source of sources) {
      // the wallet knows its last block before the node reaches it
      const { history, block } = await source.read(wallet(leaves(liveRun.head), liveRun.head));
      expect(block).toBe(liveRun.head);
      expect(history).toEqual(raw);
      source.close();
    }
    const paid = seen.filter((e) => e.route === "/howl/v1/notes");
    expect(paid.every((e) => e.status === 200)).toBe(true);
    // only the rows after the first read: at most 16 a batch, by handle on set 2
    const fresh = leaves(liveRun.head).length - leaves(HALF).length;
    expect(fresh).toBeGreaterThan(0);
    expect((paid[0]!.bytesUp - 15) / 7_460).toBeLessThanOrEqual(16);
    expect((paid[0]!.bytesDown - 66) / 9_212).toBe((paid[0]!.bytesUp - 15) / 7_460);
  });
});
