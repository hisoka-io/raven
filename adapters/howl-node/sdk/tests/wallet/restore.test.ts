// The wallet's own reader and restore, from a Howl checkout named by DARKPOOL, over this package:
// every account restored through the node equals the one restored from the raw logs. With
// HOWL_NODE_BIN the recorded history also comes from a running node through the real wasm.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { RavenHistorySource, type ChainLog, type HowlWasm, type LogSource } from "../../src/index.js";
import { LocalChain, NODE_BIN } from "../helpers/chain.js";
import { FakeNode, fakeWasm } from "../helpers/fakeNode.js";
import { chainLogs, liveRun, recorded, sealedWords, wasm, type Vector } from "../helpers/vectors.js";
import { checkLeaves, type PoolTree } from "./chainChecks.js";

const WALLETS = join(process.env.DARKPOOL ?? "", "packages/wallets/src");
const SEEDS = {
  alice: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  bob: "legal winner thank year wave sausage worth useful legal winner thank yellow",
  carol: "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
};
const SPENDS = Number(process.env.SPENDS ?? 6);
const LEAF_WRITTEN = "0x083eb72d";
const SEEDED_FROM = "0xc2611ee0";
/** Sealed words that make up a note; a payment's memo follows them. */
const NOTE_WORDS = 5;

/* eslint-disable @typescript-eslint/no-explicit-any */
type Note = { leafIndex: bigint; origin: string; memo: readonly bigint[] | null };
type Account = { heldApart: { leafIndex: bigint; reason: string }[]; notes: Note[]; sent: unknown[] };
interface Pool {
  readonly chainId: bigint;
  readonly address: string;
  readonly keystore: string;
  readonly from: { pool: number; keystore: number };
  readonly tree?: PoolTree;
}

describe.skipIf(!existsSync(WALLETS))("a wallet restored through the node", () => {
  let state: any, keys: any, merkle: any, pools: any, writer: any, account: any, fields: any, keystore: any;
  const load = (path: string): Promise<any> => import(/* @vite-ignore */ pathToFileURL(join(WALLETS, path)).href);

  beforeAll(async () => {
    [state, keys, merkle, pools, writer, account, fields, keystore] = await Promise.all(
      ["state/index.ts", "keys/index.ts", "merkle/genesis.ts", "__tests__/helpers/pool.ts", "__tests__/helpers/chainLogs.ts", "keys/account.ts", "crypto/fields.ts", "keystore/index.ts"].map(load),
    );
  });

  const poolOf = (v: Vector): Pool => ({
    chainId: BigInt(v.chain_id),
    address: v.pool,
    keystore: v.keystore,
    from: { pool: v.deployment_block, keystore: v.keystore_block ?? v.deployment_block },
    ...(v.latest_checkpoint === undefined
      ? {}
      : { tree: { nextLeafIndex: v.next_leaf_index!, root: BigInt(v.latest_checkpoint.root), savedLeaves: v.latest_checkpoint.leaf_count } }),
  });

  /** The root a keystore's own events end at, as its `currentRoot` answers. */
  function keystoreRoot(logs: readonly ChainLog[], address: string): bigint {
    const last = logs
      .filter((l) => l.address.toLowerCase() === address.toLowerCase() && [LEAF_WRITTEN, SEEDED_FROM].includes(l.topics[0]!.slice(0, 10)))
      .at(-1);
    return last === undefined ? keystore.EMPTY_ROOT : BigInt(`0x${last.data.slice(-64)}`);
  }

  async function read(raw: readonly ChainLog[], pool: Pool, source: LogSource, toBlock: number): Promise<any> {
    const history = await state.readPoolHistory(source, {
      chainId: pool.chainId,
      pool: pool.address,
      keystore: pool.keystore,
      fromBlock: pool.from.pool,
      keystoreFromBlock: pool.from.keystore,
      toBlock,
      keystoreRoot: keystoreRoot(raw, pool.keystore),
      maxBlockSpan: 7,
      failoverKeystoreRoot: async (address: string) => keystoreRoot(raw, address),
    });
    if (pool.tree !== undefined) {
      const leaves = history.actions.flatMap((a: any) => a.outputs.map((o: any) => o.leaf));
      await checkLeaves(leaves, pool.tree, await merkle.newSeededTree(pool.chainId), fields.toFr(0n).constructor);
    }
    return history;
  }

  const direct = (logs: readonly ChainLog[]): LogSource => ({
    getLogs: async ({ address, fromBlock, toBlock }) => {
      const wanted = address.map((a) => a.toLowerCase());
      return logs.filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock && wanted.includes(l.address.toLowerCase()));
    },
  });

  const spending = async (phrase: string, n: bigint): Promise<any> =>
    (await keys.SeedRoot.fromMnemonic(phrase)).account(n, n === 0n ? null : 0n);

  interface Node {
    readonly url: string;
    readonly wasm: HowlWasm;
    readonly fetch?: typeof fetch;
  }

  /** Restores through `node` and from the raw logs, prints what it took, and compares. */
  async function compare(label: string, node: Node, raw: readonly ChainLog[], pool: Pool, key: any): Promise<Account> {
    const head = Math.max(...raw.map((l) => l.blockNumber));
    const want: Account = await state.restoreAccount(key, await read(raw, pool, direct(raw), head));
    const moved = { up: 0, down: 0 };
    let passes = 0;
    const source = new RavenHistorySource({
      ...node,
      onExchange: (e) => {
        moved.up += e.bytesUp;
        moved.down += e.bytesDown;
      },
    });
    const started = performance.now();
    const { restored, block } = await source.read({
      minBlock: head,
      build: (logs, toBlock) => {
        passes += 1;
        return read(raw, pool, logs, toBlock);
      },
      restore: (history) => state.restoreAccount(key, history),
    });
    const ms = performance.now() - started;
    console.log(
      `${label}: ${passes} passes, ${source.openedRows().length} rows of ${raw.filter((l) => sealedWords(l, pool.address) > 0).length}, ` +
        `${moved.up} B up, ${moved.down} B down, ${Math.round(ms)} ms, ${want.notes.length} notes, ${want.sent.length} sent`,
    );
    // Served by the node: its answers carried the list, and every note of the wallet was opened from a row it read.
    expect(moved.down).toBeGreaterThan(0);
    expect(source.openedRows().length).toBeGreaterThanOrEqual(want.notes.length);
    source.close();
    expect(block).toBe(head);
    expect(restored).toEqual(want);
    return want;
  }

  const fakeOver = (raw: readonly ChainLog[], pool: Pool): Node => {
    const node = new FakeNode(pool.address, raw, Math.max(...raw.map((l) => l.blockNumber)));
    return { url: "http://node.example", wasm: fakeWasm, fetch: node.fetch };
  };

  const accounts = [
    ["alice", 0n],
    ["alice", 1n],
    ["bob", 0n],
  ] as const;

  for (const [name, n] of accounts) {
    it(`${name}/${n} of the recorded history`, async () => {
      const raw = chainLogs(recorded);
      const want = await compare(`${name}/${n}`, fakeOver(raw, poolOf(recorded)), raw, poolOf(recorded), await spending(SEEDS[name], n));
      expect(want.notes.length).toBeGreaterThan(0);
    });
  }

  describe.skipIf(NODE_BIN === "")("from a running node", () => {
    let chain: LocalChain;
    let url: string;
    beforeAll(async () => {
      chain = await LocalChain.start(recorded);
      await chain.mineTo(recorded.head);
      url = await chain.startNode();
    });
    afterAll(() => chain?.stop());

    for (const [name, n] of accounts) {
      it(`${name}/${n} of the recorded history`, async () => {
        await compare(`${name}/${n}, running node`, { url, wasm }, chainLogs(recorded), poolOf(recorded), await spending(SEEDS[name], n));
      });
    }
  });

  it("every kind of note: completed, publicly paid, settled, and a solver's fees, over a chain of spends", async () => {
    const [CHAIN, ASSET, OTHER] = [31337n, 0xa11cen + 31337n * (1n << 160n), 0xb0b0n + 31337n * (1n << 160n)];
    const pool = await pools.SimulatedPool.create(CHAIN, 0xc0ffeen);
    const live: Record<string, any> = {};
    for (const name of ["alice", "bob", "carol"] as const) live[name] = await pools.LiveWallet.of(await spending(SEEDS[name], 0n));
    const at = (w: any, d: bigint) => account.deriveAddress(w.gen, w.spending.recovery(pools.TEST_POOL), CHAIN, d);
    const { alice, bob, carol } = live;

    let funds = await pool.deposit(alice, await at(alice, 0n), 0n, 10_000n, ASSET);
    for (let i = 0; i < SPENDS; i++) funds = await pool.withdraw(alice, funds, 1n);
    const { change } = await pool.adaptorSpend(alice, funds, 600n, await at(alice, 0n), [
      { assetId: OTHER, value: 777n },
      { assetId: ASSET, value: 5n },
    ]);
    await pool.publicPayment(alice, await at(alice, 4n), 1n, OTHER, 900n);
    const paid = await pool.transfer(alice, change, { wallet: bob, to: await at(bob, 0n) }, 50n, [1n, 2n]);
    await pool.settle({
      taker: { w: alice, input: paid.change },
      maker: { w: bob, input: await pool.deposit(bob, await at(bob, 0n), 0n, 5_000n, OTHER) },
      give: 1_000n,
      received: 2_000n,
      takerFee: 10n,
      makerFee: 20n,
      solver: { wallet: carol, to: await at(carol, 0n) },
    });

    const raw: ChainLog[] = await writer.historyLogs(pool.history());
    const on: Pool = { chainId: CHAIN, address: writer.POOL, keystore: pools.KEYSTORE, from: { pool: 2, keystore: 1 } };
    const ofOrigin = new Map<string, { note: Note; key: any }>();
    let withMemo: { note: Note; key: any } | undefined;
    for (const name of ["alice", "bob", "carol"] as const) {
      const key = live[name].spending;
      const want = await compare(`${name}, every kind`, fakeOver(raw, on), raw, on, key);
      for (const note of want.notes) {
        ofOrigin.set(note.origin, { note, key });
        if (note.memo !== null) withMemo = { note, key };
      }
    }
    expect([...ofOrigin.keys()].sort()).toEqual(["change", "completed", "deposit", "received", "settlement"]);

    // One sealed word changed under the node, so that its list and its row agree.
    const altered = ({ note, key }: { note: Note; key: any }, word: number): Promise<{ restored: Account }> => {
      const logs = raw.map((l) => {
        const sealed = sealedWords(l, on.address);
        if (sealed === 0 || BigInt(l.topics[1]!) !== note.leafIndex) return l;
        const end = l.data.length - 64 * (sealed - word - 1);
        return { ...l, data: l.data.slice(0, end - 1) + (l.data[end - 1] === "0" ? "1" : "0") + l.data.slice(end) };
      });
      const source = new RavenHistorySource(fakeOver(logs, on));
      return source.read({
        minBlock: 0,
        build: (served, toBlock) => read(raw, on, served, toBlock),
        restore: (history) => state.restoreAccount(key, history),
      });
    };
    for (const [origin, owned] of ofOrigin) {
      for (let word = 0; word < NOTE_WORDS; word++) {
        await expect(altered(owned, word), `${origin}, word ${word}`).rejects.toThrow("does not open to its leaf");
      }
    }
    // The leaf covers the note; the memo beside it is the event's alone.
    const { restored } = await altered(withMemo!, NOTE_WORDS);
    const shown = restored.notes.find((note) => note.leafIndex === withMemo!.note.leafIndex)!;
    expect(shown).toEqual({ ...withMemo!.note, memo: shown.memo });
    expect(shown.memo).not.toEqual(withMemo!.note.memo);
  }, 300_000);

  it("a note its payer sealed to other keys keeps a wallet off the node only until the wallet leaves it out", async () => {
    const [CHAIN, ASSET] = [31337n, 0xa11cen + 31337n * (1n << 160n)];
    const pool = await pools.SimulatedPool.create(CHAIN, 0xc0ffeen);
    const [bob, carol] = await Promise.all((["bob", "carol"] as const).map(async (name) => pools.LiveWallet.of(await spending(SEEDS[name], 0n))));
    const at = (w: any, d: bigint) => account.deriveAddress(w.gen, w.spending.recovery(pools.TEST_POOL), CHAIN, d);
    await pool.deposit(bob, await at(bob, 0n), 0n, 500n, ASSET);
    const [mine, hers] = [await at(bob, 1n), await at(carol, 1n)];
    const funds = await pool.deposit(carol, await at(carol, 0n), 0n, 1_000n, ASSET);
    await pool.transfer(carol, funds, { wallet: null, to: { ...mine, address: { ...mine.address, nkX: hers.address.nkX } } }, 1n, [0n, 0n]);

    const raw: ChainLog[] = await writer.historyLogs(pool.history());
    const on: Pool = { chainId: CHAIN, address: writer.POOL, keystore: pools.KEYSTORE, from: { pool: 2, keystore: 1 } };
    const head = Math.max(...raw.map((l) => l.blockNumber));
    const plain: Account = await state.restoreAccount(bob.spending, await read(raw, on, direct(raw), head));
    expect(plain.heldApart.map((held) => held.reason)).toEqual(["DOES_NOT_OPEN"]);

    const source = new RavenHistorySource(fakeOver(raw, on));
    let known: readonly bigint[] = [];
    const served = () =>
      source.read({
        minBlock: head,
        build: (logs, toBlock) => read(raw, on, logs, toBlock),
        restore: async (history) => {
          const restored: Account = await state.restoreAccount(bob.spending, history);
          return { ...restored, heldApart: restored.heldApart.filter((held) => !known.includes(held.leafIndex)) };
        },
      });
    await expect(served()).rejects.toThrow("a row found for this wallet does not open to its leaf");
    known = plain.heldApart.map((held) => held.leafIndex);
    expect((await served()).restored.notes).toEqual(plain.notes);
  });

  it("the full run of the contracts folds to the pool's own saved root, and a changed list does not", async () => {
    const raw = chainLogs(liveRun);
    const pool = poolOf(liveRun);
    const key = await spending(SEEDS.alice, 0n);
    await compare("a wallet with nothing in the full run", fakeOver(raw, pool), raw, pool, key);

    const through = async (logs: readonly ChainLog[], head = liveRun.head) => {
      const node = new FakeNode(liveRun.pool, logs, head);
      const source = new RavenHistorySource({ url: "http://node.example", wasm: fakeWasm, fetch: node.fetch });
      return source.read({
        minBlock: 0,
        build: (served, toBlock) => read(raw, pool, served, toBlock),
        restore: (history) => state.restoreAccount(key, history),
      });
    };
    const notes = raw.filter((l) => sealedWords(l, liveRun.pool) > 0);
    const change = (index: number) =>
      raw.map((l) => (l === notes[index] ? { ...l, topics: [l.topics[0]!, l.topics[1]!, `0x${"01".repeat(32)}`, ...l.topics.slice(3)] } : l));
    await expect(through(change(10))).rejects.toThrow("do not fold to the pool's saved root");
    await expect(through(raw.filter((l) => l.blockNumber < notes.at(-1)!.blockNumber))).rejects.toThrow(new RegExp(`the list holds \\d+ leaves, the pool ${liveRun.next_leaf_index}`));
  });
});
