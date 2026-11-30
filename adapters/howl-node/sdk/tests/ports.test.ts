// Howl's wallet ports over the source: discovery passes through, and a witness is keyed by the
// note's commitment and refused for a note the wallet did not find, another leaf, or a root the
// pool does not know.
import { describe, expect, it } from "vitest";
import {
  bigintField,
  discoverySource,
  missRecord,
  openSigningSession,
  openWitnessSpend,
  RavenHowlSource,
  witnessSource,
  type DiscoveryReads,
  type MerkleWitness,
} from "../src/index.js";
import { hex, wasm } from "./helpers/fixture.js";
import { Pool, served } from "./helpers/pool.js";

describe("Howl's DiscoverySource", () => {
  it("forwards the three calls and their answers unchanged", async () => {
    const calls: string[] = [];
    const record = missRecord(bigintField);
    const reads: DiscoveryReads<bigint> = {
      probeFirst: async (tags) => {
        calls.push(`probe ${tags.join(",")}`);
        return tags.map((tag) => ({ tag, record, occurrenceCount: 0, positions: [], records: [] }));
      },
      fetchOccurrences: async (requests) => {
        calls.push(`occurrences ${requests.length}`);
        return requests.map(() => null);
      },
      fetchLeafBlock: async (b) => {
        calls.push(`block ${b}`);
        return [BigInt(b)];
      },
    };
    const port = discoverySource(reads);
    expect(await port.probeFirst([3n, 4n])).toEqual([
      { tag: 3n, record, occurrenceCount: 0, positions: [], records: [] },
      { tag: 4n, record, occurrenceCount: 0, positions: [], records: [] },
    ]);
    expect(await port.fetchOccurrences([{ tag: 3n, occurrence: 1 }])).toEqual([null]);
    expect(await port.fetchLeafBlock(2)).toEqual([2n]);
    expect(calls).toEqual(["probe 3,4", "occurrences 1", "block 2"]);
    expect(Object.keys(port).sort()).toEqual(["fetchLeafBlock", "fetchOccurrences", "probeFirst"]);
  });
});

describe("Howl's MerkleWitnessSource", () => {
  const pool = new Pool(1_100, new Map());
  const commitment = (p: number): bigint => bigintField.fromBytes(pool.leaves.slice(p * 32, (p + 1) * 32));
  const known = (root: bigint): boolean => hex(bigintField.toBytes(root)) === hex(pool.root);

  function port(found: Map<bigint, number>, isKnownRoot = async (root: bigint) => known(root)) {
    const source = new RavenHowlSource({ transport: served(pool, new Set()), wasm, field: bigintField });
    const seen: [MerkleWitness<bigint>, boolean][] = [];
    const ws = witnessSource({
      source,
      field: bigintField,
      leafIndexOf: (c) => found.get(c),
      isKnownRoot,
      leafCount: 1_100,
      observe: (w, k) => {
        seen.push([w, k]);
      },
    });
    return { ws, seen };
  }

  it("builds the path of a found note from its commitment, folding to the pool's root", async () => {
    const { ws, seen } = port(new Map([[commitment(100), 100]]));
    const w = await ws.witnessFor(commitment(100));
    expect(w.leafIndex).toBe(100);
    expect(w.siblings.length).toBe(32);
    const siblings = new Uint8Array(32 * 32);
    w.siblings.forEach((s, i) => siblings.set(bigintField.toBytes(s), i * 32));
    expect(hex(wasm.foldPath(bigintField.toBytes(commitment(100)), 100, siblings))).toBe(hex(pool.root));
    expect(hex(bigintField.toBytes(w.root))).toBe(hex(pool.root));
    expect(seen.map(([x, k]) => [x.leafIndex, x.leafCount, k])).toEqual([[100, 1_100, true]]);
  });

  it("refuses a commitment the wallet did not find", async () => {
    const { ws, seen } = port(new Map());
    await expect(ws.witnessFor(commitment(100))).rejects.toThrow(/not a note this wallet found/);
    expect(seen).toEqual([]);
  });

  it("refuses a tree leaf that is not the commitment", async () => {
    // the wallet's map points the note at a neighbour's position
    const { ws, seen } = port(new Map([[commitment(101), 100]]));
    await expect(ws.witnessFor(commitment(101))).rejects.toMatchObject({ kind: "Protocol", message: /another commitment/ });
    expect(seen).toEqual([]);
  });

  it("refuses a root the pool does not know, after showing it to the observer", async () => {
    const { ws, seen } = port(new Map([[commitment(100), 100]]), async () => false);
    await expect(ws.witnessFor(commitment(100))).rejects.toMatchObject({ kind: "Protocol", message: /not known to the pool/ });
    expect(seen.map(([x, k]) => [x.leafIndex, k])).toEqual([[100, false]]);
  });

  it("refuses a note found at another index than the one the wallet asks for", async () => {
    const { ws, seen } = port(new Map([[commitment(100), 100]]));
    await expect(ws.witnessFor(commitment(100), 101)).rejects.toThrow(/at leaf 100, not 101/);
    expect((await ws.witnessFor(commitment(100), 100)).leafIndex).toBe(100);
    expect(seen.length).toBe(1);
  });
});

describe("the count of the pool's newest saved root", () => {
  // 1,100 leaves, of which the pool saved a root over the first 1,040
  const pool = new Pool(1_100, new Map());
  pool.savedLeafCount = 1_040;
  const savedRoot = wasm.treeRoot(
    1_040,
    wasm.blockNode(pool.leaves.subarray(0, 1_024 * 32)),
    pool.leaves.subarray(1_024 * 32, 1_040 * 32),
  );
  const commitment = (p: number): bigint => bigintField.fromBytes(pool.leaves.slice(p * 32, (p + 1) * 32));
  const fresh = () => new RavenHowlSource({ transport: served(pool, new Set()), wasm, field: bigintField });

  it("is where a witness is built by default, folding to the root saved there", async () => {
    const src = fresh();
    expect((await src.sync()).savedLeafCount).toBe(1_040);
    expect(src.state.savedLeafCount).toBe(1_040);
    const w = await src.merkleWitness(1_039);
    expect(w.leafCount).toBe(1_040);
    expect(hex(bigintField.toBytes(w.root))).toBe(hex(savedRoot));
    expect(src.snapshot().savedLeafCount).toBe(1_040);
  });

  it("refuses a default witness past it with NotCheckpointed, and builds one at a count asked for", async () => {
    const src = fresh();
    const past = src.merkleWitness(1_040);
    await expect(past).rejects.toMatchObject({ kind: "NotCheckpointed" });
    await expect(past).rejects.toThrow(/covers 1040 of 1100 leaves: a path to it folds to a saved root after the pool's next checkpoint/);
    expect((await src.merkleWitness(1_040, 1_100)).leafCount).toBe(1_100);
  });

  it("gives the wallet port no witness for a note no saved root covers", async () => {
    const ws = await openWitnessSpend({
      source: fresh(),
      field: bigintField,
      leafIndexOf: (c) => (c === commitment(1_050) ? 1_050 : c === commitment(10) ? 10 : undefined),
      isKnownRoot: async (root) => hex(bigintField.toBytes(root)) === hex(savedRoot),
    });
    await expect(ws.witnessFor(commitment(1_050))).rejects.toMatchObject({ kind: "NotCheckpointed" });
    expect(hex(bigintField.toBytes((await ws.witnessFor(commitment(10))).root))).toBe(hex(savedRoot));
  });

  it("is a signing session's default count, and a note past it opens no session", async () => {
    const src = fresh();
    const { session } = await openSigningSession(src, [10, 1_030]);
    expect(session.leafCount).toBe(1_040);
    expect(hex(bigintField.toBytes(session.root))).toBe(hex(savedRoot));
    await expect(openSigningSession(src, [10, 1_060])).rejects.toMatchObject({ kind: "NotCheckpointed" });
  });

  it("costs the same requests for a covered leaf and a leaf past it: one sync", async () => {
    const t = served(pool, new Set());
    const src = new RavenHowlSource({ transport: t, wasm, field: bigintField });
    await src.sync();
    const before = t.paths.length;
    await src.merkleWitness(1_039);
    const covered = t.paths.slice(before);
    await expect(src.merkleWitness(1_050)).rejects.toMatchObject({ kind: "NotCheckpointed" });
    const tail = t.paths.slice(before + covered.length);
    expect(covered.length).toBe(1);
    expect(tail).toEqual(covered);
  });

  it("tells a note past it apart from a checkpointed one, without a request", async () => {
    const t = served(pool, new Set());
    const src = new RavenHowlSource({ transport: t, wasm, field: bigintField });
    await src.sync();
    const record = (p: number) => ({
      ...missRecord(bigintField, p),
      commitmentPrefix: pool.leaves.slice(p * 32, p * 32 + 16),
    });
    const before = t.paths.length;
    expect(await src.confirmNote(record(1_030), commitment(1_030))).toBe("confirmed");
    expect(await src.confirmNote(record(1_050), commitment(1_050))).toBe("unsaved");
    expect(t.paths.length).toBe(before);
  });

  it("going back is read as a rewind, and reported", async () => {
    const moving = new Pool(1_100, new Map());
    moving.savedLeafCount = 1_040;
    const src = new RavenHowlSource({ transport: served(moving, new Set()), wasm, field: bigintField });
    expect((await src.sync()).rewoundTo).toBeUndefined();
    moving.savedLeafCount = 10;
    const back = await src.sync();
    expect(back.rewoundTo).toBeDefined();
    expect([back.savedLeafCount, src.state.savedLeafCount, back.leafCount]).toEqual([10, 10, 1_100]);
  });

  it("pinned for one spend, holds every input at one saved root while the pool saves a newer one", async () => {
    const moving = new Pool(1_100, new Map());
    moving.savedLeafCount = 1_040;
    const at = (p: number): bigint => bigintField.fromBytes(moving.leaves.slice(p * 32, (p + 1) * 32));
    const src = new RavenHowlSource({ transport: served(moving, new Set()), wasm, field: bigintField });
    const options = {
      source: src,
      field: bigintField,
      leafIndexOf: (c: bigint) => [10, 1_030, 1_060].find((p) => at(p) === c),
      isKnownRoot: async () => true,
    };
    const count = (await src.sync()).savedLeafCount;
    const pinned = witnessSource({ ...options, leafCount: count });
    const a = await pinned.witnessFor(at(10), 10);
    moving.savedLeafCount = 1_100;
    const b = await pinned.witnessFor(at(1_030), 1_030);
    expect(b.root).toBe(a.root);
    // past the spend's count: the error names a count to build at, not a wait
    await src.sync();
    const past = pinned.witnessFor(at(1_060), 1_060);
    await expect(past).rejects.toMatchObject({ kind: "NotCheckpointed" });
    await expect(past).rejects.toThrow(/past the count 1040; build it at a saved count that covers it/);
    // the next spend opens at the newer root and reaches the newer note
    const next = await openWitnessSpend(options);
    expect((await next.witnessFor(at(1_060), 1_060)).root).not.toBe(a.root);
  });

  it("is reached through the same requests for a leaf below it and past it, pinned or not", async () => {
    // the saved count sits in full block 2, below the newest block 3
    const straddle = new Pool(3_080, new Map());
    straddle.savedLeafCount = 3_070;
    const at = (p: number): bigint => bigintField.fromBytes(straddle.leaves.slice(p * 32, (p + 1) * 32));
    const requests = async (call: (src: RavenHowlSource<bigint>) => Promise<unknown>): Promise<string[]> => {
      const t = served(straddle, new Set());
      const src = new RavenHowlSource({ transport: t, wasm, field: bigintField });
      await src.sync();
      const before = t.paths.length;
      await call(src).catch((e: unknown) => {
        if ((e as { kind?: string }).kind !== "NotCheckpointed") throw e;
      });
      return t.paths.slice(before);
    };
    const options = (src: RavenHowlSource<bigint>) => ({
      source: src,
      field: bigintField,
      leafIndexOf: (c: bigint) => [3_060, 3_071].find((p) => at(p) === c),
      isKnownRoot: async () => true,
    });
    const calls: [string, (p: number) => (src: RavenHowlSource<bigint>) => Promise<unknown>][] = [
      ["merkleWitness", (p) => (src) => src.merkleWitness(p)],
      ["merkleWitness at a count", (p) => (src) => src.merkleWitness(p, 3_070)],
      ["openWitnessSpend", (p) => async (src) => (await openWitnessSpend(options(src))).witnessFor(at(p), p)],
      ["witnessSource", (p) => (src) => witnessSource({ ...options(src), leafCount: 3_070 }).witnessFor(at(p), p)],
      ["openSigningSession", (p) => (src) => openSigningSession(src, [p])],
      ["openSigningSession at a count", (p) => (src) => openSigningSession(src, [p], 3_070)],
    ];
    for (const [name, call] of calls) {
      const covered = await requests(call(3_060));
      const tail = await requests(call(3_071));
      expect(tail, name).toEqual(covered);
      expect(covered, name).toContain("/howl/v1/block/2");
    }
  });

  it("refuses a leaf past a count asked for with NotCheckpointed on every path", async () => {
    const src = fresh();
    await expect(src.merkleWitness(1_050, 1_040)).rejects.toMatchObject({ kind: "NotCheckpointed" });
    await expect(openSigningSession(src, [10, 1_050], 1_040)).rejects.toMatchObject({ kind: "NotCheckpointed" });
  });

  it("from a node behind the verified block, a lower count is stale and changes nothing", async () => {
    const lagging = new Pool(1_100, new Map());
    lagging.savedLeafCount = 1_040;
    const src = new RavenHowlSource({ transport: served(lagging, new Set()), wasm, field: bigintField });
    await src.sync();
    lagging.savedLeafCount = 10;
    lagging.chainBlock -= 1;
    await expect(src.sync()).rejects.toMatchObject({ kind: "Stale" });
    expect(src.state.savedLeafCount).toBe(1_040);
    expect(src.feed.length).toBe(1_100);
  });

  it("is read once for a spend: concurrent witnesses share one root while the pool saves a newer one", async () => {
    const moving = new Pool(1_100, new Map());
    moving.savedLeafCount = 1_040;
    const at = (p: number): bigint => bigintField.fromBytes(moving.leaves.slice(p * 32, (p + 1) * 32));
    const src = new RavenHowlSource({ transport: served(moving, new Set()), wasm, field: bigintField });
    const spend = await openWitnessSpend({
      source: src,
      field: bigintField,
      leafIndexOf: (c) => [10, 1_030].find((p) => at(p) === c),
      isKnownRoot: async () => true,
    });
    moving.savedLeafCount = 1_100;
    const [a, b] = await Promise.all([spend.witnessFor(at(10), 10), spend.witnessFor(at(1_030), 1_030)]);
    const opened = wasm.treeRoot(
      1_040,
      wasm.blockNode(moving.leaves.subarray(0, 1_024 * 32)),
      moving.leaves.subarray(1_024 * 32, 1_040 * 32),
    );
    expect([hex(bigintField.toBytes(a.root)), hex(bigintField.toBytes(b.root))]).toEqual([hex(opened), hex(opened)]);
    expect(() =>
      witnessSource({ source: src, field: bigintField, leafIndexOf: () => 1, isKnownRoot: async () => true, leafCount: -1 }),
    ).toThrow(RangeError);
  });

  it("reads the pool's root at the count for a note past it as for a note below it", async () => {
    const read: string[] = [];
    const port = await openWitnessSpend({
      source: fresh(),
      field: bigintField,
      leafIndexOf: (c) => [1_030, 1_050].find((p) => commitment(p) === c),
      isKnownRoot: async (root) => {
        read.push(hex(bigintField.toBytes(root)));
        return true;
      },
    });
    await port.witnessFor(commitment(1_030), 1_030);
    await expect(port.witnessFor(commitment(1_050), 1_050)).rejects.toMatchObject({ kind: "NotCheckpointed" });
    expect(read).toEqual([hex(savedRoot), hex(savedRoot)]);
  });

  it("from a node behind, leaves the held tree, newest block and leaf blocks exactly as they were", async () => {
    const held = new Pool(1_100, new Map());
    held.savedLeafCount = 1_040;
    const ahead = new Pool(3_000, new Map(), held);
    ahead.savedLeafCount = 10;
    ahead.chainBlock = held.chainBlock - 1;
    let at = held;
    const transport = {
      get: (path: string) => served(at, new Set()).get(path),
      post: (path: string, body: Uint8Array) => served(at, new Set()).post(path, body),
    };
    const src = new RavenHowlSource({ transport, wasm, field: bigintField });
    await src.sync();
    const before = { snapshot: src.snapshot(), block1: await src.fetchLeafBlock(1), block2: await src.fetchLeafBlock(2) };
    at = ahead;
    await expect(src.sync()).rejects.toMatchObject({ kind: "Stale" });
    const after = { snapshot: src.snapshot(), block1: await src.fetchLeafBlock(1), block2: await src.fetchLeafBlock(2) };
    expect(after).toEqual(before);
    at = held;
    expect((await src.sync()).rewoundTo).toBeUndefined();
  });

  it("names a newer saved root for a spend input past the spend's own newest count", async () => {
    const port = await openWitnessSpend({
      source: fresh(),
      field: bigintField,
      leafIndexOf: (c) => (c === commitment(1_050) ? 1_050 : undefined),
      isKnownRoot: async () => true,
    });
    const past = port.witnessFor(commitment(1_050), 1_050);
    await expect(past).rejects.toMatchObject({ kind: "NotCheckpointed" });
    await expect(past).rejects.toThrow(/a newer saved root will cover it: open a new spend once the pool saves it/);
  });

  it("refuses a spend's count past a tree a reorganisation shortened with Stale, and a new spend builds", async () => {
    const short = new Pool(1_100, new Map());
    short.savedLeafCount = 1_040;
    const long = new Pool(1_200, new Map(), short);
    long.savedLeafCount = 1_150;
    let at = long;
    const transport = {
      get: async (path: string) => {
        const u = /^\/howl\/v1\/upper\?since=(\d+)$/.exec(path);
        return u !== null ? at.upperAnswer(Number(u[1])) : served(at, new Set()).get(path);
      },
      post: (path: string, body: Uint8Array) => served(at, new Set()).post(path, body),
    };
    const src = new RavenHowlSource({ transport, wasm, field: bigintField });
    const c = bigintField.fromBytes(long.leaves.slice(1_030 * 32, 1_031 * 32));
    const options = { source: src, field: bigintField, leafIndexOf: () => 1_030, isKnownRoot: async () => true };
    const spend = await openWitnessSpend(options);
    at = short;
    expect((await src.sync()).rewoundTo).toBeDefined();
    await expect(spend.witnessFor(c, 1_030)).rejects.toMatchObject({ kind: "Stale" });
    expect((await (await openWitnessSpend(options)).witnessFor(c, 1_030)).leafIndex).toBe(1_030);
  });

  it("is refused from a snapshot that names more than its leaves", () => {
    const snap = { ...fresh().snapshot(), savedLeafCount: 1 };
    expect(() => new RavenHowlSource({ transport: served(pool, new Set()), wasm, field: bigintField, snapshot: snap })).toThrow(
      /1 saved leaves of 0/,
    );
  });
});
