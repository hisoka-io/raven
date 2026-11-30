// A pool past one feed segment (65,536 rows), served by an in-test node that encodes answers in
// the wire layout, with the connection lost between the two segments of a cold sync.
import { beforeAll, describe, expect, it } from "vitest";
import { bigintField, RavenHowlSource, SYNC_CURSOR_GRANULE, type HowlNoteRecord } from "../src/index.js";
import { hex, wasm } from "./helpers/fixture.js";
import { BLOCK, Pool, SEGMENT_ROWS, served } from "./helpers/pool.js";

const LEAVES = 70_000;
/** A count as a sync names it: rounded down to the cursor granule. */
const g = (n: number): number => n - (n % SYNC_CURSOR_GRANULE);

describe("a pool past one feed segment", () => {
  const early = new Uint8Array(32).fill(7);
  const late = new Uint8Array(32).fill(9);
  let pool: Pool;

  beforeAll(() => {
    pool = new Pool(
      LEAVES,
      new Map([
        [100, early.slice(26)],
        [69_999, late.slice(26)],
      ]),
    );
  });

  it("a sync cut between segments leaves a snapshot that loads and reads on", async () => {
    const transport = served(pool, new Set([2]));
    const first = new RavenHowlSource({ transport, wasm, field: bigintField });
    await expect(first.sync()).rejects.toMatchObject({ kind: "Network" });
    expect(transport.paths).toEqual([
      "/howl/v1/sync?since=0&upper=0",
      `/howl/v1/sync?since=${SEGMENT_ROWS}&upper=${Math.floor(LEAVES / BLOCK)}&held=${g(LEAVES)}`,
    ]);
    const stored = first.snapshot();
    expect(stored.rows.length / 6).toBe(SEGMENT_ROWS);

    const again = served(pool, new Set());
    const resumed = new RavenHowlSource({ transport: again, wasm, field: bigintField, snapshot: stored });
    const result = await resumed.sync();
    expect(again.paths).toEqual([
      `/howl/v1/sync?since=${SEGMENT_ROWS}&upper=${Math.floor(LEAVES / BLOCK)}&held=${g(LEAVES)}`,
    ]);
    expect(result.leafCount).toBe(LEAVES);
    expect(result.rowsAdded).toBe(LEAVES - SEGMENT_ROWS);
    expect(hex(result.root)).toBe(hex(pool.root));
    expect(resumed.feed.length).toBe(LEAVES);
    const tags = [bigintField.fromBytes(early), bigintField.fromBytes(late)];
    expect(resumed.matches(tags).map((m) => [m.position, m.candidate])).toEqual([
      [100, 0],
      [69_999, 1],
    ]);
    expect(hex(resumed.snapshot().rows)).toBe(hex(pool.rows));
  });

  it("an unbroken cold sync takes both segments in one call", async () => {
    const transport = served(pool, new Set());
    const src = new RavenHowlSource({ transport, wasm, field: bigintField });
    const result = await src.sync();
    expect(transport.paths.length).toBe(2);
    expect([result.leafCount, result.rowsAdded, src.feed.length]).toEqual([LEAVES, LEAVES, LEAVES]);
    expect(src.snapshot().rows.length).toBe(LEAVES * 6);
  });

  it("a synced client sends its rounded cursor: an idle sync is the header and the rows past it", async () => {
    const transport = served(pool, new Set());
    const src = new RavenHowlSource({ transport, wasm, field: bigintField });
    await src.sync();
    const mark = transport.paths.length;
    const idle = await src.sync();
    expect(transport.paths.slice(mark)).toEqual([
      `/howl/v1/sync?since=${g(LEAVES)}&upper=${Math.floor(LEAVES / BLOCK)}&held=${g(LEAVES)}`,
    ]);
    // the rows and leaves between the rounded cursor and the held count come again
    const resent = LEAVES - g(LEAVES);
    expect(transport.down.slice(mark)).toEqual([64 + 16 + resent * 6 + 16 + 8 + resent * 32]);
    expect([idle.leafCount, idle.rowsAdded, hex(idle.root)]).toEqual([LEAVES, 0, hex(pool.root)]);
  });

  it("the held leaves rebuild the newest block, from a node that skips them or one that sends it whole", async () => {
    const stored = await (async () => {
      const src = new RavenHowlSource({ transport: served(pool, new Set()), wasm, field: bigintField });
      await src.sync();
      return src.snapshot();
    })();
    const grown = new Pool(LEAVES + 300, new Map(), pool);
    const newestStart = Math.floor((grown.count - 1) / BLOCK) * BLOCK;
    expect(newestStart).toBeLessThan(LEAVES);

    for (const node of [{}, { ignoresHeld: true }]) {
      const transport = served(grown, new Set(), node);
      const src = new RavenHowlSource({ transport, wasm, field: bigintField, snapshot: stored });
      const result = await src.sync();
      expect([result.leafCount, result.rowsAdded, hex(result.root)]).toEqual([grown.count, 300, hex(grown.root)]);
      const resent = LEAVES - g(LEAVES);
      const leavesSent = "ignoresHeld" in node ? grown.count - newestStart : 300 + resent;
      expect(transport.down).toEqual([64 + 16 + (300 + resent) * 6 + 16 + 8 + leavesSent * 32]);
    }
    // A node that leaves out a leaf the client does not hold is refused.
    const lying = new RavenHowlSource({
      transport: served(grown, new Set(), { skip: 1 }),
      wasm,
      field: bigintField,
      snapshot: stored,
    });
    await expect(lying.sync()).rejects.toMatchObject({ kind: "Protocol" });
  });
  it("discovery and the leaf check send no block read; the check of an older note waits for the witness", async () => {
    const transport = served(pool, new Set());
    const src = new RavenHowlSource({ transport, wasm, field: bigintField });
    await src.sync();
    const mark = transport.paths.length;
    const leaf = (p: number): Uint8Array => pool.leaves.slice(p * 32, (p + 1) * 32);
    const record = (p: number): HowlNoteRecord<bigint> => ({
      layoutVersion: 1,
      recordKind: 0,
      leafIndex: p,
      commitmentPrefix: leaf(p).slice(0, 16),
      ephemeralPkX: 0n,
      cekWrap: 0n,
      ciphertextKept: [],
    });
    const forged = (p: number): bigint => bigintField.fromBytes(leaf(p)) ^ 1n;
    const tags = [bigintField.fromBytes(early), bigintField.fromBytes(late)];
    expect(src.matches(tags).map((m) => m.position)).toEqual([100, 69_999]);
    // block 0 is full and not held; the newest block is
    expect(await src.confirmNote(record(100), bigintField.fromBytes(leaf(100)))).toBe("unconfirmed");
    expect(await src.confirmNote(record(100), forged(100))).toBe("unconfirmed");
    expect(await src.confirmNote(record(69_999), bigintField.fromBytes(leaf(69_999)))).toBe("confirmed");
    await expect(src.confirmNote(record(69_999), forged(69_999))).rejects.toThrow(/another commitment/);
    expect(transport.paths.slice(mark)).toEqual([]);
    // spend time: the witness syncs, whatever the leaf, then reads the block, and its leaf settles
    // the check
    const witness = await src.merkleWitness(100);
    const spend = transport.paths.slice(mark);
    expect(spend.length).toBe(2);
    expect(spend[0]).toMatch(/^\/howl\/v1\/sync\?/);
    expect(spend[1]).toBe("/howl/v1/block/0");
    expect(witness.leaf).toBe(bigintField.fromBytes(leaf(100)));
    expect(await src.confirmNote(record(100), bigintField.fromBytes(leaf(100)))).toBe("confirmed");
    await expect(src.confirmNote(record(100), forged(100))).rejects.toThrow(/another commitment/);
    expect(transport.paths.slice(mark)).toEqual(spend);
  });
});
