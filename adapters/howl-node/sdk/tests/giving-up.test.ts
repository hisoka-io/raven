import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Reply } from "./helpers/fakeNode.js";
import { alive } from "./helpers/fakeNode.js";
import { recordedNode, sourceOver, toyWallet } from "./helpers/toyWallet.js";
import { chainLogs, recorded } from "./helpers/vectors.js";

const raw = chainLogs(recorded);
const never = (): Promise<Reply> => new Promise(() => undefined);

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  expect(vi.getTimerCount()).toBe(0);
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** What `call` throws and after how long, on the fake clock. */
async function failure(call: Promise<unknown>): Promise<{ error: Error & { kind?: string; status?: number }; ms: number }> {
  const started = Date.now();
  let error: Error | undefined;
  void call.catch((e: Error) => (error = e));
  for (let waited = 0; error === undefined && waited < 200_000; waited += 50) await vi.advanceTimersByTimeAsync(50);
  if (error === undefined) throw new Error("the read never ended");
  return { error, ms: Date.now() - started };
}

it("gives up in 5 seconds on a node that never answers, and in 25 through a passed fetch", async () => {
  const node = recordedNode();
  node.fault = never;
  const through = await failure(sourceOver(node).read(toyWallet([]).ask));
  expect([through.error.kind, through.ms]).toEqual(["Network", 25_000]);

  vi.stubGlobal("fetch", node.fetch);
  const { RavenHistorySource } = await import("../src/index.js");
  const { fakeWasm } = await import("./helpers/fakeNode.js");
  const direct = await failure(new RavenHistorySource({ url: "http://node.example", wasm: fakeWasm }).read(toyWallet([]).ask));
  expect([direct.error.kind, direct.ms, direct.error.message]).toEqual(["Network", 5_000, "the node gave no answer in time"]);

  const set = await failure(sourceOver(node, { waits: { answerMs: 700 } }).read(toyWallet([]).ask));
  expect(set.ms).toBe(700);
});

it("gives up on a body that never ends, and aborts the request", async () => {
  const signals: AbortSignal[] = [];
  const stuck = (async (_: unknown, init: RequestInit) => {
    signals.push(init.signal!);
    return new Response(new ReadableStream({ start: (c) => c.enqueue(new Uint8Array(10)) }), { status: 200 });
  }) as typeof fetch;
  const seen: unknown[] = [];
  const { error, ms } = await failure(
    sourceOver(recordedNode(), { fetch: stuck, waits: { answerMs: 1_000 }, onExchange: (e) => seen.push([e.status, e.bytesDown]) }).read(toyWallet([]).ask),
  );
  expect([error.message, ms]).toEqual(["the node gave no answer in time", 1_000]);
  expect(signals.map((s) => s.aborted)).toEqual([true]);
  expect(seen).toEqual([[200, 0]]);
});

it("says a stopped node cannot be reached, after one more try", async () => {
  const node = recordedNode();
  node.fault = () => {
    throw new TypeError("fetch failed");
  };
  const { error, ms } = await failure(sourceOver(node).read(toyWallet([]).ask));
  expect([error.kind, error.message]).toEqual(["Network", "the node could not be reached"]);
  expect(ms).toBeLessThan(100);
  expect(node.asked).toHaveLength(2);
});

it("waits as a busy node asks, and gives up past its budget", async () => {
  const node = recordedNode();
  let refusals = 3;
  node.fault = () => (refusals-- > 0 ? { status: 429, headers: { "retry-after": "2" } } : undefined);
  const served = sourceOver(node).read(toyWallet([]).ask);
  await vi.advanceTimersByTimeAsync(5_900);
  expect(node.asked).toHaveLength(3);
  await vi.advanceTimersByTimeAsync(200);
  expect((await served).block).toBe(recorded.head);

  refusals = Infinity;
  const { error, ms } = await failure(sourceOver(node).read(toyWallet([]).ask));
  expect([error.kind, error.status, ms]).toEqual(["Busy", 429, 10_000]);

  // a wait longer than the budget is not begun
  node.fault = () => ({ status: 503, headers: { "retry-after": "60" } });
  expect((await failure(sourceOver(node).read(toyWallet([]).ask))).ms).toBeLessThan(100);

  node.fault = ({ route }) => (route === "/howl/v1/notes" ? { status: 503 } : undefined);
  const rows = await failure(sourceOver(node, { waits: { busyMs: 3_000 } }).read(toyWallet([[1]]).ask));
  expect([rows.error.kind, rows.ms]).toEqual(["Busy", 3_000]);
});

it("waits for the wallet's last block, and gives up after 30 seconds", async () => {
  const node = recordedNode();
  node.head = 9;
  const caughtUp = sourceOver(node).read(toyWallet([], 11).ask);
  await vi.advanceTimersByTimeAsync(4_500);
  node.head = 12;
  await vi.advanceTimersByTimeAsync(1_000);
  expect((await caughtUp).block).toBe(12);
  expect(node.asked.filter((a) => a.route === "/howl/v1/logs")).toHaveLength(6);

  const { error, ms } = await failure(sourceOver(node).read(toyWallet([], 13).ask));
  expect([error.kind, error.message, ms]).toEqual(["Behind", "the node is at block 12, before block 13", 30_000]);
  const close = sourceOver(node, { waits: { behindMs: 2_000 } });
  expect((await failure(close.read(toyWallet([], 13).ask))).ms).toBe(2_000);
});

it("counts the time of an answer into the wait for the last block", async () => {
  const node = recordedNode();
  node.head = 12;
  node.fault = async (_, honest) => {
    await new Promise((resolve) => setTimeout(resolve, 4_800));
    return honest();
  };
  const { error, ms } = await failure(sourceOver(node).read(toyWallet([], 13).ask));
  expect([error.kind, ms]).toEqual(["Behind", 34_800]);
});

it("gives up on a node that keeps answering and is never done", async () => {
  const node = recordedNode();
  let head = 100;
  node.fault = async (_, honest) => {
    await new Promise((resolve) => setTimeout(resolve, 100));
    const [last] = raw.slice(-1);
    node.pageBlocks = 1;
    head += 1;
    node.head = head + 1;
    node.logs = [...node.logs, { ...last!, topics: ["0x" + "0e".repeat(32)], data: "0x", blockNumber: head, index: 0 }, { ...last!, topics: ["0x" + "0e".repeat(32)], data: "0x", blockNumber: head + 1, index: 0 }].filter(
      (l, i, all) => all.findIndex((m) => m.blockNumber === l.blockNumber && m.index === l.index) === i,
    );
    return honest();
  };
  const { error, ms } = await failure(sourceOver(node).read(toyWallet([]).ask));
  expect([error.kind, error.message, ms]).toEqual(["Network", "the node was not done after 55 s", 55_000]);
});

it("takes a wait left undefined for its default", async () => {
  const node = recordedNode();
  const waits = { answerMs: undefined, busyMs: undefined, behindMs: undefined, pollMs: undefined, totalMs: undefined } as object;
  expect((await failure(sourceOver(node, { waits }).read(toyWallet([], 99).ask))).ms).toBe(30_000);
  node.fault = () => ({ status: 503, headers: { "retry-after": "Mon, 21 Dec 2026 19:00:00 GMT" } });
  node.asked.length = 0;
  expect((await failure(sourceOver(node, { waits }).read(toyWallet([]).ask))).ms).toBe(10_000);
  expect(node.asked.length).toBeLessThan(12);
});

it("throws what build throws, and asks for the whole list again next time", async () => {
  const node = recordedNode();
  const source = sourceOver(node);
  const wallet = toyWallet([[1]]);
  const mismatch = new Error("the pool holds 20 leaves, the list 19");
  const { error } = await failure(source.read({ ...wallet.ask, build: () => Promise.reject(mismatch) }));
  expect(error).toBe(mismatch);
  node.asked.length = 0;
  await source.read(wallet.ask);
  expect(node.asked[0]!.url).toBe("/howl/v1/logs");
});

it("refuses a row that is not the one the list names", async () => {
  // offsets inside a cell: version, kind, leaf index, leaf prefix, the sealed words, a slot an own
  // note leaves empty
  for (const [at, why] of [
    [0, "rows of version"],
    [1, "does not match its list"],
    [5, "does not match its list"],
    [6, "does not match its list"],
    [21, "does not match its list"],
    [22, "does not match its list"],
    [181, "does not match its list"],
    [245, "does not match its list"],
  ] as const) {
    const before = alive.count;
    const node = recordedNode();
    let tamper = true;
    node.fault = ({ route }, honest) => {
      if (route !== "/howl/v1/notes" || !tamper) return undefined;
      const reply = honest();
      reply.body![66 + 4 + at]! ^= 1;
      return reply;
    };
    const source = sourceOver(node);
    const { error } = await failure(source.read(toyWallet([[1]]).ask));
    expect([error.kind, error.message], `byte ${at}`).toEqual(["Protocol", expect.stringContaining(why)]);
    expect(source.openedRows()).toEqual([]);
    tamper = false;
    expect((await source.read(toyWallet([[1]]).ask)).restored.opened).toEqual([1]);
    source.close();
    await vi.advanceTimersByTimeAsync(0);
    expect(alive.count).toBe(before);
  }
});

it("refuses a reorganisation under the read", async () => {
  const node = recordedNode();
  node.fault = ({ route }) => {
    if (route === "/howl/v1/notes") {
      node.fork(1, raw.map((l) => (l.topics[2] ? { ...l, topics: [l.topics[0]!, l.topics[1]!, `0x${"77".repeat(32)}`, ...l.topics.slice(3)] } : l)), node.head);
    }
    return undefined;
  };
  const { error } = await failure(sourceOver(node).read(toyWallet([[1]]).ask));
  expect(error.message).toMatch(/may have reorganised/);
});

it("refuses statuses it does not know and a node that keeps starting its list again", async () => {
  const node = recordedNode();
  node.fault = () => ({ status: 500 });
  const refused = await failure(sourceOver(node).read(toyWallet([]).ask));
  expect([refused.error.kind, refused.error.status]).toEqual(["Refused", 500]);

  node.pageBlocks = 4;
  node.fault = ({ url }) => (url.includes("since") ? { status: 409 } : undefined);
  expect((await failure(sourceOver(node).read(toyWallet([]).ask))).error.kind).toBe("Refused");
});
