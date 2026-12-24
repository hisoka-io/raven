import { afterEach, expect, it, vi } from "vitest";
import { HowlError, type Exchange, type OpenedRow } from "../src/index.js";
import { alive, fakeWasm } from "./helpers/fakeNode.js";
import { NODE_URL, POOL, recordedNode, sourceOver, toyWallet } from "./helpers/toyWallet.js";
import { chainLogs, recorded, sealedWords } from "./helpers/vectors.js";

const raw = chainLogs(recorded);
const LEAVES = [...new Set(raw.filter((l) => sealedWords(l, POOL) > 0).map((l) => l.topics[2]!.slice(2)))];

afterEach(() => vi.unstubAllGlobals());

it("reads the rows the restore names, pass by pass, and fills them in as logged", async () => {
  const node = recordedNode();
  const source = sourceOver(node);
  const wallet = toyWallet([[1, 4], [7], [2, 9, 12]]);
  const { history, restored, block } = await source.read(wallet.ask);
  expect(restored.opened).toEqual([1, 4, 7, 2, 9, 12]);
  expect(block).toBe(recorded.head);
  expect(wallet.seen).toHaveLength(4);
  expect(wallet.seen.every((pass) => pass.block === block)).toBe(true);
  expect(node.batches.map((rows) => rows.length)).toEqual([4, 4, 4]);
  expect(node.batches).toEqual([[1, 4], [7], [2, 9, 12]].map((step) => expect.arrayContaining(step)));
  expect(node.routes()).toEqual(["logs", "params", "session", "notes", "notes", "notes"]);
  const opened = new Set(restored.opened);
  const want = raw.map((l) => {
    const sealed = sealedWords(l, POOL);
    return sealed === 0 || opened.has(Number(l.topics[1])) ? l : { ...l, data: l.data.slice(0, -64 * sealed) + "0".repeat(64 * sealed) };
  });
  expect(history.logs).toEqual(want);
  source.close();
  await source.read(toyWallet([]).ask);
  source.close();
  await vi.waitFor(() => expect(alive.count).toBe(0));
});

it("keeps the list and the rows between reads", async () => {
  const node = recordedNode();
  [node.head, node.logs] = [12, raw];
  const routes: string[] = [];
  const source = sourceOver(node, { onExchange: (e) => routes.push(e.route) });
  await source.read(toyWallet([[1, 2]]).ask);
  node.head = recorded.head;
  routes.length = 0;
  node.asked.length = 0;
  const { restored, block } = await source.read(toyWallet([[1, 2], [3]], recorded.head).ask);
  expect([restored.opened, block]).toEqual([[1, 2, 3], recorded.head]);
  expect(node.asked.map((a) => a.url)).toEqual([`/howl/v1/logs?since=12&hash=${node.hash(12)}&contracts=0x0102030405060708`, "/howl/v1/notes"]);
  expect(node.batches.at(-1)).toEqual(expect.arrayContaining([3]));
  expect(routes).toEqual(["/howl/v1/logs", "/howl/v1/notes"]);

  const later = sourceOver(node, { openedRows: JSON.parse(JSON.stringify(source.openedRows())) });
  node.asked.length = 0;
  expect((await later.read(toyWallet([[1, 2], [3]]).ask)).restored.opened).toEqual([1, 2, 3]);
  // nothing it lacks, and yet the one read every wallet does
  expect(node.routes()).toEqual(["logs", "params", "session", "notes"]);
  node.asked.length = 0;
  await later.read(toyWallet([[1, 2], [3]]).ask);
  expect(node.routes()).toEqual(["logs"]);
});

it("reads as much and as often whether or not the new notes are its own", async () => {
  const traffic = await Promise.all(
    [[], [[17]], [[16, 17]], [[18]]].map(async (own) => {
      const node = recordedNode();
      node.head = 12;
      const source = sourceOver(node);
      await source.read(toyWallet([]).ask);
      node.asked.length = 0;
      const seen: [string, number][] = [];
      for (node.head of [recorded.head, recorded.head + 1]) await source.read(toyWallet(own).ask);
      for (const { route, body } of node.asked) seen.push([route, body.length]);
      return seen;
    }),
  );
  expect(traffic[0]).toEqual([
    ["/howl/v1/logs", 0],
    ["/howl/v1/notes", 15 + 4 * 7_460],
    ["/howl/v1/logs", 0],
  ]);
  for (const other of traffic) expect(other).toEqual(traffic[0]);
});

it("reads a kept row again when it does not hold the words the list names", async () => {
  const node = recordedNode();
  const first = sourceOver(node);
  await first.read(toyWallet([[1, 2]]).ask);
  const [one, two] = first.openedRows() as [OpenedRow, OpenedRow];
  const altered = { ...two, words: two.words.replace(/.$/, (c) => (c === "0" ? "1" : "0")) };
  node.batches.length = 0;
  const later = sourceOver(node, { openedRows: [one, altered] });
  await later.read(toyWallet([[1, 2]]).ask);
  expect(node.batches).toEqual([expect.arrayContaining([2])]);
  expect(later.openedRows()).toEqual([one, two]);
});

it("refuses a row whose words open to no leaf of the tree, with the same requests as a wallet it is not of", async () => {
  const notes = raw.filter((l) => sealedWords(l, POOL) > 0);
  const leafOf = (words: 5 | 7) => 1 + notes.findIndex((l) => sealedWords(l, POOL) === words);
  // The node hashes the words it was fed, so its row and its list agree.
  const fedOther = (leaf: number) =>
    raw.map((l) => (l === notes[leaf - 1] ? { ...l, data: l.data.replace(/.$/, (c) => (c === "0" ? "1" : "0")) } : l));
  const [own, payment] = [leafOf(5), leafOf(7)];
  for (const [leaf, reason] of [
    [own, "DOES_NOT_OPEN"],
    [payment, "DOES_NOT_OPEN"],
    [own, "OWNER_NOT_THIS_ADDRESS"],
  ] as const) {
    const node = recordedNode();
    node.logs = fedOther(leaf);
    const source = sourceOver(node);
    const wallet = toyWallet([[leaf]], 0, reason);
    const refused = expect.objectContaining({ kind: "Protocol", message: "a row found for this wallet does not open to its leaf" });
    await expect(source.read(wallet.ask)).rejects.toThrow(refused);
    await expect(source.read(wallet.ask)).rejects.toThrow(refused);
    const other = recordedNode();
    other.logs = node.logs;
    const stranger = sourceOver(other);
    for (let read = 0; read < 2; read++) await stranger.read(toyWallet([]).ask);
    expect(node.asked.map(({ url, body }) => [url, body.length])).toEqual(other.asked.map(({ url, body }) => [url, body.length]));

    node.logs = raw;
    const later = sourceOver(node, { openedRows: source.openedRows() });
    expect((await later.read(wallet.ask)).restored.opened).toEqual([leaf]);
  }
  // A payment to another owner opens under its leaf: the payer wrote it, and the node served it right.
  const node = recordedNode();
  node.logs = fedOther(payment);
  const { restored } = await sourceOver(node).read(toyWallet([[payment]], 0, "OWNER_NOT_THIS_ADDRESS").ask);
  expect(restored.heldApart[0]).toEqual({ leafIndex: BigInt(payment), reason: "OWNER_NOT_THIS_ADDRESS" });
});

it("reads a row again when the chain put another leaf in its place", async () => {
  const node = recordedNode();
  const source = sourceOver(node);
  await source.read(toyWallet([[1, 17]]).ask);
  const cut = raw.find((l) => sealedWords(l, POOL) > 0 && Number(l.topics[1]) === 17)!.blockNumber;
  const forked = raw.map((l) =>
    l.blockNumber >= cut && sealedWords(l, POOL) > 0 ? { ...l, topics: [l.topics[0]!, l.topics[1]!, `0x${"5a".repeat(32)}`, ...l.topics.slice(3)] } : l,
  );
  node.fork(cut, forked, recorded.head);
  node.asked.length = 0;
  const { history, restored } = await source.read(toyWallet([[1, 17]]).ask);
  expect(restored.opened).toEqual([1, 17]);
  expect(history.logs.filter((l) => l.topics[2] === `0x${"5a".repeat(32)}`).length).toBeGreaterThan(0);
  // the cursor was refused, so the list started again
  expect(node.routes()).toEqual(["logs", "logs", "notes"]);
  expect(node.asked[1]!.url).toBe("/howl/v1/logs");
  expect(node.batches.at(-1)).toEqual(expect.arrayContaining([17]));
});

it("joins the pages of a long list, and starts again when the chain moves between two", async () => {
  const node = recordedNode();
  node.pageBlocks = 3;
  const { history } = await sourceOver(node).read(toyWallet([]).ask);
  expect(history.logs).toHaveLength(raw.length);
  expect(node.routes().filter((r) => r === "logs")).toHaveLength(Math.ceil(recorded.head / 3));

  const moved = recordedNode();
  moved.pageBlocks = 6;
  moved.fault = () => {
    if (moved.asked.length === 2) moved.fork(5, moved.logs, moved.head);
    return undefined;
  };
  await sourceOver(moved).read(toyWallet([]).ask);
  const lists = moved.asked.filter((a) => a.route === "/howl/v1/logs");
  expect(lists.map((a) => a.url.replace(/&hash.*/, ""))).toEqual([
    "/howl/v1/logs",
    "/howl/v1/logs?since=6",
    "/howl/v1/logs",
    "/howl/v1/logs?since=6",
    "/howl/v1/logs?since=12",
  ]);
});

it("uses one block from start to end while the chain moves on", async () => {
  const node = recordedNode();
  node.head = 10;
  node.fault = ({ route }) => {
    if (route === "/howl/v1/notes") node.head += 1;
    return undefined;
  };
  const wallet = toyWallet([[1], [2], [3]]);
  const { block } = await sourceOver(node).read(wallet.ask);
  expect(block).toBe(10);
  expect(new Set(wallet.seen.map((pass) => pass.block))).toEqual(new Set([10]));
  expect(node.routes().filter((r) => r === "logs")).toHaveLength(1);
});

it("runs two reads one after the other over one list and one session", async () => {
  const node = recordedNode();
  const source = sourceOver(node);
  const [a, b] = await Promise.all([source.read(toyWallet([[1], [2]]).ask), source.read(toyWallet([[2], [5]]).ask)]);
  expect([a.restored.opened, b.restored.opened]).toEqual([[1, 2], [2, 5]]);
  expect(node.routes()).toEqual(["logs", "params", "session", "notes", "notes", "logs", "notes"]);
  expect(node.batches).toEqual([[1], [2], [5]].map((step) => expect.arrayContaining(step)));
  // a read that fails does not hold back the next
  const failing = source.read({ ...toyWallet([]).ask, build: () => Promise.reject(new Error("no")) });
  const next = source.read(toyWallet([[1]]).ask);
  await expect(failing).rejects.toThrow("no");
  expect((await next).restored.opened).toEqual([1]);
});

it("reads many rows in requests a mixnet exit takes, with the key in them or not", async () => {
  const all = Array.from({ length: 19 }, (_, i) => i + 1);
  for (const [keyMode, sizes] of [
    ["session", [8, 8, 4]],
    ["inline", [4, 4, 4, 4, 4]],
  ] as const) {
    const node = recordedNode();
    const up: number[] = [];
    const source = sourceOver(node, { keyMode, onExchange: (e) => up.push(e.bytesUp) });
    const { restored } = await source.read(toyWallet([all]).ask);
    expect(restored.opened).toEqual(all);
    expect(node.batches.map((rows) => rows.length)).toEqual(sizes);
    // 64 KiB with the request's line and headers
    expect(Math.max(...up)).toBe(keyMode === "session" ? 59_695 : 45_241);
  }
});

it("opens a new session when the node lost the old one, for the same rows", async () => {
  const node = recordedNode();
  const source = sourceOver(node);
  await source.read(toyWallet([[1]]).ask);
  node.forgetSessions();
  node.asked.length = 0;
  const wanted: number[][] = [];
  node.fault = ({ route, body }) => {
    if (route === "/howl/v1/notes") {
      const slots = Buffer.from(body).readUInt16BE(13);
      wanted.push(Array.from({ length: slots }, (_, i) => Buffer.from(body).readUInt32BE(15 + i * 7_460 + 4)));
    }
    return undefined;
  };
  expect((await source.read(toyWallet([[1], [2, 3, 4]]).ask)).restored.opened).toEqual([1, 2, 3, 4]);
  expect(node.routes()).toEqual(["logs", "notes", "params", "session", "notes"]);
  expect(wanted).toHaveLength(2);
  expect(wanted[1]).toEqual(wanted[0]);
});

it("sends its key with the batch when the node has no seat, or when asked to", async () => {
  const full = recordedNode();
  full.fault = ({ route }) => (route === "/howl/v1/session" ? { status: 503 } : undefined);
  expect((await sourceOver(full).read(toyWallet([[1], [2]]).ask)).restored.opened).toEqual([1, 2]);
  expect(full.routes()).toEqual(["logs", "params", "session", "notes", "notes"]);

  const inline = recordedNode();
  const before = alive.count;
  const source = sourceOver(inline, { keyMode: "inline" });
  await source.read(toyWallet([[1], [2]]).ask);
  expect(inline.routes()).toEqual(["logs", "params", "notes", "notes"]);
  const [first, second] = inline.asked.slice(2).map((a) => Buffer.from(a.body.subarray(5, 5 + 15_394)));
  expect(first!.equals(second!)).toBe(false);
  expect(alive.count).toBe(before);
});

it("reports every exchange, failed ones too, with the bytes that moved", async () => {
  const node = recordedNode();
  let refusals = 1;
  let losses = 1;
  node.fault = ({ route }) => {
    if (route === "/howl/v1/logs" && refusals-- > 0) return { status: 503, headers: { "retry-after": "0" }, body: new Uint8Array(3) };
    if (route === "/howl/v1/params" && losses-- > 0) throw new TypeError("connection lost");
    return undefined;
  };
  const seen: Exchange[] = [];
  await sourceOver(node, { onExchange: (e) => seen.push(e) }).read(toyWallet([[1, 2]]).ask);
  const list = node.answer({ route: "/howl/v1/logs", url: "/howl/v1/logs", body: new Uint8Array() }).body!.length;
  expect(seen.map(({ route, bytesUp, bytesDown, status }) => [route, bytesUp, bytesDown, status])).toEqual([
    ["/howl/v1/logs", 0, 3, 503],
    ["/howl/v1/logs", 0, list, 200],
    ["/howl/v1/params", 0, 0, null],
    ["/howl/v1/params", 0, 84, 200],
    ["/howl/v1/session", 15_398, 76, 200],
    ["/howl/v1/notes", 15 + 4 * 7_460, 66 + 4 * 9_212, 200],
  ]);
  expect(seen.every((e) => e.ms >= 0)).toBe(true);
});

it("a hook that throws does not end the read", async () => {
  const onExchange = () => {
    throw new Error("the page's own fault");
  };
  expect((await sourceOver(recordedNode(), { onExchange }).read(toyWallet([[1]]).ask)).restored.opened).toEqual([1]);
});

it("uses only the fetch it was given", async () => {
  vi.stubGlobal("fetch", () => {
    throw new Error("the global fetch was used");
  });
  const node = recordedNode();
  await sourceOver(node).read(toyWallet([[1]]).ask);
  // control: without one, the global fetch carries the read
  const { fetch: _, ...bare } = { fetch: node.fetch, url: NODE_URL };
  vi.stubGlobal("fetch", node.fetch);
  node.asked.length = 0;
  const { RavenHistorySource } = await import("../src/index.js");
  const { fakeWasm } = await import("./helpers/fakeNode.js");
  await new RavenHistorySource({ ...bare, wasm: fakeWasm }).read(toyWallet([[1]]).ask);
  expect(node.asked.length).toBeGreaterThan(0);
});

it("names no leaf, tag, nullifier or note in a URL or outside a query", async () => {
  const node = recordedNode();
  await sourceOver(node).read(toyWallet([[1, 4], [7], [2, 9, 12]]).ask);
  for (const { url, body } of node.asked) {
    expect(url).toMatch(/^\/howl\/v1\/(logs(\?since=\d+&hash=0x[0-9a-f]{64}&contracts=0x[0-9a-f]{16})?|params|session|notes)$/);
    const text = Buffer.from(body).toString("hex");
    expect(LEAVES.some((leaf) => text.includes(leaf) || url.includes(leaf))).toBe(false);
  }
});

it("close ends a read under way, and a later read starts afresh", async () => {
  const node = recordedNode();
  let hang = true;
  node.fault = () => (hang ? new Promise(() => undefined) : undefined);
  const source = sourceOver(node);
  const reading = source.read(toyWallet([]).ask);
  await vi.waitFor(() => expect(node.asked).toHaveLength(1));
  source.close();
  await expect(reading).rejects.toMatchObject({ kind: "Closed" });
  await expect(reading).rejects.toBeInstanceOf(HowlError);
  hang = false;
  expect((await source.read(toyWallet([[1]]).ask)).restored.opened).toEqual([1]);
});

it("loads the wasm once for sources that start together, and again after a load that failed", async () => {
  let loads = 0;
  const web = {
    ...fakeWasm,
    default: async () => {
      if (++loads === 1) throw new Error("no memory");
      await new Promise((resolve) => setTimeout(resolve, 5));
    },
  };
  const node = recordedNode();
  const open = () => sourceOver(node, { wasm: web, wasmBytes: new Uint8Array(1) });
  await expect(open().read(toyWallet([[1]]).ask)).rejects.toThrow("no memory");
  const both = await Promise.all([open(), open()].map((source) => source.read(toyWallet([[1]]).ask)));
  expect(both.map(({ restored }) => restored.opened)).toEqual([[1], [1]]);
  expect(loads).toBe(2);
});

it("reads on with a new key after a close whose client would not be freed", async () => {
  let stuck = true;
  class Client extends fakeWasm.HowlClient {
    override free(): void {
      if (stuck) throw new Error("still borrowed");
      super.free();
    }
  }
  const node = recordedNode();
  const source = sourceOver(node, { wasm: { HowlClient: Client } });
  await source.read(toyWallet([[1]]).ask);
  source.close();
  await new Promise((resolve) => setTimeout(resolve));
  stuck = false;
  const { restored } = await source.read(toyWallet([[1], [2]]).ask);
  expect(restored.opened).toEqual([1, 2]);
  expect(node.routes().filter((route) => route === "session")).toHaveLength(2);
});
