import { expect, it } from "vitest";
import { append, decodePage, logSource, type LogList } from "../src/list.js";
import { FakeNode } from "./helpers/fakeNode.js";
import { chainLogs, fixture, liveRun, recorded, sealedWords, wasm } from "./helpers/vectors.js";

const blank = (v: typeof recorded) =>
  chainLogs(v).map((l) => {
    const sealed = sealedWords(l, v.pool);
    return sealed === 0 ? l : { ...l, data: l.data.slice(0, -64 * sealed) + "0".repeat(64 * sealed) };
  });
const everyone = (list: LogList) => [...new Set(list.logs.map((l) => l.log.address))];

it("decodes the list the node serves: every log word for word, zeros for the sealed words", async () => {
  const list = append(null, decodePage(fixture("logs.bin")));
  expect(list.through).toBe(recorded.head);
  expect(list.notes).toHaveLength(19);
  const logs = await logSource(list, new Map()).getLogs({ address: everyone(list), fromBlock: 0, toBlock: list.through });
  expect(logs).toEqual(blank(recorded));
  expect(() => decodePage(fixture("stale.bin"))).toThrow("not a list");
});

it("the test node writes the bytes the node does, up to roots and hashes", () => {
  const fake = new FakeNode(recorded.pool, chainLogs(recorded), recorded.head);
  const [got, want] = [fake.answer({ route: "/howl/v1/logs", url: "/howl/v1/logs", body: new Uint8Array() }).body!, fixture("logs.bin").slice()];
  for (const bytes of [got, want]) {
    bytes.fill(0, 24, 64); // root and saved count
    bytes.fill(0, 72, 104); // hashes, and the name of the contracts
    bytes.fill(0, 112, 152);
  }
  expect(Buffer.from(got).equals(Buffer.from(want))).toBe(true);
});

it("answers by address, in either case, and by block", async () => {
  const node = new FakeNode(liveRun.pool, chainLogs(liveRun), liveRun.head);
  const list = append(null, decodePage(node.answer({ route: "/howl/v1/logs", url: "/howl/v1/logs", body: new Uint8Array() }).body!));
  const source = logSource(list, new Map());
  const want = blank(liveRun).filter((l) => l.address === liveRun.pool && l.blockNumber >= 30 && l.blockNumber <= 90);
  expect(want.length).toBeGreaterThan(10);
  for (const address of [liveRun.pool, `0x${liveRun.pool.slice(2).toUpperCase()}`]) {
    expect(await source.getLogs({ address: [address], fromBlock: 30, toBlock: 90 })).toEqual(want);
  }
  expect(await source.getLogs({ address: everyone(list), fromBlock: 0, toBlock: liveRun.head })).toEqual(blank(liveRun));
  await expect(source.getLogs({ address: [], fromBlock: 0, toBlock: liveRun.head + 1 })).rejects.toThrow(`the list ends at block ${liveRun.head}`);
});

it("refuses a list that was cut, reordered, or does not hold every note", () => {
  const whole = fixture("logs.bin");
  const page = decodePage(whole);
  const refused = (change: Partial<typeof page>, why: string) => expect(() => append(null, { ...page, ...change }), why).toThrow(why);
  expect(() => decodePage(whole.subarray(0, whole.length - 1))).toThrow("cut short");
  expect(() => decodePage(Uint8Array.from([...whole, 0]))).toThrow("past its end");
  expect(() => decodePage(whole.slice().fill(0, 16, 24))).toThrow("past its own block");
  expect(() => decodePage(Uint8Array.from([0, 1, ...whole.subarray(2)]))).toThrow("another wire version");
  const note = page.logs.findIndex((l) => l.sealed > 0);
  refused({ logs: page.logs.filter((_, i) => i !== note) }, "skips a note");
  refused({ logs: page.logs.filter((l) => l.log.blockNumber < 16), position: { ...page.position, block: 15 } }, "notes where its tree holds");
  refused({ leafCount: page.leafCount + 1 }, "notes where its tree holds");
  refused({ logs: [...page.logs.slice(1), page.logs[0]!] }, "out of order");
  refused({ logs: page.logs.map((l, i) => (i === note ? { ...l, sealed: 6 } : l)) }, "leaves 6 words out");
  refused({ through: 3, block: 3 }, "past its own block");
  refused({ position: { ...page.position, block: page.position.block - 1 } }, "does not go on");
  const held = append(null, page);
  const empty = { ...page, logs: [] };
  expect(append(held, empty).logs).toHaveLength(49);
  expect(() => append(held, { ...empty, block: page.block + 1 })).toThrow("does not go on");
  expect(() => append(held, page)).toThrow("out of order");
});

it("the test client sends bodies of the sizes the wasm builds", () => {
  const client = new wasm.HowlClient(fixture("params.bin"));
  expect(client.sessionBody()).toHaveLength(15_398);
  const batch = client.buildBatch(Uint32Array.of(1, 2, 3), 20);
  expect(batch.body).toHaveLength(5 + 15_394 + 2 + 4 * 7_460);
  expect(Array.from(batch.realSlots, (slot) => batch.targets[slot])).toEqual([1, 2, 3]);
  batch.free();
  client.free();
});
