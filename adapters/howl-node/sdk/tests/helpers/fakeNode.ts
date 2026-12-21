// A node and a client in TypeScript. The bodies have the sizes of parameter set 2, and a query
// names its row in the clear, so a test sees which rows were asked for.
import { createHash, randomInt } from "node:crypto";
import type { ChainLog, HowlBatchHandle, HowlClientHandle, HowlWasm } from "../../src/index.js";
import { sealedWords } from "./vectors.js";

const KEY_BYTES = 15_394;
const QUERY_BYTES = 7_456;
const RESPONSE_BYTES = 9_208;
const RECORD_BYTES = 246;
const CONTRACTS = "0x0102030405060708";
const LADDER = [1, 2, 4, 8, 16];

class Writer {
  #parts: Buffer[] = [];
  uint(bytes: number, value: number): this {
    const b = Buffer.alloc(bytes);
    if (bytes === 8) b.writeBigUInt64BE(BigInt(value));
    else b.writeUIntBE(value, 0, bytes);
    this.#parts.push(b);
    return this;
  }
  hex(text: string): this {
    this.#parts.push(Buffer.from(text.slice(2), "hex"));
    return this;
  }
  bytes(b: Uint8Array): this {
    this.#parts.push(Buffer.from(b));
    return this;
  }
  done(): Uint8Array {
    return new Uint8Array(Buffer.concat(this.#parts));
  }
}

export interface Reply {
  readonly status: number;
  readonly body?: Uint8Array;
  readonly headers?: Record<string, string>;
}

export interface Asked {
  readonly route: string;
  readonly url: string;
  readonly body: Uint8Array;
}

export class FakeNode {
  readonly pool: string;
  logs: readonly ChainLog[];
  head: number;
  /** Blocks from here on have other hashes than before the last `fork`. */
  forkedFrom = Infinity;
  /** Blocks with logs one page covers at most. */
  pageBlocks = Infinity;
  readonly asked: Asked[] = [];
  /** The row each slot of each batch asked for. */
  readonly batches: number[][] = [];
  /** Answers a request in the node's place, or changes what it would answer. */
  fault: ((asked: Asked, honest: () => Reply) => Reply | Promise<Reply> | undefined) | undefined;
  #handles = new Set<number>();

  constructor(pool: string, logs: readonly ChainLog[], head: number) {
    this.pool = pool;
    this.logs = logs;
    this.head = head;
  }

  readonly fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const asked = { route: url.pathname, url: url.pathname + url.search, body: new Uint8Array((init?.body as Uint8Array) ?? []) };
    this.asked.push(asked);
    const honest = (): Reply => this.answer(asked);
    const { status, body, headers } = (await this.fault?.(asked, honest)) ?? honest();
    return new Response((body ?? new Uint8Array()) as BodyInit, { status, headers: headers ?? {} });
  }) as typeof fetch;

  routes(): string[] {
    return this.asked.map((a) => a.route.replace("/howl/v1/", ""));
  }

  /** The chain from `block` on is replaced: `logs` are all the logs it has now. */
  fork(block: number, logs: readonly ChainLog[], head: number): void {
    [this.forkedFrom, this.logs, this.head] = [block, logs, head];
  }

  forgetSessions(): void {
    this.#handles.clear();
  }

  hash(block: number): string {
    return `0x${createHash("sha256").update(`${block >= this.forkedFrom ? "b" : "a"}${block}`).digest("hex")}`;
  }

  notes(): ChainLog[] {
    return this.logs.filter((l) => l.blockNumber <= this.head && sealedWords(l, this.pool) > 0);
  }

  #header(kind: number): Writer {
    return new Writer()
      .uint(2, 2)
      .uint(2, 2)
      .uint(1, kind)
      .uint(3, 0)
      .uint(8, this.notes().length + 1)
      .uint(8, this.head)
      .bytes(new Uint8Array(32))
      .uint(8, 0);
  }

  answer({ route, url, body }: Asked): Reply {
    switch (route) {
      case "/howl/v1/logs":
        return this.#page(new URL(url, "http://node").searchParams);
      case "/howl/v1/params":
        return { status: 200, body: this.#header(1).uint(4, 256).uint(4, 2048).uint(2, 16).uint(4, 3600).uint(4, 2).uint(2, 2).done() };
      case "/howl/v1/session": {
        if (body.length !== 4 + KEY_BYTES) return { status: 400 };
        const handle = randomInt(1, 2 ** 40);
        this.#handles.add(handle);
        return { status: 200, body: this.#header(6).uint(8, handle).uint(4, 3600).done() };
      }
      case "/howl/v1/notes":
        return this.#rows(Buffer.from(body));
      default:
        return { status: 404 };
    }
  }

  #page(query: URLSearchParams): Reply {
    const since = Number(query.get("since") ?? 0);
    const held = this.logs.some((l) => l.blockNumber === since) && since <= this.head;
    if (since > 0 && (!held || query.get("hash") !== this.hash(since) || query.get("contracts") !== CONTRACTS)) {
      return { status: 409, body: this.#header(8).done() };
    }
    const rest = this.logs.filter((l) => l.blockNumber > since && l.blockNumber <= this.head);
    const cut = [...new Set(rest.map((l) => l.blockNumber))][this.pageBlocks - 1] ?? this.head;
    const logs = rest.filter((l) => l.blockNumber <= cut);
    const position = logs.at(-1)?.blockNumber ?? since;
    const through = logs.length < rest.length ? position : this.head;
    const addresses = [...new Set(logs.map((l) => l.address.toLowerCase()))];
    const signatures = [...new Set(logs.flatMap((l) => l.topics.slice(0, 1)))];
    const w = this.#header(9).uint(8, through).hex(this.hash(through));
    w.uint(8, position).hex(position === 0 ? `0x${"00".repeat(32)}` : this.hash(position)).hex(CONTRACTS).uint(2, addresses.length);
    for (const a of addresses) w.hex(a);
    w.uint(2, signatures.length);
    for (const s of signatures) w.hex(s);
    w.uint(4, logs.length);
    for (const l of logs) {
      const sealed = sealedWords(l, this.pool);
      const shown = l.data.slice(0, l.data.length - 64 * sealed);
      w.uint(8, l.blockNumber)
        .uint(4, l.index)
        .uint(2, addresses.indexOf(l.address.toLowerCase()))
        .uint(2, l.topics[0] === undefined ? 0xffff : signatures.indexOf(l.topics[0]))
        .uint(1, Math.max(0, l.topics.length - 1))
        .uint(1, sealed)
        .uint(4, shown.length / 2 - 1);
      for (const t of l.topics.slice(1)) w.hex(t);
      w.hex(shown);
      if (sealed > 0) w.bytes(createHash("sha256").update(l.data.slice(-64 * sealed), "hex").digest().subarray(0, 16));
    }
    return { status: 200, body: w.done() };
  }

  #rows(body: Buffer): Reply {
    const keyed = body[4] === 1 ? 8 : KEY_BYTES;
    if (body[4] === 1 && !this.#handles.has(Number(body.readBigUInt64BE(5)))) return { status: 410 };
    const at = 5 + keyed;
    const slots = body.readUInt16BE(at);
    if (body.length !== at + 2 + slots * (4 + QUERY_BYTES)) return { status: 400 };
    const rows = Array.from({ length: slots }, (_, i) => body.readUInt32BE(at + 2 + i * (4 + QUERY_BYTES) + 4));
    this.batches.push(rows);
    const w = this.#header(7).uint(2, slots);
    for (const row of rows) w.uint(4, RESPONSE_BYTES).bytes(this.cell(row)).bytes(new Uint8Array(RESPONSE_BYTES - RECORD_BYTES));
    return { status: 200, body: w.done() };
  }

  cell(row: number): Uint8Array {
    const cell = new Uint8Array(RECORD_BYTES);
    const log = this.notes()[row - 1];
    if (log === undefined) return cell;
    const words = Buffer.from(log.data.slice(-64 * sealedWords(log, this.pool)), "hex");
    cell.set([2, words.length === 7 * 32 ? 1 : 0]);
    new DataView(cell.buffer).setUint32(2, row);
    cell.set(Buffer.from(log.topics[2]!.slice(2, 34), "hex"), 6);
    cell.set(words, 22);
    return cell;
  }
}

/** Handles the client was given and has not freed. */
export const alive = { count: 0 };

class Handle {
  #freed = false;
  constructor() {
    alive.count += 1;
  }
  free(): void {
    if (this.#freed) throw new Error("freed twice");
    this.#freed = true;
    alive.count -= 1;
  }
}

class FakeBatch extends Handle implements HowlBatchHandle {
  constructor(
    readonly targets: Uint32Array,
    readonly realSlots: Uint32Array,
    readonly body: Uint8Array,
  ) {
    super();
  }
}

class FakeClient extends Handle implements HowlClientHandle {
  readonly #key = new Uint8Array(KEY_BYTES).map(() => randomInt(256));
  #handle: number | null = null;

  constructor(params: Uint8Array) {
    super();
    if (params[4] !== 1) throw new Error("not a params answer");
  }

  sessionBody(): Uint8Array {
    return new Writer().uint(2, 2).uint(2, 2).bytes(this.#key).done();
  }

  installSession(answer: Uint8Array): void {
    this.#handle = Number(new DataView(answer.buffer, answer.byteOffset).getBigUint64(64));
  }

  buildBatch(positions: Uint32Array, leafCount: number): FakeBatch {
    const size = LADDER.find((step) => step >= positions.length)!;
    const order = Array.from({ length: size }, (_, i) => i).sort(() => randomInt(3) - 1);
    const targets = Uint32Array.from({ length: size }, () => randomInt(leafCount));
    positions.forEach((p, i) => (targets[order[i]!] = p));
    return this.buildBatchAt(targets, Uint32Array.from(order.slice(0, positions.length)), leafCount);
  }

  buildBatchAt(targets: Uint32Array, realSlots: Uint32Array, leafCount: number): FakeBatch {
    if (targets.some((t) => t >= leafCount)) throw new Error("a target past the table");
    const w = new Writer().uint(2, 2).uint(2, 2);
    if (this.#handle === null) w.uint(1, 2).bytes(this.#key);
    else w.uint(1, 1).uint(8, this.#handle);
    w.uint(2, targets.length);
    for (const t of targets) w.uint(4, Math.floor(t / 2048)).uint(4, t).bytes(new Uint8Array(QUERY_BYTES - 4));
    return new FakeBatch(targets, realSlots, w.done());
  }

  openNotes(batch: FakeBatch, answer: Uint8Array): Uint8Array {
    if (answer[4] !== 7) throw new Error("not a notes answer");
    const cells = new Uint8Array(256 * batch.realSlots.length);
    batch.realSlots.forEach((slot, i) => {
      const at = 66 + slot * (4 + RESPONSE_BYTES) + 4;
      cells.set(answer.subarray(at, at + RECORD_BYTES), 256 * i);
    });
    return cells;
  }
}

export const fakeWasm: HowlWasm = { HowlClient: FakeClient };
