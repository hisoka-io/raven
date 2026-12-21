import { HowlError, protocol } from "./errors.js";
import { exchange, pause, type Answer, type Exchange, type HttpOptions } from "./http.js";
import { append, decodePage, logSource, noteAt, openRow, type LogList, type LogSource, type OpenedRow } from "./list.js";
import type { HowlClientHandle, HowlWasm, HowlWebWasm } from "./wasm.js";

const LOGS = "/howl/v1/logs";
const PARAMS = "/howl/v1/params";
const SESSION = "/howl/v1/session";
const NOTES = "/howl/v1/notes";
const CELL_BYTES = 256;
const LADDER_CAP = 16;
const MIN_RETRY_MS = 100;
const MAX_RESTARTS = 3;
const SEAT_RETRY_MS = 60_000;

type Restored = { heldApart: readonly { leafIndex: bigint; reason: string }[] };

export interface HistorySource<H, R extends { heldApart: readonly { leafIndex: bigint; reason: string }[] }> {
  // minBlock: where the wallet's last transaction landed. build: the wallet's reader and its chain checks; throws on a mismatch, may run again as rows fill in.
  read(ask: { minBlock: number; build(logs: LogSource, toBlock: number): Promise<H>; restore(history: H): Promise<R> }):
    Promise<{ history: H; restored: R; block: number }>; // throws a short reason when it cannot serve
}

type Ask<H, R extends Restored> = Parameters<HistorySource<H, R>["read"]>[0];
type Served<H, R extends Restored> = Awaited<ReturnType<HistorySource<H, R>["read"]>>;

export interface Waits {
  /** For the answer to one request. Default 5 s, or 25 s when a `fetch` is passed in. */
  readonly answerMs?: number;
  /** For a busy node, per request. Default 10 s. */
  readonly busyMs?: number;
  /** For a node that trails `minBlock`. Default 30 s. */
  readonly behindMs?: number;
  /** Between two looks at a node that trails. Default 1 s. */
  readonly pollMs?: number;
}

export interface RavenHistoryOptions {
  /** The node, without a trailing path. */
  readonly url: string;
  /** A loaded build of `@hisoka-io/howl-client-wasm`, or the `-web` build with its `wasmBytes`. */
  readonly wasm: HowlWasm;
  /** The `-web` build's wasm: with it nothing is fetched to load the client. */
  readonly wasmBytes?: BufferSource | WebAssembly.Module;
  /** Carries every request; the global `fetch` is not used when it is given. */
  readonly fetch?: typeof fetch;
  readonly waits?: Waits;
  /** Sees every exchange with the node, failed ones too. */
  readonly onExchange?: (exchange: Exchange) => void;
  /**
   * `session` (default) sends the client's key once and reads by handle; `inline` sends a new key
   * with every read.
   */
  readonly keyMode?: "session" | "inline";
  /** Rows from an earlier `openedRows()`, so they are not read again. */
  readonly openedRows?: readonly OpenedRow[];
}

/**
 * The pool's history from a Raven node: its public list of logs, and the private rows that the
 * wallet's own restore names. Reads run one at a time, in call order.
 */
export class RavenHistorySource<H, R extends Restored> implements HistorySource<H, R> {
  readonly #http: HttpOptions;
  readonly #options: RavenHistoryOptions;
  readonly #waits: Required<Waits>;
  readonly #rows: Map<number, OpenedRow>;
  /** Slots of batches not answered yet: asked again, a batch names the same rows. */
  readonly #plans = new Map<string, { targets: Uint32Array; slots: Uint32Array }>();
  #loaded: Promise<unknown> | null = null;
  #list: LogList | null = null;
  #params: Uint8Array | null = null;
  #session: HowlClientHandle | null = null;
  #noSeatUntil = 0;
  #queue: Promise<unknown> = Promise.resolve();
  #stop = new AbortController();

  constructor(options: RavenHistoryOptions) {
    this.#options = options;
    this.#http = {
      url: options.url.replace(/\/+$/, ""),
      fetch: options.fetch ?? globalThis.fetch,
      onExchange: options.onExchange,
    };
    this.#waits = {
      answerMs: options.fetch === undefined ? 5_000 : 25_000,
      busyMs: 10_000,
      behindMs: 30_000,
      pollMs: 1_000,
      ...options.waits,
    };
    this.#rows = new Map(options.openedRows?.map((row) => [row.leafIndex, row]));
  }

  read(ask: Ask<H, R>): Promise<Served<H, R>> {
    const stop = this.#stop.signal;
    return this.#inTurn(() => this.#read(ask, stop));
  }

  /** The rows opened so far, for the wallet to keep: they name its notes, so store them as it stores those. */
  openedRows(): OpenedRow[] {
    return [...this.#rows.values()];
  }

  /** Ends the reads under way and drops the key. A later `read` starts with a new one. */
  close(): void {
    this.#stop.abort(new HowlError("Closed", "the history source was closed"));
    this.#stop = new AbortController();
    void this.#inTurn(async () => this.#forget());
  }

  #inTurn<T>(call: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(call);
    this.#queue = run.catch(() => undefined);
    return run;
  }

  #forget(): void {
    this.#session?.free();
    this.#session = null;
    this.#params = null;
  }

  async #read(ask: Ask<H, R>, stop: AbortSignal): Promise<Served<H, R>> {
    try {
      const list = await this.#listAt(ask.minBlock, stop);
      this.#dropRowsOffList(list);
      for (;;) {
        const history = await ask.build(logSource(list, this.#rows), list.through);
        const restored = await ask.restore(history);
        const wanted = new Set<number>();
        for (const { leafIndex, reason } of restored.heldApart) {
          if (reason === "DOES_NOT_OPEN" && !this.#rows.has(Number(leafIndex))) wanted.add(Number(leafIndex));
        }
        if (wanted.size === 0) return { history, restored, block: list.through };
        await this.#openRows([...wanted], list, stop);
      }
    } catch (e) {
      // What the node said may be what was wrong, so the next read asks for all of it again.
      if (!(e instanceof HowlError) || e.kind === "Refused" || e.kind === "Protocol") {
        this.#list = null;
        this.#forget();
      }
      throw e;
    }
  }

  /** A row stays only while the list holds the leaf it was read for. */
  #dropRowsOffList(list: LogList): void {
    for (const [leafIndex, row] of this.#rows) {
      const note = noteAt(list, leafIndex);
      if (note?.leaf !== row.leaf || row.words.length !== 2 + 64 * note.sealed) this.#rows.delete(leafIndex);
    }
  }

  async #listAt(minBlock: number, stop: AbortSignal): Promise<LogList> {
    let list = await this.#newestList(stop);
    const until = performance.now() + this.#waits.behindMs;
    while (list.through < minBlock) {
      const left = until - performance.now();
      if (left <= 0) throw new HowlError("Behind", `the node is at block ${list.through}, before block ${minBlock}`);
      await pause(Math.min(left, this.#waits.pollMs), stop);
      list = await this.#newestList(stop);
    }
    return list;
  }

  async #newestList(stop: AbortSignal): Promise<LogList> {
    for (let restarts = 0; ; ) {
      const held = this.#list?.position.block ? this.#list : null;
      const { block, hash, contracts } = held?.position ?? {};
      const cursor = held === null ? "" : `?since=${block}&hash=${hash}&contracts=${contracts}`;
      const answer = await this.#ask(LOGS + cursor, stop);
      if (answer.status === 409 && held !== null && restarts < MAX_RESTARTS) {
        restarts += 1;
        this.#list = null;
        continue;
      }
      const page = decodePage(accepted(answer));
      this.#list = append(held, page);
      if (page.through === page.block) return this.#list;
    }
  }

  /** Reads the rows at `leafIndices` and keeps each once it matches the list. */
  async #openRows(leafIndices: readonly number[], list: LogList, stop: AbortSignal): Promise<void> {
    const notes = leafIndices.map((leafIndex) => {
      const note = noteAt(list, leafIndex);
      if (note === undefined) throw new HowlError("Protocol", "the restore named a note the list does not hold");
      return note;
    });
    for (let from = 0; from < notes.length; from += LADDER_CAP) {
      const batch = notes.slice(from, from + LADDER_CAP);
      const cells = await this.#readBatch(
        batch.map((note) => note.leafIndex),
        list.notes.length + 1,
        stop,
      );
      const rows = batch.map((note, i) => openRow(cells.subarray(i * CELL_BYTES, (i + 1) * CELL_BYTES), note));
      for (const row of rows) this.#rows.set(row.leafIndex, row);
    }
  }

  async #readBatch(positions: readonly number[], leafCount: number, stop: AbortSignal): Promise<Uint8Array> {
    const key = positions.join();
    for (let renewed = false; ; renewed = true) {
      const client = await this.#client(stop);
      try {
        const plan = this.#plans.get(key);
        const batch = protocol("batch", () =>
          plan?.targets.every((target) => target < leafCount)
            ? client.buildBatchAt(plan.targets, plan.slots, leafCount)
            : client.buildBatch(Uint32Array.from(positions), leafCount),
        );
        try {
          this.#plans.set(key, { targets: batch.targets, slots: batch.realSlots });
          const answer = await this.#ask(NOTES, stop, batch.body);
          if (answer.status === 410 && client === this.#session && !renewed) {
            // The node dropped the key, perhaps by restarting under other params.
            this.#session = null;
            this.#params = null;
            continue;
          }
          const body = accepted(answer);
          const cells = protocol("rows", () => client.openNotes(batch, body));
          this.#plans.delete(key);
          return cells;
        } finally {
          batch.free();
        }
      } finally {
        if (client !== this.#session) client.free();
      }
    }
  }

  /** The seated client, or one whose key rides in its one batch. */
  async #client(stop: AbortSignal): Promise<HowlClientHandle> {
    if (this.#session !== null) return this.#session;
    const params = (this.#params ??= accepted(await this.#ask(PARAMS, stop)));
    const { wasm, wasmBytes, keyMode } = this.#options;
    if (wasmBytes !== undefined) {
      await (this.#loaded ??= (wasm as HowlWebWasm).default({ module_or_path: wasmBytes }));
    }
    const client = protocol("params", () => new wasm.HowlClient(params));
    if (keyMode === "inline" || performance.now() < this.#noSeatUntil) return client;
    try {
      const answer = await this.#send(SESSION, stop, client.sessionBody());
      if (isBusy(answer)) {
        this.#noSeatUntil = performance.now() + SEAT_RETRY_MS;
        return client;
      }
      const body = accepted(answer);
      protocol("session", () => client.installSession(body));
    } catch (e) {
      client.free();
      throw e;
    }
    this.#session = client;
    return client;
  }

  /** One answer, waiting as a busy node asks while the budget lasts. */
  async #ask(path: string, stop: AbortSignal, body?: Uint8Array): Promise<Answer> {
    const until = performance.now() + this.#waits.busyMs;
    for (;;) {
      const answer = await this.#send(path, stop, body);
      if (!isBusy(answer)) return answer;
      const wait = Math.max(MIN_RETRY_MS, 1_000 * (Number(answer.retryAfter ?? 1) || 0));
      if (performance.now() + wait > until) {
        throw new HowlError("Busy", "the node is busy", { status: answer.status });
      }
      await pause(wait, stop);
    }
  }

  /** One answer of any status. A connection that dies under a request gets the same bytes once more. */
  async #send(path: string, stop: AbortSignal, body?: Uint8Array): Promise<Answer> {
    const until = performance.now() + this.#waits.answerMs;
    for (let resent = false; ; resent = true) {
      try {
        return await exchange(this.#http, path, body, until - performance.now(), stop);
      } catch (e) {
        const lost = e instanceof HowlError && e.cause !== undefined;
        if (!lost || resent) throw e;
      }
    }
  }
}

function isBusy(answer: Answer): boolean {
  return answer.status === 429 || answer.status === 503;
}

function accepted(answer: Answer): Uint8Array {
  if (answer.status === 200) return answer.body;
  throw new HowlError("Refused", `the node refused the request (${answer.status})`, { status: answer.status });
}
