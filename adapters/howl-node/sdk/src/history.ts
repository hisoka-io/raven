import { HowlError, protocol } from "./errors.js";
import { exchange, pause, within, type Answer, type Exchange, type HttpOptions } from "./http.js";
import { append, decodePage, holds, logSource, noteAt, openRow, OWN_WORDS, type ListedNote, type LogList, type LogSource, type OpenedRow } from "./list.js";
import type { HowlClientHandle, HowlWasm, HowlWebWasm } from "./wasm.js";

const LOGS = "/howl/v1/logs";
const PARAMS = "/howl/v1/params";
const SESSION = "/howl/v1/session";
const NOTES = "/howl/v1/notes";
const CELL_BYTES = 256;
/**
 * Rows one read asks for at most, by handle and with the key in the request. A mixnet exit takes
 * 65,536 bytes a request, headers included: these make 59,695 and 45,241.
 */
const MAX_ROWS = 8;
const MAX_ROWS_WITH_KEY = 4;
/** Rows every private read asks for at least. */
const MIN_ROWS = 4;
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
  /** For everything one `read` asks the node. Default 55 s. */
  readonly totalMs?: number;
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

/** One load per module, whichever source asks first: a second one would replace the instance the first's clients live in. */
const loads = new WeakMap<HowlWebWasm, Promise<unknown>>();
function loaded(wasm: HowlWebWasm, bytes: NonNullable<RavenHistoryOptions["wasmBytes"]>): Promise<unknown> {
  let load = loads.get(wasm);
  if (load === undefined) {
    load = wasm.default({ module_or_path: bytes });
    loads.set(wasm, load);
    load.catch(() => loads.delete(wasm));
  }
  return load;
}

/**
 * The pool's history from a Raven node: its public list of logs, and the private rows that the
 * wallet's own restore names. Reads run one at a time, in call order. A `HistorySource` for any
 * wallet's history and restored account.
 */
export class RavenHistorySource {
  readonly #http: HttpOptions;
  readonly #options: RavenHistoryOptions;
  readonly #waits: Required<Waits>;
  readonly #rows: Map<number, OpenedRow>;
  /** Batches not answered yet, by the rows wanted: asked again, a batch names the same rows. */
  readonly #plans = new Map<string, { notes: readonly ListedNote[]; targets: Uint32Array; slots: Uint32Array }>();
  /** Notes in the list when a private read last ran. */
  #readAt = 0;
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
    const { answerMs, busyMs, behindMs, pollMs, totalMs } = options.waits ?? {};
    this.#waits = {
      answerMs: answerMs ?? (options.fetch === undefined ? 5_000 : 25_000),
      busyMs: busyMs ?? 10_000,
      behindMs: behindMs ?? 30_000,
      pollMs: pollMs ?? 1_000,
      totalMs: totalMs ?? 55_000,
    };
    this.#rows = new Map(options.openedRows?.map((row) => [row.leafIndex, row]));
  }

  read<H, R extends Restored>(ask: Ask<H, R>): Promise<Served<H, R>> {
    const stop = this.#stop.signal;
    const { totalMs } = this.#waits;
    const why = () => new HowlError("Network", `the node was not done after ${totalMs / 1_000} s`);
    return this.#inTurn(() => within(totalMs, why, stop, (signal) => this.#read(ask, signal)));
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
    const session = this.#session;
    this.#session = null;
    this.#params = null;
    session?.free();
  }

  async #read<H, R extends Restored>(ask: Ask<H, R>, stop: AbortSignal): Promise<Served<H, R>> {
    const { unopened, ...served } = await this.#serve(ask, stop);
    // The list stays: only the row's owner is refused here, and a whole list asked for again would show the node who that is.
    if (unopened) throw new HowlError("Protocol", "a row found for this wallet does not open to its leaf");
    return served;
  }

  async #serve<H, R extends Restored>(
    ask: Ask<H, R>,
    stop: AbortSignal,
  ): Promise<Served<H, R> & { readonly unopened: boolean }> {
    try {
      const list = await this.#listAt(ask.minBlock, stop);
      await this.#dropRowsOffList(list);
      for (;;) {
        const history = await ask.build(logSource(list, this.#rows), list.through);
        const restored = await ask.restore(history);
        const wanted = new Set<number>();
        let unopened = false;
        for (const { leafIndex, reason } of restored.heldApart) {
          const at = Number(leafIndex);
          if (!this.#rows.has(at)) {
            if (reason === "DOES_NOT_OPEN") wanted.add(at);
          } else unopened ||= missesItsLeaf(reason, noteAt(list, at));
        }
        // Every wallet reads when the list grew, one it brought nothing to as well.
        const grew = list.notes.length > 0 && this.#readAt !== list.notes.length;
        if (wanted.size > 0 || grew) await this.#openRows([...wanted], list, stop);
        if (wanted.size > 0) continue;
        return { history, restored, block: list.through, unopened };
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

  /** A row stays only while it holds the words the list names for its leaf. */
  async #dropRowsOffList(list: LogList): Promise<void> {
    for (const [leafIndex, row] of this.#rows) {
      if (!(await holds(row, noteAt(list, leafIndex)))) this.#rows.delete(leafIndex);
    }
  }

  async #listAt(minBlock: number, stop: AbortSignal): Promise<LogList> {
    let list = await this.#newestList(stop);
    if (list.through >= minBlock) return list;
    const why = () => new HowlError("Behind", `the node is at block ${list.through}, before block ${minBlock}`);
    return within(this.#waits.behindMs, why, stop, async (signal) => {
      while (list.through < minBlock) {
        await pause(this.#waits.pollMs, signal);
        list = await this.#newestList(signal);
      }
      return list;
    });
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

  /** Reads the rows at `leafIndices`, others beside them, and keeps each of its own once it matches the list. */
  async #openRows(leafIndices: readonly number[], list: LogList, stop: AbortSignal): Promise<void> {
    const wanted = leafIndices.map((leafIndex) => {
      const note = noteAt(list, leafIndex);
      if (note === undefined) throw new HowlError("Protocol", "the restore named a note the list does not hold");
      return note;
    });
    let left = wanted;
    do {
      const { asked, notes, cells } = await this.#readBatch(left, list, stop);
      left = left.slice(asked);
      const rows = await Promise.all(
        notes.map((note, i) => openRow(cells.subarray(i * CELL_BYTES, (i + 1) * CELL_BYTES), note)),
      );
      for (const row of rows.slice(0, asked)) this.#rows.set(row.leafIndex, row);
    } while (left.length > 0);
    this.#readAt = list.notes.length;
  }

  /** The cells of the first `asked` of `left`, and after them of notes picked at random up to the least a read asks for. */
  async #readBatch(
    left: readonly ListedNote[],
    list: LogList,
    stop: AbortSignal,
  ): Promise<{ asked: number; notes: readonly ListedNote[]; cells: Uint8Array }> {
    const leafCount = list.notes.length + 1;
    for (let renewed = false; ; renewed = true) {
      const client = await this.#client(stop);
      const wanted = left.slice(0, client === this.#session ? MAX_ROWS : MAX_ROWS_WITH_KEY);
      const key = wanted.map((note) => note.leafIndex).join();
      try {
        const held = this.#plans.get(key);
        const plan = held?.targets.every((target) => target < leafCount) ? held : undefined;
        const notes = plan?.notes.map((note) => noteAt(list, note.leafIndex)!) ?? withOthers(wanted, list);
        const batch = protocol("batch", () =>
          plan === undefined
            ? client.buildBatch(Uint32Array.from(notes, (note) => note.leafIndex), leafCount)
            : client.buildBatchAt(plan.targets, plan.slots, leafCount),
        );
        try {
          this.#plans.set(key, { notes, targets: batch.targets, slots: batch.realSlots });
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
          return { asked: wanted.length, notes, cells };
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
      await loaded(wasm as HowlWebWasm, wasmBytes);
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
      // A date is as good as no number: a second.
      const asked = Number(answer.retryAfter ?? 1);
      const wait = Math.max(MIN_RETRY_MS, 1_000 * (Number.isFinite(asked) ? asked : 1));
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

/**
 * Whether a note held apart with its words filled in holds other words than its leaf commits to. A payment that opens to
 * another owner is the payer's doing: its leaf covers the owner. An own note is found by its words alone, and the key
 * among them is outside its leaf.
 */
function missesItsLeaf(reason: string, note: ListedNote | undefined): boolean {
  return reason === "DOES_NOT_OPEN" || (reason === "OWNER_NOT_THIS_ADDRESS" && note?.sealed === OWN_WORDS);
}

/** `wanted` and notes of the list picked at random, `MIN_ROWS` at least. */
function withOthers(wanted: readonly ListedNote[], list: LogList): ListedNote[] {
  const picks = crypto.getRandomValues(new Uint32Array(Math.max(0, MIN_ROWS - wanted.length)));
  return [...wanted, ...Array.from(picks, (pick) => noteAt(list, 1 + (pick % list.notes.length))!)];
}

function isBusy(answer: Answer): boolean {
  return answer.status === 429 || answer.status === 503;
}

function accepted(answer: Answer): Uint8Array {
  if (answer.status === 200) return answer.body;
  throw new HowlError("Refused", `the node refused the request (${answer.status})`, { status: answer.status });
}
