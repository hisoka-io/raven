import { HowlError } from "./errors.js";

/** The fields of a log a wallet's reader uses; an ethers `Log` has them. */
export interface ChainLog {
  readonly address: string;
  readonly blockNumber: number;
  readonly index: number;
  readonly removed: boolean;
  readonly topics: readonly string[];
  readonly data: string;
}

/** The list as `build` gets it: a `LogSource` that also names the chain it was read from. */
export interface ListSource extends LogSource {
  /** Hash of the block the list ends at. */
  readonly blockHash: string;
  /** What the list says each note's sealed words hash to, from leaf 1 on; see `sealOf`. */
  readonly seals: readonly string[];
}

/** The one provider call a wallet's reader makes; an ethers `Provider` satisfies it. */
export interface LogSource {
  getLogs(filter: { address: string[]; fromBlock: number; toBlock: number }): Promise<readonly ChainLog[]>;
}

const KIND_LOGS = 9;
const WIRE_VERSION = 2;
const NO_SIGNATURE = 0xffff;
const LEAF_TOPIC = 2;
/** Words a payment seals; every other note seals five. */
const PAYMENT_WORDS = 7;
export const OWN_WORDS = 5;
const ROW_VERSION = 2;
const ROW_KIND_PAYMENT = 1;
const ROW_KINDS = 3;

const SEAL_BYTES = 16;

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += HEX[b];
  return out;
}

/** The first 16 bytes of the SHA-256 of sealed words, given as `0x` and hex. */
export async function sealOf(words: string): Promise<string> {
  const bytes = Uint8Array.from({ length: words.length / 2 - 1 }, (_, i) => parseInt(words.slice(2 + 2 * i, 4 + 2 * i), 16));
  return `0x${hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes), 0, SEAL_BYTES))}`;
}

const bad = (why: string): HowlError => new HowlError("Protocol", `the node's list ${why}`);

/** A log as listed: `sealed` words are missing at the end of its data, and `seal` is what they hash to. */
interface ListedLog {
  readonly log: ChainLog;
  readonly sealed: number;
  readonly seal: string;
}

/** What the node takes to go on from here. */
interface Position {
  /** The last block that holds a log, 0 before any. */
  readonly block: number;
  readonly hash: string;
  readonly contracts: string;
}

interface Page {
  readonly leafCount: number;
  /** The block the node's answer reflects; past `through` when more pages follow. */
  readonly block: number;
  readonly through: number;
  readonly throughHash: string;
  readonly position: Position;
  readonly logs: readonly ListedLog[];
}

class Reader {
  readonly #bytes: Uint8Array;
  readonly #view: DataView;
  #at = 0;

  constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
    this.#view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  take(n: number): Uint8Array {
    if (n > this.#bytes.length - this.#at) throw bad("is cut short");
    this.#at += n;
    return this.#bytes.subarray(this.#at - n, this.#at);
  }

  uint(n: 1 | 2 | 4 | 8): number {
    const at = this.#at;
    this.take(n);
    if (n === 1) return this.#view.getUint8(at);
    if (n === 2) return this.#view.getUint16(at);
    if (n === 4) return this.#view.getUint32(at);
    const value = Number(this.#view.getBigUint64(at));
    if (!Number.isSafeInteger(value)) throw bad("holds a number past 2^53");
    return value;
  }

  hex(n: number): string {
    return `0x${hex(this.take(n))}`;
  }

  end(): void {
    if (this.#at !== this.#bytes.length) throw bad("has bytes past its end");
  }
}

export function decodePage(body: Uint8Array): Page {
  const r = new Reader(body);
  if (r.uint(2) !== WIRE_VERSION) throw bad("is of another wire version");
  r.take(2);
  if (r.uint(1) !== KIND_LOGS) throw bad("is not a list");
  r.take(3);
  const leafCount = r.uint(8);
  const block = r.uint(8);
  r.take(32 + 8);
  const through = r.uint(8);
  const throughHash = r.hex(32);
  const position = { block: r.uint(8), hash: r.hex(32), contracts: r.hex(8) };
  const addresses = Array.from({ length: r.uint(2) }, () => r.hex(20));
  const signatures = Array.from({ length: r.uint(2) }, () => r.hex(32));
  const logs: ListedLog[] = [];
  for (let left = r.uint(4); left > 0; left--) {
    const blockNumber = r.uint(8);
    const index = r.uint(4);
    const address = addresses[r.uint(2)];
    const signatureAt = r.uint(2);
    const signature = signatures[signatureAt];
    if (address === undefined || (signature === undefined && signatureAt !== NO_SIGNATURE)) {
      throw bad("names a table entry it does not carry");
    }
    const more = r.uint(1);
    const sealed = r.uint(1);
    const dataBytes = r.uint(4);
    const topics = signature === undefined ? [] : [signature];
    for (let i = 0; i < more; i++) topics.push(r.hex(32));
    const log = { address, blockNumber, index, removed: false, topics, data: r.hex(dataBytes) };
    logs.push({ log, sealed, seal: sealed === 0 ? "0x" : r.hex(SEAL_BYTES) });
  }
  r.end();
  if (through > block) throw bad("runs past its own block");
  return { leafCount, block, through, throughHash, position, logs };
}

/** What a private row holds, and the tree leaf it was read for. */
export interface OpenedRow {
  readonly leafIndex: number;
  /** The leaf, `0x` and 32 bytes. */
  readonly leaf: string;
  /** The sealed words, `0x` and 32 bytes each, joined. */
  readonly words: string;
}

/** The logs of the pool up to `through`, as one chain had them. */
export interface LogList {
  readonly through: number;
  readonly throughHash: string;
  readonly position: Position;
  readonly logs: readonly ListedLog[];
  /** The logs with sealed words; the one at `i` inserts leaf `i + 1`. */
  readonly notes: readonly ListedLog[];
}

/** `held` with the page after it. */
export function append(held: LogList | null, page: Page): LogList {
  const logs = held === null ? [] : [...held.logs];
  const notes = held === null ? [] : [...held.notes];
  let [block, index] = [held?.position.block ?? 0, held === null ? -1 : Infinity];
  for (const listed of page.logs) {
    const { log, sealed } = listed;
    if (log.blockNumber < block || (log.blockNumber === block && log.index <= index)) throw bad("is out of order");
    [block, index] = [log.blockNumber, log.index];
    logs.push(listed);
    if (sealed === 0) continue;
    if (sealed !== OWN_WORDS && sealed !== PAYMENT_WORDS) throw bad(`leaves ${sealed} words out of a note`);
    notes.push(listed);
    if (log.topics[LEAF_TOPIC] === undefined || BigInt(log.topics[1]!) !== BigInt(notes.length)) {
      throw bad("skips a note");
    }
  }
  if (block > page.through) throw bad("runs past its own block");
  const more = page.through < page.block;
  if (page.position.block !== block || (more && page.logs.length === 0)) throw bad("does not go on from its last log");
  if (!more && notes.length !== Math.max(0, page.leafCount - 1)) {
    throw bad(`holds ${notes.length} notes where its tree holds ${page.leafCount} leaves`);
  }
  return { through: page.through, throughHash: page.throughHash, position: page.position, logs, notes };
}

/** A note of the list, by its place in the tree. */
export interface ListedNote {
  readonly leafIndex: number;
  readonly leaf: string;
  readonly sealed: number;
  readonly seal: string;
}

/** The note at `leafIndex`, `undefined` when the list holds none there. */
export function noteAt(list: LogList, leafIndex: number): ListedNote | undefined {
  const note = list.notes[leafIndex - 1];
  return note && { leafIndex, leaf: note.log.topics[LEAF_TOPIC]!, sealed: note.sealed, seal: note.seal };
}

/** Whether `row` holds the words the list names for `note`. */
export async function holds(row: OpenedRow, note: ListedNote | undefined): Promise<boolean> {
  return note?.leaf === row.leaf && row.words.length === 2 + 64 * note.sealed && (await sealOf(row.words)) === note.seal;
}

/** The row in `cell`, once its version, kind, leaf index, leaf prefix and words are those of `note`. */
export async function openRow(cell: Uint8Array, note: ListedNote): Promise<OpenedRow> {
  // version u8 | kind u8 | leaf index u32 | leaf[0..16] | words
  const version = cell[0];
  if (version !== ROW_VERSION) throw new HowlError("Protocol", `the node serves rows of version ${version}, not ${ROW_VERSION}`);
  const kind = cell[1]!;
  const end = 22 + 32 * note.sealed;
  const index = new DataView(cell.buffer, cell.byteOffset, cell.byteLength).getUint32(2);
  const row = { leafIndex: note.leafIndex, leaf: note.leaf, words: `0x${hex(cell.subarray(22, end))}` };
  if (
    kind >= ROW_KINDS ||
    (kind === ROW_KIND_PAYMENT) !== (note.sealed === PAYMENT_WORDS) ||
    index !== note.leafIndex ||
    `0x${hex(cell.subarray(6, 22))}` !== note.leaf.slice(0, 34) ||
    cell.subarray(end).some((b) => b !== 0) ||
    !(await holds(row, note))
  ) {
    throw new HowlError("Protocol", "a row of the node does not match its list; the chain may have reorganised");
  }
  return row;
}

/** The list as a provider would answer it, with zeros for every sealed word `rows` does not hold. */
export function logSource(list: LogList, rows: ReadonlyMap<number, OpenedRow>): ListSource {
  const logs = list.logs.map(({ log, sealed }) => {
    if (sealed === 0) return log;
    const words = rows.get(Number(BigInt(log.topics[1]!)))?.words.slice(2) ?? "0".repeat(64 * sealed);
    return { ...log, data: log.data + words };
  });
  return {
    blockHash: list.throughHash,
    seals: list.notes.map((note) => note.seal),
    async getLogs({ address, fromBlock, toBlock }) {
      if (toBlock > list.through) throw new RangeError(`the list ends at block ${list.through}, before block ${toBlock}`);
      const wanted = new Set(address.map((a) => a.toLowerCase()));
      return logs.filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock && wanted.has(l.address));
    },
  };
}
