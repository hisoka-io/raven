import { readFileSync } from "node:fs";
import * as wasmModule from "@hisoka-io/howl-client-wasm";
import type { ChainLog } from "../../src/index.js";
import type { HowlWasm } from "../../src/index.js";

export const wasm = wasmModule as unknown as HowlWasm;

/** A chain some of Howl's own code wrote, as the indexer's suites read it. */
export interface Vector {
  readonly chain_id: number;
  readonly pool: string;
  readonly keystore: string;
  readonly keystore_block?: number;
  readonly deployment_block: number;
  readonly head: number;
  readonly next_leaf_index?: number;
  readonly latest_checkpoint?: { readonly root: string; readonly leaf_count: number };
  readonly logs: { block_number: number; log_index: number; address: string; topics: string[]; data: string }[];
}

const vector = (name: string): Vector =>
  JSON.parse(
    readFileSync(new URL(`../../../../howl/indexer/tests/vectors/${name}.json`, import.meta.url), "utf8"),
  ) as Vector;

/** The wallet's own recorded history: 19 notes over 16 blocks. */
export const recorded = vector("recorded-history");
/** A full run of the contracts: every note event, a settlement module and a keystore failover. */
export const liveRun = vector("live-run");

export const fixture = (name: string): Uint8Array =>
  new Uint8Array(readFileSync(new URL(`../fixtures/${name}`, import.meta.url)));

export const chainLogs = (v: Vector): ChainLog[] =>
  v.logs.map((l) => ({
    address: l.address,
    blockNumber: l.block_number,
    index: l.log_index,
    removed: false,
    topics: l.topics,
    data: l.data,
  }));

const NEW_NOTE = "0xd84b08a4";
const NEW_PRIVATE_MEMO = "0x7a202c1f";

/** Words the log seals, by its event. */
export function sealedWords(log: ChainLog, pool: string): 0 | 5 | 7 {
  if (log.address.toLowerCase() !== pool.toLowerCase()) return 0;
  const signature = log.topics[0]?.slice(0, 10);
  return signature === NEW_NOTE ? 5 : signature === NEW_PRIVATE_MEMO ? 7 : 0;
}
