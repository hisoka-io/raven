import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as wasmModule from "@hisoka-io/howl-client-wasm";
import type { HowlWasm } from "../../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));

export const wasm = wasmModule as unknown as HowlWasm;

export function unhex(text: string): Uint8Array {
  const digits = text.startsWith("0x") ? text.slice(2) : text;
  const out = new Uint8Array(digits.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(digits.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fixtureFile(name: string): Uint8Array {
  return new Uint8Array(readFileSync(join(here, "..", "fixtures", name)));
}

export interface FixtureLog {
  readonly log_index: number;
  readonly address: string;
  readonly topics: string[];
  readonly data: string;
}

export interface FixtureKey {
  readonly index: number;
  readonly x: string;
  readonly even_y: boolean;
}

export interface FixtureWallet {
  readonly label: string;
  readonly sk_root: string;
  readonly sk_view: string;
  readonly self_keys: FixtureKey[];
  readonly incoming_keys: FixtureKey[];
  readonly owned_leaves: number[];
}

export interface Fixture {
  readonly chain_id: number;
  readonly pool: string;
  readonly head: number;
  readonly leaf_count: number;
  readonly root: string;
  readonly topics: Record<string, string>;
  readonly blocks: { number: number; logs: FixtureLog[] }[];
  readonly leaves: {
    leaf_index: number;
    kind: string;
    commitment: string;
    tag: string | null;
    prefix: string;
    cell: string | null;
  }[];
  readonly wallets: FixtureWallet[];
}

/** The 160-leaf chain Howl's own code produced, shared with the Rust suites. */
export const fixture: Fixture = JSON.parse(
  readFileSync(join(here, "../../../../howl/indexer/tests/vectors/chain.json"), "utf8"),
);

/** The tags a fixture wallet scans for: its even-y keys' x, own and incoming. */
export function walletTags(wallet: FixtureWallet): Uint8Array[] {
  return [...wallet.self_keys, ...wallet.incoming_keys].filter((k) => k.even_y).map((k) => unhex(k.x));
}

/** `keccak256("CheckpointSaved(bytes32,uint256)")`: the root a lazily saving pool logs. */
export const CHECKPOINT_SAVED = "0x777fd405c816e73ab056db9927580ec91c5dcf3f8b18ff4b12af25af19ede631";

/** Whether `log` is one of the pool's and inserts a leaf. */
export function insertsLeaf(log: FixtureLog): boolean {
  const t = fixture.topics;
  return (
    log.address.toLowerCase() === fixture.pool.toLowerCase() &&
    log.topics[0] !== undefined &&
    [t.GenesisSeeded, t.NewNote, t.NewPrivateMemo].includes(log.topics[0])
  );
}

/**
 * Every root the fixture's pool saved, hex, by the count it covers: `LeafInserted(i)` covers
 * `i + 1` leaves, `CheckpointSaved` names its count.
 */
export function chainRoots(blocks: readonly { logs: readonly FixtureLog[] }[] = fixture.blocks): Map<number, string> {
  const roots = new Map<number, string>();
  for (const block of blocks) {
    for (const log of block.logs) {
      if (log.topics[0] === fixture.topics.LeafInserted) {
        roots.set(Number(BigInt(log.topics[1]!)) + 1, log.data.slice(2 + 64, 2 + 128));
      } else if (log.topics[0] === CHECKPOINT_SAVED) {
        roots.set(Number(BigInt(log.data)), log.topics[1]!.slice(2));
      }
    }
  }
  return roots;
}
