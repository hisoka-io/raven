// A local chain (anvil) that emits a vector's logs, block for block and address for address, and
// the node binary following it. Every address of the vector carries a small emitter: calldata of 4
// bytes answers `getNextLeafIndex()` from storage slot 0; any other calldata is a topic count, the
// topics and the data of one log.
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sealedWords, type Vector } from "./vectors.js";

/** The node binary under test, from HOWL_NODE_BIN; empty when there is none. */
export const NODE_BIN = existsSync(process.env.HOWL_NODE_BIN ?? "") ? process.env.HOWL_NODE_BIN! : "";

const EMITTER =
  "0x3660041460715760003560001a806020026001018036038082600037905081600114603b5781600214604457816003" +
  "1460505781600414605f57005b600135906000a1005b602135600135826000a2005b604135602135600135836000a300" +
  "5b606135604135602135600135846000a4005b60005460005260206000f3";
// Under e2e/check.sh the ports follow that script's own three, inside its twenty.
const E2E_PORT = Number(process.env.E2E_PORT ?? 0);
const PORTS =
  E2E_PORT > 0 ? Array.from({ length: 17 }, (_, i) => E2E_PORT + 3 + i) : Array.from({ length: 60 }, (_, i) => 19_040 + i);
const OTHER_CONTRACT = `0x${"0d".repeat(20)}`;
const GAS = "0x1e8480";

export async function freePort(): Promise<number> {
  for (const port of PORTS) {
    const free = await new Promise<boolean>((resolve) => {
      const server = createServer();
      server.once("error", () => resolve(false));
      server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)));
    });
    if (free) return port;
  }
  throw new Error("no free port for the local chain");
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const quantity = (n: number): string => `0x${n.toString(16)}`;

export class LocalChain {
  readonly #vector: Vector;
  readonly #rpcUrl: string;
  readonly #dir = mkdtempSync(join(tmpdir(), "howl-client-live-"));
  readonly #processes: ChildProcess[] = [];
  #block = 0;

  private constructor(vector: Vector, port: number) {
    this.#vector = vector;
    this.#rpcUrl = `http://127.0.0.1:${port}`;
    // A test run that is stopped takes its chain and node with it.
    process.once("exit", () => this.#processes.forEach((child) => child.kill("SIGKILL")));
    for (const signal of ["SIGTERM", "SIGINT"] as const) process.once(signal, () => process.exit(1));
    this.#run("anvil", ["--port", String(port), "--gas-limit", "1000000000", "--silent"]);
  }

  static async start(vector: Vector): Promise<LocalChain> {
    const chain = new LocalChain(vector, await freePort());
    for (let i = 0; ; i++) {
      try {
        await chain.#rpc("eth_chainId");
        break;
      } catch (e) {
        if (i > 200) throw e;
        await sleep(50);
      }
    }
    for (const address of new Set([OTHER_CONTRACT, ...vector.logs.map((l) => l.address)])) await chain.#rpc("anvil_setCode", address, EMITTER);
    await chain.#rpc("evm_setAutomine", false);
    return chain;
  }

  #run(command: string, args: string[], env: Record<string, string> = {}): void {
    this.#processes.push(spawn(command, args, { stdio: "ignore", env: { ...process.env, ...env } }));
  }

  async #rpc(method: string, ...params: unknown[]): Promise<unknown> {
    const response = await fetch(this.#rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const out = (await response.json()) as { result?: unknown; error?: unknown };
    if (out.error !== undefined) throw new Error(`${method}: ${JSON.stringify(out.error)}`);
    return out.result;
  }

  /** Mines the vector's blocks through `head`. */
  async mineTo(head: number): Promise<void> {
    const { logs, pool } = this.#vector;
    const [sender] = (await this.#rpc("eth_accounts")) as string[];
    const emit = (to: string, topics: readonly string[], logged: string) => {
      const data = `0x0${topics.length}${topics.map((t) => t.slice(2)).join("")}${logged.slice(2)}`;
      return this.#rpc("eth_sendTransaction", { from: sender, to, data, gas: GAS });
    };
    while (this.#block < head) {
      this.#block += 1;
      let index = 0;
      for (const log of logs.filter((l) => l.block_number === this.#block)) {
        // the vector leaves out other contracts' logs, which took these indexes
        for (; index < log.log_index; index++) await emit(OTHER_CONTRACT, [`0x${"0d".repeat(32)}`], "0x");
        await emit(log.address, log.topics, log.data);
        index += 1;
      }
      await this.#rpc("evm_mine");
      const notes = logs.filter(
        (l) =>
          l.block_number <= this.#block &&
          sealedWords({ address: l.address, topics: l.topics, data: l.data, blockNumber: 0, index: 0, removed: false }, pool) > 0,
      ).length;
      const leaves = this.#block >= this.#vector.deployment_block ? notes + 1 : 0;
      // anvil writes storage into the newest block's state
      await this.#rpc("anvil_setStorageAt", pool, "0x0", `0x${leaves.toString(16).padStart(64, "0")}`);
    }
    const mined = await this.#rpc("eth_blockNumber");
    if (mined !== quantity(head)) throw new Error(`the local chain is at block ${String(mined)}, not ${head}`);
  }

  /** Starts a node on this chain and answers its URL. */
  async startNode(paramSet: 1 | 2 = 2): Promise<string> {
    const port = await freePort();
    this.#run(
      NODE_BIN,
      [
        ["--data-dir", join(this.#dir, String(port))],
        ["--chain-id", String(this.#vector.chain_id)],
        ["--pool", this.#vector.pool],
        ["--keystore", this.#vector.keystore],
        ["--deployment-block", String(this.#vector.keystore_block ?? this.#vector.deployment_block)],
        ["--listen", `127.0.0.1:${port}`],
        ["--poll-ms", "100"],
        ["--param-set", String(paramSet)],
      ].flat(),
      { HOWL_NODE_RPC_URL: this.#rpcUrl, RUST_LOG: "warn" },
    );
    const url = `http://127.0.0.1:${port}`;
    for (let i = 0; i < 600; i++) {
      const health = await fetch(`${url}/howl/v1/health`).then((r) => r.text()).catch(() => "");
      if (health.includes(`block=${this.#block} `)) return url;
      await sleep(50);
    }
    throw new Error("the node did not reach the local chain's head");
  }

  async stop(): Promise<void> {
    for (const child of this.#processes.reverse()) {
      if (child.exitCode !== null) continue;
      const exited = new Promise((r) => child.once("exit", r));
      child.kill("SIGTERM");
      await exited;
    }
    rmSync(this.#dir, { recursive: true, force: true });
  }
}
