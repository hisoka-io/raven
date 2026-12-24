// The chain and the node the checks run on, from a kept local run, and a proxy that alters answers.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { LOCAL_RUN, NODE_BIN } from "./packages.mjs";

/** Addresses, the wallet's throwaway test seed, and the status Howl's own command line printed. */
export const run = JSON.parse(readFileSync(join(LOCAL_RUN, "run.json"), "utf8"));
const PORT = Number(process.env.E2E_PORT ?? 19070);
export const url = (offset) => `http://127.0.0.1:${PORT + offset}`;

const scratch = mkdtempSync(join(tmpdir(), "howl-showcase-"));
const processes = new Set();
const servers = new Set();

function start(command, args, env = {}) {
  const child = spawn(command, args, { stdio: ["ignore", "ignore", "inherit"], env: { ...process.env, ...env } });
  processes.add(child);
  return child;
}
/** Kills at once, a stopped process too. */
export async function kill(child) {
  processes.delete(child);
  if (child.exitCode !== null || child.signalCode !== null) return;
  const gone = once(child, "exit");
  child.kill("SIGKILL");
  await gone;
}
export async function cleanUp() {
  for (const child of processes) await kill(child);
  for (const server of servers) {
    server.closeAllConnections();
    server.close();
  }
  rmSync(scratch, { recursive: true, force: true });
}

export async function rpc(at, method, ...params) {
  const response = await fetch(at, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const { result, error } = await response.json();
  if (error) throw new Error(`${method}: ${error.message}`);
  return result;
}
async function until(what, holds) {
  for (let waited = 0; waited < 60_000; waited += 100) {
    if (await holds().catch(() => false)) return;
    await sleep(100);
  }
  throw new Error(`${what} is not ready`);
}

/** anvil from a kept state. */
export async function startChain(offset, state) {
  start("anvil", ["--port", String(PORT + offset), "--load-state", join(LOCAL_RUN, state), "--silent"]);
  await until("anvil", () => rpc(url(offset), "eth_blockNumber"));
  return url(offset);
}

/** A node with nothing stored, once it has read the chain at `chain` to its newest block. */
export async function startNode(offset, chain) {
  const listen = `127.0.0.1:${PORT + offset}`;
  // prettier-ignore
  const child = start(NODE_BIN, [
    "--data-dir", mkdtempSync(join(scratch, "node-")), "--chain-id", String(run.chainId), "--pool", run.pool,
    "--keystore", run.keystore, "--deployment-block", "1", "--listen", listen, "--poll-ms", "100",
    // a reloaded anvil holds the state of its newest block alone
    "--walk-blocks", "1",
  ], { HOWL_NODE_RPC_URL: chain, RUST_LOG: "error" });
  const head = Number(await rpc(chain, "eth_blockNumber"));
  await until("the node", async () => (await (await fetch(`http://${listen}/howl/v1/ready`)).text()).trim() === `ready block=${head} head=${head}`);
  return child;
}

/** Passes requests on to `target`; `alter` returns the body each answer gets instead. */
export async function altering(offset, target, alter) {
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const { method, headers } = request;
    const answer = await fetch(target + request.url, {
      method,
      ...(method === "POST" ? { body: Buffer.concat(chunks), headers: { "content-type": headers["content-type"] } } : {}),
    });
    response.statusCode = answer.status;
    response.end(alter(Buffer.from(await answer.arrayBuffer())));
  });
  servers.add(server);
  server.listen(PORT + offset, "127.0.0.1");
  await once(server, "listening");
  return url(offset);
}

const flipped = (hex) => hex.slice(0, -1) + (hex.endsWith("0") ? "1" : "0");
/** What a changed note's log says instead: another last sealed word, or another tag. */
export const otherWord = ({ data }) => ({ data: flipped(data) });
export const otherTag = ({ topics }) => ({ topics: [...topics.slice(0, 3), flipped(topics[3])] });

/** The endpoint `chain` with the log of `note` put through `change`. */
export const withChangedNote = (offset, chain, note, change) =>
  altering(offset, chain, (body) => {
    const answer = JSON.parse(body.toString());
    if (!Array.isArray(answer.result)) return body;
    for (const log of answer.result) {
      const isNote = log.address?.toLowerCase() === run.pool.toLowerCase() && log.topics.length > 2 && log.data.length > 2 + 64 * 5;
      if (isNote && Number(log.topics[1]) === Number(note.leafIndex)) Object.assign(log, change(log));
    }
    return JSON.stringify(answer);
  });

/** The endpoint the node follows under `plant`: the chain's own, unless a note is changed on the way. */
export async function endpointUnder(plant, offset, chain) {
  const { notes } = run.status;
  if (plant === "row") return withChangedNote(offset, chain, notes.at(-1), otherWord);
  if (plant === "tag") return withChangedNote(offset, chain, notes.find((n) => n.origin === "received"), otherTag);
  return chain;
}
