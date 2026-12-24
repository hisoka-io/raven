#!/usr/bin/env node
// Compares a node's public list with eth_getLogs, and rows it answers privately with the same logs.
//
//   compare-logs.mjs --node <url> --rpc <an endpoint other than the node's> --pool 0x.. --keystore 0x.. --from <block> [--rows 3|all] [--behind 25]
//
// Every log of the pool, its keystore and the contracts the pool names, from <block> to the block the
// list ends at, must be in the list word for word, in order, and nothing else; every hash the list gives
// in place of sealed words must be of the chain's; the notes read privately must complete their logs to
// the chain's; the leaf count must be the pool's; and the list must end at most --behind blocks below
// the endpoint's newest. Prints PASS or FAIL and exits 0 or 1, or prints NO VERDICT and exits 2 when the
// endpoint did not answer: that says nothing about the node.
import { createHash } from "node:crypto";
import { parseArgs } from "node:util";

const { values: args } = parseArgs({
  options: Object.fromEntries(["node", "rpc", "pool", "keystore", "from", "rows", "behind"].map((name) => [name, { type: "string" }])),
});
const { RavenHistorySource } = await import(process.env.RAVEN_SDK ?? new URL("../sdk/dist/index.js", import.meta.url).href);
const wasm = await import(process.env.RAVEN_WASM ?? new URL("../client-wasm/pkg-node/howl_client_wasm.js", import.meta.url).href);

const MODULE_REGISTERED = "0x5c47f58019b9098d4c20d89e980c53226528fa93211367760b9f96e88a566716";
const KEYSTORE_FAILOVER = "0x9856b720d7624584620253d5dbee237beec1b92d02c732982bcee7c381db260f";
const KEYSTORE_ADOPTED = "0x1e9fce2f673e7e65627f37248ed35a8d9f0cd098f2131724ec798a83e7fbb4cf";
const NEW_NOTE = "0xd84b08a4be26a82291e87d497b29af6fdfd40b83505e990925ad8fb78ee6760b";
const NEW_PRIVATE_MEMO = "0x7a202c1f6029a8f736ab7bb5da53a4930c10ccb35effa9881ece389ad9bd2544";
const NEXT_LEAF_INDEX = "0x50e9b925";
const SEALED = { [NEW_NOTE]: 5, [NEW_PRIVATE_MEMO]: 7 };

const hex = (n) => `0x${n.toString(16)}`;
const [pool, keystore] = [args.pool.toLowerCase(), args.keystore.toLowerCase()];
const from = Number(args.from);

class EndpointError extends Error {}
process.on("uncaughtException", (e) => {
  const mine = e instanceof EndpointError || e.cause instanceof EndpointError;
  console.log(mine ? `NO VERDICT compare-logs: the endpoint: ${e.message}` : `FAIL compare-logs: ${e.message}`);
  process.exit(mine ? 2 : 1);
});

async function rpc(method, ...params) {
  try {
    const response = await fetch(args.rpc, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(20_000),
    });
    const { result, error } = await response.json();
    if (error) throw new Error(error.message);
    return result;
  } catch (e) {
    throw new EndpointError(`${method}: ${e.message}`);
  }
}

/** The endpoint's block `number`, waited for: it may be a few seconds behind the node's endpoint. */
async function blockAt(number) {
  for (const until = Date.now() + 20_000; Date.now() < until; ) {
    const header = await rpc("eth_getBlockByNumber", hex(number), false);
    if (header) return header;
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  throw new EndpointError(`block ${number} is not there yet`);
}

let span = 40_000;
async function chainLogs(address, to) {
  const out = [];
  for (let at = from; at <= to; ) {
    const end = Math.min(to, at + span - 1);
    try {
      out.push(...(await rpc("eth_getLogs", { address, fromBlock: hex(at), toBlock: hex(end) })));
      at = end + 1;
    } catch (e) {
      if (span === 1) throw e;
      span = Math.ceil(span / 2);
    }
  }
  return out;
}

const plain = (l) => ({
  blockNumber: Number(l.blockNumber),
  index: Number(l.logIndex ?? l.index),
  address: l.address.toLowerCase(),
  topics: [...l.topics],
  data: l.data,
});
const inOrder = (a, b) => a.blockNumber - b.blockNumber || a.index - b.index;

const failures = [];
const expect = (ok, what) => ok || failures.push(what);

// Every contract is asked of the node: the list, first as it is public, then with the rows filled in.
const everything = { address: [], fromBlock: from };
let publicLogs;
let filled;
let wanted = [];
let blockHash;
let seals;
let chain;
const source = new RavenHistorySource({ url: args.node, wasm });
const { block } = await source.read({
  minBlock: 0,
  async build(logs, toBlock) {
    if (chain === undefined) {
      ({ blockHash, seals } = logs);
      await blockAt(toBlock);
      const known = await chainLogs([pool, keystore], toBlock);
      const named = new Set();
      for (const { address, topics, data } of known) {
        if (address.toLowerCase() !== pool) continue;
        if (topics[0] === MODULE_REGISTERED) named.add(`0x${topics[1].slice(26)}`);
        if (topics[0] === KEYSTORE_FAILOVER || topics[0] === KEYSTORE_ADOPTED) named.add(`0x${data.slice(26, 66)}`);
      }
      named.delete(pool);
      named.delete(keystore);
      if (named.size > 0) known.push(...(await chainLogs([...named], toBlock)));
      chain = known.map(plain).sort(inOrder);
      everything.address = [pool, keystore, ...named];
      const notes = chain.filter((l) => l.address === pool && SEALED[l.topics[0]]).map((l) => Number(l.topics[1]));
      wanted = notes;
      if (args.rows !== "all") {
        // Any three, another three each time.
        wanted = notes
          .map((leaf) => [Math.random(), leaf])
          .sort(([a], [b]) => a - b)
          .slice(0, Number(args.rows ?? 3))
          .map(([, leaf]) => leaf);
      }
    }
    filled = (await logs.getLogs({ ...everything, toBlock })).map(plain);
    publicLogs ??= filled;
  },
  restore: async () => ({
    heldApart: filled === publicLogs ? wanted.map((leaf) => ({ leafIndex: BigInt(leaf), reason: "DOES_NOT_OPEN" })) : [],
  }),
});
source.close();

const newest = Number(await rpc("eth_blockNumber"));
expect(newest - block <= Number(args.behind ?? 25), `the list ends at block ${block} and the chain is at ${newest}`);
const header = await blockAt(block);
expect(header.hash === blockHash, `block ${block} is ${header.hash} on the chain and ${blockHash} in the list`);
const count = Number(await rpc("eth_call", { to: pool, data: NEXT_LEAF_INDEX }, { blockHash: header.hash }));
const listed = publicLogs.filter((l) => l.address === pool && SEALED[l.topics[0]]).length + 1;
expect(count === listed, `the pool holds ${count} leaves and the list ${listed}`);
expect(chain.length === publicLogs.length, `the chain has ${chain.length} logs and the list ${publicLogs.length}`);

/** The log with zeros where it seals words. */
const open = (l) => {
  const words = l.address === pool ? (SEALED[l.topics[0]] ?? 0) : 0;
  return { ...l, data: l.data.slice(0, l.data.length - 64 * words) + "0".repeat(64 * words) };
};
const notes = chain.filter((l) => l.address === pool && SEALED[l.topics[0]]);
expect(seals.length === notes.length, `the list gives ${seals.length} hashes for ${notes.length} notes`);
for (const [i, { topics, data }] of notes.entries()) {
  const words = Buffer.from(data.slice(-64 * SEALED[topics[0]]), "hex");
  const seal = `0x${createHash("sha256").update(words).digest("hex").slice(0, 32)}`;
  expect(seal === seals[i], `leaf ${Number(topics[1])}: the list's hash is not of the chain's words`);
}
const read = new Set(wanted);
for (const [i, log] of chain.entries()) {
  const at = `block ${log.blockNumber} log ${log.index}`;
  expect(JSON.stringify(open(log)) === JSON.stringify(publicLogs[i]), `${at} differs in the list`);
  const isNote = log.address === pool && SEALED[log.topics[0]] !== undefined;
  if (isNote && read.has(Number(log.topics[1]))) {
    expect(JSON.stringify(log) === JSON.stringify(filled[i]), `${at}: the row read privately differs`);
  }
}
for (const failure of failures.slice(0, 10)) console.log(`  ${failure}`);
const verdict = failures.length === 0 ? "PASS" : "FAIL";
console.log(
  `${verdict} compare-logs: block ${block}, ${chain.length} logs of ${everything.address.length} contracts, ${count - 1} notes, ${wanted.length} read privately`,
);
process.exit(failures.length === 0 ? 0 : 1);
