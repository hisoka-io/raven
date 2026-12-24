#!/usr/bin/env node
// Howl's wallet client in Node on the kept local chain. Synced from plain logs and through a Raven
// node, it must show one account, the one Howl's command line printed at the end of the run. Then the
// node is fed another sealed word, altered, silent, killed under the read, stopped, behind, and on a
// fork: each time the client must end on plain logs with that account, for that reason and in time.
//
// Needs WALLET, LOCAL_RUN and HOWL_NODE_BIN; ports from E2E_PORT (19070) up. SHOWCASE_PLANT turns it
// red: `row` changes a sealed word under the node and `tag` the tag of a payment, `healthy` breaks no
// node in the second part.
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { altering, cleanUp, endpointUnder, kill, otherWord, rpc, run, startChain, startNode, url, withChangedNote } from "./local.mjs";

const { HowlClient } = await import("@hisoka/wallet-runtime/client");
const { RavenHistorySource } = await import("@hisoka-io/raven-howl-client");
const wasm = await import("@hisoka-io/howl-client-wasm");
const { describe, differences, numbers, openWallet, status, sync } = await import("./wallet.mjs");

const plant = process.env.SHOWCASE_PLANT ?? "";
const [CHAIN, OTHER_CHAIN, NODE, PROXY, FED_NODE, FED_BY] = [0, 1, 2, 3, 4, 5];
/** An account anvil holds that the run never used, so it has approved nothing. */
const UNUSED_ACCOUNT = 9;
const NEW_NOTE = "0xd84b08a4be26a82291e87d497b29af6fdfd40b83505e990925ad8fb78ee6760b";
const NEW_PRIVATE_MEMO = "0x7a202c1f6029a8f736ab7bb5da53a4930c10ccb35effa9881ece389ad9bd2544";
const TOKEN = `0x${BigInt(run.status.notes[0].assetId).toString(16).slice(-40)}`;
let failed = 0;
const say = (ok, line) => {
  failed += ok ? 0 : 1;
  console.log(`${ok ? "ok  " : "FAIL"}  ${line}`);
};

function raven(nodeUrl, onExchange = () => undefined) {
  const exchanges = [];
  const source = new RavenHistorySource({ url: nodeUrl, wasm, onExchange: (e) => (exchanges.push(e), onExchange(e)) });
  return { source, exchanges };
}

async function sameAccount(chain) {
  const node = await startNode(NODE, await endpointUnder(plant, PROXY, chain));
  await sync(await openWallet(HowlClient, run, chain)); // so that neither pays for loading the code
  const [plain, through] = [await openWallet(HowlClient, run, chain), await openWallet(HowlClient, run, chain)];
  const { source, exchanges } = raven(url(NODE));
  let want;
  for (const name of ["first sync", "next sync"]) {
    exchanges.length = 0;
    want = await sync(plain);
    const got = await sync(through, source);
    console.log(`      ${name}, plain logs: ${numbers(want)}`);
    console.log(`      ${name}, raven:      ${numbers(got, exchanges)}`);
    const differ = differences(want.account, got.account);
    say(got.state.servedBy === "raven", `${name} is served by the node${got.state.servedReason ? `, not logs: ${got.state.servedReason}` : ""}`);
    say(differ.length === 0, differ.length === 0 ? `one account: ${describe(got.account)}` : `the accounts differ in ${differ.join(", ")}`);
    say(isDeepStrictEqual(status(HowlClient, got.state), run.status), "it is the status Howl's command line printed");
  }
  source.close();
  await kill(node);
  return want.account;
}

/** A sync that must end on plain logs with `want`, for `reason`, giving up `from` to `to` ms after it began, or after `brokeAt`. */
async function givesUp(name, { wallet, source, want, reason, from = 0, to, brokeAt }) {
  const got = await sync(wallet, source);
  source.close();
  const why = got.state.servedReason ?? "";
  const differ = differences(want, got.account);
  const waited = brokeAt ? wallet.gaveUpAt - brokeAt() : got.gaveUpMs;
  const ok = got.state.servedBy === "logs" && reason.test(why) && waited >= from && waited <= to && differ.length === 0;
  const spent = got.gaveUpMs === null ? "never gave up" : `gave up after ${Math.round(got.gaveUpMs)} ms${brokeAt ? `, ${Math.round(waited)} ms after the kill` : ""}: ${why}`;
  say(ok, `${name}: ${spent}; ${differ.length === 0 ? "same account" : `differs in ${differ.join(", ")}`} from ${got.state.servedBy}, ${Math.round(got.ms)} ms in all`);
}

async function givingUp(chain, want) {
  const broken = plant !== "healthy";
  const fresh = () => openWallet(HowlClient, run, chain);
  let node = await startNode(NODE, chain);

  const fed = await startNode(FED_NODE, broken ? await withChangedNote(FED_BY, chain, run.status.notes.at(-1), otherWord) : chain);
  await givesUp("a node fed another sealed word", { wallet: await fresh(), source: raven(url(FED_NODE)).source, want, reason: /a row found for this wallet does not open to its leaf/, to: 15_000 });
  await kill(fed);

  // A saved leaf of the list, then what the list says a note's sealed words hash to, changed on the way.
  const leaf = Buffer.from(BigInt(JSON.parse(want.history).actions[4].outputs[0].leaf.slice(0, -1)).toString(16).padStart(64, "0"), "hex");
  const own = `0x${BigInt(run.status.notes.at(-1).leafIndex).toString(16).padStart(64, "0")}`;
  const topics = [[NEW_NOTE, NEW_PRIVATE_MEMO], own];
  const [log] = await rpc(chain, "eth_getLogs", { address: run.pool, fromBlock: "0x1", toBlock: "latest", topics });
  const words = Buffer.from(log.data.slice(log.topics[0] === NEW_NOTE ? 2 + 64 : 2 + 128), "hex");
  const seal = createHash("sha256").update(words).digest().subarray(0, 16);
  let changed = leaf;
  const proxy = await altering(PROXY, url(NODE), (body) => {
    const at = body.indexOf(changed);
    if (broken && at >= 0) body[at + changed.length - 1] ^= 1;
    return body;
  });
  await givesUp("one leaf of the list changed", { wallet: await fresh(), source: raven(proxy).source, want, reason: /saved root over \d+ leaves at block/, to: 4_000 });
  changed = seal;
  await givesUp("a private row with other words than the list names", { wallet: await fresh(), source: raven(proxy).source, want, reason: /a row of the node does not match its list/, to: 15_000 });

  if (broken) node.kill("SIGSTOP");
  await givesUp("a node that accepts and never answers", { wallet: await fresh(), source: raven(url(NODE)).source, want, reason: /no answer in time/, from: 4_900, to: 6_000 });
  if (broken) node.kill("SIGCONT");

  let killedAt = Infinity;
  const dies = raven(url(NODE), ({ route }) => {
    if (!broken || killedAt < Infinity || !route.endsWith("/notes")) return;
    killedAt = performance.now();
    node.kill("SIGKILL");
  });
  await givesUp("a node killed in the middle of the sync", { wallet: await fresh(), source: dies.source, want, reason: /could not be reached/, to: 4_000, brokeAt: () => killedAt });
  console.log(`      it had answered ${dies.exchanges.filter((e) => e.status === 200).map((e) => e.route.split("/").at(-1)).join(", ")}`);

  if (broken) await kill(node);
  await givesUp("a node stopped before the sync", { wallet: await fresh(), source: raven(url(NODE)).source, want, reason: /could not be reached/, to: 1_000 });

  // The run's chain before its last path, and an approval the wallet lands past the end of both.
  const fork = await startChain(OTHER_CHAIN, "fork.json");
  const lands = await openWallet(HowlClient, run, chain, (provider) => provider.getSigner(UNUSED_ACCOUNT));
  await lands.client.deposit(TOKEN, 1n).catch((e) => {
    if (!/proves nothing/.test(e.message)) throw e;
  });
  const landed = (await sync(lands)).account;
  await kill(node);
  node = await startNode(NODE, broken ? fork : chain);
  await givesUp("a node far behind the wallet's last transaction", { wallet: lands, source: raven(url(NODE)).source, want: landed, reason: /the node is at block \d+, before block \d+/, from: 29_900, to: 32_000 });

  // The same chain grown to the height of the wallet's, without the last path.
  const [height, forkHeight] = await Promise.all([chain, fork].map((at) => rpc(at, "eth_blockNumber")));
  await rpc(fork, "anvil_mine", height - forkHeight);
  await kill(node);
  node = await startNode(NODE, broken ? fork : chain);
  await givesUp("a node on a fork without the last path", { wallet: await fresh(), source: raven(url(NODE)).source, want: landed, reason: /leaf count at block \d+ is \d+ from the log rows and \d+ on chain/, to: 4_000 });
  await kill(node);
}

try {
  const chain = await startChain(CHAIN, "full.json");
  const want = await sameAccount(chain);
  if (plant !== "row" && plant !== "tag") await givingUp(chain, want);
} finally {
  await cleanUp();
}
console.log(failed === 0 ? "PASS node" : `FAIL node: ${failed} checks`);
process.exit(failed === 0 ? 0 : 1);
