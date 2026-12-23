// One measured sync of Howl's wallet client, the same in Node and on a page, and the account it ends
// with, as text that two runs can compare.
import { FetchRequest, JsonRpcProvider, VoidSigner } from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";

const READS_ONLY = new VoidSigner(`0x${"11".repeat(20)}`);

/** The wallet of `run` on the chain at `rpc`, counting what it asks that endpoint. */
export async function openWallet(HowlClient, run, rpc, signerOf = () => READS_ONLY) {
  const wallet = { asked: { requests: 0, bytes: 0 }, gaveUpAt: null };
  const connection = new FetchRequest(rpc);
  const send = FetchRequest.createGetUrlFunc();
  connection.getUrlFunc = async (request, signal) => {
    const answer = await send(request, signal);
    wallet.asked.requests += 1;
    wallet.asked.bytes += (request.body?.length ?? 0) + (answer.body?.length ?? 0);
    return answer;
  };
  const provider = new JsonRpcProvider(connection);
  wallet.client = await HowlClient.open({
    provider,
    signer: await signerOf(provider),
    config: { chainId: BigInt(run.chainId), pool: run.pool, keystore: run.keystore, startBlock: 1 },
    seed: await SeedRoot.fromMnemonic(run.seed),
    prover: { runsOn: "device", deposit: () => Promise.reject(new Error("this wallet proves nothing")) },
    logSpan: 50_000,
    receiptPollMs: 100,
    receiptTimeoutMs: 30_000,
    log: (line) => {
      if (line.includes("reading plain logs instead")) wallet.gaveUpAt = performance.now();
    },
  });
  return wallet;
}

/** Syncs from `source`, or from plain logs without one. */
export async function sync(wallet, source) {
  let passes = 0;
  const counting = source && {
    read: (ask) => source.read({ ...ask, build: (logs, toBlock) => ((passes += 1), ask.build(logs, toBlock)) }),
  };
  wallet.asked = { requests: 0, bytes: 0 };
  wallet.gaveUpAt = null;
  const started = performance.now();
  const state = await wallet.client.sync(counting);
  const ms = performance.now() - started;
  const gaveUpMs = wallet.gaveUpAt === null ? null : wallet.gaveUpAt - started;
  return { state, account: account(state), passes: source ? passes : 1, asked: wallet.asked, ms, gaveUpMs };
}

const text = (value) =>
  JSON.stringify(value, (_, v) => {
    if (v instanceof Map || v instanceof Set || typeof v === "function") throw new TypeError("the account is not plain data");
    return typeof v === "bigint" ? `${v}n` : v;
  });

/** Everything the wallet knows at `state`, by name. */
function account({ block, history, tree, keystoreTree, restored, spendKeystore, baseKeystore, failoverUntil }) {
  const { notes, sent, heldApart, keystoreAccounts, ...lanesAndAddresses } = restored;
  const balance = {};
  for (const { note, spentIn } of notes) {
    const asset = `0x${note.assetId.toString(16)}`;
    if (spentIn === null) balance[asset] = (balance[asset] ?? 0n) + note.value;
  }
  // The public list holds no sealed words, and the wallet reads those of its own notes alone.
  const actions = history.actions.map((action) => ({ ...action, outputs: action.outputs.map(({ ciphertext, ...row }) => row) }));
  const parts = {
    notes,
    held: heldApart,
    sent,
    spent: notes.filter((n) => n.spentIn !== null).map((n) => [n.leafIndex, n.spentIn]),
    keystoreAccounts,
    balance,
    lanesAndAddresses,
    history: { ...history, actions },
    chain: { block, leaves: tree.nextLeafIndex, root: tree.getRoot().toString(), keystoreRoot: keystoreTree.root(), spendKeystore, baseKeystore, failoverUntil },
  };
  return Object.fromEntries(Object.entries(parts).map(([name, part]) => [name, text(part)]));
}

/** The state as `howl-client status` prints it. */
export const status = (HowlClient, state) =>
  JSON.parse(
    JSON.stringify(
      {
        block: state.block,
        spendKeystore: state.spendKeystore,
        baseKeystore: state.baseKeystore,
        failoverUntil: state.failoverUntil,
        notes: HowlClient.unspent(state).map((n) => ({
          leafIndex: n.leafIndex,
          assetId: `0x${n.note.assetId.toString(16)}`,
          value: n.note.value,
          holder: n.holder.kind,
          origin: n.origin,
          spendableNow: HowlClient.spendableNow(state, n),
        })),
        keystoreAccounts: state.restored.keystoreAccounts.map(({ keystore, heldIn, slot, n }) => ({ keystore, heldIn, slot, n })),
        nextAddress: state.restored.nextAddress,
      },
      (_, v) => (typeof v === "bigint" ? v.toString() : v),
    ),
  );

/** The names of the parts in which two accounts differ. */
export const differences = (a, b) => Object.keys(a).filter((name) => a[name] !== b[name]);

export const describe = (of) => {
  const count = (part) => JSON.parse(of[part]).length;
  return (
    `${count("notes")} notes, ${count("spent")} of them spent, ${count("held")} held rows, ${count("sent")} sent payments, ` +
    `${count("keystoreAccounts")} keystore accounts, balance ${of.balance}`
  );
};

const total = (exchanges, field) => exchanges.reduce((sum, exchange) => sum + exchange[field], 0);

/** One line of numbers for a sync, with what `exchanges` saw of the node. */
export function numbers({ passes, asked, ms }, exchanges = []) {
  const node = `${exchanges.length} requests to the node, ${total(exchanges, "bytesUp")} B up, ${total(exchanges, "bytesDown")} B down`;
  return `passes ${passes}, ${exchanges.length > 0 ? `${node}; ` : ""}${asked.requests} requests to the chain, ${asked.bytes} B; ${Math.round(ms)} ms`;
}
