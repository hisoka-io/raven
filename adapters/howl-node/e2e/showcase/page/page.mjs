import "./globals.mjs";
import { HowlClient } from "@hisoka/wallet-runtime/browser";
import { openWallet, status, sync } from "../wallet.mjs";
import { ravenHistory } from "./wiring.ts";

/**
 * Syncs one wallet from plain logs and one through the node. With `passed` the node is reached through
 * a passed fetch, and the page's own throws for the node's origin; `forget` leaves the passed one out.
 */
globalThis.compare = async ({ run, rpc, node, passed, forget }) => {
  const own = globalThis.fetch.bind(globalThis);
  const calls = { own: 0, passed: 0 };
  globalThis.fetch = (input, init) => {
    if (new URL(input.url ?? input, location.href).origin === new URL(node).origin) {
      calls.own += 1;
      if (passed) throw new Error("the page's own fetch was asked for the node");
    }
    return own(input, init);
  };
  const carrier = (input, init) => {
    calls.passed += 1;
    return own(input, init);
  };

  const exchanges = [];
  const source = await ravenHistory(node, (exchange) => exchanges.push(exchange), passed && !forget ? carrier : undefined);
  const plainly = async (of) => {
    const { state, ...rest } = await of;
    return { ...rest, servedBy: state.servedBy, servedReason: state.servedReason, status: status(HowlClient, state) };
  };
  await sync(await openWallet(HowlClient, run, rpc)); // so that neither pays for loading the code
  const plain = await plainly(sync(await openWallet(HowlClient, run, rpc)));
  const through = await plainly(sync(await openWallet(HowlClient, run, rpc), source));
  return { isolated: globalThis.crossOriginIsolated, plain, through, exchanges, calls };
};
