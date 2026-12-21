import * as wasm from "@hisoka-io/howl-client-wasm-web";
import wasmUrl from "@hisoka-io/howl-client-wasm-web/howl_client_wasm_bg.wasm?url";
import { RavenHistorySource, type Exchange } from "@hisoka-io/raven-howl-client";
import type { ClientHistorySource } from "@hisoka/wallet-runtime/browser";

/** The `history` of `HowlClient.open`: `show` sees every exchange, and `carrier` carries them when it is given. */
export async function ravenHistory(url: string, show: (exchange: Exchange) => void, carrier?: typeof fetch): Promise<ClientHistorySource> {
  const wasmBytes = await (await fetch(wasmUrl)).arrayBuffer();
  return new RavenHistorySource({ url, wasm, wasmBytes, onExchange: show, ...(carrier && { fetch: carrier }) });
}
