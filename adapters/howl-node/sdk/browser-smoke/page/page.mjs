import * as web from "@hisoka-io/howl-client-wasm-web";
import { readHistory } from "../scenario.mjs";

const pageFetch = globalThis.fetch.bind(globalThis);

/** The `-bundler` build, over the page's own fetch. */
globalThis.bundled = async (input) => readHistory(input, { wasm: await import("@hisoka-io/howl-client-wasm-bundler") });

/** The `-web` build from its bytes, over a passed fetch, on a page whose own fetch throws. */
globalThis.passed = async (input) => {
  const wasmBytes = await (await pageFetch("howl_client_wasm_bg.wasm")).arrayBuffer();
  globalThis.fetch = () => {
    throw new Error("the page's own fetch was used");
  };
  return readHistory(input, { wasm: web, wasmBytes, ...(input.keepFetch ? {} : { fetch: pageFetch }) });
};
