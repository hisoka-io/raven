import * as wasm from "@hisoka-io/howl-client-wasm-web";
import { readHistory } from "../scenario.mjs";

// Started at load, so every event handler can wait on it; the worker registers handlers synchronously.
const bytes = fetch(chrome.runtime.getURL("howl_client_wasm_bg.wasm")).then((response) => response.arrayBuffer());

globalThis.worker = async (input) => readHistory(input, { wasm, wasmBytes: await bytes });
