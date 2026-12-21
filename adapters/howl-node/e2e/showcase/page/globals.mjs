// The wallet's modules read both as globals while they load, so a page imports this first.
import { Buffer, process } from "howl-browser-shims/globals.js";
globalThis.Buffer ??= Buffer;
globalThis.process ??= process;
