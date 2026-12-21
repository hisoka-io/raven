#!/usr/bin/env node
// The comparison of node.mjs in Chromium: a page built by Vite, served with the two isolation headers
// that proving needs, reads the chain and the node from other origins. Once with the page's own
// fetch; once with a passed fetch, while the page's own throws for the node's origin.
//
// Needs what node.mjs needs. SHOWCASE_PLANT turns it red: `row` changes a sealed word under the node,
// `coep` leaves the isolation headers out, `ownfetch` passes no fetch in the second run.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { cleanUp, run, startChain, startNode, url, withChangedNote } from "./local.mjs";
import { HERE, SHIMS } from "./packages.mjs";

const { build } = await import("vite");
const { chromium } = await import("playwright");
const { describe, differences, numbers } = await import("./wallet.mjs");

const plant = process.env.SHOWCASE_PLANT ?? "";
const [CHAIN, NODE, PROXY, SITE] = [0, 2, 3, 4];
const ISOLATION = { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp" };
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
let failed = 0;
const say = (ok, line) => {
  failed += ok ? 0 : 1;
  console.log(`${ok ? "ok  " : "FAIL"}  ${line}`);
};

const dist = mkdtempSync(join(tmpdir(), "howl-showcase-page-"));
const site = createServer((request, response) => {
  const { pathname } = new URL(request.url, "http://x");
  const file = pathname === "/" ? "/index.html" : pathname;
  try {
    const body = readFileSync(join(dist, file));
    response.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", ...(plant === "coep" ? {} : ISOLATION) });
    response.end(body);
  } catch {
    response.writeHead(404).end();
  }
});

async function compare(browser, name, passed) {
  console.log(`${name}:`);
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  let seen = 0;
  page.on("request", (request) => (seen += request.url().startsWith(url(NODE)) ? 1 : 0));
  await page.goto(url(SITE));
  await page.waitForFunction(() => "compare" in globalThis, undefined, { timeout: 30_000 });
  const input = { run, rpc: url(CHAIN), node: url(NODE), passed, forget: plant === "ownfetch" };
  const { isolated, plain, through, exchanges, calls } = await page.evaluate((i) => globalThis.compare(i), input);
  await page.close();

  console.log(`      plain logs: ${numbers(plain)}`);
  console.log(`      raven:      ${numbers(through, exchanges)}`);
  for (const { route, bytesUp, bytesDown, ms, status } of exchanges) {
    console.log(`        ${route.padEnd(18)} ${String(status).padStart(4)} ${String(bytesUp).padStart(8)} B up ${String(bytesDown).padStart(8)} B down ${ms.toFixed(0).padStart(6)} ms`);
  }
  say(isolated, "the page is cross-origin isolated");
  say(through.servedBy === "raven", `served by the node${through.servedReason ? `, not logs: ${through.servedReason}` : ""}`);
  const differ = differences(plain.account, through.account);
  say(differ.length === 0, differ.length === 0 ? `one account: ${describe(through.account)}` : `the accounts differ in ${differ.join(", ")}`);
  say(isDeepStrictEqual(through.status, run.status), "it is the status Howl's command line printed");
  const [used, other] = passed ? [calls.passed, calls.own] : [calls.own, calls.passed];
  say(
    exchanges.length > 0 && seen === exchanges.length && used === seen && other === 0,
    `the browser sent the node ${seen} requests: ${exchanges.length} reported by the hook, ${calls.passed} through the passed fetch, ${calls.own} through the page's own`,
  );
  say(errors.length === 0, `no error on the page${errors.length > 0 ? `, but: ${errors.join(" | ")}` : ""}`);
}

let browser;
try {
  await build({
    root: join(HERE, "page"),
    configFile: false,
    logLevel: "error",
    resolve: {
      alias: [
        { find: "howl-browser-shims", replacement: SHIMS },
        { find: /^util$/, replacement: join(SHIMS, "util.js") },
        { find: /^tty$/, replacement: join(SHIMS, "tty.js") },
        { find: /^buffer$/, replacement: join(HERE, "node_modules/buffer/index.js") },
      ],
    },
    build: { target: "esnext", outDir: dist, emptyOutDir: true },
  });
  const chain = await startChain(CHAIN, "full.json");
  await startNode(NODE, plant === "row" ? await withChangedNote(PROXY, chain, run.status.notes.at(-1).leafIndex) : chain);
  await new Promise((listening) => site.listen(new URL(url(SITE)).port, "127.0.0.1", listening));
  browser = await chromium.launch({ headless: true });
  await compare(browser, "the page's own fetch", false);
  await compare(browser, "a passed fetch, the page's own closed to the node", true);
} finally {
  await browser?.close();
  site.closeAllConnections();
  site.close();
  rmSync(dist, { recursive: true, force: true });
  await cleanUp();
}
console.log(failed === 0 ? "PASS browser" : `FAIL browser: ${failed} checks`);
process.exit(failed === 0 ? 0 : 1);
