// The Howl client in headless Chromium against a local chain and node: a webpack page, isolated by
// COOP same-origin and COEP require-corp, and an unpacked Manifest V3 extension's service worker.
// Both allow only script-src 'self' 'wasm-unsafe-eval' and reach the node cross-origin. The page reads
// the history with the -bundler wasm, then with the -web wasm, a passed fetch and its own fetch
// poisoned; the worker with the -web wasm. Each must give the chain's own logs, word for word.
//
// HOWL_SMOKE_PLANT names one fault for the red proof: `csp` drops 'wasm-unsafe-eval', `cors` puts a
// proxy that strips the CORS headers in front of the node, `nodewasm` bundles the Node build, `coep`
// drops the isolation headers, `ownfetch` passes no fetch on the poisoned page.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { build } from "esbuild";
import { chromium } from "playwright";
import webpack from "webpack";
import { freePort, LocalChain, NODE_BIN } from "../tests/helpers/chain.js";
import { chainLogs, recorded, sealedWords } from "../tests/helpers/vectors.js";
import type { readHistory } from "./scenario.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const plant = process.env.HOWL_SMOKE_PLANT ?? "";
const CSP = plant === "csp" ? "script-src 'self'; object-src 'self'" : "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'";
const ISOLATION: Record<string, string> =
  plant === "coep" ? {} : { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp" };
const READY_MS = 30_000;

const require = (await import("node:module")).createRequire(import.meta.url);
const webWasm = join(dirname(require.resolve("@hisoka-io/howl-client-wasm-web/package.json")), "howl_client_wasm_bg.wasm");

async function listen(server: Server): Promise<string> {
  const port = await freePort();
  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  return `http://127.0.0.1:${port}`;
}

/** Serves `dir` with the page's content security policy and isolation headers. */
function staticServer(dir: string): Server {
  const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
  return createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    const file = path === "/" ? "index.html" : path.slice(1);
    try {
      const body = readFileSync(join(dir, file));
      res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream", "content-security-policy": CSP, ...ISOLATION });
      res.end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
}

/** Forwards to `target` and drops every access-control-* header of its answers. */
function corsStrippingProxy(target: string): Server {
  const to = new URL(target);
  return createServer((req, res) => {
    const out = request(
      { host: to.hostname, port: to.port, path: req.url, method: req.method, headers: { ...req.headers, host: to.host } },
      (answer) => {
        const headers = Object.fromEntries(Object.entries(answer.headers).filter(([k]) => !k.startsWith("access-control-")));
        res.writeHead(answer.statusCode ?? 502, headers);
        answer.pipe(res);
      },
    );
    out.on("error", () => res.writeHead(502).end());
    req.pipe(out);
  });
}

async function bundlePage(out: string): Promise<void> {
  mkdirSync(out, { recursive: true });
  cpSync(join(here, "page/index.html"), join(out, "index.html"));
  cpSync(webWasm, join(out, "howl_client_wasm_bg.wasm"));
  const compiler = webpack({
    mode: "production",
    target: "web",
    entry: join(here, "page/page.mjs"),
    output: { path: out, filename: "page.js" },
    experiments: { asyncWebAssembly: true },
    performance: { hints: false },
    resolve: plant === "nodewasm" ? { alias: { "@hisoka-io/howl-client-wasm-bundler": "@hisoka-io/howl-client-wasm" } } : {},
  });
  await new Promise<void>((resolve, reject) =>
    compiler.run((error, stats) => {
      if (error !== null && error !== undefined) return reject(error);
      if (stats?.hasErrors()) return reject(new Error(`webpack: ${stats.toString({ all: false, errors: true })}`));
      compiler.close(() => resolve());
    }),
  );
}

async function buildExtension(out: string): Promise<void> {
  mkdirSync(out, { recursive: true });
  await build({ entryPoints: [join(here, "extension/sw.mjs")], bundle: true, format: "esm", platform: "browser", outfile: join(out, "sw.js"), logLevel: "error" });
  cpSync(webWasm, join(out, "howl_client_wasm_bg.wasm"));
  const manifest = {
    manifest_version: 3,
    name: "Howl client smoke",
    version: "0.0.1",
    background: { service_worker: "sw.js", type: "module" },
    content_security_policy: { extension_pages: CSP },
  };
  writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2));
}

type Result = Awaited<ReturnType<typeof readHistory>>;

async function main(): Promise<number> {
  if (NODE_BIN === "") throw new Error("HOWL_NODE_BIN must name a built howl-node binary");
  const scratch = mkdtempSync(join(tmpdir(), "howl-browser-smoke-"));
  const servers: Server[] = [];
  const chain = await LocalChain.start(recorded);
  let context: Awaited<ReturnType<typeof chromium.launchPersistentContext>> | undefined;
  let failed = 0;
  try {
    await chain.mineTo(recorded.head);
    const nodeUrl = await chain.startNode();
    const proxy = corsStrippingProxy(nodeUrl);
    servers.push(proxy);
    const proxied = await listen(proxy);
    const want = chainLogs(recorded);
    const input = {
      url: plant === "cors" ? proxied : nodeUrl,
      addresses: [recorded.pool, recorded.keystore],
      leaves: want.filter((l) => sealedWords(l, recorded.pool) > 0).map((l) => Number(l.topics[1])),
      head: recorded.head,
      keepFetch: plant === "ownfetch",
    };

    const pageDir = join(scratch, "page");
    const extDir = join(scratch, "extension");
    await bundlePage(pageDir);
    await buildExtension(extDir);
    const site = staticServer(pageDir);
    servers.push(site);
    const pageUrl = await listen(site);

    context = await chromium.launchPersistentContext(join(scratch, "profile"), {
      channel: "chromium",
      headless: true,
      args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
    });

    const check = async (target: string, errors: string[], run: () => Promise<Result>): Promise<void> => {
      let why: string;
      try {
        const got = await run();
        if (!isDeepStrictEqual(got.logs, want)) why = "the logs differ from the chain's";
        else if (got.globals.Buffer !== "undefined" || got.globals.process !== "undefined") why = "a Node global reached it";
        else {
          console.log(`${target.padEnd(8)} ok: ${got.logs.length} logs to block ${got.block}, ${input.leaves.length} private rows, ${got.bytes} bytes`);
          return;
        }
      } catch (e) {
        why = [...errors, e instanceof Error ? e.message.split("\n")[0] : String(e)].join(" | ");
      }
      failed += 1;
      console.error(`SMOKE FAIL ${target}: ${why}`);
    };

    const page = await context.newPage();
    const pageErrors: string[] = [];
    page.on("pageerror", (e) => pageErrors.push(`pageerror: ${e.message}`));
    page.on("console", (m) => m.type() === "error" && pageErrors.push(`console: ${m.text()}`));
    await page.goto(pageUrl);
    for (const target of ["bundled", "passed"]) {
      await check(target, pageErrors, async () => {
        await page.waitForFunction((name) => name in globalThis, target, { timeout: READY_MS });
        if (!(await page.evaluate(() => globalThis.crossOriginIsolated))) throw new Error("the page is not isolated");
        return page.evaluate(([name, i]) => (globalThis as any)[name as string](i), [target, input] as const) as Promise<Result>;
      });
    }
    await check("worker", [], async () => {
      const sw = context!.serviceWorkers()[0] ?? (await context!.waitForEvent("serviceworker", { timeout: READY_MS }));
      return (await sw.evaluate((i) => (globalThis as any).worker(i), input)) as Result;
    });
  } finally {
    await context?.close();
    for (const s of servers) {
      s.closeAllConnections();
      s.close();
    }
    await chain.stop();
    rmSync(scratch, { recursive: true, force: true });
  }
  return failed === 0 ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(`SMOKE FAIL setup: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  },
);
