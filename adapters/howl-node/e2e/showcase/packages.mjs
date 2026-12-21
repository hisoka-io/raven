// Links, as an install would, what a page installs: this checkout's client and its wasm, and the
// wallet packages of WALLET, a built hisoka-io/darkpool checkout that has the browser client. Vite and
// Playwright are the ones that checkout pins in wallet-runtime/browser-check.
import { mkdirSync, rmSync, symlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const need = (name) => {
  if (!process.env[name]) throw new Error(`set ${name}`);
  return process.env[name];
};
export const HERE = dirname(fileURLToPath(import.meta.url));
export const SHIMS = join(need("WALLET"), "packages/wallets/browser-shims");
export const LOCAL_RUN = need("LOCAL_RUN");
export const NODE_BIN = need("HOWL_NODE_BIN");

const howl = join(HERE, "../..");
const runtime = join(process.env.WALLET, "packages/wallet-runtime");
const links = {
  "@hisoka-io/raven-howl-client": join(howl, "sdk"),
  "@hisoka-io/howl-client-wasm": join(howl, "client-wasm/pkg-node"),
  "@hisoka-io/howl-client-wasm-web": join(howl, "client-wasm/pkg-web"),
  "@hisoka/wallet-runtime": runtime,
  "@hisoka/wallets": join(runtime, "../wallets"),
  buffer: join(runtime, "../wallets/node_modules/buffer"),
  ethers: join(runtime, "node_modules/ethers"),
  playwright: join(runtime, "browser-check/node_modules/playwright"),
  vite: join(runtime, "browser-check/node_modules/vite"),
};
for (const [name, target] of Object.entries(links)) {
  const link = join(HERE, "node_modules", name);
  mkdirSync(dirname(link), { recursive: true });
  rmSync(link, { force: true });
  symlinkSync(target, link);
}
