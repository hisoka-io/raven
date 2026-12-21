// The tarball npm would publish holds dist/, the README, the LICENSE (the repository's, byte for
// byte), the changelog and package.json, and nothing else: no tests, sources, lockfile or scripts.
// Its peers are the three wasm packages at the version they were built at.
// Run after `pnpm build`; packs with scripts off so the check reads the dist as built. With
// `--out <dir>` the four tarballs are written there.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const sdk = new URL("..", import.meta.url).pathname;
const ALWAYS = ["CHANGELOG.md", "LICENSE", "README.md", "package.json"];
const WASM = ["pkg-node", "pkg-bundler", "pkg-web"];
const DIST = /^dist\/[a-z0-9-]+\.(js|d\.ts)$/;

const run = spawnSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: sdk, encoding: "utf8" });
if (run.status !== 0) {
  console.error(`check-pack: npm pack failed (exit ${run.status})\n${run.stderr}`);
  process.exit(2);
}
const files = JSON.parse(run.stdout)[0].files.map((f) => f.path).sort();
let failed = false;
const fail = (why) => {
  console.error(`  FAIL  ${why}`);
  failed = true;
};
for (const f of files) if (!ALWAYS.includes(f) && !DIST.test(f)) fail(`packs ${f}`);
for (const f of [...ALWAYS, "dist/index.js", "dist/index.d.ts"]) if (!files.includes(f)) fail(`does not pack ${f}`);
const license = readFileSync(join(sdk, "LICENSE"));
if (!license.equals(readFileSync(join(sdk, "../../../LICENSE")))) fail("LICENSE is not the repository's LICENSE");
const peers = { ...JSON.parse(readFileSync(join(sdk, "package.json"), "utf8")).peerDependencies };
for (const dir of WASM) {
  const { name, version } = JSON.parse(readFileSync(join(sdk, "../client-wasm", dir, "package.json"), "utf8"));
  if (peers[name] !== version) fail(`${dir} is ${name}@${version}, the peer asked for is ${peers[name]}`);
  delete peers[name];
}
for (const name of Object.keys(peers)) fail(`peer ${name} is not one of the wasm packages`);
if (failed) {
  console.error("check-pack: the tarball is not the published package");
  process.exit(1);
}
console.log(`check-pack: ${files.length} files: ${ALWAYS.join(", ")} and ${files.length - ALWAYS.length} under dist/`);
const out = process.argv.indexOf("--out");
if (out > 0) {
  const to = resolve(process.argv[out + 1] ?? ".");
  mkdirSync(to, { recursive: true });
  for (const cwd of [sdk, ...WASM.map((dir) => join(sdk, "../client-wasm", dir))]) {
    const pack = spawnSync("npm", ["pack", "--ignore-scripts", "--pack-destination", to], { cwd, encoding: "utf8" });
    if (pack.status !== 0) process.exit(2);
    console.log(`check-pack: wrote ${join(to, pack.stdout.trim())}`);
  }
}
