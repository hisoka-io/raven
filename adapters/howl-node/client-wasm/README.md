# @hisoka-io/howl-client-wasm

The WebAssembly client that `@hisoka-io/raven-howl-client` runs on the device: it builds private
reads of a Howl node's rows under a key drawn inside the wasm, and opens their answers. For the
Sepolia testnet.

Three builds of one wasm, published as three packages:

| Package | Loads in |
|---|---|
| `@hisoka-io/howl-client-wasm` | Node |
| `@hisoka-io/howl-client-wasm-bundler` | a page built by a bundler (webpack, Vite, Rollup) |
| `@hisoka-io/howl-client-wasm-web` | a page or a Manifest V3 service worker, from its bytes |

## Install

```sh
npm install @hisoka-io/raven-howl-client@alpha @hisoka-io/howl-client-wasm@alpha
```

A bundled page installs `@hisoka-io/howl-client-wasm-bundler@alpha` in its place, and an extension
`@hisoka-io/howl-client-wasm-web@alpha`.

## Example

```ts
import * as wasm from "@hisoka-io/howl-client-wasm";
import { RavenHistorySource } from "@hisoka-io/raven-howl-client";

const source = new RavenHistorySource({ url: "https://howl-node.example", wasm });
```

The `-web` build is loaded with its bytes, which the source does before its first private read:

```ts
import * as wasm from "@hisoka-io/howl-client-wasm-web";

const wasmBytes = await (await fetch("/howl_client_wasm_bg.wasm")).arrayBuffer();
const source = new RavenHistorySource({ url: "https://howl-node.example", wasm, wasmBytes });
```

Each package carries `howl_client_wasm_bg.wasm.sha256`, which `sha256sum -c` checks against the
wasm beside it.

Source, build and documentation: https://github.com/hisoka-io/raven
