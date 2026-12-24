# @hisoka-io/raven-howl-client

A Howl wallet's history from a Raven node. Testnet software. The wallet gets the same notes and
balance as from the raw chain log, and the node answers without knowing which notes are yours.

```ts
import * as wasm from "@hisoka-io/howl-client-wasm-web";
import { RavenHistorySource } from "@hisoka-io/raven-howl-client";

const source = new RavenHistorySource({ url: "https://howl-node.example", wasm, wasmBytes });

const { history, restored, block } = await source.read({
  minBlock: lastTransactionBlock,
  build: async (logs, toBlock) => {
    const history = await readPoolHistory(logs, { ...pool, toBlock }); // the wallet's own reader
    await checkAgainstChain(history, toBlock); // its checks through its own RPC
    return history;
  },
  restore: (history) => restoreAccount(spendingKey, history),
});
```

`read` downloads the pool's public logs, hands them to `build` as a `LogSource`, and runs `restore`.
For every row the restore finds and cannot open yet (`heldApart` with `DOES_NOT_OPEN`), it reads that
note's sealed words privately, fills them in and runs both again, until the restore names no new row.
Keys stay in `restore`: they never enter this package.

When it cannot serve, `read` throws a short reason, and the wallet reads the plain logs from its own
RPC:

```ts
const state = await source.read(ask).catch(() => readPlainLogs(ask));
```

## Install

`pnpm check-pack --out <dir>` writes four tarballs: this package and one of the wasm for each place it
runs in. Install this one with the one for yours:

| Runs in | Wasm package |
|---|---|
| A page or an extension that loads the wasm from its bytes | `@hisoka-io/howl-client-wasm-web` |
| A page built by a bundler (webpack 5, Vite, Rollup) | `@hisoka-io/howl-client-wasm-bundler` |
| Node 20 or later | `@hisoka-io/howl-client-wasm` |

The page's content security policy allows WebAssembly with `script-src 'self' 'wasm-unsafe-eval'`, and
the page is served over HTTPS or from `localhost`. The package runs under
`Cross-Origin-Opener-Policy: same-origin` with `Cross-Origin-Embedder-Policy: require-corp`.

## Options

| Option | Default | |
|---|---|---|
| `url` | | the node |
| `wasm` | | one of the three builds |
| `wasmBytes` | | the `-web` build's `howl_client_wasm_bg.wasm`, as bytes or a `WebAssembly.Module` |
| `fetch` | the global one | carries every request, for example through a mixnet |
| `waits.answerMs` | 5,000; 25,000 with `fetch` | for the answer to one request |
| `waits.busyMs` | 10,000 | for a busy node, per request |
| `waits.behindMs` | 30,000 | for a node that trails `minBlock` |
| `waits.pollMs` | 1,000 | between two looks at a node that trails |
| `waits.totalMs` | 55,000 | for everything one `read` asks the node |
| `onExchange` | | called with `{ route, bytesUp, bytesDown, ms, status }` for every exchange, failed ones too |
| `keyMode` | `"session"` | `"inline"` sends a new key with every private read |
| `openedRows` | | rows kept from an earlier `source.openedRows()` |

With `fetch` given, use the `-web` build and `wasmBytes`: then every byte the package moves goes
through that `fetch`.

The source keeps the logs and the opened rows between reads, so a later `read` downloads only what is
new. `openedRows()` returns the rows for the wallet to store beside its notes. `close()` ends a read
under way and drops the key.

Every private row must hold the words the list names for its note, by their hash, before it reaches the
wallet; so must a row from `openedRows`.

## What is checked

| Of the node's answer | Checked against |
|---|---|
| the number of notes and their leaves | the pool's leaf count and saved root, by `build` through the wallet's own RPC |
| the asset, value, owner and keys sealed for a note of the wallet | that note's leaf, by the restore |
| tags, ephemeral keys, nullifiers, sender records and a payment's memo | a sync from plain logs |

A row whose words are filled in and that the restore still holds apart, as `DOES_NOT_OPEN` or, for a
note the wallet minted itself, as `OWNER_NOT_THIS_ADDRESS`, does not open to its leaf. `read` then
throws, and the wallet's plain logs decide. When they hold the note apart as well, its payer sealed it
that way: leave that leaf out of the `heldApart` that `restore` returns from then on, and the node
serves the wallet again.

The third row of the table is the node's own reading of the chain, as good as the endpoint the node
follows. A wallet compares it with the chain by syncing from plain logs now and then, and before it
tells a payer that a payment is missing.

`build` gets a `ListSource`: a `LogSource` with the `blockHash` of the block the list ends at, for
chain calls that name their block by hash, and those hashes as `seals`. Pass the newest block the
wallet's own RPC knows as `minBlock` to hold the node to it.

## Reasons

`read` throws what `build` or `restore` throws, or a `HowlError` with a `kind`:

| `kind` | |
|---|---|
| `Network` | no answer in time, or no connection |
| `Busy` | the node asked for a longer wait than `busyMs` |
| `Behind` | the node had not reached `minBlock` after `behindMs` |
| `Refused` | the node refused the request; `status` holds its HTTP status |
| `Protocol` | an answer that does not decode, or a row that does not match the list or does not open to its leaf |
| `Closed` | `close()` ended the read |

## Sizes on the wire

| Item | Bytes |
|---|---:|
| Session key, once per session | 15,398 up |
| Private read of up to 4 rows, one at least whenever the list grew | 29,855 up, 36,914 down |
| Private read of 5 to 8 rows, the most one asks for | 59,695 up, 73,762 down |
| Private read of up to 4 rows with the key in it, the most then | 45,241 up, 36,914 down |

## Develop

```sh
../client-wasm/scripts/wasm-build.sh       # the three wasm packages, which this one links
pnpm install && pnpm typecheck && pnpm test
HOWL_NODE_BIN=../target/release/howl-node pnpm test    # plus a running node on a local anvil chain
DARKPOOL=<Howl checkout> pnpm test         # plus Howl's own reader and restore over this package
pnpm build && pnpm check-pack              # the tarballs; `--out <dir>` writes them
HOWL_NODE_BIN=../target/release/howl-node scripts/browser-smoke.sh
```
