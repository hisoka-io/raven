# Howl end-to-end checks

Howl's own contracts on a local anvil chain, the Raven Howl node from this checkout following that
chain, and Howl's own wallet code reading it through this checkout's client. Testnet software.

| Path | What |
|---|---|
| `darkpool.rev` | the commit of [hisoka-io/darkpool](https://github.com/hisoka-io/darkpool) the checks run against |
| `local-run.sh` | runs that commit's rehearsal once (about three minutes): every kind of note, a settlement module, a keystore failover, a wallet's path before and after it. Keeps the chain and a fork of it |
| `check.sh` | the checks, one step at a time, each ending in `PASS` or `FAIL` |
| `compare-logs.mjs` | compares a running node's public list, and rows it answers privately, with `eth_getLogs` |
| `topics.py` | hashes the events the contracts declare and compares them with the reader's |
| `showcase/` | Howl's browser wallet client, in Node and in Chromium, with and without the node |
| `drop-log.mjs` | an endpoint that leaves one log out: the planted fault `compare-logs.mjs` must see |

```sh
git clone https://github.com/hisoka-io/darkpool
git -C darkpool checkout "$(cat adapters/howl-node/e2e/darkpool.rev)" && (cd darkpool && pnpm install)
adapters/howl-node/e2e/local-run.sh darkpool out
DARKPOOL=$PWD/darkpool LOCAL_RUN=$PWD/out adapters/howl-node/e2e/check.sh all
```

| Step | Passes when |
|---|---|
| `reader` | every topic the reader knows is the hash of an event the contracts declare, and the recorded histories decode to their notes |
| `row` | every row of the recorded history, read privately, returns the sealed words byte for byte; an earlier row or table layout is refused |
| `list` | the list equals the chain's logs, on the run's chain, on a fork that lacks its last path, back on the first chain and after a restart; a node fed by an endpoint that leaves a log out fails |
| `wallet` | every account restored through the node equals the one restored from the raw logs, and another word of the note itself is refused, for every kind of note; a payment's memo is not covered |
| `giveup` | a node that is stopped, slow, busy, behind or altered makes `read` throw in time |
| `package` | the packages hold what they should, and load and read in Chromium |
| `showcase` | the wallet client shows one account from plain logs and through the node, in Node and on a cross-origin isolated page in Chromium, and ends on plain logs with that account whenever the node cannot serve or was fed another sealed word |
| `live` | `LIVE_NODE` is ready and its list equals the logs of the pool at `LIVE_POOL`, with its keystore `LIVE_KEYSTORE`, from the block `LIVE_FROM` it was deployed in, read from `LIVE_RPC` |

It needs node 20 to 22, pnpm, anvil and cast 1.3.2, jq, xxd, python3, wasm-pack, and what the pinned
checkout's rehearsal needs beside git: circom 2.2.3 for its build, the proving keys of its circuits and
its prover binary (`HOWL_CIRCUITS_DIR`, `HOWL_CIRCOM_PROVER`).

`regenerate-vectors.sh <darkpool checkout> <out dir of local-run.sh> [port]` remakes every test vector
that comes from Howl's code, here and in `adapters/howl`, and prints the pins to move after it.
