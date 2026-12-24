# Howl node

Serves Howl wallets from one pool deployment, on test networks. The node follows the pool, its keystore
and every contract the pool names, and answers from one state at a time:

- the **log list**: every log of those contracts, word for word, with a hash in place of the sealed words
  of each note. It is the same for everyone, and holds the sender records and nullifiers, so the device itself answers
  "is mine spent";
- **private rows**: one 256-byte row per note with its sealed words, read by position through PIR. The
  node learns no index from a request. A batch runs under a session key uploaded
  once (`POST /howl/v1/session`) or carries the key in the request;
- the **tag index** and the **tree**: six bytes per leaf in leaf order, the leaves of any 1,024-leaf
  block and the level-10 node of every full block.

Every answer starts with the same 64-byte header: wire version, parameter-set id, route, and the tree
state it was read from (leaf count, the chain block it reflects, the root at that count, and the count
the pool's newest saved root covers). One answer is read from one state, and a note the list shows has
its row in the same state.

A wallet holds the number of notes to the pool's leaf count, the leaves up to the newest saved root to
that root, and the sealed words of its own notes to their leaves. Newer leaves, tags, ephemeral keys,
nullifiers, sender records and memos are as the node's endpoint gave them, so give the node an endpoint
you trust. With a wrong nullifier or leaf a payment that landed can look expired, or a new one look
paid: a wallet reads the plain logs before it says what became of a payment. A node that serves other
rows than the chain's can also tell from a refused read that the changed row was the wallet's. The
client's README has the [whole table](sdk/README.md#what-is-checked) and what an integrator has to do.

Leaves come from the pool's `GenesisSeeded`, `NewNote`, `NewPrivateMemo` and `NoteCompleted` events and
roots from `CheckpointSaved(root, leafCount)`; every saved root is checked against the node's own tree at
that count. The layouts are in `wire/src/lib.rs` and `wire/src/list.rs`, pinned by
`wire/tests/layout.rs`; the row is `howl-record` in `adapters/howl`.

| Crate | What it holds |
|---|---|
| `wire` (`howl-wire`) | the answer header and bodies, the log list, the batch ladder, the tree arithmetic |
| `store` (`howl-store`) | the durable positional table, its chain marks, and rewind for reorganisations |
| `node` (`howl-node`) | chain follower, the log list, the served view and its encoded shards, the HTTP routes, the binary |
| `client-wasm` (`howl-client-wasm`) | the wallet's side in WebAssembly: private reads under a fresh key |
| `sdk` (`@hisoka-io/raven-howl-client`) | the TypeScript package a Howl wallet reads its history through |
| `e2e` | the checks of all of it against Howl's own contracts and wallet code |

## Running

```sh
cargo build --release --manifest-path adapters/howl-node/Cargo.toml -p howl-node
HOWL_NODE_RPC_URL=<json-rpc endpoint> \
  adapters/howl-node/target/release/howl-node --data-dir ./howl-data --chain-id <chain id> \
  --pool <pool address, 0x-prefixed> --keystore <the pool's keystore> \
  --deployment-block <block the first of the two was deployed in> --listen 127.0.0.1:8645
```

The endpoint is read from the environment so that a key in its URL stays out of the process list.
Optional flags: `--poll-ms` (2,000), `--max-range` (most blocks one log read asks for, 50,000),
`--max-sessions`
(2,048), `--session-ttl-secs` (3,600; a session's lifetime restarts with each use), `--concurrent`
(batches answered at once), `--respond-threads` (threads computing set-2 responses, shared by every
batch; the cores), `--walk-blocks` (64, at least 1, below), `--param-set` (2 or 1, below; 2 by
default). The bounds of a public node are under [Serving in public](#serving-in-public).

A log read starts at one block and doubles while it holds less than half of one table batch. When the
endpoint refuses a read (a block-range or result cap, a timeout) or its answer passes 32 MiB, the
read is halved and asked again at once; a refusal for the rate of calls is waited out at the same size. So `--max-range` needs no tuning to the endpoint's limits; a
lower value only saves the refused reads on an endpoint with a small range cap.

The node serves each block as soon as it is read, and every answer names that block. When the chain
reorganises below the node's newest block, the node returns to the newest block it recorded that the
chain still has and reads on from there. Within the walk depth (`--walk-blocks`, 64) of the head it
reads the pool's leaf count there, which needs the endpoint to keep that block's state for the walk
depth plus the blocks made during one step; deeper blocks need no old state, so a pruned endpoint
serves a catch-up. A walk deeper than the endpoint's recent state fails each step near the head. Within
the walk it also reads the header of every
block it takes in and that block's logs by its hash, and applies the read only when the headers link to
each other and to the node's newest block; a read that spans a reorganisation is dropped and read
again. A leaf whose logged root the node's rows cannot reproduce takes the node back one recorded
block further. A block the endpoint does not know is waited for, because a replica behind or
one still syncing answers the same; only another block in its place, or at the endpoint's own head, takes
the node back. While it waits it is not at the head, and stops being ready once the stale bound passes. A
local chain reset to fewer blocks is followed once it outgrows the one before.

The node ends, with an error, when the endpoint serves another chain at the start and when its own disk
fails: started again, it goes on from what the disk holds. Run it under a restart policy.

The table is durable; the list is held in memory. After a start the node reads the list back from the
chain, checks that its leaves are the table's, and then serves both.

## Parameter sets

A node serves one parameter set, chosen at start and named in every answer's header and every
request's prefix. It serves set 2 unless started with `--param-set 1` (`HOWL_PARAM_SET=1` in the
container); set 1 stays selectable. A client builds its key and queries for the set the params answer names. The
plain routes are the same bytes under either set apart from that id.

| | Set 1 | Set 2 |
|---|---|---|
| Scheme | ring 2,048, a 60-bit modulus, plaintext modulus 65,537, responses switched to 36 bits | ring 2,048, a 29-bit prime, plaintext modulus 16, a one-row packing key at about 2^60 |
| Key material in the params answer | the node's, versioned | the key-mask version, 2 B; each key carries its own mask seed |
| Session payload | the serialized key, 46,252 B | the key, 15,394 B: its key-mask version, its 32-byte mask seed, then the key |
| Batch payload | the serialized batch | `howl_wire::P16Batch`: the key's source, then 7,456 B per query |
| Response per query | 9,870 B | 9,208 B, the first 246 bytes of the cell; the rest of a cell is zero |
| Seat per session | 48 KiB | 32 KiB: the key and its mask |


| Route | Answer body |
|---|---|
| `GET /howl/v1/params` | cell bytes, rows per shard, ladder cap, session lifetime, the public key material |
| `GET /howl/v1/prefixes?since=N` | `base`, `next`, the rows from `N` to the next 65,536-row boundary or the end |
| `GET /howl/v1/block/{b}` | the leaves of block `b` present at the answer's leaf count |
| `GET /howl/v1/upper?since=K` | level-10 nodes of full blocks from `K` |
| `GET /howl/v1/sync?since=N&upper=K&held=H` | the three reads above for the newest block, at one leaf count; the newest block's leaves start at leaf `H` when it falls inside that block (`held` is optional, 0 by default) |
| `GET /howl/v1/logs?since=B&hash=H&contracts=C` | a page of the log list after the position an earlier page gave, from the first log without one: the last block covered, the position to read on from, and the logs. A page is cut near 1 MiB |
| `POST /howl/v1/session` | a session handle for an uploaded packing key |
| `POST /howl/v1/notes` | one response per query of a batch |
| `GET /howl/v1/health` | liveness: `ok leaves=.. block=.. shards=..`, `200` while the process serves |
| `GET /howl/v1/ready` | readiness: `ready block=.. head=..` with `200` while the follower is alive and reached the endpoint's head within `--stale-after-secs` (and, with `--head-stall-secs`, that head grew within it), else `stale ...` with `503` |
| `GET /howl/v1/status` | plain text for the operator, under a bearer token: freshness, seats, queue, refusals |

A read that names a position past the node's state is answered `409` with a header-only answer that
states where the node stands. So is a list position the chain no longer has, or one from before the pool
named a contract with earlier logs: the caller reads the list from its start.

## Serving in public

Every read route answers any caller: the list is public, and a private read needs no account. The
one credential is the operator's: `GET /howl/v1/status` reports seats in use, the respond queue and
the refusals of each bound, and opens only to `Authorization: Bearer <token>` with the token set in
`HOWL_NODE_OPERATOR_TOKEN` (16 bytes at least, compared in constant time). Generate it at random,
e.g. `openssl rand -hex 32`: its length is all the node checks. Unset, the route answers `401` to
everyone. The public health answer carries only what every answer's header carries.

Wallets reach a node through shared exits, so the bounds are on the node's work, never on a
caller's address:

| Flag | Default | Bounds |
|---|---|---|
| `--rate`, `--rate-burst` | 5,000 / s, 10,000 | requests on each route but health, status and session, all callers together, each route with a bucket of its own; past it `429` on that route only |
| `--session-rate`, `--session-burst` | 4 / s, 64 | sessions opened, so seats cannot be filled faster; past it `429` |
| `--queued` | 8 per `--concurrent` | batches and registrations waiting for a permit; past it `503` at once |
| `--permit-wait-ms` | 20,000 | how long one waits for a permit before `503` |
| `--bodies` | twice the permits and queue places | session and batch bodies being read or answered; a body takes its place before its first byte is read; past it `503` at once |
| `--body-timeout-ms` | 30,000 | how long one body may take to arrive before `408` |
| `--max-sessions` | 2,048 | seats; a full table answers a new session `503`, and the TypeScript client then reads with the key inline, which needs no seat |

Any origin may call. A preflight is cached for two hours (`Access-Control-Max-Age: 7200`), so a
browser wallet's binary POSTs are preflighted once per session rather than once per call. `429` and
`503` carry `Retry-After`, which browsers may read, and close the connection. A session or
batch body past its route's size is refused with `413` and never decoded. Measured on two cores
over a local socket, each read route answered about 64,000 requests a second and a two-query
private read about 87 a second; the request rate sits well below the first, and the permits bound
the second. A public node runs behind a proxy, which holds slow and idle connections and tells a flood
from wallets; these bounds hold the node's own work.

## Container

`deploy/Dockerfile` builds the node from the repository root, with the `adapters/howl` submodule
checked out:

```sh
docker build -f adapters/howl-node/deploy/Dockerfile -t howl-node .
docker run -v howl-data:/data -p 8645:8645 \
  -e HOWL_NODE_RPC_URL=<json-rpc endpoint> -e HOWL_CHAIN_ID=<chain id> \
  -e HOWL_POOL=<pool address> -e HOWL_KEYSTORE=<keystore address> \
  -e HOWL_DEPLOYMENT_BLOCK=<block> howl-node
```

The node runs as an unprivileged user under `tini`, keeps its table and key material in the `/data`
volume (or `HOWL_DATA_DIR`, or a platform's `RAILWAY_VOLUME_MOUNT_PATH`), binds `0.0.0.0:$PORT`
(8645), and stops cleanly on `SIGTERM`. The image's health check reads `/howl/v1/health`, the
liveness route; a load balancer that should send wallets only to a current node reads
`/howl/v1/ready`.
`HOWL_PARAM_SET` picks the set, `HOWL_NODE_OPERATOR_TOKEN` opens the status route, and arguments
after the image name are passed to the node, so `--max-sessions 512` or any flag above can be added
there; the address, data directory and pool come only from the variables, so the health check
always probes the port the node binds. `deploy/entrypoint.sh` lists every variable.

The endpoint must accept a block hash as the block of `eth_call` (EIP-1898). It may be pruned: it
needs the full log history from the deployment block, and the state of the blocks within the walk
depth of the head.

## Health, readiness and the endpoint check

The node tells three things apart:

- **Liveness**, `GET /howl/v1/health`: `200` while the process serves, whatever the endpoint does.
  The image's `HEALTHCHECK` reads it, so a node catching up or riding out an endpoint outage keeps
  running.
- **Readiness**, `GET /howl/v1/ready`: `200` while the follower is alive and its last step that
  ended at the endpoint's head is younger than `--stale-after-secs` (120). The head is the one the
  endpoint answers. A chain that makes no new block keeps the node ready, since each poll ends at
  the head. A follower that falls behind, or whose reads fail, turns it `503` within the bound. A
  cold start is ready once the catch-up reaches the head. On a chain that makes blocks at a steady
  pace, `--head-stall-secs` (unset by default) also turns it `503` once the endpoint's head has not
  grown for that long, which catches an endpoint stuck at an old head; give it well above the
  chain's longest gap between blocks, and leave it unset on a chain that makes blocks only for new
  transactions.
- **Status**, `GET /howl/v1/status` under the operator token: one line of `key=value` fields. The
  freshness fields are `head` (the newest head the follower read), `block` (the block served),
  `behind` (their gap in blocks), `ready` (1 or 0), `current_age_ms` (since the follower last
  reached the head), `step_age_ms` (since its last good step), `step_errors` (failed steps since
  start) and `head_age_ms` (since the endpoint's head last grew). Failed steps are logged at `warn` and retried every poll.

The follower runs beside the routes. Should it end, the node logs why and exits non-zero, so the
container's restart policy brings it back.

Before pointing a node at an endpoint, check it with the same reads the follower makes:

```sh
HOWL_NODE_RPC_URL=<endpoint> howl-node check --chain-id <chain id> \
  --pool <pool> --keystore <keystore> --deployment-block <block the pool was deployed in>
# in the image:
docker run --rm -e HOWL_NODE_RPC_URL=<endpoint> --entrypoint howl-node howl-node check ...
```

It prints one line per check and exits `0` when the endpoint serves a node: `chain_id` (the endpoint's
chain is the one given), `head`, `call_by_hash` (the pool's count by block hash at the head,
EIP-1898), `state_at_walk_depth` (the same `--walk-blocks` below the head, so a pruned endpoint
keeps enough state), `logs_by_hash` (one block's logs by its hash), `logs_from_deployment` (the logs of
the pool and its keystore from the deployment block, halved while the endpoint refuses its range),
`address_filter` (the answer holds no other contract's) and `genesis` (the genesis leaf with the root
the pool saved over it). The check reads only; the endpoint URL is never printed.

## Hosting for a pool

One node serves one pool: a Howl pool whose tree is hashed over the BLS12-381 scalar field, as the
contracts at `e2e/darkpool.rev` build it. The node reads the pool's genesis leaf first and serves only
a deployment whose leaf it computes itself. The values come from that pool's deployment record:

| Variable | Value |
|---|---|
| `HOWL_NODE_RPC_URL` | a JSON-RPC endpoint of the pool's chain that passes `howl-node check` |
| `HOWL_CHAIN_ID` | the chain id, `11155111` for Ethereum Sepolia |
| `HOWL_POOL` | the pool's address |
| `HOWL_KEYSTORE` | the address of the keystore the pool was initialised with |
| `HOWL_DEPLOYMENT_BLOCK` | the block the pool was deployed in |
| `HOWL_PARAM_SET` | `2` (default) |
| `HOWL_DATA_DIR` | the volume, `/data` by default |
| `PORT` | `8645` by default |
| `HOWL_NODE_OPERATOR_TOKEN` | `openssl rand -hex 32`, kept in the platform's secret store |

Flags such as `--poll-ms`, `--stale-after-secs` or `--max-sessions` go after the image name.

**Image.** Build from the repository root with both submodules checked out (`git submodule update
--init crates/inspire adapters/howl`): `docker build -f adapters/howl-node/deploy/Dockerfile -t
howl-node .`

**Volume.** Mount a persistent volume at `/data` (or `HOWL_DATA_DIR`). It holds the table and the
node's key material; a restart resumes from it, and a new volume replays the chain from the
deployment block.

**Endpoint.** EIP-1898 (`eth_call` by block hash), the pool's full log history from the deployment
block, and the state of the newest `--walk-blocks` (64) blocks plus the blocks made during one step.
A pruned endpoint serves; `howl-node check` confirms all three.

**Endpoint calls.** Per new block near the head: its header, its logs by hash and the pool's count, with
one read of the head per `--poll-ms`.

**Sizing.** Measured on a Sepolia pool: the node holds 15 MB, and a list of 400,000 logs about 110 MB
more. Each 2,048 rows add an encoded shard.

**Routes to monitor.** `/howl/v1/health` for the platform's liveness probe, `/howl/v1/ready` for
traffic and alerts, `/howl/v1/status` with the operator token for the freshness and load fields.
