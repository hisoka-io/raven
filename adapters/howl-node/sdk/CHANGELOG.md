# Changelog

## Unreleased

- `read` throws when a note found for the wallet does not open to its leaf with the words the node
  served, so the wallet reads plain logs. A payer can seal a note that way too: a wallet has to leave
  the notes its plain logs hold apart out of the `heldApart` it returns, or it stays on plain logs.

## 0.1.0-alpha.4

- One private read asks for at most 8 rows, or 4 with the key in the request, so each fits the 64 KiB
  a mixnet exit takes. More rows are read in several requests.

## 0.1.0-alpha.3

- Sources that start together in one page load the `-web` build once and share it.
- `close()` always leaves a source ready for its next read, with a new key.

## 0.1.0-alpha.2

This release reads the pool that runs on Sepolia, and pairs with a node that serves its log list
(`GET /howl/v1/logs`) and with the wasm packages at `0.1.0-alpha.2`.

- `RavenHistorySource` is the package's one entry: `read({ minBlock, build, restore })` runs the
  wallet's own reader and restore over the node's public logs, reads the rows the restore names
  privately, and returns the history, the restored account and the block both are of.
- `read` throws a short reason when the node is stopped, slow, busy or behind, and what `build`
  throws. Every wait is a setting, and `waits.totalMs` bounds one whole read.
- `fetch` and `wasmBytes` carry every request and load the wasm, so the page's own `fetch` stays unused.
- `onExchange` reports every exchange: route, bytes up, bytes down, time and status.
- Every private row, kept ones too, must hold the words the list names for its note.
- `openedRows()` and the `openedRows` option keep rows across page loads.
- It replaces `RavenHowlSource`, the tag-prefix feed, the Merkle witnesses, the multisig scan and the
  `DiscoverySource` and `MerkleWitnessSource` ports: the wallet's restore builds all of it from logs.
- The wasm packages export `HowlClient` and `HowlBatch`, and are 105 kB gzipped.

## 0.1.0-alpha.1

The first published release. It pairs with `@hisoka-io/howl-client-wasm`,
`@hisoka-io/howl-client-wasm-bundler` and `@hisoka-io/howl-client-wasm-web` `0.1.0-alpha.1`; any one
of the three is the peer.

- The public tag-prefix feed scanned on the device, private cell reads by PIR on parameter sets 1
  and 2, Merkle paths at a chosen leaf count, and the multisig scan and signing session.
- Three builds of the wasm: Node, `-bundler` for a bundled page, and `-web` with `initSync` for a
  Manifest V3 service worker. The package itself runs on `fetch`, `AbortSignal.timeout` and
  `TextDecoder`, with no Node built-in.
- `discoverySource(source)` answers Howl's `DiscoverySource`, and `witnessSource(options)` its
  `MerkleWitnessSource`, keyed by the note's commitment. A witness is refused for a commitment the
  wallet did not find, a tree leaf that is not that commitment, and a root the pool does not know.
- A sync reads a short tail of the feed and the newest block again (`SYNC_CURSOR_GRANULE`), at
  most 2,394 bytes more when nothing is new. The rows and leaves read again must match the ones
  held: other rows there are followed by a rewind. A node behind the held count is
  `Stale` when its tree agrees with the verified one, and a rewind otherwise.
- After a rewind, the cells read before are kept when the completed sync brings back every feed
  row and tree leaf held unchanged. Otherwise the next private read reads all of them again. One
  rewind costs at most two full re-reads and one sync, however far the chain moved.
- `fetchNotes` sends the same requests whatever the asked positions are against the count: a
  position at or past `state.leafCount` takes a slot and answers a record that opens to nothing
  (`missRecord(field, leafIndex)`, `commitmentPrefix` all zero). A source with no leaves yet syncs
  once before its first read.
- `confirmNote` sends no request: a record whose block the client does not hold, or whose
  position is at or past `state.leafCount`, answers `"unconfirmed"` until a later sync or the
  spend-time witness.
- `sideEffects: false`; the package ships its LICENSE and this changelog.
