# Changelog

## Unreleased

Pairs with a node of wire version 2; a node of version 1 is refused.

Breaking:

- `NoteCheck` gains `"unsaved"`, and `"confirmed"` now means a note below the saved count. A caller
  that reads anything other than `"unconfirmed"` as settled must handle `"unsaved"` as pending.
- `merkleWitness(index, count)` and `openSigningSession(indices, count)` refuse a leaf at or past
  the count with `NotCheckpointed`, as `witnessSource` does, where they threw `RangeError`.

- Every answer's header is 64 bytes and states `savedLeafCount`, the leaf count of the pool's newest
  saved root (`CheckpointSaved`). `sync()` reports it and `state` holds it; a snapshot stores it.
- `merkleWitness(index)` syncs once, whatever the index, and builds at `state.savedLeafCount`, the
  count of the pool's newest saved root. A note at or past it throws a `HowlError` of kind
  `NotCheckpointed` until the pool saves a root over it. `merkleWitness(index, leafCount)` builds at
  the count given, as before.
- `confirmNote` answers `"unsaved"` for the tree's leaf at or past the saved count: on chain, under
  no saved root yet.
- A sync that finds the saved count lower than before reads on as after a rewind (`rewoundTo`), or
  is `Stale` from a node behind the verified block.
- `witnessSource` builds at that count and refuses a note no saved root covers the same way; it
  takes Howl's `expectedLeafIndex` and refuses a commitment the wallet found at another index. A
  port holds the count of its first witness for every later one, or the `leafCount` it is given:
  one port per spend.
- A witness sends the same requests whatever the leaf: one sync without a count, then the leaf's
  own block and the count's block when not held.
- `openSigningSession` defaults to the saved count and refuses a note past it.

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
