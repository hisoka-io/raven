# Changelog

## Unreleased

Breaking:

- Wire version 2: every answer's header is 64 bytes and states `savedLeafCount`, the leaf count of
  the pool's newest saved root (`CheckpointSaved`). This release pairs with a node of wire
  version 2.
- `HowlErrorKind` gains `"NotCheckpointed"`, for a leaf at or past the count a witness is built at,
  and `HowlError` gains `root`, the root at that count.
- `NoteCheck` gains `"unsaved"`: the tree's leaf at or past the saved count, pending until a saved
  root covers it. `"confirmed"` is a note below the saved count.
- `merkleWitness(index)` and `openSigningSession(indices)` build at `state.savedLeafCount`, the
  count of the pool's newest saved root. `merkleWitness(index, count)` and
  `openSigningSession(indices, count)` build at the count given, and a leaf at or past it is
  `NotCheckpointed` on every path. A count past the verified tree is `Stale`.
- `witnessSource` requires `leafCount`. `openWitnessSpend(options)` opens Howl's witness port for one
  spend, every input at the newest saved count.
- `SyncSnapshot` gains `savedLeafCount`; a snapshot from an earlier release loads at 0 and the next
  sync sets it.

Also:

- `sync()` reports `savedLeafCount`, and `state` holds it.
- The witness port takes Howl's `expectedLeafIndex` and confirms the wallet found the commitment
  at that index.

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
