#!/usr/bin/env bash
# Remakes every test vector that comes from Howl's own code, here and in adapters/howl, from the checkout pinned in
# darkpool.rev and the chain local-run.sh kept of it:
#
#   regenerate-vectors.sh <darkpool checkout> <out dir of local-run.sh> [port]
#
# The Poseidon2 constants and corpora, the three chains of logs, the wallet's tree roots and the client package's
# fixtures. Pinned answers are literals in the tests named at the end: run those tests and move them by hand.
# Needs node 20 to 22, anvil, cast, jq and cargo.
set -euo pipefail
E2E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOWL="$(cd "$E2E/.." && pwd)"
DARKPOOL="$(cd "${1:?darkpool checkout}" && pwd)"
RUN="$(cd "${2:?out dir of local-run.sh}" && pwd)"
PORT="${3:-19020}"
PIN="$(tr -d '[:space:]' <"$E2E/darkpool.rev")"
[[ "$(git -C "$DARKPOOL" rev-parse HEAD)" == "$PIN" ]] || { echo "the darkpool checkout is not at $PIN" >&2; exit 1; }
[[ -f "$RUN/full.json" && -f "$RUN/run.json" ]] || { echo "$RUN holds no kept run" >&2; exit 1; }

anvil --port "$PORT" --load-state "$RUN/full.json" --silent &
CHAIN=$!
trap 'kill "$CHAIN" 2>/dev/null || true; wait 2>/dev/null || true' EXIT
rpc="http://127.0.0.1:$PORT"
for _ in $(seq 200); do cast block-number --rpc-url "$rpc" >/dev/null 2>&1 && break; sleep 0.1; done
"$HOWL/../howl/regenerate-vectors.sh" "$DARKPOOL" "$rpc" "$(jq -r .pool "$RUN/run.json")" "$(jq -r .keystore "$RUN/run.json")"
kill "$CHAIN"

"$HOWL/../howl/indexer/tests/generators/in-wallets.sh" "$DARKPOOL" "$HOWL/wire/tests/generators/wallet-tree.test.ts" \
  "$HOWL/wire/tests/vectors/wallet_tree.rs"
HOWL_CLIENT_WRITE_FIXTURES=1 cargo test --locked --manifest-path "$HOWL/client-wasm/Cargo.toml" --test node \
  the_package_fixtures_are_what_the_node_serves

echo "vectors remade from darkpool $PIN. Pinned answers to move if they changed:"
echo "  node/tests/pins.rs (cargo test -p howl-node --test pins prints the new values)"
