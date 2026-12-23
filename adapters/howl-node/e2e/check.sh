#!/usr/bin/env bash
# Every exit check of the node and its client, one step at a time. Prints PASS or FAIL per step.
#
#   check.sh <step>...      steps: reader row list wallet giveup package showcase live, or all (all but live)
#
# DARKPOOL   a checkout of hisoka-io/darkpool at darkpool.rev, installed (reader, wallet)
# LOCAL_RUN  the out dir of local-run.sh (list, showcase)
# WALLET     a built checkout of hisoka-io/darkpool that has the browser wallet client, with `npm ci` run in
#            packages/wallet-runtime/browser-check (showcase)
# LIVE_NODE  the node to compare with the live pool (live), with LIVE_RPC, an endpoint other than the node's:
#            against its own, a log that endpoint drops goes unseen; and the deployment the node serves:
#            LIVE_POOL, LIVE_KEYSTORE and LIVE_FROM, the block the pool was deployed in
#
# Builds what a step needs from this checkout, unless E2E_BUILT is set. Local ports from E2E_PORT (19020) up to its next twenty.
set -uo pipefail
E2E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOWL="$(cd "$E2E/.." && pwd)"
PORT="${E2E_PORT:-19020}"
export E2E_PORT="$PORT"
TARGET="${CARGO_TARGET_DIR:-$HOWL/target}"
export HOWL_NODE_BIN="${HOWL_NODE_BIN:-$TARGET/release/howl-node}"
OUT="$(mktemp -d)"
PIDS=()
stop() { ((${#PIDS[@]} == 0)) || kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; PIDS=(); }
trap 'stop; rm -rf "$OUT"' EXIT
trap 'exit 1' INT TERM
die() { echo "check.sh: $*" >&2; exit 2; }

need_checkout() {
  [[ -d "${DARKPOOL:-}" ]] || die "$1 needs DARKPOOL"
  [[ "$(git -C "$DARKPOOL" rev-parse HEAD)" == "$(tr -d '[:space:]' <"$E2E/darkpool.rev")" ]] ||
    die "DARKPOOL is not at $(cat "$E2E/darkpool.rev")"
  export DARKPOOL
}
need_run() { [[ -f "${LOCAL_RUN:-}/run.json" ]] || die "$1 needs LOCAL_RUN, the out dir of local-run.sh"; export LOCAL_RUN; }
build_node() { [[ -n "${E2E_BUILT:-}" ]] || cargo build --release --locked --manifest-path "$HOWL/Cargo.toml" -p howl-node; }
build_client() {
  [[ -z "${E2E_BUILT:-}" ]] || return 0
  "$HOWL/client-wasm/scripts/wasm-build.sh" && cd "$HOWL/sdk" && pnpm install --frozen-lockfile && pnpm run build
}
vitest() { (cd "$HOWL/sdk" && pnpm exec vitest run --config tests/vitest.config.ts "$@"); }
field() { jq -r ".$1" "$LOCAL_RUN/run.json"; }

# anvil from a kept state, on $PORT; the hashes of its blocks are the run's own
chain() { # state
  anvil --port "$PORT" --load-state "$1" --silent >"$OUT/anvil.log" 2>&1 &
  CHAIN=$!
  PIDS+=("$CHAIN")
  for _ in $(seq 200); do cast block-number --rpc-url "http://127.0.0.1:$PORT" >/dev/null 2>&1 && return; sleep 0.1; done
  echo "anvil did not start"; return 1
}
swap_chain() { kill "$CHAIN"; wait "$CHAIN" 2>/dev/null; chain "$1"; }
# A reloaded anvil holds the state of its newest block alone, so counts are read only there.
node() { # the endpoint's port
  HOWL_NODE_RPC_URL="http://127.0.0.1:${1:-$PORT}" RUST_LOG=warn "$HOWL_NODE_BIN" --data-dir "$OUT/data" \
    --chain-id 31337 --pool "$(field pool)" --keystore "$(field keystore)" --deployment-block 1 \
    --listen "127.0.0.1:$((PORT + 1))" --poll-ms 100 --walk-blocks 1 >>"$OUT/node.log" 2>&1 &
  NODE=$!
  PIDS+=("$NODE")
}
# until the node is ready at the chain's newest block
caught_up() {
  local head
  for _ in $(seq 600); do
    head=$(cast block-number --rpc-url "http://127.0.0.1:$PORT")
    [[ "$(curl -s "http://127.0.0.1:$((PORT + 1))/howl/v1/ready")" == "ready block=$head head=$head" ]] && return
    sleep 0.1
  done
  echo "the node did not reach block $head"; tail -5 "$OUT/node.log"; return 1
}
compare() {
  command node "$E2E/compare-logs.mjs" --node "http://127.0.0.1:$((PORT + 1))" --rpc "http://127.0.0.1:$PORT" \
    --pool "$(field pool)" --keystore "$(field keystore)" --from 1 "$@"
}

step_reader() {
  need_checkout reader
  python3 "$E2E/topics.py" "$DARKPOOL" "$HOWL/../howl/indexer/src/event.rs" &&
    cargo test --locked --manifest-path "$HOWL/../howl/Cargo.toml" -p howl-indexer
}
step_row() {
  cargo test --locked --manifest-path "$HOWL/../howl/Cargo.toml" -p howl-record &&
    cargo test --locked --manifest-path "$HOWL/Cargo.toml" -p howl-store --test table another_row_layout &&
    build_node && build_client && vitest tests/live.test.ts
}
step_list() {
  need_run list
  build_node && build_client || return
  chain "$LOCAL_RUN/full.json" && node && caught_up && compare --rows all || return
  local full_head
  full_head=$(cast block-number --rpc-url "http://127.0.0.1:$PORT")
  # A fork that lacks the wallet's second path, longer than the chain it replaces.
  swap_chain "$LOCAL_RUN/fork.json" && cast rpc --rpc-url "http://127.0.0.1:$PORT" anvil_mine 0x100 >/dev/null &&
    caught_up && compare --rows all && grep -q reorganised "$OUT/node.log" || return
  # Back to the first chain, and through a restart. Until it has outgrown the fork the node cannot tell it from
  # an endpoint behind, and is not ready.
  swap_chain "$LOCAL_RUN/full.json" || return
  sleep 3
  if [[ "$(curl -s "http://127.0.0.1:$((PORT + 1))/howl/v1/ready")" == ready\ *head="$full_head" ]]; then echo "ready on a shorter chain"; return 1; fi
  cast rpc --rpc-url "http://127.0.0.1:$PORT" anvil_mine 0x200 >/dev/null && caught_up && compare || return
  kill "$NODE"; wait "$NODE" 2>/dev/null
  node && caught_up && compare || return
  # The comparison can fail: a node whose endpoint leaves out one keystore log.
  kill "$NODE"; wait "$NODE" 2>/dev/null
  rm -r "$OUT/data"
  command node "$E2E/drop-log.mjs" "$((PORT + 2))" "http://127.0.0.1:$PORT" "$(field keystore)" &
  PIDS+=("$!")
  sleep 1
  node "$((PORT + 2))" && caught_up || return
  if compare; then echo "the planted fault went unseen"; return 1; fi
}
step_wallet() { need_checkout wallet; build_node && build_client && vitest tests/wallet; }
step_giveup() { build_node && build_client && vitest tests/giving-up.test.ts; }
step_package() {
  build_node && build_client && cd "$HOWL/sdk" && pnpm run check-pack && scripts/browser-smoke.sh &&
    scripts/browser-smoke.sh --red-proof
}
step_showcase() {
  [[ -d "${WALLET:-}" ]] || die "showcase needs WALLET"
  export WALLET
  need_run showcase
  build_node && build_client && "$E2E/showcase/run.sh" && "$E2E/showcase/run.sh" --red-proof
}
step_live() {
  local node="${LIVE_NODE:?LIVE_NODE}" rpc="${LIVE_RPC:?LIVE_RPC}"
  local pool="${LIVE_POOL:?LIVE_POOL}" keystore="${LIVE_KEYSTORE:?LIVE_KEYSTORE}" from="${LIVE_FROM:?LIVE_FROM}"
  curl -fsS "$node/howl/v1/ready" && command node "$E2E/compare-logs.mjs" --node "$node" --rpc "$rpc" --from "$from" \
    --pool "$pool" --keystore "$keystore"
}

(($#)) || die "name a step"
[[ "$1" == all ]] && set -- reader row list wallet giveup package showcase
failed=0
for step in "$@"; do
  declare -F "step_$step" >/dev/null || die "unknown step $step"
  if (trap stop EXIT; "step_$step"); then echo "PASS $step"; else echo "FAIL $step"; failed=1; fi
  stop
done
exit "$failed"
