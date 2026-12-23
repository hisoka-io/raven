#!/usr/bin/env bash
# One full run of Howl's own contracts on a local anvil, by the pool repository's rehearsal: every kind
# of note, a settlement module, a keystore failover and a wallet's path on both sides of it. Keeps the
# chain at its end and, before the second path, as a fork that lacks what the path did.
#
#   local-run.sh <darkpool checkout> <out dir> [port]
#
# Writes <out>/full.json, <out>/fork.json (anvil states) and <out>/run.json (addresses, the wallet's
# throwaway seed). Needs node 20 to 22, anvil, and what the checkout's rehearsal needs beside git: the
# proving keys of its circuits and its prover binary (HOWL_CIRCUITS_DIR, HOWL_CIRCOM_PROVER).
set -euo pipefail
E2E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DARKPOOL="$(cd "${1:?darkpool checkout}" && pwd)"
mkdir -p "${2:?out dir}"
OUT="$(cd "$2" && pwd)"
PORT="${3:-19000}"
PIN="$(tr -d '[:space:]' <"$E2E/darkpool.rev")"
[[ "$(git -C "$DARKPOOL" rev-parse HEAD)" == "$PIN" ]] || { echo "the darkpool checkout is not at $PIN" >&2; exit 1; }

(cd "$DARKPOOL" && npx turbo run build --filter=@hisoka/wallet-runtime... --filter=@hisoka/prover... --concurrency=2)

# The rehearsal stops its chain when it ends, so a copy of it saves the chain first.
scripts="$DARKPOOL/packages/evm-contracts/scripts"
dump() { printf 'cast rpc --rpc-url "$RPC" anvil_dumpState | jq -r . | cut -c3- | xxd -r -p | gunzip >"$WORK/%s"\n' "$1"; }
# The full chain is kept before the rehearsal's last step, which only reads it.
awk -v fork="$(dump fork.json)" -v full="$(dump full.json)" '
  /^client_path 2$/ { print fork; forks++ }
  match($0, /^echo "\[[0-9]+\/[0-9]+\]/) {
    split(substr($0, RSTART + 7, RLENGTH - 8), step, "/")
    if (step[1] == step[2]) { print full; fulls++ }
  }
  { print }
  END { exit !(forks == 1 && fulls == 1) }' "$scripts/rehearse-local.sh" >"$scripts/rehearse-kept.sh"
rm -rf "$OUT/work"
bash "$scripts/rehearse-kept.sh" "$PORT" "$OUT/work"
rm "$scripts/rehearse-kept.sh"

work=$(find "$OUT/work" -maxdepth 1 -name 'work-*')
mv "$work/fork.json" "$work/full.json" "$OUT/"
record="$work/deployments/localhost-latest.json"
jq --arg seed "$(cat "$work/client-seed")" --slurpfile status "$work/client-status.json" \
  '{chainId: 31337, pool: .contracts.darkPool, keystore: .contracts.keystore, seed: $seed, status: $status[0]}' \
  "$record" >"$OUT/run.json"
echo "kept $OUT/full.json, $OUT/fork.json and $OUT/run.json"
