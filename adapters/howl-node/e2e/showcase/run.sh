#!/usr/bin/env bash
# Howl's browser wallet client on the kept local chain, with and without this checkout's node: in Node
# (node.mjs) and in Chromium (browser.mjs).
#
#   run.sh              both must show one account
#   run.sh --red-proof  each planted fault must turn its comparison red, for its own reason
#
# WALLET          a built hisoka-io/darkpool checkout that has the browser client, with `npm ci` run in
#                 packages/wallet-runtime/browser-check (its Vite and Playwright)
# LOCAL_RUN       the out dir of ../local-run.sh
# HOWL_NODE_BIN   a built howl-node
# The client and its wasm must be built (../../client-wasm/scripts/wasm-build.sh, pnpm build in ../../sdk).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ "${1:-}" != --red-proof ]]; then
  node node.mjs && node browser.mjs
  exit
fi

# script, plant, and what each failure must say
proofs=(
  "node|tag|FAIL +the accounts differ in notes, .*balance"
  "node|row|FAIL +first sync is served by the node, not logs: a row found for this wallet does not open to its leaf"
  "node|healthy|FAIL +a node fed another sealed word: never gave up"
  "node|healthy|FAIL +one leaf of the list changed: never gave up"
  "node|healthy|FAIL +a private row with other words than the list names: never gave up"
  "node|healthy|FAIL +a node that accepts and never answers: never gave up"
  "node|healthy|FAIL +a node killed in the middle of the sync: never gave up"
  "node|healthy|FAIL +a node stopped before the sync: never gave up"
  "node|healthy|FAIL +a node far behind the wallet's last transaction: never gave up"
  "node|healthy|FAIL +a node on a fork without the last path: never gave up"
  "browser|tag|FAIL +the accounts differ in notes, .*balance"
  "browser|row|FAIL +served by the node, not logs: a row found for this wallet does not open to its leaf"
  "browser|coep|FAIL +the page is cross-origin isolated"
  "browser|ownfetch|FAIL +served by the node, not logs: the node could not be reached"
)
failed=0
declare -A out
for proof in "${proofs[@]}"; do
  IFS='|' read -r script plant want <<<"$proof"
  key="$script $plant"
  if [[ -z "${out[$key]:-}" ]]; then
    if out[$key]="$(SHOWCASE_PLANT=$plant node "$script.mjs" 2>&1)"; then out[$key]="passed"; fi
  fi
  if grep -qE "$want" <<<"${out[$key]}"; then
    echo "ok    $key: $want"
  else
    echo "FAIL  $key: nothing says '$want'"
    sed 's/^/        /' <<<"${out[$key]}"
    failed=1
  fi
done
exit "$failed"
