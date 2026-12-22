#!/usr/bin/env bash
# Red-proof for check-deploy.sh: each mutation reintroduces one defect in a COPY of the files the
# gate reads, and the gate must fail naming it. The real tree is never written to.
set -uo pipefail

adapter=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
gate=$adapter/scripts/check-deploy.sh
scratch=$(mktemp -d "${TMPDIR:-/tmp}/check-deploy-selftest.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
JOBS=${JOBS:-4}
cases=0

fresh() {  # fresh <copy>
  mkdir -p "$1/cli/src" "$1/http/src" "$1/deploy/railway" "$1/examples"
  cp "$adapter"/Dockerfile* "$1/"
  cp "$adapter/examples/mainnet-ppoi.toml" "$adapter/examples/sepolia-ppoi.toml" "$1/examples/"
  cp "$adapter/cli/src/serve_production_multi.rs" "$1/cli/src/"
  cp "$adapter/http/src/lib.rs" "$1/http/src/"
  cp "$adapter"/deploy/railway/* "$1/deploy/railway/"
  cp "$adapter/deploy/lib.sh" "$adapter/deploy/Caddyfile" "$adapter/deploy/deploy.sh" \
    "$adapter/deploy/howl.sh" "$adapter/deploy/howl-sepolia.env" "$adapter/deploy/check.sh" "$1/deploy/"
}

run_gate() { DEPLOY_CHECK_ROOT=$1 "$gate" 2>&1; }

mutate() {  # mutate <copy> <label> <text the gate must print> <file> <sed expression>
  local copy=$1 label=$2 want=$3 file=$1/$4 out
  fresh "$copy"
  sed -i -e "$5" "$file"
  if cmp -s "$file" "$adapter/$4"; then
    echo "FAIL $label: the mutation changed nothing"
  elif out=$(run_gate "$copy"); then
    echo "FAIL $label: the gate passed"
  elif [[ $out != *"$want"* ]]; then
    echo "FAIL $label: the gate failed without naming it: $out"
  else
    echo "ok   $label"
  fi
}

expect() {  # expect <label> <text the gate must print> <file> <sed expression>; $JOBS at a time
  while (($(jobs -rp | wc -l) >= JOBS)); do wait -n; done
  cases=$((cases + 1))
  mutate "$scratch/$cases" "$@" >"$scratch/$cases.out" &
}

fresh "$scratch/clean"
if out=$(run_gate "$scratch/clean"); then echo "ok   clean copy passes"; else echo "FAIL clean copy: $out"; exit 1; fi

expect "cargo build without --locked" "without --locked" Dockerfile.ppoi-replay 's/ --locked//'
expect "no STOPSIGNAL" "no STOPSIGNAL SIGTERM" Dockerfile '/^STOPSIGNAL SIGTERM$/d'
expect "stale stop bound in the Dockerfile" "could not read" Dockerfile \
  "s/^# SIGTERM starts the node's [0-9]* s stop budget.*/# Shutdown can wait 5 s per instance./"
expect "STOP_BUDGET moved" "STOP_BUDGET is 12 s" cli/src/serve_production_multi.rs \
  '/const STOP_BUDGET/s/from_secs([0-9]*)/from_secs(12)/'
expect "stop timeout too short" "under twice STOP_BUDGET" deploy/lib.sh 's/^STOP_TIMEOUT=30$/STOP_TIMEOUT=10/'
expect "cf-connecting-ip passed through" "cf-connecting-ip" deploy/Caddyfile '/header_up -Cf-Connecting-Ip/d'
expect "Caddy on a dual-stack socket" "IPv4 only" deploy/Caddyfile 's/default_bind tcp4\//default_bind /'
expect "port published on every address" "beyond loopback" deploy/deploy.sh \
  's/--publish "127.0.0.1:/--publish "0.0.0.0:/'
expect "default seats past the memory cap" "do not fit" deploy/deploy.sh 's/^max_sessions=1024 /max_sessions=999999 /'
expect "default memory cap too small" "do not fit" deploy/deploy.sh 's/ memory=10g$/ memory=4g/'
expect "seat size changed, help figure not" "does not state" deploy/lib.sh 's/^  false) SEAT_KIB=49 ;;$/  false) SEAT_KIB=98 ;;/'
expect "seat size does not follow the gadget switch" "SEAT_KIB is 49 with RAVEN_APPROXIMATE_PACKING_GADGET=true" \
  deploy/lib.sh 's/^  true) SEAT_KIB=36 ;;$/  true) SEAT_KIB=49 ;;/'
expect "lib.sh accepts any switch value" "accepts RAVEN_APPROXIMATE_PACKING_GADGET=yes" deploy/lib.sh \
  's/^  true) SEAT_KIB=36 ;;$/  *) SEAT_KIB=36 ;;/'
expect "render_config ignores the gadget switch" "render_config with RAVEN_APPROXIMATE_PACKING_GADGET=true" \
  deploy/lib.sh 's/^  if \[\[ \$APPROXIMATE_PACKING_GADGET == true \]\]; then$/  if false; then/'
expect "entrypoint ignores the gadget switch" "RAVEN_APPROXIMATE_PACKING_GADGET=true does not add" \
  deploy/railway/entrypoint.sh '/^approximate_packing_gadget = true" ;;$/s/^approximate/# approximate/'
# shellcheck disable=SC2016
expect "entrypoint changes the default render" "the default mainnet render sets approximate_packing_gadget" \
  deploy/railway/entrypoint.sh 's/^    false) ;;$/    false) global="$global\
approximate_packing_gadget = false" ;;/'
expect "entrypoint accepts any switch value" "accepts RAVEN_APPROXIMATE_PACKING_GADGET=yes" \
  deploy/railway/entrypoint.sh 's/^    false) ;;$/    false | yes) ;;/'
expect "boot peak changed, help figure not" "does not state" deploy/lib.sh 's/^NODE_PEAK_MIB=4400$/NODE_PEAK_MIB=2048/'
expect "seat size for another row" "record_size is not 512" examples/mainnet-ppoi.toml \
  's/^record_size = 512$/record_size = 1024/'
# shellcheck disable=SC2016  # sed expressions, not shell
expect "an instance past the template's count" "does not state" examples/mainnet-ppoi.toml \
  '$a [[instance]]'
expect "Railway build stage drifted" "build stage" deploy/railway/Dockerfile 's/ --locked//'
# shellcheck disable=SC2016  # sed expressions, not shell
expect "Railway image declares a VOLUME" "declares a VOLUME" deploy/railway/Dockerfile \
  '$a VOLUME ["/srv/raven/data"]'
expect "Railway drain under the stop budget" "under twice STOP_BUDGET" deploy/railway/configure.sh \
  's/^\( *drainingSeconds:\) 30,$/\1 20,/'
expect "Railway health check on a route the node lacks" "not a route" deploy/railway/configure.sh \
  's|^\( *healthcheckPath:\) .*|\1 "/v1/health/alive",|'
expect "entrypoint keeps the template token" "token source" deploy/railway/entrypoint.sh \
  '/REPLACE_ME"\$. ""$/d'
# shellcheck disable=SC2016
expect "entrypoint binds a fixed port" "does not bind" deploy/railway/entrypoint.sh \
  's/0.0.0.0:\$port/0.0.0.0:8080/'
expect "a template that trusts forwarding headers" "trusts forwarding headers" examples/sepolia-ppoi.toml \
  's/^trust_proxy_header = false$/trust_proxy_header = true/'
expect "template bind reshaped" "cannot render sepolia" examples/sepolia-ppoi.toml 's/^bind = /bind  = /'
expect "a data dir off the volume" "cannot render mainnet" examples/mainnet-ppoi.toml \
  's|^data_dir = "/srv/raven/data/ppoi-paths-ofac-6"|data_dir = "/var/lib/ofac-6"|'
expect "Railway token set unsealed" "without sealing" deploy/railway/configure.sh \
  "0,/isSealed: true}'/s//isSealed: false}'/"
# shellcheck disable=SC2016
expect "Railway token set by a plain upsert" "without sealing" deploy/railway/configure.sh \
  '$a jq -n --arg v x '"'"'{i: {name: "RAVEN_BEARER_TOKEN", value: $v}}'"'"' | gql'

expect "second node published on every address" "howl.sh publishes beyond loopback" deploy/howl.sh \
  's/--publish "127.0.0.1:/--publish "0.0.0.0:/'
# shellcheck disable=SC2016
expect "deploy.sh drops the added sites" "a later deploy.sh run drops the second host" deploy/deploy.sh \
  's|^  proxy_config "$name" .*|  install -m 0644 "$here/Caddyfile" "$etc/$name-Caddyfile"|'
# shellcheck disable=SC2016
expect "howl.sh skips the config check" "goes on with a config Caddy refuses" deploy/howl.sh \
  's/^  || die "$caddy refuses .*/  || true/'
expect "howl.sh takes any variable" "takes any variable" deploy/howl.sh '/^! grep -qvE /d'
# shellcheck disable=SC2016
expect "howl.sh publishes before ready" "publishes a node that is not ready" deploy/howl.sh \
  's/^say "starting $node"$/mkdir -p "${site%\/*}"; render_site >"$site"; reload_proxy/'
expect "howl.sh restarts the proxy" "touches the first node's containers" deploy/howl.sh \
  's/kill -USR1 1/true/; s/"successfully reloaded config"/"never"/; s/sleep 0.5/true/'
# shellcheck disable=SC2016
expect "howl.sh signals with docker kill" "cancels the restart policy" deploy/howl.sh \
  's/^    docker exec "$caddy" sh -c .*/    docker kill -s USR1 "$caddy"/'
expect "an extra route let through" "not exactly the wallet's" deploy/howl.sh \
  's|^\(\t*path /howl/v1/params .*\)$|\1 /howl/v1/status|'
expect "an extra method let through" "not exactly the wallet's" deploy/howl.sh 's/method GET POST OPTIONS$/& DELETE/'
expect "closed routes not refused" "no 'respond @closed 404'" deploy/howl.sh '/respond @closed 404/d'
expect "body cap dropped" "no 'max_size 2MB'" deploy/howl.sh '/max_size 2MB/d'
expect "responses buffered" "no 'flush_interval -1'" deploy/howl.sh '/flush_interval -1/d'
expect "second node with swap" "without --memory 1g" deploy/howl.sh 's/ --memory-swap 1g//'
expect "second node left down by a Docker restart" "without --restart unless-stopped" deploy/howl.sh \
  's/--restart unless-stopped/--restart on-failure:5/'
# shellcheck disable=SC2016
expect "second node serves behind a stuck endpoint" "head-stall-secs 300" deploy/howl.sh \
  's/ --head-stall-secs "$HEAD_STALL_SECS"//'
expect "second node restarting for ever" "waits on a node that keeps ending" deploy/howl.sh 's/ >= 3))/ >= 99))/'
expect "second node with a writable root" "without --read-only" deploy/howl.sh 's/--read-only //'
expect "second node keeps capabilities" "without --cap-drop ALL" deploy/howl.sh 's/--cap-drop ALL //'
# shellcheck disable=SC2016
expect "second node not started at boot" "does not start at boot" deploy/lib.sh \
  's/^ExecStart=.* start $containers$/ExecStart=true start raven-node raven-caddy/'
expect "second node checked on the first's route" "reads the first node's route" deploy/howl.sh \
  's|RAVEN_READY_PATH=/howl/v1/ready ||'
# shellcheck disable=SC2016
expect "remove leaves the host in the proxy" "does not give the first site's config back" deploy/howl.sh \
  's|^    mv "$site" "$removed/"$|    true|'
expect "remove deletes the volume" "deletes the volume unasked" deploy/howl.sh \
  's/^  if ((delete_data)) \&\&/  if/'

wait
failed=0
for ((i = 1; i <= cases; i++)); do
  cat "$scratch/$i.out"
  grep -q '^ok ' "$scratch/$i.out" || failed=1
done
exit $failed
