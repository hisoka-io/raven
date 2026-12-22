#!/usr/bin/env bash
# The deploy files' claims about the code they run, checked against the code:
#   1. every cargo build in an adapter Dockerfile passes --locked, so an image is built from the
#      committed Cargo.lock and never a fresh resolve;
#   2. the operator image declares STOPSIGNAL SIGTERM, the signal the node's shutdown handles;
#   3. the Dockerfile's stated stop budget is the node's STOP_BUDGET, and deploy.sh's stop timeout
#      is at least twice it, so docker never kills a final commit;
#   4. the Caddyfile drops a client's cf-connecting-ip, which the node takes as the client
#      address from a trusted proxy;
#   5. deploy.sh publishes the node's port on 127.0.0.1 only;
#   6. the Caddyfile binds IPv4 only (tcp4), since a bare address opens a dual-stack socket;
#   7. deploy.sh's default --memory holds its default worst case for the image template's
#      instances, worst_case_mib in deploy/lib.sh, and --help states that figure; the boot peak
#      there was measured at the template's 512 B rows;
#   8. the Railway image builds the binary exactly as the operator image does (the same build
#      stage) and declares no VOLUME, since Railway attaches its own;
#   9. the Railway service settings (deploy/railway/configure.sh) give the node at least twice
#      STOP_BUDGET between SIGTERM and SIGKILL, and health-check a route the node serves;
#  10. the Railway entrypoint renders both shipped templates to bind 0.0.0.0:$PORT, carry no token
#      source beside RAVEN_BEARER_TOKEN, trust no forwarding header (Railway's edge passes a
#      client's cf-connecting-ip through), and keep every instance's data under the volume;
#  11. RAVEN_APPROXIMATE_PACKING_GADGET is the one switch for the served gadget: unset or false,
#      the entrypoint and deploy/lib.sh render_config write the default config byte for byte; true
#      adds exactly approximate_packing_gadget = true under [global]; and deploy/lib.sh sizes a
#      seat from the same variable, 49 KiB or the approximate set's 36;
#  12. deploy.sh and howl.sh, run against a stub docker, keep both hosts in the proxy whichever runs
#      last; howl.sh leaves the first node and the proxy container alone, runs its container
#      confined, publishes only the wallet's routes and only once ready, changes nothing on a config Caddy refuses, and its
#      --remove gives the first site's config back byte for byte.
# DEPLOY_CHECK_ROOT points it at a copy of the adapter directory (its selftest does).
set -uo pipefail

root=${DEPLOY_CHECK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
failed=0
fail() { echo "check-deploy: $1"; failed=1; }

for dockerfile in "$root"/Dockerfile*; do
  # A RUN continued over several lines is one command; join them before looking for the flag.
  while IFS= read -r run; do
    [[ $run == *--locked* ]] || fail "${dockerfile##*/}: cargo build without --locked: $run"
  done < <(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$dockerfile" | grep -E '^RUN .*cargo (build|install)')
done

grep -qx 'STOPSIGNAL SIGTERM' "$root/Dockerfile" || fail "Dockerfile: no STOPSIGNAL SIGTERM"

budget=$(grep -oE 'const STOP_BUDGET: std::time::Duration = std::time::Duration::from_secs\([0-9]+\)' \
  "$root/cli/src/serve_production_multi.rs" | grep -oE '[0-9]+\)$' | tr -d ')')
timeout=$(grep -oE '^STOP_TIMEOUT=[0-9]+$' "$root/deploy/lib.sh" | cut -d= -f2)
stated=$(grep -oE "^# SIGTERM starts the node's [0-9]+ s stop budget" "$root/Dockerfile" | grep -oE '[0-9]+')
if [[ -z $budget || -z $timeout || -z $stated ]]; then
  fail "could not read STOP_BUDGET (${budget:-none}), STOP_TIMEOUT (${timeout:-none}) or the Dockerfile's stop budget (${stated:-none})"
else
  [[ $stated == "$budget" ]] || fail "Dockerfile states a $stated s stop budget; STOP_BUDGET is $budget s"
  ((timeout >= 2 * budget)) || fail "deploy/lib.sh STOP_TIMEOUT=$timeout is under twice STOP_BUDGET ($budget s)"
fi

grep -qE '^[[:space:]]*header_up -Cf-Connecting-Ip$' "$root/deploy/Caddyfile" \
  || fail "deploy/Caddyfile does not drop a client's cf-connecting-ip"

grep -qE '^[[:space:]]*default_bind tcp4/[^[:space:]]+$' "$root/deploy/Caddyfile" \
  || fail "deploy/Caddyfile does not bind IPv4 only (default_bind tcp4/...)"

for script in deploy.sh howl.sh; do
  publishes=$(grep -oE -- '--publish "[^"]*"' "$root/deploy/$script")
  [[ -n $publishes ]] || fail "deploy/$script publishes no port"
  while IFS= read -r p; do
    [[ -z $p || $p == '--publish "127.0.0.1:'* ]] || fail "deploy/$script publishes beyond loopback: $p"
  done <<<"$publishes"
done

template=$root/examples/mainnet-ppoi.toml
memory=$(grep -oE '^image=.* memory=[0-9]+[a-z]*$' "$root/deploy/deploy.sh" | grep -oE '[0-9]+[a-z]*$')
seats=$(grep -oE '^max_sessions=[0-9]+ ' "$root/deploy/deploy.sh" | grep -oE '[0-9]+')
instances=$(grep -cE '^[[][[]instance[]][]]$' "$template")
grep -qx 'record_size = 512' "$template" \
  || fail "examples/mainnet-ppoi.toml: record_size is not 512, the row size deploy/lib.sh NODE_PEAK_MIB is for"
if [[ -z $memory || -z $seats || $instances == 0 ]]; then
  fail "could not read deploy.sh's default memory (${memory:-none}) or seats (${seats:-none}), or the template's instances ($instances)"
else
  (
    # The help states the default parameter set's figure.
    unset RAVEN_APPROXIMATE_PACKING_GADGET
    # shellcheck source=adapters/railgun/deploy/lib.sh
    . "$root/deploy/lib.sh"
    die() { echo "check-deploy: $*"; exit 1; }
    cap=$(memory_mib "$memory") || die "deploy.sh's default memory $memory does not parse"
    worst=$(worst_case_mib "$seats" "$instances")
    ((worst <= cap)) || die "deploy.sh defaults do not fit: $seats seats x $instances instances need $worst MiB, over the $memory cap"
    grep -qF "The defaults need $worst MiB for the template's $instances instances" "$root/deploy/deploy.sh" \
      || die "deploy.sh --help does not state the defaults' $worst MiB for $instances instances"
  ) || failed=1
fi

railway=$root/deploy/railway
build_stage() { awk '/^FROM /{n++} n==1' "$1"; }
[[ -n $(build_stage "$railway/Dockerfile") && $(build_stage "$root/Dockerfile") == "$(build_stage "$railway/Dockerfile")" ]] \
  || fail "deploy/railway/Dockerfile: its build stage is not the operator Dockerfile's"
! grep -qE '^VOLUME' "$railway/Dockerfile" || fail "deploy/railway/Dockerfile declares a VOLUME"

draining=$(grep -oE '^ +drainingSeconds: [0-9]+,?$' "$railway/configure.sh" | grep -oE '[0-9]+')
if [[ -z $draining || -z $budget ]]; then
  fail "could not read configure.sh drainingSeconds (${draining:-none}) or STOP_BUDGET (${budget:-none})"
else
  ((draining >= 2 * budget)) || fail "configure.sh drainingSeconds=$draining is under twice STOP_BUDGET ($budget s)"
fi
health=$(grep -oE '^ +healthcheckPath: "[^"]+",?$' "$railway/configure.sh" | cut -d'"' -f2)
if [[ -z $health ]] || ! grep -qF ".route(\"$health\"" "$root/http/src/lib.rs"; then
  fail "configure.sh healthcheckPath '${health:-none}' is not a route the node serves"
fi

# The token must not be readable back from Railway, where the account's other members can see it.
sets=$(grep -cE "token_patch '[{]value: " "$railway/configure.sh" || true)
sealed=$(grep -cE "token_patch '[{]value: input, isSealed: true[}]'" "$railway/configure.sh" || true)
if [[ $sets == 0 || $sealed != "$sets" ]] || grep -qE 'name: "RAVEN_BEARER_TOKEN"|RAVEN_BEARER_TOKEN: [$]' "$railway/configure.sh"; then
  fail "configure.sh sets RAVEN_BEARER_TOKEN without sealing it"
fi

# The entrypoint's render for a network; trailing VAR=value words are set for it.
print_railway() {  # network [VAR=value...]
  env -u RAVEN_APPROXIMATE_PACKING_GADGET RAVEN_TEMPLATE_DIR="$root/examples" RAVEN_NETWORK="$1" \
    RAILWAY_VOLUME_MOUNT_PATH=/vol PORT=4321 "${@:2}" sh "$railway/entrypoint.sh" --print-config
}

# Each line one render adds to another, `>`-prefixed; a removed line shows `<`-prefixed.
render_delta() {  # base flipped
  diff <(printf '%s\n' "$1") <(printf '%s\n' "$2") | grep -E '^[<>]'
}

gadget_section() {  # config
  awk '/^[[]/ { section = $0 } /^approximate_packing_gadget = true$/ { print section }' <<<"$1"
}

for net in mainnet sepolia; do
  if ! out=$(print_railway "$net" 2>&1); then
    fail "deploy/railway/entrypoint.sh cannot render $net: $out"
    continue
  fi
  ! grep -qE '^approximate_packing_gadget' <<<"$out" \
    || fail "the default $net render sets approximate_packing_gadget; the default set needs no line"
  [[ $(print_railway "$net" RAVEN_APPROXIMATE_PACKING_GADGET=false 2>&1) == "$out" ]] \
    || fail "the $net render with RAVEN_APPROXIMATE_PACKING_GADGET=false is not the default render"
  if ! on=$(print_railway "$net" RAVEN_APPROXIMATE_PACKING_GADGET=true 2>&1); then
    fail "deploy/railway/entrypoint.sh cannot render $net with the approximate gadget: $on"
  elif [[ $(render_delta "$out" "$on") != '> approximate_packing_gadget = true' || $(gadget_section "$on") != '[global]' ]]; then
    fail "the $net render with RAVEN_APPROXIMATE_PACKING_GADGET=true does not add exactly approximate_packing_gadget = true under [global]"
  fi
  ! print_railway "$net" RAVEN_APPROXIMATE_PACKING_GADGET=yes >/dev/null 2>&1 \
    || fail "deploy/railway/entrypoint.sh accepts RAVEN_APPROXIMATE_PACKING_GADGET=yes"
  [[ $(grep -cx 'bind = "0.0.0.0:4321"' <<<"$out") == 1 ]] \
    || fail "the rendered $net config does not bind 0.0.0.0:\$PORT"
  ! grep -qE '^(token|token_file) = ' <<<"$out" \
    || fail "the rendered $net config carries a token source beside RAVEN_BEARER_TOKEN"
  if [[ $(grep -cE '^trust_proxy_header = ' <<<"$out") != 1 ]] || ! grep -qx 'trust_proxy_header = false' <<<"$out"; then
    fail "the rendered $net config trusts forwarding headers"
  fi
  want=$(grep -cE '^[[][[]instance[]][]]$' "$root/examples/$net-ppoi.toml")
  got=$(grep -cE '^data_dir = "/vol/[^"]+"$' <<<"$out")
  [[ $want -ge 1 && $got == "$want" && $(grep -cE '^data_dir = ' <<<"$out") == "$want" ]] \
    || fail "the rendered $net config keeps $got of $want instances' data under the volume"
done

# deploy/lib.sh under one value of the switch ("unset" leaves it out): its seat size, then
# render_config's output from the mainnet template, which the stub hands it in place of the image's.
lib_under() {  # value
  (
    unset RAVEN_APPROXIMATE_PACKING_GADGET
    [[ $1 == unset ]] || export RAVEN_APPROXIMATE_PACKING_GADGET=$1
    # shellcheck source=adapters/railgun/deploy/lib.sh
    . "$root/deploy/lib.sh"
    docker() { cat "$root/examples/mainnet-ppoi.toml"; }
    echo "$SEAT_KIB"
    render_config image "" "" 1024
  )
}
if ! lib_default=$(lib_under unset 2>&1); then
  fail "deploy/lib.sh render_config cannot render the mainnet template: $lib_default"
else
  for value in false true; do
    if ! lib_flipped=$(lib_under "$value" 2>&1); then
      fail "deploy/lib.sh with RAVEN_APPROXIMATE_PACKING_GADGET=$value: $lib_flipped"
      continue
    fi
    want_kib=49 want_delta=""
    [[ $value == false ]] || want_kib=36 want_delta='> approximate_packing_gadget = true'
    [[ ${lib_flipped%%$'\n'*} == "$want_kib" ]] \
      || fail "deploy/lib.sh SEAT_KIB is ${lib_flipped%%$'\n'*} with RAVEN_APPROXIMATE_PACKING_GADGET=$value, not $want_kib"
    [[ $(render_delta "${lib_default#*$'\n'}" "${lib_flipped#*$'\n'}") == "$want_delta" ]] \
      || fail "deploy/lib.sh render_config with RAVEN_APPROXIMATE_PACKING_GADGET=$value does not ${want_delta:+add exactly approximate_packing_gadget = true}${want_delta:-match the default render}"
  done
  [[ ${lib_default%%$'\n'*} == 49 ]] || fail "deploy/lib.sh SEAT_KIB is ${lib_default%%$'\n'*} with the switch unset, not 49"
  ! lib_under yes >/dev/null 2>&1 || fail "deploy/lib.sh accepts RAVEN_APPROXIMATE_PACKING_GADGET=yes"
fi

two_nodes() (
  bad() { echo "check-deploy: $1"; exit 1; }
  ((EUID != 0)) || bad "run as root, deploy.sh would write to /etc; run this as another user"
  exec </dev/null
  fake=$(mktemp -d "${TMPDIR:-/tmp}/check-deploy.XXXXXX")
  trap 'rm -rf "$fake"' EXIT
  mkdir "$fake/bin" "$fake/up"
  cat >"$fake/bin/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"$FAKE/calls"
last=${*: -1}
case "$1 ${2:-}" in
  "network inspect") echo 172.30.0.1 ;;
  "run --rm") cat >/dev/null ;;
  "run -d") echo "$*" >"$FAKE/up/$4" ;;
  "inspect "*)
    [[ -f $FAKE/up/$last ]] || exit 1
    case $* in *Running*) echo true ;; *Status*) echo running ;; *RestartCount*) cat "$FAKE/restarts" ;; esac ;;
  "rm "*) rm "$FAKE/up/$last" ;;
  "exec "*)
    case $* in
      *"caddy validate"*) cat >/dev/null; [[ ! -f $FAKE/refuse ]] ;;
      *" cat "*) cat "$XDG_CONFIG_HOME/raven/raven-Caddyfile" ;;
    esac ;;
  "logs "*) echo "successfully reloaded config from file" ;;
esac
EOF
  cat >"$fake/bin/curl" <<'EOF'
#!/bin/sh
case "$*" in
  */howl/v1/ready) cat "$FAKE/howl_code" ;;
  */howl/v1/health) echo "ok leaves=3 block=9 shards=1" ;;
  *) echo '{"mirror_feeds":[{"state":"caught_up","rows_held":1,"upstream_rows":1,"consecutive_failures":0}]}' ;;
esac
EOF
  printf '#!/bin/sh\n' >"$fake/bin/systemctl"
  chmod +x "$fake/bin"/*
  export FAKE=$fake XDG_CONFIG_HOME=$fake/config PATH=$fake/bin:$PATH
  printf 200 >"$fake/howl_code"
  echo 0 >"$fake/restarts"
  etc=$fake/config/raven units=$fake/config/systemd/user live=$fake/config/raven/raven-Caddyfile
  image=sha256:$(printf '0%.0s' {1..64})
  first() {
    out=$(bash "$root/deploy/deploy.sh" --image "$image" --hostname first.example --wait 1 \
      --template "$root/examples/sepolia-ppoi.toml" 2>&1) || bad "deploy.sh failed under the stub: $out"
  }
  second() { bash "$root/deploy/howl.sh" --image "$image" --hostname second.example --wait 0 "$@" 2>&1; }

  first
  cmp -s "$live" "$root/deploy/Caddyfile" || bad "deploy.sh alone does not install the Caddyfile as it is"
  cp "$live" "$fake/alone"

  touch "$fake/refuse"
  ! second >/dev/null || bad "howl.sh goes on with a config Caddy refuses"
  rm "$fake/refuse"
  [[ ! -f $fake/up/howl-node ]] || bad "howl.sh starts a node whose config Caddy refuses"
  cmp -s "$live" "$fake/alone" || bad "a config Caddy refuses still changes the proxy"
  echo "PORT=1" >"$fake/extra.env"
  ! second --env-file "$fake/extra.env" >/dev/null || bad "howl.sh takes any variable from --env-file"
  printf 503 >"$fake/howl_code"
  ! second >/dev/null || bad "howl.sh reports a node that is not ready as installed"
  cmp -s "$live" "$fake/alone" || bad "howl.sh publishes a node that is not ready"
  echo 3 >"$fake/restarts"
  : >"$fake/calls"
  ! out=$(second --wait 3) || bad "howl.sh reports a node that keeps ending as installed"
  [[ $out == *"keeps ending"* ]] || bad "howl.sh waits on a node that keeps ending: $out"
  grep -q '^docker stop howl-node$' <(tail -n 1 "$fake/calls") || bad "howl.sh leaves a node that keeps ending running"
  echo 0 >"$fake/restarts"
  printf 200 >"$fake/howl_code"

  : >"$fake/calls"
  out=$(second) || bad "howl.sh failed under the stub: $out"
  [[ $out == *"leaves=3"* ]] || bad "howl.sh does not print the leaf count"
  ! grep -E '^docker kill' "$fake/calls" || bad "howl.sh signals with docker kill, which cancels the restart policy"
  ! grep -E '^docker (stop|rm|restart|run) .*raven-(node|caddy)' "$fake/calls" || bad "howl.sh touches the first node's containers"
  grep -q "kill -USR1 1" "$fake/calls" || bad "howl.sh does not make Caddy take the new config"
  cp "$live" "$fake/both"
  cmp -s -n "$(stat -c %s "$fake/alone")" "$live" "$fake/alone" || bad "howl.sh changes the first site's config"
  for line in 'second.example {' 'respond @closed 404' 'max_size 2MB' 'flush_interval -1' 'reverse_proxy 127.0.0.1:8645 {'; do
    grep -qF "$line" "$live" || bad "the second site has no '$line'"
  done
  routes=$(sed -n '/@closed not {$/,/}$/p' "$live" | tr -d '\t')
  [[ $routes == "@closed not {
method GET POST OPTIONS
path /howl/v1/params /howl/v1/session /howl/v1/notes /howl/v1/logs /howl/v1/ready /howl/v1/health
}" ]] || bad "the second site's public routes are not exactly the wallet's: $routes"
  for flag in '--user 1500:1500' '--read-only' '--cap-drop ALL' '--security-opt no-new-privileges' \
    '--memory 1g --memory-swap 1g' '--restart unless-stopped' '--log-opt max-size=' '--volume howl-data:/data' \
    "$image --head-stall-secs 300"; do
    grep -qF -- "$flag" "$fake/up/howl-node" || bad "howl.sh runs its container without $flag"
  done

  first
  cmp -s "$live" "$fake/both" || bad "a later deploy.sh run drops the second host"
  out=$(second) || bad "a howl.sh rerun failed under the stub: $out"
  cmp -s "$live" "$fake/both" || bad "a howl.sh rerun changes the proxy config"
  grep -q 'start raven-node raven-caddy$' "$units/raven-containers.service" || bad "the first node does not start at boot"
  grep -q 'start howl-node$' "$units/howl-containers.service" || bad "the second node does not start at boot"
  [[ -f $units/raven-check.timer && -f $units/howl-check.timer ]] || bad "a node is not checked every minute"
  grep -q 'RAVEN_READY_PATH=/howl/v1/ready' "$units/howl-check.service" || bad "the second check reads the first node's route"

  : >"$fake/calls"
  out=$(bash "$root/deploy/howl.sh" --remove 2>&1) || bad "howl.sh --remove failed under the stub: $out"
  cmp -s "$live" "$fake/alone" || bad "howl.sh --remove does not give the first site's config back"
  [[ ! -f $fake/up/howl-node && ! -f $units/howl-containers.service && ! -f $units/howl-check.timer ]] \
    || bad "howl.sh --remove leaves its container or units"
  ! grep -E '^docker volume rm' "$fake/calls" || bad "howl.sh --remove deletes the volume unasked"
  [[ -f $fake/up/raven-node && -f $units/raven-check.timer && -f $etc/raven-check.sh ]] \
    || bad "howl.sh --remove takes the first node with it"
)
two_nodes || failed=1

((failed == 0)) && echo "check-deploy: ok"
exit $failed
