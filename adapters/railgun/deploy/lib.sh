# Shared by deploy.sh, howl.sh and backup.sh; sourced, never run.
# shellcheck shell=bash disable=SC2034  # the constants are read by the scripts that source this

# The image runs as this user, and its volumes are created owned by it.
RAVEN_UID=1500
# Container paths fixed by the image.
DATA_DIR=/srv/raven/data
SECRETS_DIR=/srv/raven/secrets
CONFIG_PATH=$SECRETS_DIR/mainnet.toml
TOKEN_PATH=$SECRETS_DIR/bearer-token
TEMPLATE_PATH=/etc/raven-railgun/mainnet-ppoi.toml
# deploy.sh --template: a host copy of another network's template, such as examples/sepolia-ppoi.toml
# from the tree the image was built from. Empty reads the image's own.
TEMPLATE_FILE=""
# Twice the node's own 15 s stop budget, so docker never kills a final commit.
STOP_TIMEOUT=30
# Debug switch in the respond path: never on a served node.
FORBIDDEN_ENV=(RAVEN_PROFILE_RESPOND)
# Node memory. Five warm boots of the template's first seven instances on a replay of the mainnet
# list peaked at 3,836 to 3,979 MiB resident and settled at 1,998 MiB: each shard holds its columns
# and a packing store of the same size. An eighth, still empty block settled a warm boot 9 MiB
# higher, its 3 s samples peaking at 2,343 MiB against 2,363 for seven. The peak here is the
# measured maximum of five plus 421 MiB (about 10 %). A packing-key seat holds three ring
# polynomials of 16 KiB at any row size, 49 KiB with its containers; the approximate gadget drops
# one, measured at 35.96 KiB. Headroom covers the queries in flight.
NODE_PEAK_MIB=4400
HEADROOM_MIB=1024

# Where the units and files of the running user go.
if ((EUID == 0)); then
  etc=/etc/raven unit_dir=/etc/systemd/system systemctl=(systemctl) wanted_by=multi-user.target
else
  etc=${XDG_CONFIG_HOME:-$HOME/.config}/raven unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
  systemctl=(systemctl --user) wanted_by=default.target
fi

die() { echo "error: $*" >&2; exit 1; }

# One switch for the served parameter set and the seat size it implies; render_config writes it.
APPROXIMATE_PACKING_GADGET=${RAVEN_APPROXIMATE_PACKING_GADGET:-false}
case $APPROXIMATE_PACKING_GADGET in
  false) SEAT_KIB=49 ;;
  true) SEAT_KIB=36 ;;
  *) die "RAVEN_APPROXIMATE_PACKING_GADGET must be true or false, not '$APPROXIMATE_PACKING_GADGET'" ;;
esac

say() { echo "== $*"; }

# A tag can be moved to other bytes; a digest cannot.
require_pinned_image() {
  local ref=$1
  [[ $ref =~ ^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$ || $ref =~ ^sha256:[0-9a-f]{64}$ ]] \
    || die "image '$ref' is not pinned: pass repo@sha256:<digest>, or sha256:<id> for an image loaded with docker load"
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    [[ $ref == *@sha256:* ]] || die "image $ref is not loaded on this host"
    docker pull "$ref" >/dev/null || die "cannot pull $ref"
  fi
  local env
  env=$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$ref")
  for var in "${FORBIDDEN_ENV[@]}"; do
    ! grep -q "^$var=" <<<"$env" || die "image $ref sets $var; refusing to run it"
  done
}

# Refuse a running container that carries a debug switch, whoever started it.
require_clean_container_env() {
  local name=$1 env
  env=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$name")
  for var in "${FORBIDDEN_ENV[@]}"; do
    ! grep -q "^$var=" <<<"$env" || die "container $name has $var set"
  done
}

# A helper container from the node image; its own user unless a -u is passed first.
helper() {
  docker run --rm -i --network none --entrypoint sh "$@"
}

volume_is_empty() {  # volume image
  helper -v "$1:$DATA_DIR:ro" "$2" -c "[ -z \"\$(ls -A $DATA_DIR)\" ]"
}

# Replace exactly one line matching `pattern` (an ERE anchored by the caller), or fail: a
# template that changed shape must stop the deploy rather than ship a half-edited config.
replace_one() {  # text pattern replacement
  local count
  count=$(grep -cE "$2" <<<"$1" || true)
  [[ $count == 1 ]] || die "config template: expected one line matching /$2/, found $count"
  awk -v pat="$2" -v rep="$3" '$0 ~ pat { print rep; next } { print }' <<<"$1"
}

# A docker --memory size (a whole number, optionally k, m, g or t, then b or ib) in whole MiB;
# fails on anything else.
memory_mib() {  # size
  local size=${1,,} n unit
  [[ $size =~ ^([0-9]{1,12})([kmgt]?)(i?b)?$ ]] || return 1
  n=$((10#${BASH_REMATCH[1]})) unit=${BASH_REMATCH[2]}
  case $unit in
    t) echo $((n * 1048576)) ;;
    g) echo $((n * 1024)) ;;
    m) echo "$n" ;;
    k) echo $((n / 1024)) ;;
    *) echo $((n / 1048576)) ;;
  esac
}

# The most the node can hold: the boot peak, every seat of every instance full, and headroom.
worst_case_mib() {  # seats_per_instance instances
  echo $((NODE_PEAK_MIB + ($1 * $2 * SEAT_KIB + 1023) / 1024 + HEADROOM_MIB))
}

# The image's template with the token read from a file, the mirror endpoint and proxy trust set.
# Every step returns on failure: errexit does not reach inside the command substitution callers
# run this in, and a half-edited config must never be written.
render_config() {  # image mirror_endpoint(empty keeps the template's) trusted_cidr(empty: trust none) seats
  local image=$1 endpoint=$2 trusted=$3 seats=$4 cfg
  if [[ -n ${TEMPLATE_FILE:-} ]]; then
    cfg=$(cat -- "$TEMPLATE_FILE") || { echo "error: cannot read $TEMPLATE_FILE" >&2; return 1; }
  else
    cfg=$(docker run --rm --network none --entrypoint cat "$image" "$TEMPLATE_PATH") \
      || { echo "error: cannot read $TEMPLATE_PATH from $image" >&2; return 1; }
  fi
  cfg=$(replace_one "$cfg" '^token = "REPLACE_ME"$' "token_file = \"$TOKEN_PATH\"") || return 1
  if grep -qE '^max_sessions_per_instance = ' <<<"$cfg"; then
    cfg=$(replace_one "$cfg" '^max_sessions_per_instance = [0-9]+$' \
      "max_sessions_per_instance = $seats") || return 1
  else
    cfg=$(replace_one "$cfg" '^[[]global[]]$' "[global]
max_sessions_per_instance = $seats") || return 1
  fi
  if [[ $APPROXIMATE_PACKING_GADGET == true ]]; then
    ! grep -qE '^approximate_packing_gadget *=' <<<"$cfg" \
      || { echo "error: config template sets approximate_packing_gadget itself" >&2; return 1; }
    cfg=$(replace_one "$cfg" '^[[]global[]]$' "[global]
approximate_packing_gadget = true") || return 1
  fi
  if [[ -n $endpoint ]]; then
    cfg=$(replace_one "$cfg" '^mirror_endpoint = "[^"]*"$' "mirror_endpoint = \"$endpoint\"") || return 1
  fi
  if [[ -n $trusted ]]; then
    cfg=$(replace_one "$cfg" '^trust_proxy_header = false$' \
      "trust_proxy_header = true
trusted_proxy_cidrs = [\"$trusted\"]") || return 1
  fi
  printf '%s\n' "$cfg"
}

# Write the config (stdin) into a secrets volume, and mint the token if the volume has none.
# The token is written by the container and never passes through this shell.
install_secrets() {  # volume image
  helper -u "$RAVEN_UID:$RAVEN_UID" -v "$1:$SECRETS_DIR" "$2" -c "
    set -e
    umask 077
    cat > $CONFIG_PATH.new
    mv $CONFIG_PATH.new $CONFIG_PATH
    if [ ! -s $TOKEN_PATH ]; then
      head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $TOKEN_PATH.new
      mv $TOKEN_PATH.new $TOKEN_PATH
    fi
    chmod 600 $CONFIG_PATH $TOKEN_PATH"
}

# An archive backup.sh wrote after a clean stop, unchanged since: its record says so.
check_archive() {  # tar
  local tar=$1 record=$1.clean-stop want got
  [[ -f $tar ]] || die "$tar not found"
  [[ -f $record ]] || die "$record not found: only an archive backup.sh took after a clean stop is installed"
  want=$(awk '$1 == "sha256" { print $2 }' "$record")
  got=$(sha256sum "$tar" | awk '{ print $1 }')
  [[ -n $want && $want == "$got" ]] || die "$tar does not match the checksum in $record"
}

# Unpack a backup.sh archive into an empty data volume, as the node's user.
restore_volume() {  # tar volume image
  local tar=$1 volume=$2 image=$3
  check_archive "$tar"
  # Mounted at the image's own path, so a new volume takes that directory's owner (the node's user).
  docker volume create "$volume" >/dev/null
  volume_is_empty "$volume" "$image" || die "volume $volume is not empty"
  # Root reads the archive whatever its mode, and everything unpacked is handed to the node's user.
  helper -u 0:0 -v "$volume:$DATA_DIR" -v "$(cd "$(dirname "$tar")" && pwd):/in:ro" "$image" \
    -c "tar -xf '/in/${tar##*/}' -C $DATA_DIR && chown -R $RAVEN_UID:$RAVEN_UID $DATA_DIR" \
    || die "unpacking $tar into $volume failed"
}

# One line per mirrored list: state rows_held upstream_rows consecutive_failures. Empty when the
# node does not answer.
feed_lines() {  # port
  curl -s -m 5 "http://127.0.0.1:$1/v1/health/ready" | python3 -c '
import json, sys
try:
    body = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for f in body.get("mirror_feeds", []):
    print(f["state"], f["rows_held"], f["upstream_rows"], f["consecutive_failures"])
' 2>/dev/null || true
}

# Wait until every list is caught up, or `secs` pass. Fails at once if the container stops.
wait_caught_up() {  # container port secs
  local name=$1 port=$2 secs=$3 start lines
  start=$SECONDS
  while :; do
    if [[ $(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null) != true ]]; then
      echo "container $name stopped; its last log lines:" >&2
      docker logs --tail 20 "$name" >&2 2>&1 || true
      return 2
    fi
    lines=$(feed_lines "$port")
    if [[ -n $lines ]] && ! grep -qv '^caught_up ' <<<"$lines"; then
      echo "caught_up after $((SECONDS - start)) s: $lines"
      return 0
    fi
    if ((SECONDS - start >= secs)); then
      echo "not caught up after $secs s: ${lines:-no answer}"
      return 1
    fi
    sleep 1
  done
}

# The proxy's whole config: the Caddyfile beside this file, then every added site.
proxy_config() {  # proxy_name [site file to leave out]
  local site
  cat "$(dirname "${BASH_SOURCE[0]}")/Caddyfile" || return 1
  for site in "$etc/$1-sites"/*.caddy; do
    [[ ! -f $site || $site == "${2:-}" ]] || cat "$site"
  done
}

# The unit that starts the containers at boot, and the timer that runs check.sh every minute.
install_units() {  # name port containers [more Environment= settings for check.sh]
  local name=$1 port=$2 containers=$3 settings=${4:-} alert_env=$etc/$1-alert.env docker_unit=""
  mkdir -p "$etc" "$unit_dir"
  install -m 0755 "$(dirname "${BASH_SOURCE[0]}")/check.sh" "$etc/$name-check.sh"
  if [[ ! -f $alert_env ]]; then
    (umask 077; cat >"$alert_env" <<EOF
# Read by $name-check.sh; see its --help for the thresholds. With no webhook, alerts go to the
# journal only.
RAVEN_ALERT_WEBHOOK=
EOF
    )
  fi
  ((EUID != 0)) || docker_unit=$'After=docker.service\nWants=docker.service'
  cat >"$unit_dir/$name-containers.service" <<EOF
[Unit]
Description=Start the $name node containers at boot
$docker_unit

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v docker) start $containers

[Install]
WantedBy=$wanted_by
EOF
  cat >"$unit_dir/$name-check.service" <<EOF
[Unit]
Description=Check the $name node and send alerts

[Service]
Type=oneshot
Environment=RAVEN_NAME=$name RAVEN_PORT=$port${settings:+ $settings}
EnvironmentFile=$alert_env
ExecStart=$etc/$name-check.sh
EOF
  cat >"$unit_dir/$name-check.timer" <<EOF
[Unit]
Description=Check the $name node every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min

[Install]
WantedBy=timers.target
EOF
  "${systemctl[@]}" daemon-reload
  "${systemctl[@]}" enable "$name-containers.service" >/dev/null 2>&1
  "${systemctl[@]}" enable --now "$name-check.timer" >/dev/null 2>&1
}
