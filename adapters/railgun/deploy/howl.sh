#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=adapters/railgun/deploy/lib.sh
. "$here/lib.sh"

# Sepolia makes a block every 12 s; a missed one doubles the gap.
HEAD_STALL_SECS=300

usage() {
  cat <<EOF
Usage:
  howl.sh --image IMAGE --hostname HOST [options]    install, or upgrade in place
  howl.sh --remove [--delete-data] [--name NAME] [--proxy NAME]
  howl.sh --help

Runs one Howl node (testnet) beside a node deploy.sh installed, behind the same Caddy.

Node       container NAME-node as uid 1500, read-only root, volume NAME-data (table and key
           material), port 127.0.0.1:PORT only, 1 GiB of memory with no swap, restart
           unless-stopped: it ends on a disk error and starts again from what the disk holds,
           and a restart of Docker alone brings it back. Not ready while its endpoint's newest
           block stands still for ${HEAD_STALL_SECS} s. Run it again with a new image to upgrade:
           the volume is kept.
Proxy      once the node is ready, HOST is written to PROXY-sites and Caddy takes the new config
           on a signal, with no restart. deploy.sh serves the same directory, so a later run of
           either script keeps both hosts. A config Caddy refuses changes nothing. HOST needs an
           A record pointing here first, for its certificate. Only the routes a wallet
           uses are public; Caddy answers 404 to the rest.
Alerts     check.sh every minute, thresholds and webhook in NAME-alert.env.
Boot       systemd unit NAME-containers.
Remove     takes HOST out of the proxy, then the units and the container. The site and unit files
           are moved to NAME-removed beside NAME-alert.env. The volume is kept unless
           --delete-data.

Options:
  --image REF       image pinned by digest: repo@sha256:<64 hex>, or sha256:<64 hex> for an
                    image loaded with docker load
  --hostname HOST   the public DNS name Caddy serves the node under
  --env-file FILE   the node's settings, HOWL_* names only, no secrets: docker inspect shows
                    them (default howl-sepolia.env beside this script)
  --name NAME       prefix of container, volume and units (default howl)
  --proxy NAME      deploy.sh's --name for the proxy to join (default raven)
  --port PORT       node port on 127.0.0.1 (default 8645)
  --wait SECS       how long to wait for the node to reach the chain's head (default 600)
EOF
}

image="" hostname="" env_file=$here/howl-sepolia.env name=howl proxy=raven port=8645 wait_secs=600
remove=0 delete_data=0
while (($#)); do
  case $1 in
    --image) image=$2; shift ;;
    --hostname) hostname=$2; shift ;;
    --env-file) env_file=$2; shift ;;
    --name) name=$2; shift ;;
    --proxy) proxy=$2; shift ;;
    --port) port=$2; shift ;;
    --wait) wait_secs=$2; shift ;;
    --remove) remove=1 ;;
    --delete-data) delete_data=1 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done
[[ $name =~ ^[a-z][a-z0-9-]*$ && $proxy =~ ^[a-z][a-z0-9-]*$ ]] \
  || die "--name and --proxy must be lowercase letters, digits and dashes"
[[ $name != "$proxy" ]] || die "--name $name is the first node's; pick another"
[[ $port =~ ^[0-9]+$ && $wait_secs =~ ^[0-9]+$ ]] || die "--port and --wait must be whole numbers"

node=$name-node data=$name-data caddy=$proxy-caddy site=$etc/$proxy-sites/$name.caddy
base=http://127.0.0.1:$port/howl/v1

proxy_runs() { [[ $(docker inspect -f '{{.State.Running}}' "$caddy" 2>/dev/null) == true ]]; }

render_site() {
  cat <<EOF

$hostname {
	@closed not {
		method GET POST OPTIONS
		path /howl/v1/params /howl/v1/session /howl/v1/notes /howl/v1/logs /howl/v1/ready /howl/v1/health
	}
	respond @closed 404
	request_body {
		max_size 2MB
	}
	reverse_proxy 127.0.0.1:$port {
		flush_interval -1
	}
}
EOF
}

reload_proxy() {
  local live=$etc/$proxy-Caddyfile config since logs
  config=$(proxy_config "$proxy")
  # Written in place: the container mounts this inode.
  printf '%s\n' "$config" >"$live"
  proxy_runs || { echo "$caddy is not running; it takes the config when it starts"; return; }
  if docker exec "$caddy" cat /etc/caddy/Caddyfile | cmp -s - "$live"; then
    since=$(date +%s.%N)
    # Not docker kill: any signal it sends cancels the container's restart policy.
    docker exec "$caddy" sh -c 'kill -USR1 1'
    for _ in $(seq 20); do
      logs=$(docker logs --since "$since" "$caddy" 2>&1)
      if [[ $logs == *"successfully reloaded config"* ]]; then
        echo "$caddy reloaded in place"
        return
      fi
      sleep 0.5
    done
  fi
  echo "$caddy did not confirm the reload; restarting it"
  docker restart -t 2 "$caddy" >/dev/null
}

if ((remove)); then
  removed=$etc/$name-removed
  mkdir -p "$removed"
  if [[ -f $site ]]; then
    say "taking $name out of $caddy"
    mv "$site" "$removed/"
    reload_proxy
  fi
  say "removing units and container"
  "${systemctl[@]}" disable --now "$name-check.timer" "$name-containers.service" >/dev/null 2>&1 || true
  for unit in check.timer check.service containers.service; do
    [[ ! -f $unit_dir/$name-$unit ]] || mv "$unit_dir/$name-$unit" "$removed/"
  done
  "${systemctl[@]}" daemon-reload
  if docker inspect "$node" >/dev/null 2>&1; then
    docker stop "$node" >/dev/null
    docker rm "$node" >/dev/null
  fi
  if ((delete_data)) && docker volume inspect "$data" >/dev/null 2>&1; then
    docker volume rm "$data" >/dev/null
    echo "removed, volume $data too"
  else
    echo "removed; a volume $data is kept unless --delete-data"
  fi
  exit 0
fi

((delete_data == 0)) || die "--delete-data needs --remove"
[[ -n $image ]] || die "--image is required (see --help)"
[[ $hostname =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
  || die "--hostname must be one DNS name"
[[ -f $env_file && -r $env_file ]] || die "--env-file $env_file is not a readable file"
allowed='HOWL_(CHAIN_ID|POOL|KEYSTORE|DEPLOYMENT_BLOCK|PARAM_SET|NODE_RPC_URL)'
! grep -qvE "^(#.*|$allowed=.*)?\$" "$env_file" || die "$env_file sets something other than $allowed"
for tool in docker curl; do
  command -v "$tool" >/dev/null || die "$tool is not installed"
done
require_pinned_image "$image"
proxy_runs || die "$caddy is not running; install the first node with deploy.sh"
refusal=$({ proxy_config "$proxy" "$site"; render_site; } \
  | docker exec -i "$caddy" caddy validate --adapter caddyfile --config - 2>&1) \
  || die "$caddy refuses a config with $hostname in it; nothing was changed: ${refusal##*$'\n'}"

say "starting $node"
if docker inspect "$node" >/dev/null 2>&1; then
  docker stop "$node" >/dev/null
  docker rm "$node" >/dev/null
fi
started=$SECONDS
docker run -d --name "$node" \
  --user "$RAVEN_UID:$RAVEN_UID" \
  --publish "127.0.0.1:$port:8645" \
  --volume "$data:/data" \
  --env-file "$env_file" \
  --read-only --tmpfs /tmp:size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 1g --memory-swap 1g \
  --restart unless-stopped \
  --stop-signal SIGTERM --stop-timeout "$STOP_TIMEOUT" \
  --log-opt max-size=50m --log-opt max-file=5 \
  "$image" --head-stall-secs "$HEAD_STALL_SECS" >/dev/null

say "systemd units in $unit_dir"
install_units "$name" "$port" "$node" \
  "RAVEN_READY_PATH=/howl/v1/ready RAVEN_DATA_DIR=/data RAVEN_PROCESS=howl-node RAVEN_MAX_RSS_MB=768"

say "waiting for $node"
until [[ $(curl -s -m 5 -o /dev/null -w '%{http_code}' "$base/ready") == 200 ]]; do
  status=$(docker inspect -f '{{.State.Status}}' "$node" 2>/dev/null || echo missing)
  if [[ $status == exited || $status == dead || $status == missing ]]; then
    docker logs --tail 20 "$node" >&2 || true
    die "$node stopped ($status); the proxy was not changed"
  fi
  if (($(docker inspect -f '{{.RestartCount}}' "$node" 2>/dev/null || echo 0) >= 3)); then
    docker logs --tail 20 "$node" >&2 || true
    docker stop "$node" >/dev/null
    die "$node keeps ending and was stopped; the proxy was not changed"
  fi
  ((SECONDS - started < wait_secs)) || die "$node is not ready after $wait_secs s; it keeps running \
and the proxy was not changed. Run this again once $base/ready answers 200"
  sleep 1
done
echo "ready $((SECONDS - started)) s after start: $(curl -s -m 5 "$base/health")"

say "adding $hostname to $caddy"
mkdir -p "${site%/*}"
render_site >"$site"
chmod 0644 "$site"
reload_proxy
echo "https://$hostname/howl/v1/ready answers once Caddy has the certificate"
