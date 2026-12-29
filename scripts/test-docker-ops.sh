#!/usr/bin/env bash
# 离线回归：在子 shell 中 source 部署脚本，docker/flock 都是本地函数，不会访问守护进程。
set -euo pipefail
cd "$(dirname "$0")/.."
for script in scripts/{install,upgrade,uninstall,docker-start,docker-manage}.sh; do
  bash -n "$script"
done

old=$(printf 'a%.0s' {1..64})
new=$(printf 'b%.0s' {1..64})
digest=sha256:$(printf 'c%.0s' {1..64})
image=ghcr.io/youfak/kuku-relay
export KUKU_RELAY_COMPOSE_FILE=docker-compose.yml KUKU_RELAY_CONTAINER=kuku-relay KUKU_RELAY_VOLUME=kuku-relay-state
export RELAY_MODE=self-hosted KUKU_ADMIN_KEY=fixture-admin-key-only-00000000000000000 KUKU_ADMIN_TOTP_SECRET="" KUKU_ADMIN_SESSION_SECONDS=900 KUKU_RELAY_KEY=fixture-relay-key-only
export RELAY_PUBLIC_IP=127.0.0.1 RELAY_PORT=17690 RELAY_PUBLIC_PORT=17690 RELAY_TLS_CERT_DIR=""
unset RELAY_PROXY_TLS RELAY_TRUST_PROXY RELAY_PUBLIC_URL RELAY_TLS_CERT RELAY_TLS_CERT_PEM RELAY_TLS_KEY RELAY_TLS_KEY_PEM
flock() { :; }
curl() { echo 'unexpected network request' >&3; return 1; }
docker() {
  echo "CALL $*" >&3
  case "$*" in
    "compose -f docker-compose.yml config --format json")
      printf '{"services":{"kuku-relay":{"image":"%s","container_name":"kuku-relay","environment":{"KUKU_RELAY_KEY":"%s","KUKU_ADMIN_KEY":"%s"},"volumes":[{"type":"volume","target":"/data","source":"state"}]}},"volumes":{"state":{"name":"kuku-relay-state"}}}' "$KUKU_RELAY_IMAGE" "$KUKU_RELAY_KEY" "$KUKU_ADMIN_KEY" ;;
    "compose -f docker-compose.yml config --images") echo "$KUKU_RELAY_IMAGE" ;;
    "compose -f docker-compose.yml ps --all "*|ps\ *) echo "$old" ;;
    "compose -f docker-compose.yml ps --quiet "*)
      if [[ "$KUKU_RELAY_IMAGE" == kuku-relay-rollback:* && "$scenario" != rollback ]]; then echo "$old"; else echo "$new"; fi ;;
    "compose -f docker-compose.yml up "*)
      echo "DEPLOY $KUKU_RELAY_IMAGE" >&3
      [[ "$scenario" != unhealthy || "$KUKU_RELAY_IMAGE" == kuku-relay-rollback:* ]] ;;
    "inspect --format {{.Name}} "*) echo /kuku-relay ;;
    "inspect --format {{range .Mounts}}"*) echo kuku-relay-state ;;
    "inspect --format {{.Image}} {{if "*) echo "sha256:${!#} healthy" ;;
    "inspect --format {{.Image}} "*) echo "sha256:$old" ;;
    "inspect --format {{if .State.Health}}"*) if [[ "$scenario" == direct-fail ]]; then echo unhealthy; else echo healthy; fi ;;
    "inspect --format {{index .Config.Labels "*) echo "" ;;
    "inspect --type container "*) return 1 ;;
    "image inspect --format {{range .RepoDigests}}"*) echo "ghcr.io/kukuvm/kuku-relay@sha256:$old" ;;
    "image inspect --format {{.Id}} "*) echo "sha256:$new" ;;
    "image inspect --format {{index .Config.Labels "*) echo '0.1.9.047' ;;
    "image inspect kuku-relay-rollback:"*|"image tag "*|info|stop\ *|start\ *|rename\ *|rm\ *) : ;;
    "buildx imagetools inspect "*) echo "Digest: $digest" ;;
    "pull "*) [[ "$scenario" != *pull-fail ]] ;;
    "create "*) echo "$new" ;;
    "run "*' --version'|"exec "*' --version') echo 'kuku-relay 0.1.9.047' ;;
    *) echo "Unexpected mock invocation: $*" >&3; return 1 ;;
  esac
}

run_case() {
  local scenario=$1 expected=$2 script=$3 result
  shift 3
  export KUKU_RELAY_IMAGE="$image:latest"
  case "$scenario" in
    bad-tag) KUKU_RELAY_IMAGE="$image:v0.1.9.048" ;;
    bad-pin) KUKU_RELAY_IMAGE="$image@sha256:$old" ;;
    direct-*) unset KUKU_RELAY_IMAGE ;;
  esac
  set +e
  trace="$( ( source "scripts/$script.sh" "$@" ) 3>&1 2>&1 )"
  result=$?
  set -e
  [[ "$result" == "$expected" && "$trace" != *"Unexpected mock invocation"* &&
    "$trace" != *"unexpected network"* && "$trace" != *"fixture-"* && "$trace" != *"Import Code"* &&
    "$trace" != *"volume rm"* && "$trace" != *"pull ghcr.io/kukuvm"* ]] ||
    { echo "FAILED: $scenario ($result)"; exit 1; }
  echo "PASS: $scenario"
}

run_case check 0 docker-manage check
[[ "$trace" == *"Registry digest: $digest"* && "$trace" != *"CALL pull"* && "$trace" != *DEPLOY* ]]
run_case update 0 docker-manage update
[[ "$trace" == *"DEPLOY $image@$digest"* && "$trace" == *"Healthy:"* ]]
run_case unhealthy 1 docker-manage update
[[ "$trace" == *"Previous image restored"* && "$trace" == *"DEPLOY kuku-relay-rollback:kuku-relay"* ]]
run_case rollback 0 docker-manage rollback
[[ "$trace" != *"CALL buildx"* && "$trace" != *"CALL pull"* && "$trace" == *"DEPLOY kuku-relay-rollback:kuku-relay"* ]]
for scenario in pull-fail bad-pin bad-tag; do
  run_case "$scenario" 1 docker-manage update
  [[ "$trace" != *DEPLOY* ]]
done
KUKU_RELAY_KEY=kuku_replace_with_your_key run_case placeholder 1 docker-manage update
[[ "$trace" == *non-placeholder* && "$trace" != *"CALL pull"* ]]
KUKU_ADMIN_KEY=short run_case bad-admin 1 docker-manage update
[[ "$trace" == *'Admin requires'* && "$trace" != *'CALL pull'* ]]
run_case direct-update 0 docker-start --upgrade --local
[[ "$trace" == *"pull $image:latest"* && "$trace" == *'KUKU_ADMIN_STATE_FILE=/data/admin.json'* &&
  "$trace" == *'-p 17690:17690/udp'* && "$trace" == *'kuku-relay-state:/data'* ]]
run_case direct-fail 1 docker-start --upgrade --local
[[ "$trace" == *"previous container restarted"* && "$trace" == *"CALL start $old"* ]]
run_case direct-pull-fail 1 docker-start --upgrade --local
[[ "$trace" == *"pull $image:latest"* && "$trace" != *"CALL stop"* && "$trace" != *"CALL create"* ]]

unset RELAY_PUBLIC_PORT
run_case direct-port 0 docker-start --upgrade --port 19090
[[ "$trace" == *"ws://127.0.0.1:19090"* && "$trace" == *"http://127.0.0.1:19090/healthz"* &&
  "$trace" != *"RELAY_PUBLIC_PORT="* ]]
run_case direct-proxy 0 docker-start --upgrade --proxy-tls --trust-proxy --public-ip relay.example.com
[[ "$trace" == *"RELAY_PROXY_TLS=true"* && "$trace" == *"RELAY_TRUST_PROXY=true"* &&
  "$trace" == *"wss://relay.example.com"* && "$trace" == *"https://relay.example.com/healthz"* &&
  "$trace" != *"RELAY_PUBLIC_PORT="* && "$trace" == *"Internal Listen / UDP STUN: 0.0.0.0:17690"* ]]
RELAY_PROXY_TLS=YES run_case direct-ipv6 0 docker-start --upgrade --public-ip 2001:db8::1 --public-port 0
[[ "$trace" == *"https://[2001:db8::1]/healthz"* && "$trace" != *"RELAY_PUBLIC_PORT="* &&
  "$trace" != *"RELAY_TRUST_PROXY=true"* ]]
RELAY_TRUST_PROXY=on run_case direct-custom-port 0 docker-start --upgrade --proxy-tls --public-ip '[::1]' --public-port 9443
[[ "$trace" == *"RELAY_PUBLIC_PORT=9443"* && "$trace" == *"RELAY_TRUST_PROXY=true"* &&
  "$trace" == *"wss://[::1]:9443"* && "$trace" == *"https://[::1]:9443/healthz"* ]]

unset RELAY_PUBLIC_IP
RELAY_PUBLIC_URL=ws://unused.example.com run_case direct-url 0 docker-start --upgrade --public-port 17690 \
  --public-url 'HTTPS://relay.example.com:443/sub/'
[[ "$trace" == *"RELAY_PUBLIC_URL=HTTPS://relay.example.com:443/sub/"* && "$trace" != *"unused.example.com"* &&
  "$trace" == *"wss://relay.example.com/sub"* && "$trace" == *"https://relay.example.com/healthz"* ]]
RELAY_PUBLIC_URL='http://[::1]:80/' run_case direct-url-env 0 docker-start --upgrade
[[ "$trace" == *"ws://[::1]"* && "$trace" == *"http://[::1]/healthz"* ]]
run_case direct-url-v6 0 docker-start --upgrade --public-url 'wss://[2001:db8::1]:8443/sub/'
[[ "$trace" == *"wss://[2001:db8::1]:8443/sub"* && "$trace" == *"https://[2001:db8::1]:8443/healthz"* ]]
for url in 'ws://fixture-user@host' 'https://host/?fixture-query' 'wss://host/#fixture-fragment' \
  'wss://[::1' 'ws://host:65536' 'ws://host:0' 'ws://host\fixture-path' 'wss:///' 'ftp://fixture-host'; do
  run_case direct-bad-url 1 docker-start --upgrade --public-url "$url"
  [[ "$trace" == *"Invalid public URL"* && "$trace" != *"CALL pull"* && "$trace" != *"CALL stop"* ]]
done
echo "All offline Docker checks passed."
