#!/usr/bin/env bash
set -euo pipefail

set +x
IMAGE_NAME="${KUKU_RELAY_IMAGE:-ghcr.io/youfak/kuku-relay:latest}"
CONTAINER_NAME="${KUKU_RELAY_CONTAINER:-kuku-relay}"
STATE_VOLUME="${KUKU_RELAY_VOLUME:-kuku-relay-state}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

USE_PULL=1
UPGRADE=0
LOCAL_ONLY=0
UNINSTALL_MODE=0
PURGE_IMAGE=0
CLI_SELF_HOSTED=0
CLI_NO_AUTO_UPDATE=0
CLI_PROXY_TLS=0
CLI_TRUST_PROXY=0
CLI_PORT=""
CLI_PUBLIC_PORT=""
CLI_PUBLIC_IP=""
CLI_PUBLIC_URL=""
CLI_KEY=""
SHOW_KEY=0
CLI_ENROLL_TOKEN=""
CLI_CLOUD_URL=""
CLI_TLS_CERT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p) CLI_PORT="${2:-}"; shift 2 ;;
    --public-port) CLI_PUBLIC_PORT="${2:-}"; shift 2 ;;
    --public-ip) CLI_PUBLIC_IP="${2:-}"; shift 2 ;;
    --public-url) CLI_PUBLIC_URL="${2:-}"; shift 2 ;;
    --proxy-tls) CLI_PROXY_TLS=1; shift ;;
    --trust-proxy) CLI_TRUST_PROXY=1; shift ;;
    --key|--access-key|-k) CLI_KEY="${2:-}"; shift 2 ;;
    --enroll-token) CLI_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --cloud-url) CLI_CLOUD_URL="${2:-}"; shift 2 ;;
    --tls-cert-dir) CLI_TLS_CERT_DIR="${2:-}"; shift 2 ;;
    --self-hosted) CLI_SELF_HOSTED=1; shift ;;
    --no-auto-update) CLI_NO_AUTO_UPDATE=1; shift ;;
    --pull) USE_PULL=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --build) USE_PULL=0; shift ;;
    --local) LOCAL_ONLY=1; shift ;;
    --uninstall|--remove|--down) UNINSTALL_MODE=1; shift ;;
    --keep-data|--keep-config) shift ;;
    --purge|--purge-image) PURGE_IMAGE=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: docker-start.sh [OPTIONS]

Options:
  --port, -p <PORT>          Host/container TCP+UDP listen port
  --public-port <EXT_PORT>   External NAT/proxy port shown in Server URL (defaults to 443 with --proxy-tls, else --port)
  --public-ip <HOST>         Explicit public IP or domain name shown in Server URL
  --public-url <URL>         Public ws(s):// or http(s):// URL (overrides public host/port in the banner)
  --proxy-tls                TLS is terminated by a reverse proxy (defaults external port to 443)
  --trust-proxy              Honor forwarded IP headers from trusted local proxies
  --self-hosted              Run/switch strictly into Private Self-Hosted Mode (preserves volume)
  --key, -k <ACCESS_KEY>     Shared Access Key >= 8 chars for Self-Hosted Mode (default: auto-generated)
  --enroll-token <TOKEN>     Single-use enrollment token for Community Contributed Mode (-v kuku-relay-state:/data)
  --cloud-url <URL>          Control plane URL for --enroll-token (default: https://control-remote.kukuvm.com)
  --tls-cert-dir <HOST_DIR>  Mount host TLS cert directory read-only to /certs with 30s auto hot-reload
  --no-auto-update           Lock auto-update OFF inside container (-e RELAY_AUTO_UPDATE=false)
  --pull                     Pull KUKU_RELAY_IMAGE (default: ghcr.io/youfak/kuku-relay:latest)
  --build                    Explicitly build the local Dockerfile instead of pulling
  --upgrade                  Replace an existing non-Compose container; provide all original settings
  --local                    Prefer local LAN IP instead of querying public IP
  --uninstall, --remove, --down
                             Stop and remove the container only (volume retained)
  --keep-data                With --uninstall, preserve Docker volume kuku-relay-state
  --purge-image              With --uninstall, also remove local Docker image(s)
  --help, -h                 Show help

Optional management: KUKU_ADMIN_KEY, KUKU_ADMIN_TOTP_SECRET, KUKU_ADMIN_SESSION_SECONDS,
KUKU_ADMIN_STATE_FILE (default /data/admin.json). Use docker-manage.sh for Compose.
Use environment variables instead of passing secrets on the command line.
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

DOCKER_NAME_RE='^[A-Za-z0-9][A-Za-z0-9_.-]*$'
if [[ ! "$CONTAINER_NAME" =~ $DOCKER_NAME_RE ]] || [[ ! "$STATE_VOLUME" =~ $DOCKER_NAME_RE ]]; then
  echo "ERROR: Invalid Docker container or volume name." >&2
  exit 1
fi

die() { echo "ERROR: $*" >&2; exit 1; }
[[ "$USE_PULL" == 1 ]] || IMAGE_NAME="${KUKU_RELAY_IMAGE:-kuku-relay:local}"
[[ "$IMAGE_NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:/-]*(@sha256:[a-f0-9]{64})?$ ]] || die "Invalid Docker image reference."
docker info >/dev/null || die "Docker CLI or daemon unavailable."
EXISTING="$(docker ps -aq --no-trunc --filter "name=^/${CONTAINER_NAME}$")"
if [[ -n "$EXISTING" ]]; then
  [[ "$EXISTING" =~ ^[0-9a-f]{64}$ ]] || die "Expected a single Docker container."
  [[ "$(docker inspect --format '{{.Name}}' "$EXISTING")" == "/$CONTAINER_NAME" ]] || die "Unexpected container name."
  project="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$EXISTING")"
  [[ -z "$project" || "$project" == '<no value>' ]] || die "Compose-managed container; use docker-manage.sh."
fi

if [[ "$UNINSTALL_MODE" -eq 1 ]]; then
  REMOVED_ANY=0
  if [[ -n "$EXISTING" ]]; then
    docker rm -f "$EXISTING" >/dev/null
    echo "Removed Docker container: ${CONTAINER_NAME}"
    REMOVED_ANY=1
  fi
  echo "Docker state volume is retained: ${STATE_VOLUME}"
  if [[ "$PURGE_IMAGE" -eq 1 ]] && docker image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
    docker image rm "$IMAGE_NAME" >/dev/null
    echo "Removed Docker image: $IMAGE_NAME"
    REMOVED_ANY=1
  fi
  if [[ "$REMOVED_ANY" -eq 0 ]]; then
    echo "No kuku-relay Docker container found."
  else
    echo "kuku-relay Docker uninstall complete."
  fi
  exit 0
fi

if [[ "$CLI_SELF_HOSTED" -eq 1 && -n "$CLI_ENROLL_TOKEN" ]]; then
  echo "ERROR: --self-hosted and --enroll-token cannot be used together." >&2
  exit 1
fi

reject_newlines() {
  local val="$1" label="$2"
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
    echo "ERROR: Invalid ${label} (control/newline characters are forbidden)." >&2
    exit 1
  fi
}

validate_port() {
  local val="$1" label="$2"
  local re='^[0-9]+$'
  reject_newlines "$val" "$label"
  if [[ ! "$val" =~ $re ]] || (( 10#$val < 1 || 10#$val > 65535 )); then
    echo "ERROR: Invalid ${label} '${val}' (expected 1..65535)." >&2
    exit 1
  fi
}

validate_enroll_token() {
  local val="$1"
  local re='^[A-Za-z0-9._:-]+$'
  reject_newlines "$val" "enroll token"
  if (( ${#val} < 8 || ${#val} > 256 )) || [[ ! "$val" =~ $re ]]; then
    echo "ERROR: Invalid enroll token (expected 8..256 ASCII chars matching [A-Za-z0-9._:-])." >&2
    exit 1
  fi
}

validate_cloud_url() {
  local val="$1"
  local re_std='^https?://[A-Za-z0-9.:/_-]+$'
  local re_v6_loop='^http://\[::1\](:[0-9]{1,5})?(/[A-Za-z0-9.:/_-]*)?$'
  local re_http_loop='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/|$)'
  reject_newlines "$val" "cloud URL"
  if [[ ! "$val" =~ $re_std && ! "$val" =~ $re_v6_loop ]]; then
    echo "ERROR: Invalid cloud URL '${val}'." >&2
    exit 1
  fi
  if [[ "$val" == http://* && ! "$val" =~ $re_http_loop ]]; then
    echo "ERROR: Insecure cloud URL '${val}': https:// is required unless host is loopback." >&2
    exit 1
  fi
}

validate_public_ip() {
  local val="$1"
  local re='^[][A-Za-z0-9.:-]*$'
  reject_newlines "$val" "public IP/host"
  if (( ${#val} > 255 )) || [[ ! "$val" =~ $re ]]; then
    echo "ERROR: Invalid public IP/host '${val}'." >&2
    exit 1
  fi
}

is_truthy() {
  local raw
  raw="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
  case "$raw" in
    1|true|yes|on) return 0 ;;
    *) return 1 ;;
  esac
}

# 公网 URL 会进入启动信息和导入码。拒绝凭据、查询和片段，错误不回显原文。
resolve_public_endpoints() {
  local host="$PUBLIC_IP" port="$RAW_PUBLIC_PORT" suffix="" tls="$PROXY_TLS"
  if [[ -n "$PUBLIC_URL" ]]; then
    local scheme rest authority
    local authority_re='^([[:alnum:]_.-]+|\[[[:xdigit:].:]+\])(:([0-9]{1,5}))?$'
    [[ "$PUBLIC_URL" == *://* && ! "$PUBLIC_URL" =~ [[:cntrl:][:space:]] &&
       "$PUBLIC_URL" != *'?'* && "$PUBLIC_URL" != *'#'* && "$PUBLIC_URL" != *'\'* ]] ||
      die "Invalid public URL: expected public host, optional port and path only."
    scheme="$(printf '%s' "${PUBLIC_URL%%://*}" | tr '[:upper:]' '[:lower:]')"
    case "$scheme" in
      https|wss) tls=1 ;;
      http|ws) tls=0 ;;
      *) die "Invalid public URL: expected wss://, https://, ws:// or http://." ;;
    esac
    rest="${PUBLIC_URL#*://}"
    authority="${rest%%/*}"
    [[ "$authority" =~ $authority_re ]] || die "Invalid public URL: malformed host or port."
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[3]:-}"
    if [[ -n "$port" ]] && (( 10#$port < 1 || 10#$port > 65535 )); then
      die "Invalid public URL: expected port 1..65535."
    fi
    suffix="${rest:${#authority}}"
    while [[ "$suffix" == */ ]]; do suffix="${suffix%/}"; done
  else
    if [[ -z "$port" ]]; then
      if [[ "$PROXY_TLS" == 1 ]]; then port=443; else port="$PORT"; fi
    fi
    if [[ -n "$HOST_TLS_CERT_DIR" ]] || [[ -n "${RELAY_TLS_CERT:-}${RELAY_TLS_CERT_PEM:-}" && -n "${RELAY_TLS_KEY:-}${RELAY_TLS_KEY_PEM:-}" ]]; then
      tls=1
    fi
    if [[ "$host" == *:* && "$host" != \[*\] ]]; then host="[$host]"; fi
  fi

  local ws_scheme=ws http_scheme=http default_port=80
  if [[ "$tls" == 1 ]]; then
    ws_scheme=wss
    http_scheme=https
    default_port=443
  fi
  if [[ -n "$port" ]] && (( 10#$port != default_port )); then
    host+=":$((10#$port))"
  fi
  WS_URL="${ws_scheme}://${host}${suffix}"
  HEALTH_URL="${http_scheme}://${host}/healthz"
}

validate_access_key() {
  local val="$1"
  local re='^[A-Za-z0-9._:@+=/-]+$'
  reject_newlines "$val" "Access Key"
  if [[ "$val" == "kuku_replace_with_your_key" || "$val" == "kuku_your_secret_key_here" ]]; then
    echo "ERROR: Choose a private access key instead of the example value." >&2
    exit 1
  fi
  if (( ${#val} < 8 || ${#val} > 256 )) || [[ ! "$val" =~ $re ]]; then
    echo "ERROR: Invalid Access Key (expected 8..256 chars matching [A-Za-z0-9._:@+=/-])." >&2
    exit 1
  fi
}

detect_default_ip() {
  if [[ "$LOCAL_ONLY" -eq 0 ]]; then
    local pub=""
    local v4_re='^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
    pub="$(curl -fsS --max-time 2 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 2 https://ifconfig.me 2>/dev/null || true)"
    if [[ "$pub" =~ $v4_re ]]; then
      echo "$pub"
      return
    fi
  fi
  if command -v ip >/dev/null 2>&1; then
    local lan
    lan="$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
    if [[ -n "$lan" ]]; then echo "$lan"; return; fi
  fi
  echo "127.0.0.1"
}

generate_key() {
  if command -v openssl >/dev/null 2>&1; then
    echo "kuku_$(openssl rand -hex 16)"
  else
    echo "kuku_$(dd if=/dev/urandom bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  fi
}

build_import_code() {
  local ws_url="$1" access_key="$2" pubkey="${3:-}"
  local esc_url="${ws_url//\\/\\\\}"
  esc_url="${esc_url//\"/\\\"}"
  local esc_key="${access_key//\\/\\\\}"
  esc_key="${esc_key//\"/\\\"}"
  local payload b64
  if [[ -n "$pubkey" ]]; then
    local esc_pk="${pubkey//\\/\\\\}"
    esc_pk="${esc_pk//\"/\\\"}"
    payload="$(printf '{"v":1,"nodes":[{"name":"%s","ws_url":"%s","access_token":"%s","server_pubkey_hex":"%s","connection_mode":"auto"}]}' "$esc_url" "$esc_url" "$esc_key" "$esc_pk")"
  else
    payload="$(printf '{"v":1,"nodes":[{"name":"%s","ws_url":"%s","access_token":"%s","connection_mode":"auto"}]}' "$esc_url" "$esc_url" "$esc_key")"
  fi
  b64="$(printf '%s' "$payload" | base64 | tr '+/' '-_' | tr -d '=\r\n ')"
  printf 'kuku-relay://v1/%s' "$b64"
}

if [[ -n "$EXISTING" ]]; then
  [[ "$UPGRADE" == 1 ]] || die "Container exists; reapply original settings and pass --upgrade explicitly."
  previous="${CONTAINER_NAME}.previous"
  if docker inspect --type container "$previous" >/dev/null 2>&1; then
    die "Previous container already exists. Inspect it before continuing."
  fi
  mounted="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$EXISTING")"
  [[ -z "$mounted" || "$mounted" == "$STATE_VOLUME" ]] || die "A different /data volume is attached."
fi

ENV_RELAY_MODE="$(printf '%s' "${RELAY_MODE:-}" | tr '[:upper:]' '[:lower:]')"
FORCE_SELF_HOSTED="$CLI_SELF_HOSTED"
if [[ -z "$CLI_ENROLL_TOKEN" && ( "$ENV_RELAY_MODE" == "self-hosted" || "$ENV_RELAY_MODE" == "self_hosted" ) ]]; then
  FORCE_SELF_HOSTED=1
fi

REQ_ENROLL_TOKEN=""
if [[ "$FORCE_SELF_HOSTED" -eq 0 ]]; then
  REQ_ENROLL_TOKEN="${CLI_ENROLL_TOKEN:-${KUKU_ENROLL_TOKEN:-${KUKU_ENROLLMENT_TOKEN:-}}}"
fi

TARGET_MODE="self-hosted"
if [[ "$FORCE_SELF_HOSTED" -eq 0 && ( -n "$REQ_ENROLL_TOKEN" || "$ENV_RELAY_MODE" == contributed ) ]]; then
  TARGET_MODE="contributed"
fi

PORT="${CLI_PORT:-${RELAY_PORT:-17690}}"
validate_port "$PORT" "listen port"

RAW_PUBLIC_PORT="${CLI_PUBLIC_PORT:-${RELAY_PUBLIC_PORT:-}}"
if [[ "$RAW_PUBLIC_PORT" == "0" ]]; then
  RAW_PUBLIC_PORT=""
fi
if [[ -n "$RAW_PUBLIC_PORT" ]]; then
  validate_port "$RAW_PUBLIC_PORT" "public port"
fi

PUBLIC_URL="${CLI_PUBLIC_URL:-${RELAY_PUBLIC_URL:-}}"

PROXY_TLS=0
if [[ "$CLI_PROXY_TLS" -eq 1 ]] || is_truthy "${RELAY_PROXY_TLS:-}"; then
  PROXY_TLS=1
fi

TRUST_PROXY=0
if [[ "$CLI_TRUST_PROXY" -eq 1 ]] || is_truthy "${RELAY_TRUST_PROXY:-}"; then
  TRUST_PROXY=1
fi

PUBLIC_IP="${CLI_PUBLIC_IP:-${RELAY_PUBLIC_IP:-}}"
if [[ -z "$PUBLIC_IP" && -z "$PUBLIC_URL" ]]; then
  PUBLIC_IP="$(detect_default_ip)"
fi
if [[ -n "$PUBLIC_IP" ]]; then
  validate_public_ip "$PUBLIC_IP"
fi

CLOUD_URL="${CLI_CLOUD_URL:-${KUKU_CLOUD_URL:-${KUKU_CLOUD_BASE_URL:-https://control-remote.kukuvm.com}}}"
CLOUD_URL="${CLOUD_URL%/}"

HOST_TLS_CERT_DIR="${CLI_TLS_CERT_DIR:-${RELAY_TLS_CERT_DIR:-}}"
if [[ -n "$HOST_TLS_CERT_DIR" ]]; then
  reject_newlines "$HOST_TLS_CERT_DIR" "TLS cert directory"
  if [[ ! -d "$HOST_TLS_CERT_DIR" ]]; then
    echo "ERROR: TLS cert directory '${HOST_TLS_CERT_DIR}' does not exist." >&2
    exit 1
  fi
fi

resolve_public_endpoints

# 先检查配置。非交互部署不能依靠容器日志取回临时密钥。
if [[ "$TARGET_MODE" == "self-hosted" ]]; then
  ACCESS_KEY="${CLI_KEY:-${KUKU_RELAY_KEY:-${SELF_HOSTED_ACCESS_KEY:-}}}"
  if [[ -z "$ACCESS_KEY" ]]; then
    [[ -t 1 && -z "$EXISTING" ]] || die "Set KUKU_RELAY_KEY for upgrades or unattended installation."
    ACCESS_KEY="$(generate_key)"
    SHOW_KEY=1
  fi
  [[ -z "${KUKU_ADMIN_KEY:-}" || "$ACCESS_KEY" != "$KUKU_ADMIN_KEY" ]] || die "Use a separate admin key."
  validate_access_key "$ACCESS_KEY"
else
  validate_cloud_url "$CLOUD_URL"
  if [[ -n "$REQ_ENROLL_TOKEN" ]]; then
    validate_enroll_token "$REQ_ENROLL_TOKEN"
  fi
fi

[[ "${KUKU_ADMIN_MODE:-shared}" == shared ]] || die "Dedicated admin modes require scripts/admin-compose.sh."
if [[ -n "${KUKU_ADMIN_KEY:-}${KUKU_ADMIN_TOTP_SECRET:-}" ]]; then
  [[ "$TARGET_MODE" == self-hosted ]] || die "Admin requires self-hosted mode."
  validate_admin_key() {
    local LC_ALL=C
    (( ${#1} >= 32 && ${#1} <= 256 )) && [[ "$1" =~ ^[[:graph:]]+$ && "$1" != krd_* && "$1" != krb_* ]]
  }
  validate_admin_key "${KUKU_ADMIN_KEY:-}" || die "Invalid admin key; use 32-256 printable non-space ASCII characters."
  seconds="${KUKU_ADMIN_SESSION_SECONDS:-900}"
  [[ "$seconds" =~ ^[0-9]{2,4}$ ]] && (( 10#$seconds >= 60 && 10#$seconds <= 3600 )) || die "Admin session must be 60..3600 seconds."
fi

# 切换之前验证镜像版本，拉取失败时保留现有容器，绝不自动切换发布者。
if [[ "$USE_PULL" == 1 ]]; then
  docker pull "$IMAGE_NAME"
else
  [[ -f "$REPO_ROOT/Dockerfile" && -s "$REPO_ROOT/VERSION" ]] || die "Run --build from the repository."
  revision="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  docker build -t "$IMAGE_NAME" --build-arg "KUKU_RELAY_BUILD_VERSION=$(tr -d '\r\n' < "$REPO_ROOT/VERSION")" \
    --build-arg "KUKU_RELAY_REVISION=$revision" "$REPO_ROOT"
fi
image_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_NAME")"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Invalid image ID."
version=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true "$image_id" --version)
[[ "$version" =~ ^kuku-relay\ [0-9]+(\.[0-9]+){2,3}$ ]] || die "Version probe failed."
echo "Verified $version ($image_id)."

DOCKER_ARGS=(
  --restart unless-stopped --stop-timeout 30
  --security-opt no-new-privileges:true --cap-drop ALL
  -p "${PORT}:${PORT}/tcp" -p "${PORT}:${PORT}/udp" -v "${STATE_VOLUME}:/data"
  -e RELAY_HOST=0.0.0.0 -e RELAY_PORT="$PORT" -e RELAY_MODE="$TARGET_MODE"
  -e RELAY_MAX_CONNECTIONS -e RELAY_MAX_SESSIONS -e RELAY_SHUTDOWN_GRACE
  -e RELAY_TLS_ONLY
  -e KUKU_ADMIN_KEY -e KUKU_ADMIN_TOTP_SECRET -e KUKU_ADMIN_SESSION_SECONDS
  -e KUKU_ADMIN_STATE_FILE="${KUKU_ADMIN_STATE_FILE:-/data/admin.json}"
)
# 未指定公网端口时交由中继推导，避免监听端口覆盖反代 TLS 的默认 443。
if [[ -n "$RAW_PUBLIC_PORT" ]]; then DOCKER_ARGS+=(-e RELAY_PUBLIC_PORT="$RAW_PUBLIC_PORT"); fi
if [[ -n "$PUBLIC_IP" ]]; then DOCKER_ARGS+=(-e RELAY_PUBLIC_IP="$PUBLIC_IP"); fi
if [[ -n "$PUBLIC_URL" ]]; then DOCKER_ARGS+=(-e RELAY_PUBLIC_URL="$PUBLIC_URL"); fi
if [[ "$PROXY_TLS" == 1 ]]; then DOCKER_ARGS+=(-e RELAY_PROXY_TLS=true); fi
if [[ "$TRUST_PROXY" == 1 ]]; then DOCKER_ARGS+=(-e RELAY_TRUST_PROXY=true); fi
if [[ "$TARGET_MODE" == "contributed" ]]; then
  DOCKER_ARGS+=(-e KUKU_ENROLL_TOKEN -e KUKU_CLOUD_URL="$CLOUD_URL" -e RELAY_STATE_FILE=/data/contributed-state.json)
  if [[ "$CLI_NO_AUTO_UPDATE" -eq 1 || "${RELAY_AUTO_UPDATE:-}" == "false" || "${RELAY_AUTO_UPDATE:-}" == "0" ]]; then
    DOCKER_ARGS+=(-e RELAY_AUTO_UPDATE=false)
  fi
else
  DOCKER_ARGS+=(-e KUKU_RELAY_KEY)
fi
if [[ -n "$HOST_TLS_CERT_DIR" ]]; then
  DOCKER_ARGS+=(-v "${HOST_TLS_CERT_DIR}:/certs:ro" -e RELAY_TLS_CERT_DIR=/certs)
fi

# create 成功后才停止旧容器；使用 ID 而不是名称清理本次创建的实例。
new_id="$(KUKU_RELAY_KEY="${ACCESS_KEY:-}" KUKU_ENROLL_TOKEN="$REQ_ENROLL_TOKEN" \
  docker create "${DOCKER_ARGS[@]}" --name "${CONTAINER_NAME}.candidate" "$image_id")"
[[ "$new_id" =~ ^[0-9a-f]{64}$ ]] || die "Invalid candidate ID."
if [[ -n "$EXISTING" ]]; then
  if ! docker rename "$EXISTING" "$previous"; then
    docker rm "$new_id" >/dev/null
    die "Failed to reserve previous container."
  fi
  if ! docker stop "$EXISTING" >/dev/null; then
    docker rm "$new_id" >/dev/null
    docker rename "$EXISTING" "$CONTAINER_NAME"
    die "Failed to stop previous container."
  fi
fi

start_and_check() {
  docker rename "$new_id" "$CONTAINER_NAME" || return 1
  docker start "$new_id" >/dev/null || return 1
  local status
  for ((i=0; i<45; i++)); do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$new_id")" || return 1
    case "$status" in
      healthy) return 0 ;;
      starting) sleep 2 ;;
      *) return 1 ;;
    esac
  done
  return 1
}
if ! start_and_check; then
  docker rm -f "$new_id" >/dev/null
  if [[ -n "$EXISTING" ]]; then
    docker rename "$EXISTING" "$CONTAINER_NAME"
    docker start "$EXISTING" >/dev/null
    die "Health check failed; previous container restarted."
  fi
  die "Initial health check failed; data volume retained."
fi
if [[ -n "$EXISTING" ]]; then
  docker rm "$EXISTING" >/dev/null
fi

echo "  Container       : ${CONTAINER_NAME}"
echo "  Mode            : ${TARGET_MODE}"
if [[ "$TARGET_MODE" == "self-hosted" ]]; then
  if [[ -n "$PUBLIC_URL" || "$PROXY_TLS" == 1 ]]; then
    echo "  Public WS URL   : ${WS_URL}"
    echo "  Internal Listen / UDP STUN: 0.0.0.0:${PORT}"
  else
    echo "  WS URL          : ${WS_URL}"
  fi
  echo "  Health Check    : ${HEALTH_URL}"
  if [[ "$SHOW_KEY" == 1 && -t 1 ]]; then
    PUBKEY_OPT="${KUKU_RELAY_PUBKEY:-${SELF_HOSTED_PUBKEY_HEX:-}}"
    IMPORT_CODE="$(build_import_code "$WS_URL" "$ACCESS_KEY" "$PUBKEY_OPT")"
    echo "  Access Key      : ${ACCESS_KEY}"
    echo "  Import Code     : ${IMPORT_CODE}"
    echo "                    (Copy & paste directly into KuKu Remote -> Import Relay Code)"
  fi
fi
echo "  Manage          : docker logs -f ${CONTAINER_NAME}  # --uninstall retains ${STATE_VOLUME}"
echo
