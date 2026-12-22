#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="${KUKU_RELAY_IMAGE:-kuku-relay:latest}"
GHCR_IMAGE="ghcr.io/kukuvm/kuku-relay:latest"
REPO_SLUG="${KUKU_RELAY_REPO:-kukuvm/kuku-relay}"
MIRROR_BASE="${KUKU_RELAY_MIRROR:-https://downloads.kukuvm.com/kuku-relay}"
MIRROR_BASE="${MIRROR_BASE%/}"
CONTAINER_NAME="${KUKU_RELAY_CONTAINER:-kuku-relay}"
STATE_VOLUME="${KUKU_RELAY_VOLUME:-kuku-relay-state}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

USE_PULL=0
LOCAL_ONLY=0
UNINSTALL_MODE=0
KEEP_DATA=0
PURGE_IMAGE=0
CLI_SELF_HOSTED=0
CLI_NO_AUTO_UPDATE=0
CLI_PORT=""
CLI_PUBLIC_PORT=""
CLI_PUBLIC_IP=""
CLI_KEY=""
CLI_ENROLL_TOKEN=""
CLI_CLOUD_URL=""
CLI_TLS_CERT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p) CLI_PORT="${2:-}"; shift 2 ;;
    --public-port) CLI_PUBLIC_PORT="${2:-}"; shift 2 ;;
    --public-ip) CLI_PUBLIC_IP="${2:-}"; shift 2 ;;
    --key|--access-key|-k) CLI_KEY="${2:-}"; shift 2 ;;
    --enroll-token) CLI_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --cloud-url) CLI_CLOUD_URL="${2:-}"; shift 2 ;;
    --tls-cert-dir) CLI_TLS_CERT_DIR="${2:-}"; shift 2 ;;
    --self-hosted) CLI_SELF_HOSTED=1; shift ;;
    --no-auto-update) CLI_NO_AUTO_UPDATE=1; shift ;;
    --pull|--upgrade) USE_PULL=1; shift ;;
    --local) LOCAL_ONLY=1; shift ;;
    --uninstall|--remove|--down) UNINSTALL_MODE=1; shift ;;
    --keep-data|--keep-config) KEEP_DATA=1; shift ;;
    --purge|--purge-image) PURGE_IMAGE=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: docker-start.sh [OPTIONS]

Options:
  --port, -p <PORT>          Host/container TCP+UDP listen port
  --public-port <EXT_PORT>   External NAT mapped port shown in Server URL (defaults to --port)
  --public-ip <HOST>         Explicit public IP or domain name shown in Server URL
  --self-hosted              Run/switch strictly into Private Self-Hosted Mode (clears contributed state)
  --key, -k <ACCESS_KEY>     Shared Access Key >= 8 chars for Self-Hosted Mode (default: auto-generated)
  --enroll-token <TOKEN>     Single-use enrollment token for Community Contributed Mode (-v kuku-relay-state:/data)
  --cloud-url <URL>          Control plane URL for --enroll-token (default: https://control-remote.kukuvm.com)
  --tls-cert-dir <HOST_DIR>  Mount host TLS cert directory read-only to /certs with 30s auto hot-reload
  --no-auto-update           Lock auto-update OFF inside container (-e RELAY_AUTO_UPDATE=false)
  --pull, --upgrade          Pull latest image from ghcr.io/kukuvm/kuku-relay:latest (auto-falls back to verified binary image on failure)
  --local                    Prefer local LAN IP instead of querying public IP
  --uninstall, --remove, --down
                             Stop and remove Docker container kuku-relay and state volume kuku-relay-state
  --keep-data                With --uninstall, preserve Docker volume kuku-relay-state
  --purge-image              With --uninstall, also remove local Docker image(s)
  --help, -h                 Show help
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

if [[ "$UNINSTALL_MODE" -eq 1 ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker CLI not found." >&2
    exit 1
  fi
  REMOVED_ANY=0
  if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$CONTAINER_NAME"; then
    docker rm -f "$CONTAINER_NAME" >/dev/null
    echo "Removed Docker container: ${CONTAINER_NAME}"
    REMOVED_ANY=1
  fi
  if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
    if [[ "$KEEP_DATA" -eq 1 ]]; then
      echo "Preserved Docker volume (--keep-data): ${STATE_VOLUME}"
    else
      docker volume rm "$STATE_VOLUME" >/dev/null
      echo "Removed Docker volume: ${STATE_VOLUME}"
      REMOVED_ANY=1
    fi
  fi
  if [[ "$PURGE_IMAGE" -eq 1 ]]; then
    for img in "$GHCR_IMAGE" "$IMAGE_NAME"; do
      if docker image inspect "$img" >/dev/null 2>&1; then
        docker image rm "$img" >/dev/null 2>&1 && echo "Removed Docker image: ${img}" || true
        REMOVED_ANY=1
      fi
    done
  fi
  if [[ "$REMOVED_ANY" -eq 0 ]]; then
    echo "No kuku-relay Docker container or volume found."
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

pick_random_high_port() {
  echo $((10000 + RANDOM % 40001))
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

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

detect_linux_container_arch() {
  local raw_arch=""
  raw_arch="$(docker info --format '{{.Architecture}}' 2>/dev/null || uname -m)"
  case "$raw_arch" in
    x86_64|amd64) echo "linux-x86_64" ;;
    aarch64|arm64) echo "linux-aarch64" ;;
    *) echo "unsupported:${raw_arch}" ;;
  esac
}

version_gt() {
  local a="${1#v}" b="${2#v}"
  [[ -n "$a" && -n "$b" && "$a" != "$b" ]] || return 1
  local IFS=.
  local -a va=($a) vb=($b)
  local i len="${#va[@]}"
  (( ${#vb[@]} > len )) && len="${#vb[@]}"
  for ((i = 0; i < len; i++)); do
    local na="${va[i]:-0}" nb="${vb[i]:-0}"
    na="${na%%[^0-9]*}"
    nb="${nb%%[^0-9]*}"
    na="${na:-0}"
    nb="${nb:-0}"
    if (( 10#$na > 10#$nb )); then return 0; fi
    if (( 10#$na < 10#$nb )); then return 1; fi
  done
  return 1
}

build_image_from_verified_binary() {
  local target_tag="$1"
  local plat ctx_dir gh_url mirror_url src_url next_url exp_sha act_sha sha_re downloaded=0
  local gh_json="" gh_ver="" mir_json="" mir_ver="" source_pref=""
  local -a src_candidates
  local idx
  plat="$(detect_linux_container_arch)"
  if [[ "$plat" == unsupported:* ]]; then
    echo "ERROR: Unsupported container architecture (${plat}) for prebuilt binary fallback." >&2
    return 1
  fi
  sha_re='^[0-9a-f]{64}$'
  ctx_dir="$(mktemp -d)"
  trap 'rm -rf "${ctx_dir:-}"' RETURN

  gh_url="https://github.com/${REPO_SLUG}/releases/latest/download/kuku-relay-${plat}"
  mirror_url="${MIRROR_BASE}/kuku-relay-${plat}"
  src_candidates=("$gh_url" "$mirror_url")

  source_pref="$(printf '%s' "${KUKU_RELAY_SOURCE:-auto}" | tr '[:upper:]' '[:lower:]')"
  if [[ "$source_pref" == "mirror" ]]; then
    src_candidates=("$mirror_url" "$gh_url")
  elif [[ "$source_pref" != "github" ]]; then
    gh_json="$(curl -fsSL --connect-timeout 4 --max-time 8 "https://api.github.com/repos/${REPO_SLUG}/releases/latest" 2>/dev/null || true)"
    gh_ver="$(printf '%s' "$gh_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
    if [[ -z "$gh_ver" ]]; then
      echo "GitHub Releases API unreachable; preferring official mirror (${MIRROR_BASE}) first." >&2
      src_candidates=("$mirror_url" "$gh_url")
    else
      mir_json="$(curl -fsSL --connect-timeout 4 --max-time 8 "${MIRROR_BASE}/version.json" 2>/dev/null || true)"
      mir_ver="$(printf '%s' "$mir_json" | sed -n 's/.*"version":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
      if [[ -z "$mir_ver" ]]; then
        mir_ver="$(printf '%s' "$mir_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
      fi
      if [[ -n "$mir_ver" ]] && version_gt "$mir_ver" "$gh_ver"; then
        echo "Official mirror (${mir_ver}) is newer than GitHub Releases (${gh_ver}); preferring mirror first." >&2
        src_candidates=("$mirror_url" "$gh_url")
      fi
    fi
  fi

  for ((idx = 0; idx < ${#src_candidates[@]}; idx++)); do
    src_url="${src_candidates[$idx]}"
    next_url=""
    if (( idx + 1 < ${#src_candidates[@]} )); then
      next_url="${src_candidates[$((idx + 1))]}"
      [[ "$next_url" == "$src_url" ]] && next_url=""
    fi

    echo "Downloading verified static binary (${src_url})..."
    if curl -fsSL --connect-timeout 8 --max-time 180 --speed-time 20 --speed-limit 1024 "$src_url" -o "${ctx_dir}/kuku-relay" 2>/dev/null \
      && curl -fsSL --connect-timeout 8 --max-time 30 "${src_url}.sha256" -o "${ctx_dir}/kuku-relay.sha256" 2>/dev/null; then
      exp_sha="$(awk '{print $1}' "${ctx_dir}/kuku-relay.sha256" | tr '[:upper:]' '[:lower:]' | head -n 1)"
      act_sha="$(sha256_file "${ctx_dir}/kuku-relay" | tr '[:upper:]' '[:lower:]')"
      if [[ ! "$exp_sha" =~ $sha_re ]]; then
        echo "WARN: Invalid .sha256 format from ${src_url}.sha256; rejecting." >&2
        if [[ -n "$next_url" ]]; then
          echo "Falling back to ${next_url} ..." >&2
          continue
        fi
        echo "ERROR: Mandatory SHA-256 verification failed (invalid checksum manifest). Aborting." >&2
        return 1
      fi
      if [[ "$exp_sha" != "$act_sha" ]]; then
        echo "ERROR: SHA-256 mismatch for ${src_url} (expected ${exp_sha}, got ${act_sha}). Aborting." >&2
        return 1
      fi
      echo "SHA-256 verified (${act_sha})."
      downloaded=1
      break
    fi
    if [[ -n "$next_url" ]]; then
      echo "Source ${src_url} unreachable or not yet published; falling back to ${next_url} ..." >&2
    fi
  done

  if [[ "$downloaded" -ne 1 ]]; then
    echo "ERROR: Failed to download and verify kuku-relay-${plat} from GitHub Releases and ${MIRROR_BASE}." >&2
    return 1
  fi

  chmod 0755 "${ctx_dir}/kuku-relay"
  cat > "${ctx_dir}/Dockerfile" <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app --create-home kuku \
    && mkdir -p /data /certs /opt/kuku-relay/bin \
    && chown -R kuku:kuku /data /certs /opt/kuku-relay/bin \
    && chmod 0750 /data /certs /opt/kuku-relay/bin
WORKDIR /app
COPY --chown=kuku:kuku kuku-relay /opt/kuku-relay/bin/kuku-relay
RUN chmod 0755 /opt/kuku-relay/bin/kuku-relay \
    && ln -sfn /opt/kuku-relay/bin/kuku-relay /usr/local/bin/kuku-relay
USER kuku
ENV RELAY_HOST=0.0.0.0 \
    RELAY_PORT=17690 \
    RELAY_PUBLIC_IP= \
    RELAY_MODE= \
    RELAY_AUTO_UPDATE= \
    KUKU_RELAY_KEY= \
    KUKU_RELAY_PUBKEY= \
    KUKU_ENROLL_TOKEN= \
    KUKU_CLOUD_URL= \
    RELAY_STATE_FILE= \
    RELAY_TLS_CERT_DIR= \
    RELAY_TLS_CERT= \
    RELAY_TLS_KEY=
EXPOSE 17690/tcp 17690/udp
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${RELAY_PORT:-17690}/healthz" || exit 1
ENTRYPOINT ["/opt/kuku-relay/bin/kuku-relay"]
EOF
  echo "Building runtime Docker image ${target_tag} from verified binary..."
  docker build -t "$target_tag" "$ctx_dir"
  rm -rf "$ctx_dir"
  trap - RETURN
}

if [[ "$USE_PULL" -eq 1 ]] || [[ ! -f "${REPO_ROOT}/Dockerfile" ]]; then
  IMAGE_NAME="$GHCR_IMAGE"
  echo "Pulling ${IMAGE_NAME}..."
  PULL_ERR=""
  if ! PULL_ERR="$(docker pull "$IMAGE_NAME" 2>&1)"; then
    echo "$PULL_ERR" >&2
    if printf '%s' "$PULL_ERR" | grep -qiE 'unauthorized|denied'; then
      echo "WARN: GHCR pull returned unauthorized (ghcr.io/kukuvm/kuku-relay may be private or local Docker has stale ghcr.io credentials; try 'docker logout ghcr.io')." >&2
    else
      echo "WARN: Failed to pull ${IMAGE_NAME}." >&2
    fi
    if [[ -f "${REPO_ROOT}/Dockerfile" && "$USE_PULL" -eq 0 ]]; then
      IMAGE_NAME="${KUKU_RELAY_IMAGE:-kuku-relay:latest}"
      echo "Falling back to local Dockerfile build (${IMAGE_NAME})..."
      docker build -t "$IMAGE_NAME" "$REPO_ROOT"
    else
      IMAGE_NAME="${KUKU_RELAY_IMAGE:-kuku-relay:latest}"
      echo "Falling back to building ${IMAGE_NAME} from SHA-256 verified release binary..."
      build_image_from_verified_binary "$IMAGE_NAME"
    fi
  fi
else
  echo "Building Docker image ${IMAGE_NAME}..."
  docker build -t "$IMAGE_NAME" "$REPO_ROOT"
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

# Detect whether an existing container was running in Contributed Mode when doing --upgrade without explicit flags
EXISTING_CONTRIB=0
if [[ "$FORCE_SELF_HOSTED" -eq 0 && -z "$REQ_ENROLL_TOKEN" && -z "$CLI_KEY" && -z "${KUKU_RELAY_KEY:-}" && -z "${SELF_HOSTED_ACCESS_KEY:-}" ]]; then
  if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
    if docker run --rm -v "${STATE_VOLUME}:/data:ro" --entrypoint test "$IMAGE_NAME" -f /data/contributed-state.json >/dev/null 2>&1; then
      EXISTING_CONTRIB=1
    fi
  fi
fi

TARGET_MODE="self-hosted"
if [[ "$FORCE_SELF_HOSTED" -eq 1 ]]; then
  TARGET_MODE="self-hosted"
elif [[ -n "$REQ_ENROLL_TOKEN" || "$EXISTING_CONTRIB" -eq 1 ]]; then
  TARGET_MODE="contributed"
fi

PORT="${CLI_PORT:-${RELAY_PORT:-$(pick_random_high_port)}}"
validate_port "$PORT" "listen port"

PUBLIC_PORT="${CLI_PUBLIC_PORT:-${RELAY_PUBLIC_PORT:-$PORT}}"
validate_port "$PUBLIC_PORT" "public port"

PUBLIC_IP="${CLI_PUBLIC_IP:-${RELAY_PUBLIC_IP:-$(detect_default_ip)}}"
validate_public_ip "$PUBLIC_IP"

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

# 先检查配置。非交互部署不能依靠容器日志取回临时密钥。
if [[ "$TARGET_MODE" == "self-hosted" ]]; then
  ACCESS_KEY="${CLI_KEY:-${KUKU_RELAY_KEY:-${SELF_HOSTED_ACCESS_KEY:-}}}"
  if [[ -z "$ACCESS_KEY" && ! -t 1 ]]; then
    echo "ERROR: Set KUKU_RELAY_KEY for non-interactive installation." >&2
    exit 1
  fi
  ACCESS_KEY="${ACCESS_KEY:-$(generate_key)}"
  validate_access_key "$ACCESS_KEY"
else
  validate_cloud_url "$CLOUD_URL"
  if [[ -n "$REQ_ENROLL_TOKEN" ]]; then
    validate_enroll_token "$REQ_ENROLL_TOKEN"
  fi
fi

if docker ps -a --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"; then
  echo "Replacing existing container ${CONTAINER_NAME}..."
  docker rm -f "$CONTAINER_NAME" >/dev/null
fi

DOCKER_ARGS=(
  -d
  --name "$CONTAINER_NAME"
  --restart unless-stopped
  --security-opt no-new-privileges:true
  --cap-drop ALL
  -p "${PORT}:${PORT}/tcp"
  -p "${PORT}:${PORT}/udp"
  -e RELAY_HOST=0.0.0.0
  -e RELAY_PORT="$PORT"
  -e RELAY_PUBLIC_PORT="$PUBLIC_PORT"
  -e RELAY_PUBLIC_IP="$PUBLIC_IP"
)

if [[ "$TARGET_MODE" == "contributed" ]]; then
  if [[ -n "$REQ_ENROLL_TOKEN" ]]; then
    # Clear stale credentials in volume when explicitly enrolling with a new single-use token
    if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
      docker run --rm -v "${STATE_VOLUME}:/data" --entrypoint rm "$IMAGE_NAME" -f /data/contributed-state.json >/dev/null 2>&1 || true
    fi
    DOCKER_ARGS+=(-e KUKU_ENROLL_TOKEN)
  fi
  DOCKER_ARGS+=(
    -v "${STATE_VOLUME}:/data"
    -e RELAY_MODE=contributed
    -e KUKU_CLOUD_URL="$CLOUD_URL"
    -e RELAY_STATE_FILE=/data/contributed-state.json
  )
  if [[ "$CLI_NO_AUTO_UPDATE" -eq 1 || "${RELAY_AUTO_UPDATE:-}" == "false" || "${RELAY_AUTO_UPDATE:-}" == "0" ]]; then
    DOCKER_ARGS+=(-e RELAY_AUTO_UPDATE=false)
  fi
else
  if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
    docker run --rm -v "${STATE_VOLUME}:/data" --entrypoint rm "$IMAGE_NAME" -f /data/contributed-state.json >/dev/null 2>&1 || true
  fi
  DOCKER_ARGS+=(
    -e RELAY_MODE=self-hosted
    -e KUKU_RELAY_KEY
  )
fi

if [[ -n "$HOST_TLS_CERT_DIR" ]]; then
  DOCKER_ARGS+=(-v "${HOST_TLS_CERT_DIR}:/certs:ro" -e RELAY_TLS_CERT_DIR=/certs)
fi

KUKU_RELAY_KEY="${ACCESS_KEY:-}" KUKU_ENROLL_TOKEN="$REQ_ENROLL_TOKEN" \
  docker run "${DOCKER_ARGS[@]}" "$IMAGE_NAME" >/dev/null

HEALTH_OK=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 0.25
done
if [[ "$HEALTH_OK" -ne 1 ]]; then
  echo "ERROR: Relay did not pass its health check on port $PORT. Inspect the container locally." >&2
  exit 1
fi

echo "  Container       : ${CONTAINER_NAME}"
echo "  Mode            : ${TARGET_MODE}"
if [[ "$TARGET_MODE" == "self-hosted" ]]; then
  WS_SCHEME="ws"
  if [[ -n "${HOST_TLS_CERT_DIR:-}" ]] || [[ -n "${RELAY_TLS_CERT:-}${RELAY_TLS_CERT_PEM:-}" && -n "${RELAY_TLS_KEY:-}${RELAY_TLS_KEY_PEM:-}" ]]; then
    WS_SCHEME="wss"
  fi
  WS_URL="${WS_SCHEME}://${PUBLIC_IP}:${PUBLIC_PORT}"
  PUBKEY_OPT="${KUKU_RELAY_PUBKEY:-${SELF_HOSTED_PUBKEY_HEX:-}}"
  echo "  WS URL          : ${WS_URL}"
  if [[ -t 1 ]]; then
    IMPORT_CODE="$(build_import_code "$WS_URL" "$ACCESS_KEY" "$PUBKEY_OPT")"
    echo "  Access Key      : ${ACCESS_KEY}"
    echo "  Import Code     : ${IMPORT_CODE}"
    echo "                    (Copy & paste directly into KuKu Remote -> Import Relay Code)"
  fi
fi
echo "  Manage          : docker logs -f ${CONTAINER_NAME} | docker rm -f ${CONTAINER_NAME} && docker volume rm ${STATE_VOLUME}  # or bash scripts/docker-start.sh --uninstall"
echo
