#!/usr/bin/env bash
set -euo pipefail

# One-click installer, mode switcher & launcher for kuku-relay.
# Supports both Private Self-Hosted Mode (--self-hosted / --key) and
# Open-Source Community Contributed Mode (--enroll-token), with mandatory
# SHA-256 verification and GitHub Releases -> official mirror fallback.

REPO_SLUG="${KUKU_RELAY_REPO:-kukuvm/kuku-relay}"
MIRROR_BASE="${KUKU_RELAY_MIRROR:-https://downloads.kukuvm.com/kuku-relay}"
MIRROR_BASE="${MIRROR_BASE%/}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

DAEMON_MODE=0
SYSTEMD_MODE=0
LOCAL_ONLY=0
BUILD_FROM_SOURCE=0
UNINSTALL_MODE=0
UNINSTALL_ARGS=()
CLI_SELF_HOSTED=0
CLI_NO_AUTO_UPDATE=0
CLI_AUTO_UPDATE_EXPLICIT=0
SAVE_ENV_PATH=""
CLI_PORT=""
CLI_PUBLIC_PORT=""
CLI_PUBLIC_IP=""
CLI_KEY=""
CLI_ENROLL_TOKEN=""
CLI_CLOUD_URL=""
CLI_TLS_CERT_DIR=""
CLI_TLS_CERT=""
CLI_TLS_KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p) CLI_PORT="${2:-}"; shift 2 ;;
    --public-port) CLI_PUBLIC_PORT="${2:-}"; shift 2 ;;
    --public-ip) CLI_PUBLIC_IP="${2:-}"; shift 2 ;;
    --key|--access-key|-k) CLI_KEY="${2:-}"; shift 2 ;;
    --enroll-token) CLI_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --cloud-url) CLI_CLOUD_URL="${2:-}"; shift 2 ;;
    --tls-cert-dir) CLI_TLS_CERT_DIR="${2:-}"; shift 2 ;;
    --tls-cert) CLI_TLS_CERT="${2:-}"; shift 2 ;;
    --tls-key) CLI_TLS_KEY="${2:-}"; shift 2 ;;
    --self-hosted) CLI_SELF_HOSTED=1; shift ;;
    --no-auto-update) CLI_NO_AUTO_UPDATE=1; CLI_AUTO_UPDATE_EXPLICIT=1; shift ;;
    --auto-update) CLI_NO_AUTO_UPDATE=0; CLI_AUTO_UPDATE_EXPLICIT=1; shift ;;
    --daemon|-d) DAEMON_MODE=1; shift ;;
    --systemd) SYSTEMD_MODE=1; shift ;;
    --local) LOCAL_ONLY=1; shift ;;
    --build-from-source) BUILD_FROM_SOURCE=1; shift ;;
    --save-env) SAVE_ENV_PATH="${2:-}"; shift 2 ;;
    --uninstall|--remove) UNINSTALL_MODE=1; shift ;;
    --keep-config|--keep-data|--keep-user|--no-docker|--docker-only|--purge|--purge-image|--dry-run)
      UNINSTALL_ARGS+=("$1")
      shift
      ;;
    --container|--volume)
      UNINSTALL_ARGS+=("$1" "${2:-}")
      shift 2
      ;;
    --help|-h)
      cat <<'EOF'
Usage: install.sh [OPTIONS]

Downloads the verified release binary (GitHub Releases with automatic fallback to
https://downloads.kukuvm.com/kuku-relay), verifies its 64-hex SHA-256 checksum,
and starts or switches kuku-relay in Private Self-Hosted or Community Contributed mode.

Options:
  --port, -p <PORT>          TCP/UDP listen port (default: random free port 10000-50000)
  --public-port <EXT_PORT>   External NAT mapped port shown in Server URL (defaults to --port)
  --public-ip <HOST>         Explicit public IP or domain name shown in Server URL
  --self-hosted              Run/switch strictly into Private Self-Hosted Mode (clears contributed state)
  --key, -k <ACCESS_KEY>     Shared Access Key >= 8 chars for Self-Hosted Mode (default: auto-generated)
  --enroll-token <TOKEN>     Single-use enrollment token to run/switch into Community Contributed Mode
  --cloud-url <URL>          Control plane URL for --enroll-token (default: https://control-remote.kukuvm.com)
  --tls-cert-dir <DIR>       Optional TLS cert directory (fullchain.pem + privkey.pem, 30s auto hot-reload)
  --tls-cert <PATH>          Optional TLS fullchain PEM path (pair with --tls-key)
  --tls-key <PATH>           Optional TLS private key PEM path (pair with --tls-cert)
  --no-auto-update           Lock auto-update OFF locally (sets RELAY_AUTO_UPDATE=false & root-owned read-only bin dir)
  --auto-update              Re-enable dual-signed auto-update in Community Contributed Mode (default in Contributed Mode)
  --systemd                  Install/update hardened non-root systemd service (/etc/kuku-relay/kuku-relay.env)
  --daemon, -d               Start in background via nohup and print configuration
  --local                    Prefer local LAN IP instead of querying public IP
  --build-from-source        Compile locally with cargo instead of downloading release binary
  --save-env <PATH>          Save configuration to an env file (mode 0600)
  --uninstall, --remove      Stop and remove kuku-relay service, binary, config, user, and Docker container
  --keep-config              With --uninstall, preserve /etc/kuku-relay, /var/lib/kuku-relay, user, and Docker volume
  --help, -h                 Show help
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

run_inline_uninstall() {
  local container_name="${KUKU_RELAY_CONTAINER:-kuku-relay}"
  local state_volume="${KUKU_RELAY_VOLUME:-kuku-relay-state}"
  local keep_config=0 keep_user=0 no_docker=0 docker_only=0 purge_images=0 dry_run=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --keep-config|--keep-data) keep_config=1; shift ;;
      --keep-user) keep_user=1; shift ;;
      --no-docker) no_docker=1; shift ;;
      --docker-only) docker_only=1; shift ;;
      --purge|--purge-image) purge_images=1; shift ;;
      --container) container_name="${2:-}"; shift 2 ;;
      --volume) state_volume="${2:-}"; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      *) shift ;;
    esac
  done

  if [[ "$docker_only" -eq 1 && "$no_docker" -eq 1 ]]; then
    echo "ERROR: --docker-only and --no-docker cannot be used together." >&2
    exit 1
  fi
  local docker_name_re='^[A-Za-z0-9][A-Za-z0-9_.-]*$'
  if [[ ! "$container_name" =~ $docker_name_re ]] || [[ ! "$state_volume" =~ $docker_name_re ]]; then
    echo "ERROR: Invalid Docker container or volume name." >&2
    exit 1
  fi

  local removed_any=0
  local -a actions=()
  _rec_act() {
    removed_any=1
    actions+=("$1")
    if [[ "$dry_run" -eq 1 ]]; then
      echo "[dry-run] $1"
    else
      echo "$1"
    fi
  }
  _res_home() {
    local u="$1" hd=""
    [[ -n "$u" ]] || return 0
    if command -v getent >/dev/null 2>&1; then
      hd="$(getent passwd "$u" 2>/dev/null | awk -F: 'NR==1{print $6}' || true)"
    elif [[ -r /etc/passwd ]]; then
      hd="$(awk -F: -v u="$u" '$1==u{print $6; exit}' /etc/passwd 2>/dev/null || true)"
    fi
    printf '%s' "$hd"
  }
  _is_relay_pid() {
    local pid="$1" comm=""
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    if [[ -r "/proc/${pid}/comm" ]]; then
      comm="$(cat "/proc/${pid}/comm" 2>/dev/null || true)"
    elif command -v ps >/dev/null 2>&1; then
      comm="$(ps -p "$pid" -o comm= 2>/dev/null || true)"
    fi
    [[ "$comm" == *kuku-relay* ]]
  }
  _stop_pid_file() {
    local pf="$1" pid=""
    [[ -f "$pf" ]] || return 0
    pid="$(tr -d '[:space:]' < "$pf" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && _is_relay_pid "$pid"; then
      if [[ "$dry_run" -eq 1 ]]; then
        _rec_act "Would stop background kuku-relay daemon (PID ${pid})"
      else
        _rec_act "Stopping background kuku-relay daemon (PID ${pid})..."
        kill -TERM "$pid" 2>/dev/null || true
        local i
        for ((i = 0; i < 15; i++)); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.2
        done
        kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
      fi
    fi
    if [[ "$dry_run" -eq 1 ]]; then
      _rec_act "Would remove PID file ${pf}"
    else
      rm -f "$pf"
      _rec_act "Removed PID file ${pf}"
    fi
  }
  _rm_file() {
    local p="$1" lbl="$2"
    if [[ -e "$p" || -L "$p" ]]; then
      if [[ "$dry_run" -eq 1 ]]; then
        _rec_act "Would remove ${lbl}: ${p}"
      else
        rm -f "$p"
        _rec_act "Removed ${lbl}: ${p}"
      fi
    fi
  }

  if [[ "$docker_only" -eq 0 ]]; then
    local needs_root=0
    if [[ -f /etc/systemd/system/kuku-relay.service ]] \
      || [[ -d /opt/kuku-relay ]] \
      || [[ -d /etc/kuku-relay ]] \
      || [[ -d /var/lib/kuku-relay ]] \
      || id -u kuku-relay >/dev/null 2>&1; then
      needs_root=1
    elif [[ -e /usr/local/bin/kuku-relay || -L /usr/local/bin/kuku-relay || -e /usr/local/bin/kuku-relay.prev ]] && [[ ! -w /usr/local/bin ]]; then
      needs_root=1
    fi
    if [[ "$needs_root" -eq 1 && "$(id -u)" -ne 0 && "$dry_run" -eq 0 ]]; then
      echo "ERROR: System-level kuku-relay installation detected; please re-run with sudo." >&2
      exit 1
    fi

    if command -v systemctl >/dev/null 2>&1; then
      if systemctl is-active --quiet kuku-relay.service 2>/dev/null \
        || systemctl is-enabled --quiet kuku-relay.service 2>/dev/null \
        || systemctl is-failed --quiet kuku-relay.service 2>/dev/null \
        || [[ -f /etc/systemd/system/kuku-relay.service ]]; then
        if [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would stop, disable, and remove systemd service kuku-relay.service"
        else
          _rec_act "Stopping and disabling systemd service kuku-relay.service..."
          systemctl stop kuku-relay.service 2>/dev/null || true
          systemctl disable kuku-relay.service 2>/dev/null || true
          if [[ -f /etc/systemd/system/kuku-relay.service ]]; then
            rm -f /etc/systemd/system/kuku-relay.service
            _rec_act "Removed /etc/systemd/system/kuku-relay.service"
          fi
          systemctl daemon-reload 2>/dev/null || true
          systemctl reset-failed kuku-relay.service 2>/dev/null || true
        fi
      fi
    fi

    local -a user_homes=()
    [[ -n "${HOME:-}" && "${HOME}" != "/" ]] && user_homes+=("${HOME%/}")
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
      local shome
      shome="$(_res_home "$SUDO_USER")"
      shome="${shome%/}"
      if [[ -n "$shome" && "$shome" != "/" && "$shome" != "${HOME%/}" ]]; then
        user_homes+=("$shome")
      fi
    fi
    [[ -n "${KUKU_RELAY_PID:-}" ]] && _stop_pid_file "${KUKU_RELAY_PID}"
    [[ -n "${KUKU_RELAY_LOG:-}" ]] && _rm_file "${KUKU_RELAY_LOG}" "daemon log"
    for uh in "${user_homes[@]}"; do
      [[ "${uh}/.kuku-relay.pid" != "${KUKU_RELAY_PID:-}" ]] && _stop_pid_file "${uh}/.kuku-relay.pid"
      [[ "${uh}/.kuku-relay.log" != "${KUKU_RELAY_LOG:-}" ]] && _rm_file "${uh}/.kuku-relay.log" "daemon log"
    done

    if [[ -d /opt/kuku-relay ]]; then
      if [[ "$dry_run" -eq 1 ]]; then
        _rec_act "Would remove directory /opt/kuku-relay"
      else
        rm -rf /opt/kuku-relay
        _rec_act "Removed directory /opt/kuku-relay"
      fi
    fi
    _rm_file "/usr/local/bin/kuku-relay" "binary/symlink"
    _rm_file "/usr/local/bin/kuku-relay.prev" "backup binary"
    for uh in "${user_homes[@]}"; do
      _rm_file "${uh}/.local/bin/kuku-relay" "user binary"
      _rm_file "${uh}/.local/bin/kuku-relay.prev" "user backup binary"
    done

    if [[ "$keep_config" -eq 1 ]]; then
      [[ -d /etc/kuku-relay ]] && echo "Preserved configuration directory (--keep-config): /etc/kuku-relay"
      [[ -d /var/lib/kuku-relay ]] && echo "Preserved state directory (--keep-config): /var/lib/kuku-relay"
    else
      if [[ -d /etc/kuku-relay ]]; then
        if [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would remove configuration directory /etc/kuku-relay"
        else
          rm -rf /etc/kuku-relay
          _rec_act "Removed configuration directory /etc/kuku-relay"
        fi
      fi
      if [[ -d /var/lib/kuku-relay ]]; then
        if [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would remove state directory /var/lib/kuku-relay"
        else
          rm -rf /var/lib/kuku-relay
          _rec_act "Removed state directory /var/lib/kuku-relay"
        fi
      fi
    fi

    if [[ "$keep_user" -eq 1 || "$keep_config" -eq 1 ]]; then
      id -u kuku-relay >/dev/null 2>&1 && echo "Preserved system user/group: kuku-relay"
    else
      if id -u kuku-relay >/dev/null 2>&1; then
        if [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would remove system user kuku-relay"
        elif command -v userdel >/dev/null 2>&1 && userdel kuku-relay 2>/dev/null; then
          _rec_act "Removed system user kuku-relay"
        fi
      fi
      if command -v getent >/dev/null 2>&1 && getent group kuku-relay >/dev/null 2>&1; then
        if [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would remove system group kuku-relay"
        elif command -v groupdel >/dev/null 2>&1; then
          groupdel kuku-relay 2>/dev/null && _rec_act "Removed system group kuku-relay" || true
        fi
      fi
    fi
  fi

  if [[ "$no_docker" -eq 0 ]]; then
    local docker_ready=0
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      docker_ready=1
    elif [[ "$docker_only" -eq 1 ]]; then
      echo "ERROR: Docker CLI/daemon is not available for --docker-only uninstall." >&2
      exit 1
    fi
    if [[ "$docker_ready" -eq 1 ]]; then
      if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$container_name"; then
        if [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would remove Docker container ${container_name}"
        else
          docker rm -f "$container_name" >/dev/null
          _rec_act "Removed Docker container ${container_name}"
        fi
      fi
      if docker volume inspect "$state_volume" >/dev/null 2>&1; then
        if [[ "$keep_config" -eq 1 ]]; then
          echo "Preserved Docker volume (--keep-config): ${state_volume}"
        elif [[ "$dry_run" -eq 1 ]]; then
          _rec_act "Would remove Docker volume ${state_volume}"
        else
          docker volume rm "$state_volume" >/dev/null
          _rec_act "Removed Docker volume ${state_volume}"
        fi
      fi
      if [[ "$purge_images" -eq 1 ]]; then
        for img in "ghcr.io/kukuvm/kuku-relay:latest" "kuku-relay:latest"; do
          if docker image inspect "$img" >/dev/null 2>&1; then
            if [[ "$dry_run" -eq 1 ]]; then
              _rec_act "Would remove Docker image ${img}"
            else
              docker image rm "$img" >/dev/null 2>&1 && _rec_act "Removed Docker image ${img}" || true
            fi
          fi
        done
      fi
    fi
  fi

  if [[ "$removed_any" -eq 0 ]]; then
    echo "kuku-relay does not appear to be installed on this host."
    exit 0
  fi
  echo
  if [[ "$dry_run" -eq 1 ]]; then
    echo "Dry-run complete (${#actions[@]} planned action(s)). No files or services were modified."
  else
    echo "kuku-relay uninstall complete (${#actions[@]} item(s) cleaned up)."
  fi
  exit 0
}

if [[ "$UNINSTALL_MODE" -eq 1 ]]; then
  if [[ -f "${SCRIPT_DIR}/uninstall.sh" ]]; then
    exec bash "${SCRIPT_DIR}/uninstall.sh" "${UNINSTALL_ARGS[@]}"
  fi
  run_inline_uninstall "${UNINSTALL_ARGS[@]}"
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
    echo "ERROR: Invalid cloud URL '${val}' (must match https://<host> without spaces or shell metacharacters)." >&2
    exit 1
  fi
  if [[ "$val" == http://* && ! "$val" =~ $re_http_loop ]]; then
    echo "ERROR: Insecure cloud URL '${val}': https:// is required unless host is loopback (127.0.0.1, localhost, [::1])." >&2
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
    echo "ERROR: Invalid Access Key (must be 8..256 chars matching [A-Za-z0-9._:@+=/-]; quotes, spaces, \$, and backticks are forbidden)." >&2
    exit 1
  fi
}

detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    linux:x86_64|linux:amd64) echo "linux-x86_64" ;;
    linux:aarch64|linux:arm64) echo "linux-aarch64" ;;
    darwin:arm64|darwin:aarch64) echo "darwin-arm64" ;;
    darwin:x86_64|darwin:amd64) echo "darwin-x86_64" ;;
    *) echo "unsupported:${os}-${arch}" ;;
  esac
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
  if command -v ipconfig >/dev/null 2>&1; then
    local mac_ip
    mac_ip="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"
    if [[ -n "$mac_ip" ]]; then echo "$mac_ip"; return; fi
  fi
  echo "127.0.0.1"
}

pick_random_high_port() {
  local i port
  for ((i=0; i<40; i++)); do
    port=$((10000 + RANDOM % 40001))
    if command -v python3 >/dev/null 2>&1; then
      if python3 -c "import socket,sys; s=socket.socket(); s.bind(('0.0.0.0', int(sys.argv[1]))); s.close()" "$port" 2>/dev/null; then
        echo "$port"
        return
      fi
    elif command -v lsof >/dev/null 2>&1; then
      if ! lsof -iTCP:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
        echo "$port"
        return
      fi
    else
      echo "$port"
      return
    fi
  done
  echo "17690"
}

generate_key() {
  if command -v openssl >/dev/null 2>&1; then
    echo "kuku_$(openssl rand -hex 16)"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print('kuku_' + secrets.token_hex(16))"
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

download_verified_binary() {
  local plat="$1" dest_bin="$2"
  local gh_url="https://github.com/${REPO_SLUG}/releases/latest/download/kuku-relay-${plat}"
  local mirror_url="${MIRROR_BASE}/kuku-relay-${plat}"
  local sha_re='^[0-9a-f]{64}$'
  local tmp_bin tmp_sha src_url next_url exp_sha act_sha gh_json="" gh_ver="" mir_json="" mir_ver="" source_pref=""
  local -a src_candidates=("$gh_url" "$mirror_url")
  local idx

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

  tmp_bin="$(mktemp "${INSTALL_DIR}/.kuku-relay.XXXXXX")"
  tmp_sha="$(mktemp)"

  for ((idx = 0; idx < ${#src_candidates[@]}; idx++)); do
    src_url="${src_candidates[$idx]}"
    next_url=""
    if (( idx + 1 < ${#src_candidates[@]} )); then
      next_url="${src_candidates[$((idx + 1))]}"
      [[ "$next_url" == "$src_url" ]] && next_url=""
    fi

    echo "Downloading release binary: ${src_url} ..."
    if curl -fsSL --connect-timeout 8 --max-time 180 --speed-time 20 --speed-limit 1024 "$src_url" -o "$tmp_bin" 2>/dev/null \
      && curl -fsSL --connect-timeout 8 --max-time 30 "${src_url}.sha256" -o "$tmp_sha" 2>/dev/null; then
      exp_sha="$(awk '{print $1}' "$tmp_sha" | tr '[:upper:]' '[:lower:]' | head -n 1)"
      act_sha="$(sha256_file "$tmp_bin" | tr '[:upper:]' '[:lower:]')"
      if [[ ! "$exp_sha" =~ $sha_re ]]; then
        echo "WARN: Invalid .sha256 format from ${src_url}.sha256; rejecting." >&2
        if [[ -n "$next_url" ]]; then
          echo "Falling back to ${next_url} ..." >&2
          continue
        fi
        rm -f "$tmp_bin" "$tmp_sha"
        echo "ERROR: Mandatory SHA-256 verification failed (invalid checksum manifest). Aborting." >&2
        exit 1
      fi
      if [[ "$exp_sha" != "$act_sha" ]]; then
        rm -f "$tmp_bin" "$tmp_sha"
        echo "ERROR: SHA-256 checksum mismatch for ${src_url} (expected ${exp_sha}, got ${act_sha})! Failing closed." >&2
        exit 1
      fi
      rm -f "$tmp_sha"
      echo "SHA-256 verified (${act_sha})."
      chmod 0755 "$tmp_bin"
      if ! "$tmp_bin" --version >/dev/null 2>&1; then
        if [[ -n "$next_url" ]]; then
          echo "WARN: Downloaded binary from ${src_url} cannot execute on this OS/libc; trying fallback source..." >&2
        else
          echo "WARN: Downloaded binary from ${src_url} cannot execute on this OS/libc." >&2
        fi
        continue
      fi
      mv -f "$tmp_bin" "$dest_bin"
      return 0
    fi
    if [[ -n "$next_url" ]]; then
      echo "Source ${src_url} unreachable or not yet published; falling back to ${next_url} ..." >&2
    fi
  done

  rm -f "$tmp_bin" "$tmp_sha"
  echo "ERROR: Failed to download and verify kuku-relay-${plat} and its .sha256 checksum from both GitHub Releases and ${MIRROR_BASE}." >&2
  exit 1
}

# Safely parse existing env file without `source` (prevents arbitrary command execution)
SAVED_MODE=""
SAVED_PORT=""
SAVED_PUBLIC_PORT=""
SAVED_PUBLIC_IP=""
SAVED_KEY=""
SAVED_ENROLL_TOKEN=""
SAVED_CLOUD_URL=""
SAVED_AUTO_UPDATE=""
SAVED_TLS_CERT_DIR=""
SAVED_TLS_CERT=""
SAVED_TLS_KEY=""

load_env_file_safe() {
  local env_file="$1"
  [[ -f "$env_file" ]] || return 0
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    case "$key" in
      RELAY_MODE) SAVED_MODE="$val" ;;
      RELAY_PORT) SAVED_PORT="$val" ;;
      RELAY_PUBLIC_PORT) SAVED_PUBLIC_PORT="$val" ;;
      RELAY_PUBLIC_IP) SAVED_PUBLIC_IP="$val" ;;
      RELAY_AUTO_UPDATE) SAVED_AUTO_UPDATE="$val" ;;
      RELAY_TLS_CERT_DIR) SAVED_TLS_CERT_DIR="$val" ;;
      RELAY_TLS_CERT) SAVED_TLS_CERT="$val" ;;
      RELAY_TLS_KEY) SAVED_TLS_KEY="$val" ;;
      KUKU_RELAY_KEY|SELF_HOSTED_ACCESS_KEY) [[ -z "$SAVED_KEY" ]] && SAVED_KEY="$val" ;;
      KUKU_ENROLL_TOKEN|KUKU_ENROLLMENT_TOKEN) [[ -z "$SAVED_ENROLL_TOKEN" ]] && SAVED_ENROLL_TOKEN="$val" ;;
      KUKU_CLOUD_URL|KUKU_CLOUD_BASE_URL) [[ -z "$SAVED_CLOUD_URL" ]] && SAVED_CLOUD_URL="$val" ;;
    esac
  done < "$env_file"
}

BIN_PATH=""
if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
  if [[ ! -f "${REPO_ROOT}/Cargo.toml" ]] || ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: --build-from-source requires a cloned repository and Rust cargo." >&2
    exit 1
  fi
  echo "Building kuku-relay from source (--build-from-source)..."
  (cd "$REPO_ROOT" && cargo build --release --locked)
  BIN_PATH="${REPO_ROOT}/target/release/kuku-relay"
else
  for candidate in \
    "/opt/kuku-relay/bin/kuku-relay" \
    "/usr/local/bin/kuku-relay" \
    "$(command -v kuku-relay 2>/dev/null || true)" \
    "${HOME}/.local/bin/kuku-relay"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      if "$candidate" --version >/dev/null 2>&1; then
        BIN_PATH="$candidate"
        break
      else
        echo "WARN: Existing binary ${candidate} failed runtime check (e.g. legacy GLIBC mismatch); re-downloading static release binary..." >&2
      fi
    fi
  done

  if [[ -z "$BIN_PATH" ]]; then
    PLAT="$(detect_platform)"
    if [[ "$PLAT" == unsupported:* ]]; then
      echo "ERROR: Unsupported OS/arch ($PLAT). Clone the repo and pass --build-from-source." >&2
      exit 1
    fi
    if [[ "$SYSTEMD_MODE" -eq 1 || "$(id -u)" -eq 0 ]]; then
      INSTALL_DIR="/opt/kuku-relay/bin"
      mkdir -p /opt/kuku-relay "$INSTALL_DIR" /usr/local/bin
      chmod 0755 /opt/kuku-relay "$INSTALL_DIR"
      BIN_PATH="${INSTALL_DIR}/kuku-relay"
      download_verified_binary "$PLAT" "$BIN_PATH"
      ln -sfn /opt/kuku-relay/bin/kuku-relay /usr/local/bin/kuku-relay
    else
      INSTALL_DIR="${HOME}/.local/bin"
      mkdir -p "$INSTALL_DIR"
      BIN_PATH="${INSTALL_DIR}/kuku-relay"
      download_verified_binary "$PLAT" "$BIN_PATH"
    fi
  fi
fi

if [[ "$SYSTEMD_MODE" -eq 1 ]]; then
  if [[ -f "/etc/kuku-relay/kuku-relay.env" ]]; then
    load_env_file_safe "/etc/kuku-relay/kuku-relay.env"
  elif [[ -f "/etc/kuku-relay/relay.env" ]]; then
    load_env_file_safe "/etc/kuku-relay/relay.env"
  fi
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
ENROLL_TOKEN=""
if [[ "$FORCE_SELF_HOSTED" -eq 1 ]]; then
  TARGET_MODE="self-hosted"
elif [[ -n "$REQ_ENROLL_TOKEN" ]]; then
  TARGET_MODE="contributed"
  ENROLL_TOKEN="$REQ_ENROLL_TOKEN"
elif [[ -n "$CLI_KEY" ]]; then
  TARGET_MODE="self-hosted"
elif [[ "$SYSTEMD_MODE" -eq 1 ]] && { [[ -f "/var/lib/kuku-relay/contributed-state.json" ]] || [[ "$SAVED_MODE" == "contributed" ]] || [[ -n "$SAVED_ENROLL_TOKEN" ]]; }; then
  TARGET_MODE="contributed"
  ENROLL_TOKEN="$SAVED_ENROLL_TOKEN"
fi

ENV_AUTO_UPDATE="$(printf '%s' "${RELAY_AUTO_UPDATE:-}" | tr '[:upper:]' '[:lower:]')"
SAVED_AUTO_UPDATE_LC="$(printf '%s' "${SAVED_AUTO_UPDATE:-}" | tr '[:upper:]' '[:lower:]')"
NO_AUTO_UPDATE=0
if [[ "$CLI_NO_AUTO_UPDATE" -eq 1 ]]; then
  NO_AUTO_UPDATE=1
elif [[ "$CLI_AUTO_UPDATE_EXPLICIT" -eq 1 ]]; then
  NO_AUTO_UPDATE=0
elif [[ "$ENV_AUTO_UPDATE" == "false" || "$ENV_AUTO_UPDATE" == "0" || "$ENV_AUTO_UPDATE" == "no" || "$ENV_AUTO_UPDATE" == "off" ]]; then
  NO_AUTO_UPDATE=1
elif [[ "$TARGET_MODE" == "contributed" && -z "$REQ_ENROLL_TOKEN" && ( "$SAVED_AUTO_UPDATE_LC" == "false" || "$SAVED_AUTO_UPDATE_LC" == "0" || "$SAVED_AUTO_UPDATE_LC" == "no" || "$SAVED_AUTO_UPDATE_LC" == "off" ) ]]; then
  NO_AUTO_UPDATE=1
fi

PORT="${CLI_PORT:-${RELAY_PORT:-${SAVED_PORT:-$(pick_random_high_port)}}}"
validate_port "$PORT" "listen port"

PUBLIC_PORT="${CLI_PUBLIC_PORT:-${RELAY_PUBLIC_PORT:-${SAVED_PUBLIC_PORT:-$PORT}}}"
validate_port "$PUBLIC_PORT" "public port"

PUBLIC_IP="${CLI_PUBLIC_IP:-${RELAY_PUBLIC_IP:-${SAVED_PUBLIC_IP:-$(detect_default_ip)}}}"
validate_public_ip "$PUBLIC_IP"

CLOUD_URL="${CLI_CLOUD_URL:-${KUKU_CLOUD_URL:-${KUKU_CLOUD_BASE_URL:-${SAVED_CLOUD_URL:-https://control-remote.kukuvm.com}}}}"
CLOUD_URL="${CLOUD_URL%/}"

TLS_CERT_DIR="${CLI_TLS_CERT_DIR:-${RELAY_TLS_CERT_DIR:-${SAVED_TLS_CERT_DIR:-}}}"
TLS_CERT_FILE="${CLI_TLS_CERT:-${RELAY_TLS_CERT:-${SAVED_TLS_CERT:-}}}"
TLS_KEY_FILE="${CLI_TLS_KEY:-${RELAY_TLS_KEY:-${SAVED_TLS_KEY:-}}}"
reject_newlines "$TLS_CERT_DIR" "TLS cert directory"
reject_newlines "$TLS_CERT_FILE" "TLS cert file"
reject_newlines "$TLS_KEY_FILE" "TLS key file"
if [[ -n "$TLS_CERT_FILE" || -n "$TLS_KEY_FILE" ]] && [[ -z "$TLS_CERT_FILE" || -z "$TLS_KEY_FILE" ]]; then
  echo "ERROR: --tls-cert and --tls-key must be provided together." >&2
  exit 1
fi

ACCESS_KEY=""
if [[ "$TARGET_MODE" == "contributed" ]]; then
  if [[ -n "$ENROLL_TOKEN" ]]; then
    validate_enroll_token "$ENROLL_TOKEN"
  elif [[ ! -f "/var/lib/kuku-relay/contributed-state.json" ]]; then
    echo "ERROR: Community Contributed Mode requires --enroll-token <TOKEN>." >&2
    exit 1
  fi
  validate_cloud_url "$CLOUD_URL"
else
  ACCESS_KEY="${CLI_KEY:-${KUKU_RELAY_KEY:-${SELF_HOSTED_ACCESS_KEY:-${SAVED_KEY:-}}}}"
  if [[ -z "$ACCESS_KEY" && ! -t 1 && -z "$SAVE_ENV_PATH" && "$SYSTEMD_MODE" -eq 0 ]]; then
    echo "ERROR: Set KUKU_RELAY_KEY or use --save-env for non-interactive installation." >&2
    exit 1
  fi
  ACCESS_KEY="${ACCESS_KEY:-$(generate_key)}"
  validate_access_key "$ACCESS_KEY"
fi

write_env_file() {
  local target="$1"
  local target_dir tmp_env
  target_dir="$(dirname "$target")"
  mkdir -p "$target_dir"
  tmp_env="$(umask 077 && mktemp "${target_dir}/.kuku-relay-env.XXXXXX")"
  if [[ "$TARGET_MODE" == "contributed" ]]; then
    local state_path="/var/lib/kuku-relay/contributed-state.json"
    [[ "$SYSTEMD_MODE" -eq 0 ]] && state_path="${RELAY_STATE_FILE:-./kuku-relay-contributed.json}"
    reject_newlines "$state_path" "state file path"
    cat > "$tmp_env" <<EOF
RELAY_MODE=contributed
RELAY_HOST=0.0.0.0
RELAY_PORT=${PORT}
RELAY_PUBLIC_PORT=${PUBLIC_PORT}
RELAY_PUBLIC_IP=${PUBLIC_IP}
KUKU_CLOUD_URL=${CLOUD_URL}
RELAY_STATE_FILE=${state_path}
EOF
    if [[ -n "$ENROLL_TOKEN" ]]; then
      printf 'KUKU_ENROLL_TOKEN=%s\n' "$ENROLL_TOKEN" >> "$tmp_env"
    fi
    if [[ "$NO_AUTO_UPDATE" -eq 1 ]]; then
      printf 'RELAY_AUTO_UPDATE=false\n' >> "$tmp_env"
    fi
  else
    cat > "$tmp_env" <<EOF
RELAY_MODE=self-hosted
RELAY_HOST=0.0.0.0
RELAY_PORT=${PORT}
RELAY_PUBLIC_PORT=${PUBLIC_PORT}
RELAY_PUBLIC_IP=${PUBLIC_IP}
KUKU_RELAY_KEY=${ACCESS_KEY}
EOF
    if [[ "$NO_AUTO_UPDATE" -eq 1 ]]; then
      printf 'RELAY_AUTO_UPDATE=false\n' >> "$tmp_env"
    fi
  fi
  if [[ -n "$TLS_CERT_FILE" && -n "$TLS_KEY_FILE" ]]; then
    printf 'RELAY_TLS_CERT=%s\n' "$TLS_CERT_FILE" >> "$tmp_env"
    printf 'RELAY_TLS_KEY=%s\n' "$TLS_KEY_FILE" >> "$tmp_env"
  elif [[ -n "$TLS_CERT_DIR" ]]; then
    printf 'RELAY_TLS_CERT_DIR=%s\n' "$TLS_CERT_DIR" >> "$tmp_env"
  fi
  chmod 0600 "$tmp_env"
  mv -f "$tmp_env" "$target"
}

if [[ -n "$SAVE_ENV_PATH" ]]; then
  reject_newlines "$SAVE_ENV_PATH" "save-env path"
  write_env_file "$SAVE_ENV_PATH"
fi

if [[ "$SYSTEMD_MODE" -eq 1 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: --systemd requires root privileges (sudo)." >&2
    exit 1
  fi

  if ! id -u kuku-relay >/dev/null 2>&1; then
    NOLOGIN_SHELL="$(command -v nologin || echo /usr/sbin/nologin)"
    [[ -x "$NOLOGIN_SHELL" ]] || NOLOGIN_SHELL="/bin/false"
    useradd --system --user-group --no-create-home --home-dir /var/lib/kuku-relay --shell "$NOLOGIN_SHELL" kuku-relay
  fi

  install -d -m 0755 -o root -g root /opt/kuku-relay
  install -d -m 0755 /opt/kuku-relay/bin
  REAL_SRC="$(readlink -f "$BIN_PATH" 2>/dev/null || printf '%s' "$BIN_PATH")"
  if [[ "$REAL_SRC" != "/opt/kuku-relay/bin/kuku-relay" ]]; then
    cp -f "$REAL_SRC" /opt/kuku-relay/bin/.kuku-relay.install.tmp
    chmod 0755 /opt/kuku-relay/bin/.kuku-relay.install.tmp
    mv -f /opt/kuku-relay/bin/.kuku-relay.install.tmp /opt/kuku-relay/bin/kuku-relay
  fi
  BIN_PATH="/opt/kuku-relay/bin/kuku-relay"
  mkdir -p /usr/local/bin
  ln -sfn /opt/kuku-relay/bin/kuku-relay /usr/local/bin/kuku-relay

  if [[ "$TARGET_MODE" == "contributed" && "$NO_AUTO_UPDATE" -eq 0 ]]; then
    chown -R kuku-relay:kuku-relay /opt/kuku-relay/bin
    chmod 0750 /opt/kuku-relay/bin
    chmod 0755 /opt/kuku-relay/bin/kuku-relay
    SYSTEMD_RW_PATHS="/var/lib/kuku-relay /opt/kuku-relay/bin"
  else
    chown root:root /opt/kuku-relay/bin /opt/kuku-relay/bin/kuku-relay
    if [[ -f /opt/kuku-relay/bin/kuku-relay.prev ]]; then
      chown root:root /opt/kuku-relay/bin/kuku-relay.prev
    fi
    chmod 0755 /opt/kuku-relay/bin /opt/kuku-relay/bin/kuku-relay
    SYSTEMD_RW_PATHS="/var/lib/kuku-relay"
  fi

  install -d -m 0750 -o kuku-relay -g kuku-relay /var/lib/kuku-relay
  install -d -m 0750 -o root -g kuku-relay /etc/kuku-relay
  if [[ -n "$TLS_CERT_DIR" && ( "$TLS_CERT_DIR" == "/etc/kuku-relay/certs" || "$TLS_CERT_DIR" == /etc/kuku-relay/* ) ]]; then
    install -d -m 0750 -o root -g kuku-relay "$TLS_CERT_DIR"
  fi

  TS="$(date +%s)"
  if [[ "$TARGET_MODE" == "self-hosted" ]]; then
    if [[ -f "/var/lib/kuku-relay/contributed-state.json" ]]; then
      systemctl stop kuku-relay.service 2>/dev/null || true
      BACKUP_STATE="/var/lib/kuku-relay/contributed-state.json.bak.${TS}"
      mv -f /var/lib/kuku-relay/contributed-state.json "$BACKUP_STATE"
      chmod 0600 "$BACKUP_STATE"
      chown kuku-relay:kuku-relay "$BACKUP_STATE"
      echo "Backed up previous contributed credentials to ${BACKUP_STATE} (clean switch to Self-Hosted Mode)."
    fi
    if [[ -f "/etc/kuku-relay/relay.env" ]]; then
      mv -f /etc/kuku-relay/relay.env "/etc/kuku-relay/relay.env.bak.${TS}"
    fi
  else
    # If a fresh enrollment token was explicitly supplied, archive stale state so enrollment runs cleanly
    if [[ -n "$REQ_ENROLL_TOKEN" && -f "/var/lib/kuku-relay/contributed-state.json" ]]; then
      systemctl stop kuku-relay.service 2>/dev/null || true
      BACKUP_STATE="/var/lib/kuku-relay/contributed-state.json.bak.${TS}"
      mv -f /var/lib/kuku-relay/contributed-state.json "$BACKUP_STATE"
      chmod 0600 "$BACKUP_STATE"
      chown kuku-relay:kuku-relay "$BACKUP_STATE"
      echo "Archived previous contributed state to ${BACKUP_STATE} before enrolling new token."
    elif [[ -f "/var/lib/kuku-relay/contributed-state.json" ]]; then
      chown kuku-relay:kuku-relay /var/lib/kuku-relay/contributed-state.json
      chmod 0600 /var/lib/kuku-relay/contributed-state.json
    fi
    if [[ -f "/etc/kuku-relay/relay.env" ]]; then
      mv -f /etc/kuku-relay/relay.env "/etc/kuku-relay/relay.env.bak.${TS}"
    fi
  fi

  write_env_file "/etc/kuku-relay/kuku-relay.env"

  SYSTEMD_PROTECT_HOME="yes"
  for tls_p in "${TLS_CERT_DIR:-}" "${TLS_CERT_FILE:-}" "${TLS_KEY_FILE:-}"; do
    case "$tls_p" in
      /root|/root/*|/home|/home/*)
        SYSTEMD_PROTECT_HOME="read-only"
        break
        ;;
    esac
  done

  cat > /etc/systemd/system/kuku-relay.service <<EOF
[Unit]
Description=KuKu Relay High-Performance Dual-Channel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=kuku-relay
Group=kuku-relay
WorkingDirectory=/var/lib/kuku-relay
EnvironmentFile=/etc/kuku-relay/kuku-relay.env
ExecStart=/opt/kuku-relay/bin/kuku-relay
Restart=always
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=${SYSTEMD_PROTECT_HOME}
ProtectKernelTunables=yes
ProtectControlGroups=yes
ReadWritePaths=${SYSTEMD_RW_PATHS}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable kuku-relay.service >/dev/null 2>&1 || true
  systemctl restart kuku-relay.service
  HEALTH_OK=0
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
      HEALTH_OK=1
      break
    fi
    sleep 0.2
  done
  if [[ "$HEALTH_OK" -ne 1 ]] || ! systemctl is-active --quiet kuku-relay.service; then
    echo "ERROR: kuku-relay.service failed to pass health check on 127.0.0.1:${PORT}/healthz." >&2
    exit 1
  fi
  if [[ "$TARGET_MODE" == "self-hosted" && -t 1 ]]; then
    WS_SCHEME="ws"
    if [[ -n "${TLS_CERT_DIR:-}" ]] || [[ -n "${TLS_CERT_FILE:-}${RELAY_TLS_CERT_PEM:-}" && -n "${TLS_KEY_FILE:-}${RELAY_TLS_KEY_PEM:-}" ]]; then
      WS_SCHEME="wss"
    fi
    WS_URL="${WS_SCHEME}://${PUBLIC_IP}:${PUBLIC_PORT}"
    PUBKEY_OPT="${KUKU_RELAY_PUBKEY:-${SELF_HOSTED_PUBKEY_HEX:-}}"
    IMPORT_CODE="$(build_import_code "$WS_URL" "$ACCESS_KEY" "$PUBKEY_OPT")"
    echo
    echo "========================================================================"
    echo "  KuKu Relay Client Quick-Import Summary"
    echo "========================================================================"
    echo "  WS URL          : ${WS_URL}"
    echo "  Access Key      : ${ACCESS_KEY}"
    echo "  Import Code     : ${IMPORT_CODE}"
    echo "                    (Copy & paste directly into KuKu Remote -> Import Relay Code)"
    echo "  Uninstall       : curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash"
    echo "========================================================================"
    echo
  fi
  exit 0
fi

export RELAY_HOST="${RELAY_HOST:-0.0.0.0}"
export RELAY_PORT="$PORT"
export RELAY_PUBLIC_PORT="$PUBLIC_PORT"
export RELAY_PUBLIC_IP="$PUBLIC_IP"

CMD_ARGS=(--port "$PORT" --public-port "$PUBLIC_PORT" --public-ip "$PUBLIC_IP")
if [[ -n "$TLS_CERT_FILE" && -n "$TLS_KEY_FILE" ]]; then
  CMD_ARGS+=(--tls-cert "$TLS_CERT_FILE" --tls-key "$TLS_KEY_FILE")
elif [[ -n "$TLS_CERT_DIR" ]]; then
  CMD_ARGS+=(--tls-cert-dir "$TLS_CERT_DIR")
fi
if [[ "$NO_AUTO_UPDATE" -eq 1 ]]; then
  export RELAY_AUTO_UPDATE="false"
  CMD_ARGS+=(--no-auto-update)
fi
if [[ "$TARGET_MODE" == "contributed" ]]; then
  export RELAY_MODE="contributed"
  export KUKU_CLOUD_URL="$CLOUD_URL"
  STATE_FILE_LOCAL="${RELAY_STATE_FILE:-./kuku-relay-contributed.json}"
  if [[ -n "$REQ_ENROLL_TOKEN" && -f "$STATE_FILE_LOCAL" ]]; then
    mv -f "$STATE_FILE_LOCAL" "${STATE_FILE_LOCAL}.bak.$(date +%s)"
  fi
  CMD_ARGS+=(--cloud-url "$CLOUD_URL" --state-file "$STATE_FILE_LOCAL")
  if [[ -n "$ENROLL_TOKEN" ]]; then
    export KUKU_ENROLL_TOKEN="$ENROLL_TOKEN"
  fi
else
  export RELAY_MODE="self-hosted"
  export KUKU_RELAY_KEY="$ACCESS_KEY"
  unset KUKU_ENROLL_TOKEN KUKU_ENROLLMENT_TOKEN RELAY_STATE_FILE || true
  CMD_ARGS+=(--self-hosted)
fi

if [[ "$DAEMON_MODE" -eq 1 ]]; then
  LOG_FILE="${KUKU_RELAY_LOG:-${HOME}/.kuku-relay.log}"
  PID_FILE="${KUKU_RELAY_PID:-${HOME}/.kuku-relay.pid}"
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "Stopping previous instance (PID $(cat "$PID_FILE"))..."
    kill "$(cat "$PID_FILE")" || true
    sleep 1
  fi
  nohup "$BIN_PATH" "${CMD_ARGS[@]}" > "$LOG_FILE" 2>&1 &
  NEW_PID=$!
  echo "$NEW_PID" > "$PID_FILE"
  HEALTH_OK=0
  for _ in $(seq 1 30); do
    if ! kill -0 "$NEW_PID" 2>/dev/null; then break; fi
    if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
      HEALTH_OK=1
      break
    fi
    sleep 0.2
  done
  if [[ "$HEALTH_OK" -ne 1 ]] || ! kill -0 "$NEW_PID" 2>/dev/null; then
    echo "ERROR: Relay failed to start or pass health check. Inspect $LOG_FILE locally." >&2
    exit 1
  fi
  if [[ "$TARGET_MODE" == "self-hosted" && -t 1 ]]; then
    WS_SCHEME="ws"
    if [[ -n "${TLS_CERT_DIR:-}" ]] || [[ -n "${TLS_CERT_FILE:-}${RELAY_TLS_CERT_PEM:-}" && -n "${TLS_KEY_FILE:-}${RELAY_TLS_KEY_PEM:-}" ]]; then
      WS_SCHEME="wss"
    fi
    WS_URL="${WS_SCHEME}://${PUBLIC_IP}:${PUBLIC_PORT}"
    PUBKEY_OPT="${KUKU_RELAY_PUBKEY:-${SELF_HOSTED_PUBKEY_HEX:-}}"
    IMPORT_CODE="$(build_import_code "$WS_URL" "$ACCESS_KEY" "$PUBKEY_OPT")"
    echo "  WS URL          : ${WS_URL}"
    echo "  Access Key      : ${ACCESS_KEY}"
    echo "  Import Code     : ${IMPORT_CODE}"
    echo "                    (Copy & paste directly into KuKu Remote -> Import Relay Code)"
  fi
  echo "  PID             : ${NEW_PID}"
  echo "  Log File        : ${LOG_FILE}"
  echo "  Stop Command    : kill ${NEW_PID}"
  echo "  Uninstall       : curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash"
  echo
else
  exec "$BIN_PATH" "${CMD_ARGS[@]}"
fi
