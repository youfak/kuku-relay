#!/usr/bin/env bash
set -euo pipefail

# One-click uninstaller for kuku-relay (systemd, background daemon, user binary, and Docker).
# Safely stops running services, removes binaries/symlinks, and optionally preserves config/state.

CONTAINER_NAME="${KUKU_RELAY_CONTAINER:-kuku-relay}"
STATE_VOLUME="${KUKU_RELAY_VOLUME:-kuku-relay-state}"

KEEP_CONFIG=0
KEEP_USER=0
NO_DOCKER=0
DOCKER_ONLY=0
PURGE_IMAGES=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep-config|--keep-data) KEEP_CONFIG=1; shift ;;
    --keep-user) KEEP_USER=1; shift ;;
    --no-docker) NO_DOCKER=1; shift ;;
    --docker-only) DOCKER_ONLY=1; shift ;;
    --purge|--purge-image) PURGE_IMAGES=1; shift ;;
    --container)
      CONTAINER_NAME="${2:-}"
      shift 2
      ;;
    --volume)
      STATE_VOLUME="${2:-}"
      shift 2
      ;;
    --dry-run) DRY_RUN=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: uninstall.sh [OPTIONS]

Stops and removes kuku-relay (systemd service, background daemon, installed binaries,
configuration/state directories, system user, and Docker container; Docker volume is always retained).

Options:
  --keep-config, --keep-data  Preserve /etc/kuku-relay, /var/lib/kuku-relay, kuku-relay user/group,
                              (Docker state volume is always retained)
  --keep-user                 Preserve the kuku-relay system user and group
  --no-docker                 Skip Docker container and image cleanup
  --docker-only               Only clean up Docker container and images (skip host files)
  --purge, --purge-image      Also remove local Docker images (ghcr.io/youfak/kuku-relay:latest, kuku-relay:local)
  --container <NAME>          Docker container name (default: kuku-relay)
  --volume <NAME>             Docker state volume name (default: kuku-relay-state)
  --dry-run                   Print planned actions without modifying anything
  --help, -h                  Show help
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$DOCKER_ONLY" -eq 1 && "$NO_DOCKER" -eq 1 ]]; then
  echo "ERROR: --docker-only and --no-docker cannot be used together." >&2
  exit 1
fi

DOCKER_NAME_RE='^[A-Za-z0-9][A-Za-z0-9_.-]*$'
if [[ ! "$CONTAINER_NAME" =~ $DOCKER_NAME_RE ]]; then
  echo "ERROR: Invalid Docker container name '${CONTAINER_NAME}'." >&2
  exit 1
fi
if [[ ! "$STATE_VOLUME" =~ $DOCKER_NAME_RE ]]; then
  echo "ERROR: Invalid Docker volume name '${STATE_VOLUME}'." >&2
  exit 1
fi

REMOVED_ANY=0
ACTIONS=()

record_action() {
  REMOVED_ANY=1
  ACTIONS+=("$1")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $1"
  else
    echo "$1"
  fi
}

resolve_user_home() {
  local username="$1" home_dir=""
  [[ -n "$username" ]] || return 0
  if command -v getent >/dev/null 2>&1; then
    home_dir="$(getent passwd "$username" 2>/dev/null | awk -F: 'NR==1{print $6}' || true)"
  elif [[ -r /etc/passwd ]]; then
    home_dir="$(awk -F: -v u="$username" '$1==u{print $6; exit}' /etc/passwd 2>/dev/null || true)"
  fi
  printf '%s' "$home_dir"
}

is_kuku_relay_pid() {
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

stop_daemon_pid_file() {
  local pid_file="$1"
  [[ -f "$pid_file" ]] || return 0
  local pid=""
  pid="$(tr -d '[:space:]' < "$pid_file" 2>/dev/null || true)"
  if [[ -n "$pid" ]] && is_kuku_relay_pid "$pid"; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      record_action "Would stop background kuku-relay daemon (PID ${pid})"
    else
      record_action "Stopping background kuku-relay daemon (PID ${pid})..."
      kill -TERM "$pid" 2>/dev/null || true
      local i
      for ((i = 0; i < 15; i++)); do
        if ! kill -0 "$pid" 2>/dev/null; then
          break
        fi
        sleep 0.2
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
    fi
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    record_action "Would remove PID file ${pid_file}"
  else
    rm -f "$pid_file"
    record_action "Removed PID file ${pid_file}"
  fi
}

remove_file_if_present() {
  local path="$1" label="$2"
  if [[ -e "$path" || -L "$path" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      record_action "Would remove ${label}: ${path}"
    else
      rm -f "$path"
      record_action "Removed ${label}: ${path}"
    fi
  fi
}

# Pre-flight privilege check for host-level installs
if [[ "$DOCKER_ONLY" -eq 0 ]]; then
  NEEDS_ROOT=0
  if [[ -f /etc/systemd/system/kuku-relay.service ]] \
    || [[ -d /opt/kuku-relay ]] \
    || [[ -d /etc/kuku-relay ]] \
    || [[ -d /var/lib/kuku-relay ]] \
    || id -u kuku-relay >/dev/null 2>&1; then
    NEEDS_ROOT=1
  elif [[ -e /usr/local/bin/kuku-relay || -L /usr/local/bin/kuku-relay || -e /usr/local/bin/kuku-relay.prev ]] && [[ ! -w /usr/local/bin ]]; then
    NEEDS_ROOT=1
  fi
  if [[ "$NEEDS_ROOT" -eq 1 && "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
    echo "ERROR: System-level kuku-relay installation detected; please re-run with sudo." >&2
    exit 1
  fi
fi

# 1. Host / systemd / daemon / binary cleanup
if [[ "$DOCKER_ONLY" -eq 0 ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    SVC_EXISTS=0
    if systemctl is-active --quiet kuku-relay.service 2>/dev/null \
      || systemctl is-enabled --quiet kuku-relay.service 2>/dev/null \
      || systemctl is-failed --quiet kuku-relay.service 2>/dev/null \
      || [[ -f /etc/systemd/system/kuku-relay.service ]]; then
      SVC_EXISTS=1
    fi
    if [[ "$SVC_EXISTS" -eq 1 ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        record_action "Would stop, disable, and remove systemd service kuku-relay.service"
      else
        record_action "Stopping and disabling systemd service kuku-relay.service..."
        systemctl stop kuku-relay.service 2>/dev/null || true
        systemctl disable kuku-relay.service 2>/dev/null || true
        if [[ -f /etc/systemd/system/kuku-relay.service ]]; then
          rm -f /etc/systemd/system/kuku-relay.service
          record_action "Removed /etc/systemd/system/kuku-relay.service"
        fi
        systemctl daemon-reload 2>/dev/null || true
        systemctl reset-failed kuku-relay.service 2>/dev/null || true
      fi
    fi
  fi

  # Background daemon PID/log cleanup for current HOME and original SUDO_USER HOME
  USER_HOMES=()
  [[ -n "${HOME:-}" && "${HOME}" != "/" ]] && USER_HOMES+=("${HOME%/}")
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    SUDO_HOME="$(resolve_user_home "$SUDO_USER")"
    SUDO_HOME="${SUDO_HOME%/}"
    if [[ -n "$SUDO_HOME" && "$SUDO_HOME" != "/" && "$SUDO_HOME" != "${HOME%/}" ]]; then
      USER_HOMES+=("$SUDO_HOME")
    fi
  fi

  if [[ -n "${KUKU_RELAY_PID:-}" ]]; then
    stop_daemon_pid_file "${KUKU_RELAY_PID}"
  fi
  if [[ -n "${KUKU_RELAY_LOG:-}" ]]; then
    remove_file_if_present "${KUKU_RELAY_LOG}" "daemon log"
  fi
  for uh in "${USER_HOMES[@]}"; do
    if [[ "${uh}/.kuku-relay.pid" != "${KUKU_RELAY_PID:-}" ]]; then
      stop_daemon_pid_file "${uh}/.kuku-relay.pid"
    fi
    if [[ "${uh}/.kuku-relay.log" != "${KUKU_RELAY_LOG:-}" ]]; then
      remove_file_if_present "${uh}/.kuku-relay.log" "daemon log"
    fi
  done

  # Binaries & symlinks (literal paths only)
  if [[ -d /opt/kuku-relay ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      record_action "Would remove directory /opt/kuku-relay"
    else
      rm -rf /opt/kuku-relay
      record_action "Removed directory /opt/kuku-relay"
    fi
  fi
  remove_file_if_present "/usr/local/bin/kuku-relay" "binary/symlink"
  remove_file_if_present "/usr/local/bin/kuku-relay.prev" "backup binary"
  for uh in "${USER_HOMES[@]}"; do
    remove_file_if_present "${uh}/.local/bin/kuku-relay" "user binary"
    remove_file_if_present "${uh}/.local/bin/kuku-relay.prev" "user backup binary"
  done

  # Config & state directories
  if [[ "$KEEP_CONFIG" -eq 1 ]]; then
    [[ -d /etc/kuku-relay ]] && echo "Preserved configuration directory (--keep-config): /etc/kuku-relay"
    [[ -d /var/lib/kuku-relay ]] && echo "Preserved state directory (--keep-config): /var/lib/kuku-relay"
  else
    if [[ -d /etc/kuku-relay ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        record_action "Would remove configuration directory /etc/kuku-relay"
      else
        rm -rf /etc/kuku-relay
        record_action "Removed configuration directory /etc/kuku-relay"
      fi
    fi
    if [[ -d /var/lib/kuku-relay ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        record_action "Would remove state directory /var/lib/kuku-relay"
      else
        rm -rf /var/lib/kuku-relay
        record_action "Removed state directory /var/lib/kuku-relay"
      fi
    fi
  fi

  # System user & group
  if [[ "$KEEP_USER" -eq 1 || "$KEEP_CONFIG" -eq 1 ]]; then
    if id -u kuku-relay >/dev/null 2>&1; then
      echo "Preserved system user/group: kuku-relay"
    fi
  else
    if id -u kuku-relay >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        record_action "Would remove system user kuku-relay"
      else
        if command -v userdel >/dev/null 2>&1 && userdel kuku-relay 2>/dev/null; then
          record_action "Removed system user kuku-relay"
        else
          echo "WARN: Could not remove system user kuku-relay (may require manual removal)." >&2
        fi
      fi
    fi
    if command -v getent >/dev/null 2>&1 && getent group kuku-relay >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        record_action "Would remove system group kuku-relay"
      else
        if command -v groupdel >/dev/null 2>&1; then
          groupdel kuku-relay 2>/dev/null && record_action "Removed system group kuku-relay" || true
        fi
      fi
    fi
  fi
fi

# 2. Docker cleanup
if [[ "$NO_DOCKER" -eq 0 ]]; then
  DOCKER_READY=0
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    DOCKER_READY=1
  elif [[ "$DOCKER_ONLY" -eq 1 ]]; then
    echo "ERROR: Docker CLI/daemon is not available for --docker-only uninstall." >&2
    exit 1
  fi

  if [[ "$DOCKER_READY" -eq 1 ]]; then
    if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$CONTAINER_NAME"; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        record_action "Would remove Docker container ${CONTAINER_NAME}"
      else
        docker rm -f "$CONTAINER_NAME" >/dev/null
        record_action "Removed Docker container ${CONTAINER_NAME}"
      fi
    fi

    echo "Docker state volume is retained: ${STATE_VOLUME}"

    if [[ "$PURGE_IMAGES" -eq 1 ]]; then
      for img in "ghcr.io/youfak/kuku-relay:latest" "kuku-relay:local"; do
        if docker image inspect "$img" >/dev/null 2>&1; then
          if [[ "$DRY_RUN" -eq 1 ]]; then
            record_action "Would remove Docker image ${img}"
          else
            docker image rm "$img" >/dev/null 2>&1 && record_action "Removed Docker image ${img}" || true
          fi
        fi
      done
    fi
  fi
fi

if [[ "$REMOVED_ANY" -eq 0 ]]; then
  echo "kuku-relay does not appear to be installed on this host."
  exit 0
fi

echo
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry-run complete (${#ACTIONS[@]} planned action(s)). No files or services were modified."
else
  echo "kuku-relay uninstall complete (${#ACTIONS[@]} item(s) cleaned up)."
  if [[ "$KEEP_CONFIG" -eq 1 ]]; then
    echo "Note: Existing configuration/state was preserved (--keep-config)."
  fi
  echo "Optional next steps:"
  echo "  - Close your relay TCP/UDP port (e.g. 17690/tcp, 17690/udp) in firewall / security group if no longer needed."
  echo "  - Remove the node entry from KuKu Remote client settings or Control Center (if applicable)."
fi
