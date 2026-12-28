#!/usr/bin/env bash
# Compose 镜像切换：只替换 kuku-relay 服务，不删除容器卷，不导出当前容器的密钥。
set -euo pipefail
set +x

die() { echo "ERROR: $*" >&2; exit 1; }
case "${1:-}" in
  check|update|rollback) action=$1 ;;
  --help|-h)
    cat <<'EOF'
Usage: bash scripts/docker-manage.sh check|update|rollback
  check      Show current ID, version, configured tag and registry digest without pulling.
  update     Pull and verify the registry digest, then recreate the service with health rollback.
  rollback   Restore the last locally retained image without contacting the registry.
Environment: KUKU_RELAY_COMPOSE_FILE, KUKU_RELAY_IMAGE, COMPOSE_PROJECT_NAME.
Use a dedicated Compose file containing the kuku-relay service. Requires Python 3,
Docker Compose v2 with up --wait, Buildx for registry operations and flock for changes.
Rollback replaces only the image: the Compose settings and /data volume are reused.
EOF
    exit 0 ;;
  *) die "Use check, update or rollback. See --help." ;;
esac
[[ $# -eq 1 ]] || die "Unexpected argument; set KUKU_RELAY_IMAGE to choose another image."

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
file="${KUKU_RELAY_COMPOSE_FILE:-$root/docker-compose.yml}"
[[ -f "$file" ]] || die "Compose file not found."
command -v python3 >/dev/null || die "Python 3 is required for a redacted Compose preflight."
compose=(docker compose -f "$file")
if [[ "$action" != check ]]; then
  exec 9<"$file"
  flock -n 9 || die "Another operation is in progress or flock is unavailable."
fi

# 只允许从配置中读出非敏感字段。不要打印完整的 compose config。
meta="$("${compose[@]}" config --format json 2>/dev/null | python3 -c '
import base64, json, re, sys
try:
    doc = json.load(sys.stdin)
    svc = doc["services"]["kuku-relay"]
    name = svc["container_name"]
    image = svc["image"]
    env = svc["environment"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}", name):
        raise ValueError()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]*(?:@sha256:[a-f0-9]{64})?", image):
        raise ValueError()
    mount, = [m for m in svc["volumes"] if m["target"] == "/data" and m["type"] == "volume"]
    volume = doc["volumes"][mount["source"]]["name"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", volume):
        raise ValueError()
    mode = env.get("RELAY_MODE") or "self-hosted"
    if mode not in ("self-hosted", "self_hosted", "contributed"):
        sys.exit("ERROR: Invalid RELAY_MODE.")
    if mode != "contributed":
        key = env.get("KUKU_RELAY_KEY") or ""
        if key.strip() in ("kuku_replace_with_your_key", "kuku_your_secret_key_here") or not 8 <= len(key.strip().encode()) <= 256:
            sys.exit("ERROR: Set a non-placeholder KUKU_RELAY_KEY.")
        if key.strip() == (env.get("KUKU_ADMIN_KEY") or "").strip():
            sys.exit("ERROR: Use distinct admin and relay keys.")
    if (env.get("KUKU_ADMIN_MODE") or "shared") != "shared":
        sys.exit("ERROR: Dedicated admin mode requires scripts/admin-compose.sh; use its check/up/status commands.")
    admin = env.get("KUKU_ADMIN_KEY") or ""
    otp = (env.get("KUKU_ADMIN_TOTP_SECRET") or "").rstrip("=")
    if admin or env.get("KUKU_ADMIN_TOTP_SECRET"):
        if mode == "contributed" or not re.fullmatch(r"[!-~]{32,256}", admin) or admin.startswith(("krd_", "krb_")):
            sys.exit("ERROR: Admin requires a separate 32-256 character printable ASCII key and self-hosted mode.")
        if not 60 <= int(env.get("KUKU_ADMIN_SESSION_SECONDS") or 900) <= 3600:
            sys.exit("ERROR: KUKU_ADMIN_SESSION_SECONDS must be 60..3600.")
        if env.get("KUKU_ADMIN_TOTP_SECRET"):
            raw = base64.b32decode(otp.upper() + "=" * (-len(otp) % 8))
            if not 20 <= len(raw) <= 64:
                sys.exit("ERROR: Invalid TOTP secret length.")
    print(name, image, volume)
except (KeyError, TypeError, ValueError):
    sys.exit("ERROR: Check the Compose file, .env, image, container name and named /data volume.")
')" || die "Compose preflight failed; no deployment attempted."
read -r name image volume <<<"$meta"
backup="kuku-relay-rollback:$name"
current_id=""
current_ref=""
cid="$("${compose[@]}" ps --all --quiet kuku-relay)"
if [[ -n "$cid" ]]; then
  [[ "$cid" =~ ^[[:xdigit:]]{12,64}$ ]] || die "Expected exactly one Compose container."
  [[ "$(docker inspect --format '{{.Name}}' "$cid")" == "/$name" ]] || die "Container name changed. Restore the existing name."
  mounted=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$cid")
  [[ "$mounted" == "$volume" ]] || die "Configured /data volume differs from the running deployment."
  current_id=$(docker inspect --format '{{.Image}}' "$cid")
  [[ "$current_id" =~ ^sha256:[a-f0-9]{64}$ ]] || die "Invalid container image ID."
  current_ref="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$current_id")"
  version=$(docker exec "$cid" kuku-relay --version 2>/dev/null || true)
  [[ "$version" =~ ^kuku-relay\ [0-9.]+$ ]] || version="unavailable"
  printf 'Current: %s\nImage ID: %s\nDigest: %s\n' "$version" "$current_id" "${current_ref:-local only}"
elif docker inspect --type container "$name" >/dev/null 2>&1; then
  die "Container name belongs to another project. Use its original Compose project name/file."
else
  echo "No previous Compose container found."
fi

if [[ "$action" == rollback ]]; then
  [[ -n "$cid" ]] || die "No deployment to roll back."
  pin="$backup"
  docker image inspect "$pin" >/dev/null 2>&1 || die "No local rollback image."
else
  manifest="$(docker buildx imagetools inspect "$image")" || die "Registry unavailable; no image switched."
  digest="$(awk '$1=="Digest:" {print $2; exit}' <<<"$manifest")"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Missing registry manifest digest."
  if [[ "$image" == *@* && "${image##*@}" != "$digest" ]]; then
    die "Registry digest differs from pinned image."
  fi
  repo="${image%@*}"
  [[ "${repo##*/}" != *:* ]] || repo="${repo%:*}"
  pin="$repo@$digest"
  printf 'Configured: %s\nRegistry digest: %s\n' "$image" "$digest"
  if grep -Fxq "$pin" <<<"$current_ref"; then
    echo "Already on the registry digest."
    exit 0
  fi
  if [[ "$action" == check ]]; then
    echo "Image differs or local digest unavailable. Run update to verify and deploy."
    exit 0
  fi
fi

# 兼容用户原始 Compose 文件：若 image 仍写死为官方仓库，拒绝切换，而非报告虚假成功。
verify_override() {
  local resolved
  resolved="$(KUKU_RELAY_IMAGE="$1" "${compose[@]}" config --images 2>/dev/null)" &&
    [[ "$resolved" == "$1" ]]
}
verify_override "$pin" || die 'Use the new single-service Compose file with image: "${KUKU_RELAY_IMAGE:-ghcr.io/youfak/kuku-relay:latest}".'
if [[ "$action" == update ]]; then
  docker pull "$pin" || die "Pull failed; existing deployment retained."
fi
candidate=$(docker image inspect --format '{{.Id}}' "$pin")
[[ "$candidate" =~ ^sha256:[a-f0-9]{64}$ ]] || die "Invalid local image ID."
if [[ "$current_id" == "$candidate" ]]; then
  echo "Already running this image ID."
  exit 0
fi
label=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$candidate")
actual=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true "$candidate" --version) || die "Image version probe failed."
[[ "$actual" =~ ^kuku-relay\ ([0-9]+(\.[0-9]+){2,3})$ ]] || die "Invalid version output."
binary_version="${BASH_REMATCH[1]}"
if [[ -n "$label" && "$label" != '<no value>' && "${label#v}" != "$binary_version" ]]; then
  die "OCI version and packaged binary disagree."
fi
if [[ "$action" == update ]]; then
  if [[ "$image" =~ :v([0-9]+(\.[0-9]+){3})$ ]]; then
    [[ "${BASH_REMATCH[1]}" == "$binary_version" ]] || die "Selected version and packaged binary disagree."
  elif [[ "$image" =~ :sha-([a-f0-9]{40})$ ]]; then
    revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$candidate")
    [[ "${BASH_REMATCH[1]}" == "$revision" ]] || die "Selected revision and packaged revision disagree."
  fi
fi
echo "Verified: $actual ($candidate)"

deploy() {
  local ref=$1 expected=$2 next status
  KUKU_RELAY_IMAGE="$ref" "${compose[@]}" up -d --no-deps --no-build --pull never --wait --wait-timeout 90 kuku-relay || return 1
  next="$(KUKU_RELAY_IMAGE="$ref" "${compose[@]}" ps --quiet kuku-relay)" || return 1
  [[ -n "$next" ]] || return 1
  status="$(docker inspect --format '{{.Image}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$next")" || return 1
  [[ "$status" == "$expected healthy" ]]
}

restore="$backup"
if [[ -n "$current_id" ]]; then
  # 手动回滚失败时，不能覆盖原来准备恢复的镜像。
  [[ "$action" != rollback ]] || restore="kuku-relay-rescue:$name"
  docker image tag "$current_id" "$restore"
fi
if deploy "$pin" "$candidate"; then
  echo "Healthy: $pin. Keep this reference in KUKU_RELAY_IMAGE for subsequent manual Compose deployments."
  exit 0
fi
if [[ -n "$current_id" ]] && deploy "$restore" "$current_id"; then
  die "Health check failed. Previous image restored: $current_id."
fi
die "Deployment unhealthy and automatic restoration unavailable. Inspect locally. No volume was deleted."
