#!/usr/bin/env bash
# 仅用于 Linux 上的独立管理入口。由 Compose 读取 .env，不执行用户输入。
set -euo pipefail
set +x
die() { echo "ERROR: $*" >&2; exit 1; }
case "${1:-}" in
  check|up|status) action=$1 ;;
  *) die "Usage: bash scripts/admin-compose.sh check|up|status" ;;
esac
[[ $# == 1 ]] || die "Unexpected arguments."
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version=$(docker compose version --short)
[[ $version =~ ^v?([0-9]+)\.([0-9]+)\.([0-9]+) ]] &&
  (( BASH_REMATCH[1] > 2 || (BASH_REMATCH[1] == 2 &&
    (BASH_REMATCH[2] > 24 || (BASH_REMATCH[2] == 24 && BASH_REMATCH[3] >= 4))) )) ||
  die "Docker Compose >= 2.24.4 is required."

base=(docker compose -f docker-compose.yml -f docker-compose.admin.yml --profile domain)
if [[ $action == status ]]; then
  "${base[@]}" ps --all
  exit
fi
if [[ $action == up ]]; then
  exec 9<docker-compose.yml
  flock -n 9 || die "Another deployment is in progress or flock is missing."
fi

# 从合并后的配置只取非敏感字段，禁止回显密钥及 TOTP。
meta=$("${base[@]}" config --format json 2>/dev/null | python3 -c '
import base64, ipaddress, json, re, sys

def require(ok, msg):
    if not ok:
        sys.exit("ERROR: " + msg)

def domain(name):
    labels = name.split(".")
    return (len(name) <= 253 and len(labels) > 1 and re.match("[a-zA-Z]", labels[-1])
            and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", x) for x in labels))

try:
    services = json.load(sys.stdin)["services"]
    svc = services["kuku-relay"]
    env = svc["environment"]
    require(svc["network_mode"] == "host" and not svc.get("ports"), "Expected host networking without ports.")
    require(env["RELAY_MODE"] in ("self-hosted", "self_hosted"), "Admin requires self-hosted mode.")
    key, admin = env["KUKU_RELAY_KEY"].strip(), env["KUKU_ADMIN_KEY"]
    require(8 <= len(key.encode()) <= 256 and key not in ("kuku_replace_with_your_key", "kuku_your_secret_key_here"),
            "Set a private KUKU_RELAY_KEY.")
    require(re.fullmatch(r"[!-~]{32,256}", admin) and not admin.startswith(("krd_", "krb_")) and key != admin,
            "Set a separate KUKU_ADMIN_KEY (32..256 printable non-space ASCII characters).")
    require(60 <= int(env["KUKU_ADMIN_SESSION_SECONDS"]) <= 3600, "Invalid session duration.")
    if env["KUKU_ADMIN_TOTP_SECRET"]:
        otp = env["KUKU_ADMIN_TOTP_SECRET"].rstrip("=").upper()
        require(20 <= len(base64.b32decode(otp + "=" * (-len(otp) % 8))) <= 64, "Invalid TOTP length.")
    mode, bind = env["KUKU_ADMIN_MODE"], env["KUKU_ADMIN_BIND"]
    require(mode in ("domain", "ip", "ssh"), "Choose KUKU_ADMIN_MODE=domain, ip or ssh.")
    ports = (env["KUKU_ADMIN_PORT"], env["RELAY_PUBLIC_PORT"] or env["RELAY_PORT"])
    require(all(re.fullmatch("[1-9][0-9]{0,4}", p) and int(p) <= 65535 for p in ports)
            and ports[0] != ports[1] and ports[1] == env["RELAY_PORT"], "Invalid or conflicting ports.")
    host, relay = env["KUKU_ADMIN_DOMAIN"], env["KUKU_RELAY_DOMAIN"]
    if mode == "domain":
        require(bind in ("", "127.0.0.1") and domain(host), "Set KUKU_ADMIN_DOMAIN and bind to 127.0.0.1.")
        email = services["admin-caddy"]["environment"]["KUKU_ACME_EMAIL"]
        require(re.fullmatch(r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+", email) and domain(email.split("@")[1]),
                "Set KUKU_ACME_EMAIL.")
        require(not {"80", "443"}.intersection(ports), "Reserve ports 80 and 443 for Caddy.")
        if relay:
            require(domain(relay) and relay.lower() != host.lower(), "Use a distinct valid KUKU_RELAY_DOMAIN.")
            require(env["RELAY_TLS_ONLY"].lower() in ("false", "0"), "Caddy WSS requires RELAY_TLS_ONLY=false.")
    else:
        require(not host and not relay, "Clear KUKU_ADMIN_DOMAIN and KUKU_RELAY_DOMAIN outside domain mode.")
    if mode == "ssh":
        require(bind in ("", "127.0.0.1", "::1"), "SSH requires loopback.")
    if bind:
        ipaddress.ip_address(bind)
    allow = env["KUKU_ADMIN_IP_ALLOWLIST"]
    require(mode != "ip" or allow, "IP mode requires KUKU_ADMIN_IP_ALLOWLIST.")
    require(mode != "ssh" or not allow, "Clear KUKU_ADMIN_IP_ALLOWLIST in SSH mode.")
    if allow:
        for entry in allow.split(","):
            value = entry.strip()
            require(re.fullmatch(r"[0-9A-Fa-f:.]+(?:/[0-9]+)?", value), "Invalid IP allowlist.")
            net = ipaddress.ip_interface(value)
            mapped = net.version == 6 and net.ip.ipv4_mapped is not None
            require(net.network.prefixlen > (96 if mapped else 0), "Allowlist cannot include all addresses.")
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*", svc["image"]), "Invalid relay image.")
    print(mode, svc["image"], "wss" if relay else "direct")
except (KeyError, TypeError, ValueError):
    sys.exit("ERROR: Check Compose files, .env, mode, keys, ports and IP addresses.")
') || die "Admin preflight failed."
read -r mode image route <<<"${meta%$'\r'}"

# 仅在所需模式合并挂载，禁止自动创建证书目录。
extra=''
if [[ $mode == ip ]]; then
  extra='services:
  kuku-relay:
    environment:
      KUKU_ADMIN_TLS_CERT_DIR: /admin-certs
    volumes:
      - type: bind
        source: "${KUKU_ADMIN_CERT_HOST_DIR:?Set an absolute certificate directory}"
        target: /admin-certs
        read_only: true
        bind: {create_host_path: false}'
elif [[ $route == wss ]]; then
  [[ -s deploy/admin/relay.caddy ]] || die "Missing relay.caddy."
  extra='services:
  admin-caddy:
    volumes:
      - type: bind
        source: ./deploy/admin/relay.caddy
        target: /etc/caddy/relay/relay.caddy
        read_only: true
        bind: {create_host_path: false}'
fi
compose() {
  if [[ -n $extra ]]; then
    "${base[@]}" -f - "$@" <<<"$extra"
  else
    "${base[@]}" "$@"
  fi
}
if [[ $mode == ip ]]; then
  compose config --no-path-resolution --format json 2>/dev/null | python3 -c '
import json, pathlib, sys
try:
    svc = json.load(sys.stdin)["services"]["kuku-relay"]
    mount, = [m for m in svc["volumes"] if m["target"] == "/admin-certs" and m.get("read_only")]
    path = pathlib.Path(mount["source"])
    if not path.is_absolute() or not all((path / x).is_file() for x in ("fullchain.pem", "privkey.pem")):
        sys.exit(1)
except (ValueError, KeyError, TypeError):
    sys.exit(1)
' || die "Set KUKU_ADMIN_CERT_HOST_DIR to an absolute directory containing fullchain.pem and privkey.pem."
elif [[ $mode == domain ]]; then
  [[ -s deploy/admin/Caddyfile ]] || die "Missing Caddyfile."
  compose config --quiet
fi
echo "Admin config OK: mode=$mode relay=$route"
[[ $action == up ]] || exit 0

engine=$(docker info --format '{{.OSType}} {{.OperatingSystem}} {{json .SecurityOptions}}')
[[ $engine == linux\ * && $engine != *"Docker Desktop"* && $engine != *rootless* ]] ||
  die "Requires native Linux Docker Engine with host networking."
# 旧镜像会忽略独立端口并沿用共享入口；在停止现有代理前检查本地镜像。
help=$(docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true "$image" --help 2>&1) || die "Pull or build the relay image first."
[[ $help == *KUKU_ADMIN_MODE* ]] || die "This relay image does not support KUKU_ADMIN_MODE."

# 切到 SSH 时先停旧代理，失败即中止；显式指定服务，不受 COMPOSE_PROFILES 干扰。
compose stop admin-caddy
compose up -d --wait --wait-timeout 60 --no-deps --pull never kuku-relay
if [[ $mode == domain ]]; then
  # Caddy 禁用了管理 API；即使只改了挂载的 Caddyfile 也需重建以重新读取。
  compose up -d --wait --wait-timeout 60 --no-deps --force-recreate admin-caddy
fi
