"""离线回归：仅运行真实 Compose config；守护进程、镜像探测和启停全部模拟。"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MOCK = r"""
exec 3>&1
flock() { :; }
docker() {
  case "$*" in
    "compose version --short") echo "${VERSION_TEST:-2.24.4}" ;;
    "compose -f docker-compose.yml -f docker-compose.admin.yml --profile domain "*"config --"*)
      command docker "$@" ;;
    "info --format "*) echo 'linux Debian []' ;;
    "run --rm --pull never --network none "*" --help") echo "${HELP_TEST:-KUKU_ADMIN_MODE}" >&2 ;;
    "compose "*" stop admin-caddy") echo STOP >&3; [[ -z ${STOP_FAIL:-} ]] ;;
    "compose "*" up "*" kuku-relay") echo RELAY >&3 ;;
    "compose "*" up "*" admin-caddy") echo CADDY >&3 ;;
    "compose "*" ps --all") echo STATUS >&3 ;;
    *) echo UNEXPECTED >&3; return 1 ;;
  esac
}
source scripts/admin-compose.sh "$1"
"""
DOMAIN = dict(KUKU_ADMIN_DOMAIN="admin.example.com", KUKU_ACME_EMAIL="ops@example.com")
IP = dict(KUKU_ADMIN_IP_ALLOWLIST="198.51.100.5,2001:db8::/48")


def case(mode, expected, action="check", **changes):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KUKU_", "RELAY_", "COMPOSE_"))}
    env.update(
        COMPOSE_DISABLE_ENV_FILE="1",
        KUKU_RELAY_KEY="fixture-relay-key",
        KUKU_ADMIN_KEY="fixture-admin-key-000000000000000000",
        KUKU_ADMIN_MODE=mode,
        RELAY_PUBLIC_PORT="19010",
    )
    env.update(changes)
    result = subprocess.run(
        [shutil.which("bash"), "-c", MOCK, "test", action],
        cwd=ROOT, env=env, timeout=12, capture_output=True, text=True,
    )
    log = result.stdout + result.stderr
    assert "fixture-" not in log and "UNEXPECTED" not in log
    calls = [s for s in log.splitlines() if s in ("STOP", "RELAY", "CADDY", "STATUS")]
    if expected is None:
        assert result.returncode and calls == (["STOP"] if "STOP_FAIL" in changes else []), log
    else:
        assert result.returncode == 0 and calls == expected, log
    print("PASS", mode, action, *changes.keys())


if __name__ == "__main__":
    case("ssh", [], KUKU_ADMIN_BIND="::1")
    case("ssh", ["STATUS"], "status")
    case("ssh", ["STOP", "RELAY"], "up")
    case("ssh", None, "up", HELP_TEST="legacy")
    case("ssh", None, "up", STOP_FAIL="1")
    case("ssh", None, VERSION_TEST="2.24.3")
    case("ssh", None, KUKU_ADMIN_BIND="0.0.0.0")
    case("ssh", None, KUKU_ADMIN_PORT="19010")
    case("domain", [], **DOMAIN)
    # 反代未指定外部端口时，Compose 仍需保留 17690 回源，WSS 公网默认 443。
    case("domain", [], **DOMAIN, RELAY_PUBLIC_PORT="", KUKU_RELAY_DOMAIN="relay.example.com")
    case("ssh", None, RELAY_PUBLIC_PORT="", KUKU_ADMIN_PORT="17690")
    case("domain", ["STOP", "RELAY", "CADDY"], "up", **DOMAIN, KUKU_RELAY_DOMAIN="relay.example.com")
    case("domain", None, **DOMAIN, KUKU_RELAY_DOMAIN="ADMIN.example.com")
    case("domain", None, **DOMAIN, KUKU_RELAY_DOMAIN="https://relay.example.com")
    case("domain", None, **DOMAIN, KUKU_RELAY_DOMAIN="relay.example.com", RELAY_TLS_ONLY="true")
    case("ip", None)
    case("ip", None, KUKU_ADMIN_IP_ALLOWLIST="0.0.0.0/0")
    with tempfile.TemporaryDirectory() as folder:
        case("ip", None, **IP, KUKU_ADMIN_CERT_HOST_DIR=folder)
        for name in ("fullchain.pem", "privkey.pem"):
            (Path(folder) / name).touch()
        case("ip", ["STOP", "RELAY"], "up", **IP, KUKU_ADMIN_CERT_HOST_DIR=folder)
