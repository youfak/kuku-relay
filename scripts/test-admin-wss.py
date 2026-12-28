"""Local WSS smoke test. No DNS, ACME, global trust store, or production services."""
from contextlib import ExitStack
from pathlib import Path
import base64
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
ADMIN = "admin.example.test"
RELAY = "relay.example.test"


def launch(stack, args, work, env):
    proc = subprocess.Popen(args, cwd=work, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)

    stack.callback(stop)
    return proc


def ready(proc, port):
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"{proc.args[0]} exited with {proc.returncode}")
        try:
            with socket.create_connection((HOST, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(port)


def main():
    relay, caddy, openssl = (str(Path(x).resolve()) for x in sys.argv[1:])
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        work = Path(tmp)
        with ExitStack() as sockets:
            ports = []
            for _ in range(3):
                sock = sockets.enter_context(socket.socket())
                sock.bind((HOST, 0))
                ports.append(sock.getsockname()[1])
        public, private, https = ports
        token = secrets.token_hex(32)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("KUKU_", "RELAY_", "SELF_HOSTED_"))}
        env.update(APPDATA=tmp, XDG_DATA_HOME=tmp, XDG_CONFIG_HOME=tmp, HOME=tmp,
                   KUKU_ADMIN_KEY=secrets.token_hex(32), KUKU_RELAY_KEY=token,
                   KUKU_ADMIN_MODE="domain", KUKU_ADMIN_DOMAIN=ADMIN,
                   KUKU_ADMIN_IP_ALLOWLIST=HOST, KUKU_ADMIN_PORT=str(private),
                   KUKU_RELAY_DOMAIN=RELAY, RELAY_PUBLIC_PORT=str(public),
                   KUKU_ACME_EMAIL="fixture@example.test")
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", f"/CN={ADMIN}", "-addext", f"subjectAltName=DNS:{ADMIN},DNS:{RELAY}",
                        "-keyout", "key.pem", "-out", "cert.pem"], check=True, env=env, cwd=tmp,
                       timeout=10, stderr=subprocess.DEVNULL)
        ctx = ssl.create_default_context(cafile=str(work / "cert.pem"))
        # 仅测试副本改用临时证书和本地高端口，保留生产路由及代理头。
        def local_file(name):
            text = (ROOT / "deploy/admin" / name).read_text(encoding="utf8")
            return text.replace("\tadmin off", "\tadmin off\n\tauto_https off\n\tdefault_bind 127.0.0.1").replace(
                "DOMAIN} {", "DOMAIN}:" + str(https) + " {\n\ttls cert.pem key.pem")
        (work / "relay").mkdir()
        (work / "Caddyfile").write_text(local_file("Caddyfile"), encoding="utf8")
        (work / "relay/relay.caddy").write_text(local_file("relay.caddy"), encoding="utf8")
        ready(launch(stack, [relay, "--self-hosted", "--bind", f"{HOST}:{public}",
                             "--public-ip", HOST, "--no-auto-update"], tmp, env), public)
        proxy_env = {k: v for k, v in env.items() if k not in ("KUKU_RELAY_KEY", "KUKU_ADMIN_KEY")}
        ready(launch(stack, [caddy, "run", "--config", "Caddyfile"], tmp, proxy_env), https)

        def request(domain, path, status, ws=False):
            raw = socket.create_connection((HOST, https if domain else public), timeout=4)
            conn = stack.enter_context(ctx.wrap_socket(raw, server_hostname=domain) if domain else raw)
            header = f"GET {path} HTTP/1.1\r\nHost: {domain or HOST}\r\n"
            if ws:
                nonce = base64.b64encode(secrets.token_bytes(16)).decode()
                header += ("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                           f"Sec-WebSocket-Key: {nonce}\r\nX-Kuku-Relay-Key: {token}\r\n")
            else:
                header += "X-Forwarded-For: 192.0.2.10\r\nConnection: close\r\n"
            conn.sendall((header + "\r\n").encode())
            stream = stack.enter_context(conn.makefile("rb"))
            result = stream.readline().split()
            if len(result) < 2 or int(result[1]) != status:
                raise AssertionError((domain, path, status, result))
            while stream.readline() not in (b"\r\n", b""):
                pass
            return conn, stream

        request(ADMIN, "/admin", 200)
        request(ADMIN, "/admin/api/status", 401)
        request(ADMIN, "/healthz", 404)
        request(RELAY, "/admin", 404)
        request(RELAY, "/healthz", 200)
        request(None, "/admin", 404)
        _, receiver = request(RELAY, "/v1/relay/loop-test?role=host", 101, True)
        sender, _ = request(None, "/v1/relay/loop-test?role=controller", 101, True)
        mask = secrets.token_bytes(4)
        payload = b"\x7ftest"
        sender.sendall(b"\x82\x85" + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
        if receiver.read(7) != b"\x82\x05" + payload:
            raise AssertionError("WS to WSS relay did not preserve frame")
        print("PASS: HTTPS admin, header isolation, route separation, WS + WSS 101 and frame delivery")


if __name__ == "__main__":
    main()
