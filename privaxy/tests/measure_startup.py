"""Compare Linux release builds using a cached list and loopback traffic."""

import argparse
import json
import os
import secrets
import socket
import subprocess
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

HOST = "127.0.0.1"
RULES = "".join(f"||host{i}.example.test^\n" for i in range(25_000)) + "/blocked.js\n"


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        data = (RULES + "/updated.js\n").encode() if self.path == "/list" else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def configure(home, proxy, web, origin, key):
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=Privaxy local fixture", "-keyout", "key", "-out", "cert",
        ],
        check=True, cwd=home, stderr=subprocess.DEVNULL,
    )
    (home / "filters").mkdir()
    (home / "filters/list.txt").write_text(RULES)
    (home / "config").write_text(f"""
exclusions = []
custom_filters = []
[network]
bind_addr = "{HOST}"
proxy_port = {proxy}
web_port = {web}
tls = false
[ca]
ca_certificate_path = {json.dumps(str(home / "cert"))}
ca_private_key_path = {json.dumps(str(home / "key"))}
[auth]
username = "fixture"
password_hash = "{secrets.token_hex(32)}"
api_key = "{key}"
session_signing_key = "{secrets.token_hex(64)}"
[[filters]]
enabled = true
group = "Ads"
file_name = "list.txt"
title = "fixture"
url = "{origin}/list"
""")


def request(connection, url, method="GET", headers=None):
    connection.request(method, url, headers=headers or {})
    response = connection.getresponse()
    response.read()
    return response.status


def until(check):
    end = monotonic() + 10
    while not check():
        if monotonic() > end:
            raise TimeoutError("proxy did not apply the expected filter")
        sleep(0.002)


def subscribe(stream, headers):
    stream.request("GET", "/api/events", headers={
        **headers, "Connection": "Upgrade", "Upgrade": "websocket",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13",
    })
    response = stream.getresponse()
    if response.status != 101:
        raise RuntimeError(f"event subscription returned {response.status}")
    received = bytearray()

    def drain():
        # Server-to-client text frames are unmasked. Check the URLs below.
        with response:
            while chunk := response.fp.read1(65536):
                received.extend(chunk)

    Thread(target=drain, daemon=True).start()
    return received


def measure(binary, base, live, home):
    key = secrets.token_hex(32)
    with socket.socket() as a, socket.socket() as b:
        a.bind((HOST, 0))
        b.bind((HOST, 0))
        port, web = a.getsockname()[1], b.getsockname()[1]
        configure(home, port, web, base, key)
    env = dict(
        os.environ, PRIVAXY_BASE_PATH=str(home), PRIVAXY_IP_ADDRESS=HOST,
        PRIVAXY_FILTER_PATH="filters", PRIVAXY_USERSCRIPT_PATH="userscripts",
        NO_PROXY=HOST, no_proxy=HOST, RUST_LOG="privaxy=info",
    )
    proxy = HTTPConnection(HOST, port, timeout=10)
    admin = HTTPConnection(HOST, web, timeout=10)
    stream = HTTPConnection(HOST, web, timeout=10)
    headers = {"X-Api-Key": key}
    started = monotonic()
    server = subprocess.Popen([binary], env=env, stderr=subprocess.DEVNULL)
    proc = Path(f"/proc/{server.pid}")

    def cpu_ms():
        # Fields 14 and 15 are user and system time. Skip PID and process name.
        stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        return 1000 * (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")

    def rss():
        pages = int((proc / "statm").read_text().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE") // 1024

    def files():
        return {p: p.stat().st_mtime_ns for p in home.rglob("*") if p.is_file()}

    def ready():
        if server.poll() is not None:
            raise RuntimeError("startup failed")
        try:
            return request(proxy, base + "/blocked.js") == 403
        except ConnectionRefusedError:
            proxy.close()
            return False

    try:
        until(ready)
        stats = {"ready_ms": round(1000 * (monotonic() - started), 2)}
        if live:
            received = subscribe(stream, headers)
        sleep(0.25)
        stats["idle_kib"] = rss()
        before, disk = cpu_ms(), files()
        durations = []
        for i in range(1000):
            start = monotonic()
            status = request(proxy, base + ("/blocked.js" if i % 2 else "/allowed"))
            durations.append(1_000_000 * (monotonic() - start))
            if status != (403 if i % 2 else 200):
                raise RuntimeError(f"unexpected proxy response {status}")
        stats.update(
            loaded_kib=rss(), cpu_ms=cpu_ms() - before,
            median_us=round(median(durations), 2), p95_us=round(sorted(durations)[949], 2),
        )
        before = cpu_ms()
        if request(admin, "/api/filters/refresh", "POST", headers) != 202:
            raise RuntimeError("refresh failed")
        samples = [rss()]

        def applied():
            samples.append(rss())
            return request(proxy, base + "/updated.js") == 403

        until(applied)
        stats.update(
            refresh_peak_kib=max(samples), refresh_cpu_ms=cpu_ms() - before,
            changed_bytes=sum(
                p.stat().st_size for p, t in files().items() if disk.get(p) != t
            ),
        )
        if live and (b"/blocked.js" not in received or b"/allowed" not in received):
            raise RuntimeError("missing live request events")
        return stats
    finally:
        proxy.close()
        admin.close()
        server.terminate()
        try:
            server.wait(timeout=12)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
            raise
        finally:
            stream.close()
        if server.returncode:
            raise RuntimeError(f"server exited with {server.returncode}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve()
    print("binary bytes", binary.stat().st_size)
    with ThreadingHTTPServer((HOST, 0), Origin) as origin:
        Thread(target=origin.serve_forever, daemon=True).start()
        base = f"http://{HOST}:{origin.server_port}"
        for live in (False, True):
            runs = []
            for _ in range(5):
                with TemporaryDirectory() as home:
                    runs.append(measure(binary, base, live, Path(home)))
                    print("live" if live else "idle", json.dumps(runs[-1]), flush=True)
            print("median", live, {k: median(row[k] for row in runs) for k in runs[0]})
        origin.shutdown()
