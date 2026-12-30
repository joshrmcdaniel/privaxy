"""Private, loopback-only fixtures for deployment checks and measurements."""

import json
import os
import secrets
import socket
import subprocess
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep

HOST = "127.0.0.1"
TIMEOUT = 45
RULES = "".join(f"||host{i}.example.test^\n" for i in range(25_000)) + "/blocked.js\n"
UPDATED = (RULES + "/updated.js\n").encode()


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        data = UPDATED if self.path == "/list" else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@contextmanager
def origin():
    with ThreadingHTTPServer((HOST, 0), Origin) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"http://{HOST}:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def until(check_ready, message="proxy did not reach the expected state"):
    end = monotonic() + TIMEOUT
    while True:
        result = check_ready()
        if result:
            return result
        if monotonic() > end:
            raise TimeoutError(message)
        sleep(0.002)


def configure(home, base, pac, history=False, extra_rules=()):
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=Privaxy local fixture", "-keyout", "key", "-out", "cert",
    ], check=True, cwd=home, stderr=subprocess.DEVNULL)
    (home / "filters").mkdir()
    (home / "filters/list.txt").write_text(RULES)
    with socket.socket() as a, socket.socket() as b:
        a.bind((HOST, 0))
        b.bind((HOST, 0))
        proxy, web = a.getsockname()[1], b.getsockname()[1]
    custom = ["/local-rule.js", *extra_rules]
    (home / "config").write_text(f"""
exclusions = []
custom_filters = {json.dumps(custom)}
[network]
bind_addr = "{HOST}"
proxy_port = {proxy}
web_port = {web}
tls = false
pac_enabled = {json.dumps(pac)}
pac_serve_mode = "proxy"
pac_proxy_host = "{HOST}:{proxy}"
[ca]
ca_certificate_path = {json.dumps(str(home / "cert"))}
ca_private_key_path = {json.dumps(str(home / "key"))}
[auth]
api_key = "{secrets.token_hex(32)}"
session_signing_key = "{secrets.token_hex(64)}"
[statistics]
enabled = {json.dumps(history)}
[[filters]]
enabled = true
group = "Ads"
file_name = "list.txt"
title = "fixture"
url = "{base}/list"
""")
    return proxy, web


def environment(home):
    # Do not inherit production socket paths, credentials or filter locations.
    return dict(
        PATH=os.environ["PATH"], HOME=str(home), PRIVAXY_BASE_PATH=str(home),
        PRIVAXY_CONTROL_SOCKET=str(home / "run/control.sock"),
        PRIVAXY_IP_ADDRESS=HOST, NO_PROXY=HOST, no_proxy=HOST,
        RUST_LOG="privaxy=info",
    )


def request(connection, url):
    connection.request("GET", url)
    response = connection.getresponse()
    response.read()
    return response.status


def pac_request(connection, url, expected):
    connection.request("GET", url)
    response = connection.getresponse()
    body = response.read()
    if expected is None:
        check(response.status == 404 and not body, "disabled PAC was accessible")
    else:
        check(response.status == 200 and body == expected, "wrong PAC response")
        check(response.getheader("Cache-Control") == "no-cache", "unexpected PAC caching")
        check(response.headers.get_content_type() == "application/x-ns-proxy-autoconfig",
              "unexpected PAC content type")


@contextmanager
def control(env, operation):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(TIMEOUT)
        client.connect(env["PRIVAXY_CONTROL_SOCKET"])
        client.sendall(json.dumps({"version": 1, "op": operation}).encode() + b"\n")
        with client.makefile("rb") as reader:
            yield client, reader


def query(env, operation):
    with control(env, operation) as (_, reader):
        reply = json.loads(reader.readline())
        check(reply["version"] == 1 and reply["kind"] == "ok", f"{operation} failed")
        return reply["data"]


def cli(binary, env, *args):
    return subprocess.check_output([binary, *args], env=env, timeout=TIMEOUT)


@contextmanager
def daemon(binary, mode, home, base, ports, *, quiet=True):
    env = environment(home)
    proxy = HTTPConnection(HOST, ports[0], timeout=TIMEOUT)
    command = [binary, "--headless"] if mode == "headless" else [binary]
    started = monotonic()
    server = subprocess.Popen(command, env=env, stderr=subprocess.DEVNULL if quiet else None)

    def ready():
        check(server.poll() is None, f"{mode} daemon exited during startup")
        try:
            status = request(proxy, base + "/blocked.js")
            check(status == 403, f"expected cached rule to block, received HTTP {status}")
            return True
        except ConnectionRefusedError:
            proxy.close()
            return False

    try:
        until(ready)
        ready_ms = round(1000 * (monotonic() - started), 2)
        status = query(env, "status")
        check(status["proxy_ready"] and not status["failed_lists"], "filter startup failed")
        check(status["headless"] == (mode != "web"), "unexpected daemon mode")
        check(status["proxy_address"] == f"{HOST}:{ports[0]}", "unexpected listener")
        yield env, proxy, server, ready_ms
    finally:
        proxy.close()
        if server.poll() is None:
            server.terminate()
        try:
            server.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
            raise
    check(server.returncode == 0, f"daemon exit code {server.returncode}")
    check(not (home / "run/control.sock").exists(), "socket left behind after SIGTERM")
