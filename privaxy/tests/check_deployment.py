"""Exercise one installation across restarts using only loopback and temporary data."""

import argparse
import hashlib
import json
import os
import secrets
import signal
import socket
import ssl
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

from deployment import (
    HOST, TIMEOUT, check, cli, configure, daemon, origin, pac_request, query, request, until,
)


def check_web(port, enabled):
    if not enabled:
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((HOST, port))
            probe.listen()
        return

    # Web startup and rebind are independent of filter readiness. Retry a
    # dropped connection with a new client, but fail on a wrong HTTP result.
    def ready():
        conn = HTTPConnection(HOST, port, timeout=TIMEOUT)
        try:
            check(request(conn, "/") == 200, "missing web frontend")
            pac_request(conn, "/proxy.pac", None)
            return True
        except ConnectionError:
            return False
        finally:
            conn.close()

    until(ready, "web listener did not become ready")


def check_history(binary, env, previous):
    seen = set()
    before = None
    while True:
        args = [] if before is None else ["--before", str(before)]
        # Use short pages to cover the cursor on native and emulated hosts.
        history = json.loads(cli(binary, env, "history", "--json", "--limit", "20", *args))
        check(history["status"]["active"], "history unavailable")
        for row in history["requests"]:
            check(not any(row.get(field) for field in ("domain", "client", "endpoint")),
                  "unredacted history")
            seen.add((row["id"], row["timestamp"]))
        cursor = history.get("next_before")
        if cursor is None:
            break
        check(before is None or cursor < before, "history cursor did not advance")
        before = cursor
    check(previous.issubset(seen), "lost history")
    return seen if len(seen) > len(previous) else None


def check_switches(home, base, modes):
    scoped = "/scoped.js$domain=source.test|second.test|~except.source.test"
    ports = configure(home, base, pac=True, history=True, extra_rules=[scoped])
    password = home / "password"
    password.write_text(secrets.token_hex(24))
    password.chmod(0o600)
    saved = None
    previous = set()
    rule = "/local-rule.js"
    for i, (binary, mode) in enumerate(modes):
        with daemon(binary, mode, home, base, ports, quiet=False) as (env, proxy, server, _):
            # Older releases ignore --version and start a server. Probe only
            # after local control responds, inside the isolated environment.
            if i == 0 or mode == "embedded":
                version = cli(binary, env, "--version").decode().strip()
                build = "headless only" if mode == "embedded" else "web + headless"
                check(version.endswith(f"({build})"), "unexpected executable build mode")
                print(version, flush=True)
            check_web(ports[1], mode == "web")
            channel = home / "run/control.sock"
            for file, permissions in [(channel, 0o600), (channel.parent, 0o700)]:
                stat = file.stat()
                check(stat.st_uid == os.geteuid() and stat.st_mode & 0o777 == permissions,
                      "unsafe control permissions")
            if i == 0:
                cli(binary, env, "account", "setup", "operator", "--password-file", password)
                cli(binary, env, "filters", "refresh")
            cli(binary, env, "config", "check")
            pem = cli(binary, env, "ca", "export").decode()
            account = json.loads(cli(binary, env, "account", "--json"))
            check(account["username"] == "operator" and not account["setup_required"],
                  "missing account")
            identity = (
                hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest(),
                cli(binary, env, "account", "api-key"),
                cli(binary, env, "pac", "export"),
            )
            if saved is not None:
                check(identity == saved, "CA, account key or PAC changed on restart")
            saved = identity
            check(b"FindProxyForURL" in saved[2], "invalid PAC")
            for path in ("/proxy.pac", "/wpad.dat"):
                pac_request(proxy, path, saved[2])
            check(request(proxy, base + "/allowed") == 200, "forwarding failed")
            check(request(proxy, base + "/updated.js") == 403, "lost subscription update")
            check(request(proxy, base + rule) == 403, "lost custom rule")
            # Exercise both the token index and the per-rule domain index on
            # each CPU architecture. A successful list load alone proves neither.
            for domain, expected in [
                ("source.test", 403), ("second.test", 403),
                ("except.source.test", 200), ("other.test", 200),
            ]:
                proxy.request("GET", base + "/scoped.js", headers={"Referer": f"http://{domain}/"})
                response = proxy.getresponse()
                response.read()
                check(response.status == expected, f"domain matching failed for {domain}")
            proxy.close()

            new_rule = f"/switch-{i}.js"
            config = home / "config"
            text = config.read_text()
            check(text.count(rule) == 1, "missing saved rule")
            config.write_text(text.replace(rule, new_rule))
            server.send_signal(signal.SIGHUP)

            def applied():
                try:
                    return request(proxy, base + new_rule) == 403
                except ConnectionError:
                    proxy.close()
                    return False

            until(applied)
            check(request(proxy, base + rule) == 200, "stale engine after SIGHUP")
            rule = new_rule
            check(query(env, "status")["headless"] == (mode != "web"), "mode changed")
            check_web(ports[1], mode == "web")
            previous = until(lambda: check_history(binary, env, previous))
        print(f"{mode} passed with {len(previous)} redacted history rows", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("standard", type=Path)
    parser.add_argument("embedded", nargs="?", type=Path)
    args = parser.parse_args()
    binary = args.standard.resolve()
    modes = [(binary, "web"), (binary, "headless")]
    if args.embedded:
        modes.append((args.embedded.resolve(), "embedded"))
    modes.append((binary, "web"))
    with TemporaryDirectory() as home, origin() as base:
        check_switches(Path(home), base, modes)


if __name__ == "__main__":
    main()
