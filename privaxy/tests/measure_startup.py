"""Measure a Linux Privaxy release with a warm cache and loopback traffic."""

import argparse
import json
import os
import resource
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep

from deployment import (
    HOST, TIMEOUT, check, configure, control, daemon, origin, pac_request, query, request, until,
)


def cpu_ms(pid):
    # Linux fields 14 and 15, following PID and the parenthesized process name.
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return 1000 * (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")


def rss(pid):
    pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE") // 1024


def write_bytes(pid):
    try:
        lines = Path(f"/proc/{pid}/io").read_text().splitlines()
    except (FileNotFoundError, PermissionError):
        return None
    return int(dict(line.split(": ") for line in lines)["write_bytes"])


def files(home):
    return {p: p.stat().st_mtime_ns for p in home.rglob("*") if p.is_file()}


@contextmanager
def sample(stats, stage, pid):
    # Sample the operation itself, not just the period after its acknowledgement.
    peak = rss(pid)
    stop = Event()

    def monitor():
        nonlocal peak
        while not stop.wait(0.001):
            peak = max(peak, rss(pid))

    worker = Thread(target=monitor)
    worker.start()
    before = cpu_ms(pid)
    start = monotonic()
    try:
        yield
    finally:
        stats[stage + "_ms"] = round(1000 * (monotonic() - start), 2)
        stats[stage + "_cpu_ms"] = cpu_ms(pid) - before
        stop.set()
        worker.join()
        stats[stage + "_peak_kib"] = max(peak, rss(pid))


@contextmanager
def subscriber(env, live):
    if not live:
        yield
        return

    # Use the same private stream in all three modes. Do not retain the feed.
    with control(env, "watch_requests") as (stream, reader):
        check(json.loads(reader.readline())["kind"] == "ready", "subscription failed")
        received = Event()

        def drain():
            seen = set()
            for line in reader:
                if b"/allowed" in line:
                    seen.add("allowed")
                if b"/blocked.js" in line:
                    seen.add("blocked")
                if len(seen) == 2:
                    received.set()

        worker = Thread(target=drain)
        worker.start()
        try:
            yield
            check(received.wait(2), "missing live request events")
        finally:
            stream.shutdown(socket.SHUT_RDWR)
            worker.join()


def traffic(stats, pid, proxy, base, port, script, busy, count):
    # Two independent downloaders run one request per 20 proxy requests.
    # The same amount of PAC work is offered for every busy run.
    batches = [Event() for _ in range(0, count, 20)]

    def download(path):
        connection = HTTPConnection(HOST, port, timeout=TIMEOUT)
        times = []
        try:
            for batch in batches:
                check(batch.wait(TIMEOUT), "traffic stalled")
                start = monotonic()
                pac_request(connection, path, script)
                times.append(1e6 * (monotonic() - start))
        finally:
            connection.close()
        return times

    times = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        consumers = [pool.submit(download, p) for p in ("/proxy.pac", "/wpad.dat")] if busy else []
        with sample(stats, "traffic", pid):
            try:
                for i in range(count):
                    if i % 20 == 0:
                        batches[i // 20].set()
                    start = monotonic()
                    status = request(proxy, base + ("/blocked.js" if i % 2 else "/allowed"))
                    times.append(1e6 * (monotonic() - start))
                    check(status == (403 if i % 2 else 200), "unexpected filtering decision")
            finally:
                for batch in batches:
                    batch.set()
            downloads = [t for future in consumers for t in future.result()]
    stats.update(loaded_kib=rss(pid), median_us=round(median(times), 2),
                 p95_us=p95(times), pac_gets=len(downloads))
    if downloads:
        stats["pac_p95_us"] = p95(downloads)


def p95(values):
    return round(sorted(values)[(95 * len(values) - 1) // 100], 2)


def child_cpu_ms():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return 1000 * (usage.ru_utime + usage.ru_stime)


def measure_cli(stats, binary, env, pid, calls):
    # Sample after exec. wait4's maxrss can include the Python parent's RSS
    # inherited before exec. Summed resident pages can count shared pages twice.
    before = child_cpu_ms()
    peak = 0
    with sample(stats, "cli", pid):
        for _ in range(calls):
            with subprocess.Popen([binary, "status", "--json"], env=env,
                                  stdout=subprocess.PIPE) as client:
                deadline = monotonic() + TIMEOUT
                try:
                    while client.poll() is None:
                        if monotonic() > deadline:
                            raise TimeoutError("CLI status timed out")
                        child = rss(client.pid)
                        if child:
                            peak = max(peak, child + rss(pid))
                        sleep(0.00025)
                finally:
                    if client.poll() is None:
                        client.kill()
                check(client.returncode == 0 and json.load(client.stdout)["proxy_ready"],
                      "invalid CLI response")
    check(peak > 0, "CLI process too short to sample")
    stats.update(cli_calls=calls, combined_peak_kib=peak,
                 combined_cpu_ms=round(child_cpu_ms() - before + stats["cli_cpu_ms"], 2))


def measure(binary, base, mode, pac, live, home, requests, calls):
    ports = configure(home, base, pac != "off")
    with daemon(binary, mode, home, base, ports) as (env, proxy, process, ready_ms):
        pid = process.pid
        stats = dict(binary_bytes=binary.stat().st_size, ready_ms=ready_ms)
        with subscriber(env, live):
            sleep(0.25)
            stats["idle_kib"] = rss(pid)
            disk, writes = files(home), write_bytes(pid)
            script = query(env, "export_pac").encode() if pac == "busy" else None
            traffic(stats, pid, proxy, base, ports[0], script, pac == "busy", requests)
            check(request(proxy, base + "/updated.js") == 200, "unexpected initial rule")
            with sample(stats, "refresh", pid):
                result = query(env, "refresh_filters")
                check(result == {"updated": 1, "failed": 0}, "subscription refresh failed")
                check(request(proxy, base + "/updated.js") == 403, "refresh not active")
            stats["changed_bytes"] = sum(
                p.stat().st_size for p, t in files(home).items() if disk.get(p) != t
            )
            if writes is not None:
                stats["write_bytes"] = write_bytes(pid) - writes
            proxy.close()

            def reloaded():
                try:
                    return request(proxy, base + "/updated.js") == 403
                except ConnectionError:
                    proxy.close()
                    return False

            with sample(stats, "reload", pid):
                query(env, "reload")
                until(reloaded)
            measure_cli(stats, binary, env, pid, calls)
        # Keep verification downloads outside the idle/off measurements.
        expected = query(env, "export_pac").encode() if pac != "off" else None
        for path in ("/proxy.pac", "/wpad.dat"):
            pac_request(proxy, path, expected)
        return stats


def positive(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return n


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mode", choices=("web", "headless", "embedded"), default="web",
                        help="web and headless use the standard binary, embedded uses the web-free build")
    parser.add_argument("--pac", choices=("off", "idle", "busy", "all"), default="off")
    parser.add_argument("--subscriber", choices=("off", "live", "both"), default="both")
    parser.add_argument("--runs", type=positive, default=5)
    parser.add_argument("--requests", type=positive, default=1000)
    parser.add_argument("--cli-calls", type=positive, default=20)
    args = parser.parse_args()
    if args.requests < 2:
        parser.error("need at least two requests to exercise both paths")
    policies = ["off", "idle", "busy"] if args.pac == "all" else [args.pac]
    subs = [False, True] if args.subscriber == "both" else [args.subscriber == "live"]
    with origin() as base:
        for pac in policies:
            for live in subs:
                label = dict(mode=args.mode, pac=pac, live=live, requests=args.requests)
                rows = []
                for i in range(args.runs):
                    with TemporaryDirectory() as home:
                        row = measure(args.binary.resolve(), base, args.mode, pac, live,
                                      Path(home), args.requests, args.cli_calls)
                    rows.append(row)
                    print(json.dumps(dict(label, run=i + 1, **row)), flush=True)
                summary = {k: median(row[k] for row in rows) for k in rows[0]}
                print(json.dumps(dict(label, run="median", **summary)), flush=True)


if __name__ == "__main__":
    main()
