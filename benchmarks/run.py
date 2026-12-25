#!/usr/bin/env python3
# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.

"""Runs the benchmarks and writes samples.json.gz, raw.csv and report.md. Needs
Linux and root.

    sudo python3 benchmarks/run.py            everything, about 2.5 hours
    sudo python3 benchmarks/run.py --quick    smaller samples, about 15 minutes
    sudo python3 benchmarks/run.py --only cold,throughput
    python3 benchmarks/run.py --report FOLDER only writes the report again

No other software is needed: the link emulator is part of pqn-bench, because
not every kernel has the netem module.
"""

import argparse, csv, gzip, json, math, os, platform, re, shutil, signal, statistics, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "target/release/pqn-bench")
PATHS = ["b1", "b2", "b3", "b4", "b5"]
NAMES = {
    "b1": "HTTPS (TLS over TCP)",
    "b2": "QUIC streams (as HTTP/3)",
    "b2s": "QUIC streams, 1,200-byte packets",
    "b3": "BoringTun VPN (UDP + TUN)",
    "b4": "pqn://, X-Wing",
    "b5": "pqn://, X-Wing-1024",
}
SUITE = {"b1": "X25519MLKEM768", "b2": "X25519MLKEM768", "b2s": "X25519MLKEM768", "b3": "X25519", "b4": "X-Wing", "b5": "X-Wing-1024"}
CLIENT, SERVER = "10.66.0.1", "10.66.0.2"
PARTS = "link,kem,cold,warm,throughput,rotate,trace,messaging,stress,compare,groups"
# The TLS groups that `groups` compares, as PQN_BENCH_GROUP names them.
GROUPS = ["x25519", "mlkem768", "hybrid"]

# What somebody on the way can try, the code that has to come out, and the test
# that tries it. The site behind the server must not see a byte in any of them.
ATTACKS = [
    ("A proxy with a certificate of its own", "E101", "a_different_certificate_is_refused"),
    ("A server or proxy that only offers classical key exchange", "E102", "a_classical_only_server_is_refused"),
    ("A proxy whose certificate the client accepts, passing everything on", "E103, reported to both ends", "a_trusted_interceptor_is_detected"),
    ("The server tries to open a stream to the client", "impossible", "the_edge_cannot_open_a_stream"),
    ("UDP is swallowed", "E104, E107", "silence_and_the_probe"),
    ("WebTransport is removed", "E105", "missing_webtransport_is_reported"),
    ("Only the datagrams are removed", "E106", "missing_datagrams_are_reported"),
    ("The other set of algorithms is written into the first message", "E202, E203", "suites_cannot_be_swapped"),
    ("Any single byte of either message is changed", "E202 to E204", "every_changed_byte_of_both_messages_is_caught"),
    ("The two ends hold different roots of the last epoch", "E204", "a_different_previous_root_is_caught"),
    ("No rotation ever gets through", "E301", "without_new_keys_the_session_stalls_and_ends"),
    ("A delayed or repeated exchange arrives", "ignored", "the_edge_takes_only_the_next_epoch"),
    ("A client asks for exchanges without end", "slowed down", "a_client_cannot_flood_the_edge_with_exchanges"),
    ("A client opens and cancels streams without end", "bounded", "a_hostile_client_cannot_fill_the_memory"),
    ("Any failure code in any state, results of attempts that never ran", "closed, nothing sent", "client_failures_follow_the_state_machine"),
]


def sh(*a, check=True):
    return subprocess.run(a, check=check, capture_output=True, text=True).stdout


class Link:
    """Two network namespaces and what is between them."""

    def __init__(self, rtt=None, loss=0.0, rate=100, seed=1):
        self.rtt, self.loss, self.rate, self.seed = rtt, loss, rate, seed

    def __enter__(self):
        for n in ("pqnc", "pqns"):
            sh("ip", "netns", "del", n, check=False)
            sh("ip", "netns", "add", n)
            sh("ip", "-n", n, "link", "set", "lo", "up")
        self.emulator = None
        if self.rtt is None:
            sh("ip", "link", "add", "bench0", "netns", "pqnc", "type", "veth", "peer", "name", "bench0", "netns", "pqns")
        else:
            self.emulator = subprocess.Popen(
                [BENCH, "emulate", "--left", "pqnc", "--right", "pqns", "--rtt", str(self.rtt), "--loss", str(self.loss), "--rate", str(self.rate), "--seed", str(self.seed)],
                stdout=subprocess.PIPE, text=True)
            assert self.emulator.stdout.readline().strip() == "ready"
        for n, a in (("pqnc", CLIENT), ("pqns", SERVER)):
            sh("ip", "-n", n, "addr", "add", a + "/24", "dev", "bench0")
            sh("ip", "-n", n, "link", "set", "bench0", "mtu", "1500", "txqueuelen", "10000", "up")
        time.sleep(0.2)
        return self

    def __exit__(self, *_):
        if self.emulator:
            self.emulator.kill()
            self.emulator.wait()
        for n in ("pqnc", "pqns"):
            sh("ip", "netns", "del", n, check=False)

    def wire_bytes(self):
        """IP bytes in both directions, seen at the client."""
        get = lambda k: int(sh("ip", "netns", "exec", "pqnc", "cat", f"/sys/class/net/bench0/statistics/{k}"))
        ethernet = 0 if self.emulator else 14
        return sum(get(f"{d}_bytes") - ethernet * get(f"{d}_packets") for d in ("rx", "tx"))


def process(pid):
    """Processor seconds and peak memory in bytes."""
    s = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    peak = int(re.search(r"VmHWM:\s+(\d+)", open(f"/proc/{pid}/status").read()).group(1)) * 1024
    return (int(s[11]) + int(s[12])) / os.sysconf("SC_CLK_TCK"), peak


class Server:
    def __init__(self, path, env=None):
        self.p = subprocess.Popen(["ip", "netns", "exec", "pqns", BENCH, "serve", "--path", path, "--at", f"{SERVER}:443"],
                                  stdout=subprocess.PIPE, text=True, env={**os.environ, **(env or {})})
        self.info = self.p.stdout.readline().strip()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()


def load(path, info, mode, n, env=None):
    return subprocess.Popen(["ip", "netns", "exec", "pqnc", BENCH, "load", "--path", path, "--server", f"{SERVER}:443", "--mode", mode, "--n", str(n), "--info", info],
                            stdout=subprocess.PIPE, text=True, env={**os.environ, **(env or {})})


def quantile(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(round((len(v) - 1) * p)))]


def median_interval(v, level=0.95):
    """A confidence interval for the median that assumes nothing about the
    distribution: the order statistics that enclose it with this probability."""
    v, n = sorted(v), len(v)
    # P(at most k samples lie below the median), from the binomial distribution.
    log = [math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) - n * math.log(2) for k in range(n + 1)]
    below, k = 0.0, 0
    while k < n // 2 and below + math.exp(log[k]) <= (1 - level) / 2:
        below += math.exp(log[k])
        k += 1
    return (v[k - 1], v[n - k]) if k else (v[0], v[-1])


def t_quantile(df, level=0.95):
    """Student's t for a two-sided interval, by bisection over the integral."""
    c = math.exp(math.lgamma((df + 1) / 2) - math.lgamma(df / 2)) / math.sqrt(df * math.pi)
    density = lambda x: c * (1 + x * x / df) ** (-(df + 1) / 2)

    def inside(t, steps=2000):
        h = t / steps
        return 2 * h / 3 * sum((1 if i in (0, steps) else 4 if i % 2 else 2) * density(i * h) for i in range(steps + 1))

    lo, hi = 0.0, 100.0
    for _ in range(60):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if inside(mid) < level else (lo, mid)
    return hi


class Out:
    def __init__(self, folder):
        os.makedirs(folder, exist_ok=True)
        self.folder, self.rows, self.samples = folder, [], {}

    def load(self):
        """Goes on with the results of an earlier run."""
        self.rows = list(csv.DictReader(open(os.path.join(self.folder, "raw.csv"))))
        for r in json.load(gzip.open(os.path.join(self.folder, "samples.json.gz"), "rt")):
            self.samples[r["path"], str(r["rtt_ms"]), str(r["loss_pct"]), r["metric"]] = r

    def add(self, path, metric, unit, values, rtt="", loss="", runs=False):
        """`runs`: the values are results of independent runs, so the interval is
        one for the mean. Otherwise they are single events, and it is one for the
        median."""
        v = [float(x) for x in values]
        if not v:
            return
        lo = hi = ""
        if len(v) > 5 and not runs:
            lo, hi = median_interval(v)
        elif len(v) > 2 and runs:
            half = t_quantile(len(v) - 1) * statistics.stdev(v) / math.sqrt(len(v))
            lo, hi = statistics.fmean(v) - half, statistics.fmean(v) + half
        row = dict(path=path, suite=SUITE.get(path, ""), rtt_ms=rtt, loss_pct=loss, metric=metric, unit=unit, n=len(v),
                   p50=quantile(v, .5), p95=quantile(v, .95), p99=quantile(v, .99), mean=statistics.fmean(v),
                   stdev=statistics.stdev(v) if len(v) > 1 else 0.0, max=max(v), ci95_of="mean" if runs else "median", ci95_low=lo, ci95_high=hi)
        # Rows and samples for the same thing replace older ones.
        key = lambda r: tuple(str(r[k]) for k in ("path", "rtt_ms", "loss_pct", "metric"))
        self.rows = [r for r in self.rows if key(r) != key(row)] + [row]
        self.samples[key(row)] = dict(path=path, rtt_ms=rtt, loss_pct=loss, metric=metric, unit=unit, values=[float(f"{x:.6g}") for x in v])
        self.write()

    def save_samples(self):
        with gzip.GzipFile(os.path.join(self.folder, "samples.json.gz"), "wb", 9, mtime=0) as f:
            f.write(json.dumps(list(self.samples.values()), separators=(",", ":")).encode())

    def write(self):
        with open(os.path.join(self.folder, "raw.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(self.rows[0]))
            w.writeheader()
            w.writerows({k: (f"{v:.6g}" if isinstance(v, float) else v) for k, v in r.items()} for r in self.rows)


# --- the measurements

def link(out, quick):
    """Measures the emulated link itself, with small UDP packets."""
    def ping(rtt, loss, n, gap_us):
        with Link(rtt, loss):
            far = subprocess.Popen(["ip", "netns", "exec", "pqns", BENCH, "echo", "--at", f"{SERVER}:7"], stdout=subprocess.PIPE, text=True)
            far.stdout.readline()
            r = json.loads(sh("ip", "netns", "exec", "pqnc", BENCH, "ping", "--server", f"{SERVER}:7", "--n", str(n), "--gap-us", str(gap_us)))
            far.kill()
            far.wait()
        return r["ms"]

    for rtt in (20, 40, 80, 150):
        out.add("link", "ping", "ms", ping(rtt, 0, 200 if quick else 2000, 5000), rtt, 0)
    for loss in (0.1, 1, 5):
        n = 5000 if quick else 100000
        # An echo crosses the link twice.
        out.add("link", "loss in one direction", "%", [(1 - math.sqrt(len(ping(40, loss, n, 200)) / n)) * 100], 40, loss)
    print("  link: done", flush=True)


def cold(out, quick):
    n = 100 if quick else 1000
    for rtt in ([20, 80] if quick else [20, 80, 150]):
        for path in PATHS:
            with Link(rtt) as _, Server(path) as s:
                # The VPN runs one by one, so it gets fewer.
                r = json.loads(load(path, s.info, "cold", n if path != "b3" else n * 2 // 5).communicate()[0])
            out.add(path, "cold start", "ms", r["ms"], rtt, 0)
            out.add(path, "cold start: outer connection", "ms", r["outer"], rtt, 0)
            out.add(path, "cold start: ready for a request", "ms", r["open"], rtt, 0)
            print(f"  cold start {path} {rtt} ms: p50 {quantile(r['ms'], .5):.1f} ms, {r['errors']} errors", flush=True)
            if r["errors"]:
                out.add(path, "cold start errors", "count", [r["errors"]], rtt, 0)


def warm(out, quick):
    """Requests on a connection that is already open."""
    for rtt, n in ((None, 1000 if quick else 10000), (80, 50 if quick else 500)):
        for path in PATHS:
            with Link(rtt), Server(path) as s:
                r = json.loads(load(path, s.info, "warm", n).communicate()[0])
            out.add(path, "warm request", "ms", r["ms"], "" if rtt is None else rtt, 0)
            print(f"  warm request {path} {'direct' if rtt is None else f'{rtt} ms'}: p50 {quantile(r['ms'], .5):.3f} ms", flush=True)


def throughput(out, quick):
    seconds, repeats = (4, 2) if quick else (10, 10)
    cells = [(None, 0)] + [(40, l) for l in ([0, 1] if quick else [0, 0.1, 1, 5])]
    for rtt, loss in cells:
        # Plain QUIC with small packets shows what the packet size costs.
        for path in PATHS if rtt is None else PATHS + ["b2s"]:
            v = {k: [] for k in ("throughput", "client processor", "server processor", "wire overhead", "client memory", "server memory")}
            for i in range(repeats):
                with Link(rtt, loss, seed=1 + i) as link, Server(path) as s:
                    c = load(path, s.info, "throughput", seconds)
                    c.stdout.readline()
                    # `ip netns exec` replaces itself, so these are our programs.
                    w0, c0, s0 = link.wire_bytes(), process(c.pid)[0], process(s.p.pid)[0]
                    time.sleep(seconds - 0.7)
                    w1, (c1, cm), (s1, sm) = link.wire_bytes(), process(c.pid), process(s.p.pid)
                    r = json.loads(c.stdout.readline())
                    c.wait()
                share = (seconds - 0.7) / r["seconds"]
                gib = r["bytes"] * share / 2**30
                v["throughput"].append(r["bytes"] * 8 / r["seconds"] / 1e6)
                v["client processor"].append((c1 - c0) / gib)
                v["server processor"].append((s1 - s0) / gib)
                v["wire overhead"].append(((w1 - w0) / (r["bytes"] * share) - 1) * 100)
                v["client memory"].append(cm / 2**20)
                v["server memory"].append(sm / 2**20)
            units = {"throughput": "Mbit/s", "client processor": "s/GiB", "server processor": "s/GiB", "wire overhead": "%", "client memory": "MiB", "server memory": "MiB"}
            for k, x in v.items():
                out.add(path, k, units[k], x, "" if rtt is None else rtt, loss, runs=True)
            print(f"  throughput {path} {'direct' if rtt is None else f'{rtt} ms {loss} %'}: {statistics.fmean(v['throughput']):.0f} Mbit/s", flush=True)


def rotate(out, quick):
    # Steady: 48 streams of 0.5 Mbit/s, so that every pause shows. Full: 8
    # downloads that fill the link. The keys age 8 times faster than normal.
    # Much faster would distort the result: the time between the start of a
    # rotation and the last use of the old keys, normally 10 seconds or more,
    # has to stay long compared with a round trip.
    rtt, speed = 80, 8
    for mode, loss, n in (("rotate", 0, 500), ("rotate", 1, 500), ("rotate-full", 0, 120)):
        n = 40 if quick else n
        for path in ["b4", "b5"]:
            env = {"PQN_BENCH_SPEED": str(speed)}
            with Link(rtt, loss) as _, Server(path, env) as s:
                r = json.loads(load(path, s.info, mode, n, env).communicate()[0])
            name = "rotation, full link" if mode == "rotate-full" else "rotation"
            out.add(path, name, "ms", r["ms"], rtt, loss)
            out.add(path, name + ": pause", "ms", r["gap"], rtt, loss)
            out.add(path, name + ": pause at other times", "ms", r["calm"], rtt, loss)
            out.add(path, name + ": broken downloads", "count", [r["broken"]], rtt, loss)
            print(f"  {name} {path} {loss} %: p50 {quantile(r['ms'], .5):.1f} ms, pause {quantile(r['gap'], .5):.1f} ms against {quantile(r['calm'], .5):.1f} ms, {r['broken']} broken", flush=True)


def trace(out, quick):
    """One download at full speed over several rotations with the real timing."""
    seconds = 130 if quick else 330
    with Link(40), Server("b4") as s:
        r = json.loads(load("b4", s.info, "trace", seconds).communicate()[0])
    out.add("b4", "trace: bytes in each tenth of a second", "bytes", r["bytes"], 40, 0)
    out.add("b4", "trace: time of a rotation", "s", [t for t, _ in r["rotations"]], 40, 0)
    print(f"  trace: {len(r['rotations'])} rotations in {seconds} s", flush=True)


def kem(out, quick):
    r = json.loads(sh(BENCH, "kem", "--n", "1000" if quick else "10000"))
    for path, steps in r.items():
        a, b = steps.pop("bytes")
        out.add(path, "first message size", "bytes", [a])
        out.add(path, "answer size", "bytes", [b])
        for k, x in steps.items():
            out.add(path, k, "µs", x)
    print("  key exchange: done", flush=True)


def messaging(out, quick):
    node = shutil.which("node")
    if not node:
        return print("  native messaging: skipped, Node.js is missing")
    o = subprocess.run([node, os.path.join(ROOT, "benchmarks/native-messaging.mjs"), "300" if quick else "10000"], capture_output=True, text=True)
    if o.returncode:
        return print("  native messaging: skipped,", o.stderr.strip().splitlines()[-1:] or o.returncode)
    for r in json.loads(o.stdout.strip().splitlines()[-1]):
        out.add(r["path"], f"round trip, {r['size']} bytes", "ms", r["ms"])
    print("  native messaging: done", flush=True)


def compare(out, quick):
    """One key exchange's work with X25519 alone, ML-KEM-768 alone and X-Wing,
    and the complete exchange with X-Wing, all taking turns in one loop."""
    r = json.loads(sh(BENCH, "kems", "--n", "1000" if quick else "10000"))
    for name, steps in r.items():
        pk, ct = steps.pop("sizes")
        out.add(name, "public key size", "bytes", [pk])
        out.add(name, "ciphertext size", "bytes", [ct])
        for k, x in steps.items():
            out.add(name, k, "µs", x)
    print("  key exchanges compared: done", flush=True)


def groups(out, quick):
    """HTTPS and QUIC with each TLS key exchange group, to tell what post-quantum
    key exchange costs in a handshake. The groups take turns in blocks, so that
    a change in the machine's speed hits all of them alike."""
    cells = [(None, 200, 2), (20, 100, 2)] if quick else [(None, 2000, 4), (20, 1000, 4), (150, 300, 3)]
    for rtt, n, rounds in cells:
        v = {(p, g): {k: [] for k in ("ms", "outer", "open", "bytes")} for p in ("b1", "b2") for g in GROUPS}
        with Link(rtt) as link:
            for _ in range(rounds):
                for g in GROUPS:
                    for p in ("b1", "b2"):
                        env = {"PQN_BENCH_GROUP": g}
                        with Server(p, env) as s:
                            w0 = link.wire_bytes()
                            r = json.loads(load(p, s.info, "cold", n // rounds, env).communicate()[0])
                            w1 = link.wire_bytes()
                        assert r["errors"] == 0, (p, g, rtt, r["errors"])
                        for k in ("ms", "outer", "open"):
                            v[p, g][k] += r[k]
                        v[p, g]["bytes"].append((w1 - w0) / len(r["ms"]))
        for (p, g), d in v.items():
            at = "" if rtt is None else rtt
            out.add(f"{p}-{g}", "cold start", "ms", d["ms"], at, 0)
            out.add(f"{p}-{g}", "cold start: outer connection", "ms", d["outer"], at, 0)
            out.add(f"{p}-{g}", "cold start: ready for a request", "ms", d["open"], at, 0)
            out.add(f"{p}-{g}", "bytes per cold start", "bytes", d["bytes"], at, 0, runs=True)
            print(f"  {p} with {g}, {'direct' if rtt is None else f'{rtt} ms'}: p50 {quantile(d['ms'], .5):.2f} ms, {statistics.fmean(d['bytes']):,.0f} bytes", flush=True)


def stress(out, quick):
    def tests(runs, *packages):
        p = [x for name in packages for x in ("-p", name)]
        o = subprocess.run(["cargo", "test", "--release", *p, "--", "--nocapture"], cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PQN_SIM_RUNS": str(runs)})
        return o.stdout, o.stderr

    a, sim = tests(20_000 if quick else 1_000_000, "pqn-epoch", "pqn-proto", "pqn-carrier")
    b, streams = tests(150 if quick else 1500, "pqn-tunnel")
    results = dict(re.findall(r"^test (?:\S+::)?(\w+) \.\.\. (\w+)", a + b, re.M))
    for text, _, name in ATTACKS:
        out.add("attack", text, "passed", [results.get(name) == "ok"])
    out.add("simulation", "all tests", "passed", [len(results) > 0 and set(results.values()) == {"ok"}])
    m = re.search(r"(\d+) runs: (\d+) key switches, (\d+) packets", sim)
    for k, x in zip(("sessions", "rotations", "packets"), m.groups() if m else ()):
        out.add("simulation", k, "count", [x])
    m = re.search(r"(\d+) networks: (\d+) bytes", streams)
    for k, x in zip(("networks", "bytes"), m.groups() if m else ()):
        out.add("simulation", k, "count", [x])
    print(f"  attacks and simulations: {sum(v == 'ok' for v in results.values())} of {len(results)} tests passed", flush=True)

    # The real programs with the real timing: keys rotate every 95 to 110 s.
    loss = 5
    for path, seconds in (("b4", 120),) if quick else (("b4", 600), ("b5", 240)):
        with Link(80, loss) as _, Server(path) as s:
            r = json.loads(load(path, s.info, "soak", seconds).communicate()[0])
        out.add(path, "soak: rotation", "ms", r["ms"], 80, loss)
        for k, name in enumerate(("busy", "idle")):
            out.add(path, f"soak: rotations, {name}", "count", [r["rotations"][k]], 80, loss)
            out.add(path, f"soak: broken sessions, {name}", "count", [r["broken"][k]], 80, loss)
        out.add(path, "soak: minutes", "min", [seconds / 60], 80, loss)
        print(f"  soak {path} {loss} %: {sum(r['rotations'])} rotations, {sum(r['broken'])} broken", flush=True)


# --- the report

def report(folder):
    rows = list(csv.DictReader(open(os.path.join(folder, "raw.csv"))))
    machine = json.load(open(os.path.join(folder, "machine.json")))

    def get(path, metric, q="p50", rtt="", loss=""):
        for r in rows:
            if (r["path"], r["metric"], r["rtt_ms"], r["loss_pct"]) == (path, metric, str(rtt), str(loss)):
                return float(r[q]) if r[q] != "" else None
        return None

    def fmt(x, digits=1):
        return "n/a" if x is None else f"{x:,.{digits}f}"

    def pm(path, metric, rtt="", loss="", digits=None):
        """The mean of independent runs and half the width of its interval."""
        x, hi = get(path, metric, "mean", rtt, loss), get(path, metric, "ci95_high", rtt, loss)
        if x is None:
            return "n/a"
        d = digits if digits is not None else 0 if x >= 20 else 1 if x >= 2 else 2
        return fmt(x, d) + ("" if hi is None else f" ± {hi - x:,.{max(d, 1 if x < 1000 else 0)}f}")

    def table(head, lines):
        return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(l) + " |" for l in lines]) + "\n"

    header = open(__file__, encoding="utf-8").read().splitlines()[1:4]  # the same as in this file
    t = ["<!--\n" + "\n".join(l.removeprefix("# ") for l in header) + "\n-->\n\n# Benchmark report\n"]
    t.append(f"PostQNet `{machine['commit']}`, {machine['date']}. {machine['cpu']}, {machine['cores']} cores, {machine['memory']}, {machine['system']}. "
             "Client, server and network ran on this one machine, so the speeds without a rate limit show what the processor allows, not what a network does. `raw.csv` has every number of these tables, `samples.json.gz` every single measurement.\n")
    t.append("**Intervals.** Every interval is one of 95 %. For single events (times) it is an interval for the median, from order statistics, without an assumption about the distribution. For throughput and cost it is Student's interval for the mean of independent runs, each with another pattern of lost packets.\n")
    t.append("**Who is compared.** " + "; ".join(f"{p.upper()}: {NAMES[p]}" for p in PATHS) + ". B1, B2, B4 and B5 use the same TLS library and only the group X25519MLKEM768 for the outer connection. B3 is classical. " + ("TCP and QUIC both use CUBIC" if machine["tcp"] == "cubic" else f"TCP uses {machine['tcp'].upper()}, QUIC uses CUBIC") + ".\n")

    if get("link", "ping", rtt=80, loss=0) is not None:
        t.append("## The emulated link\n\nWhat was set and what 2,000 small UDP echoes (for loss: 100,000) measured.\n")
        t.append(table(["Set", "Measured"], [[f"{r} ms round trip", f"{fmt(get('link', 'ping', rtt=r, loss=0), 2)} ms (p99 {fmt(get('link', 'ping', 'p99', r, 0), 2)} ms)"] for r in (20, 40, 80, 150)]
                       + [[f"{l} % loss in each direction", f"{fmt(get('link', 'loss in one direction', rtt=40, loss=l), 2)} %"] for l in (0.1, 1, 5)]))

    rtts = [r for r in ("20", "80", "150") if get("b4", "cold start", rtt=r, loss=0) is not None]
    if rtts:
        t.append("## Cold start\n\nMilliseconds from nothing to the first byte of an answer: p50 [interval] / p99. The last column is the time in round trips, from the slowest link. Looking up the key file is not included; it happens once, on the consent page.\n")
        lines = []
        for p in PATHS:
            last = get(p, "cold start", rtt=rtts[-1], loss=0)
            lines.append([NAMES[p]] + [f"{fmt(get(p, 'cold start', rtt=r, loss=0))} [{fmt(get(p, 'cold start', 'ci95_low', r, 0))}, {fmt(get(p, 'cold start', 'ci95_high', r, 0))}] / {fmt(get(p, 'cold start', 'p99', r, 0), 0)}" for r in rtts] + [fmt(last and last / float(rtts[-1]), 2)])
        t.append(table(["Path"] + [f"{r} ms round trip" for r in rtts] + ["Round trips"], lines))
        r = rtts[-1]
        phase = lambda p, m: get(p, "cold start: " + m, rtt=r, loss=0) if m else get(p, "cold start", rtt=r, loss=0)
        t.append(f"Where the time goes, at {r} ms, medians in round trips. The outer connection is TCP for HTTPS, QUIC with TLS for QUIC, TCP through the tunnel for the VPN, and QUIC with TLS, HTTP/3 and WebTransport for pqn://. The keys are TLS for HTTPS, and the key exchange and the tunnel handshake for pqn://.\n")
        t.append(table(["Path", "Outer connection", "Keys", "Request", "Sum"], [[NAMES[p]] + [fmt(x / float(r), 2) for x in (phase(p, "outer connection"), phase(p, "ready for a request") - phase(p, "outer connection"), phase(p, "") - phase(p, "ready for a request"), phase(p, ""))] for p in PATHS]))
    if get("b4", "warm request", loss=0) is not None:
        t.append("## Requests on an open connection\n\nTime to the first byte of 1 KiB, one request after the other: p50 [interval] / p99. The direct link has no delay, so this is what the programs add.\n")
        t.append(table(["Path", "Direct link (µs)", "80 ms round trip (ms)"], [[NAMES[p], f"{fmt(get(p, 'warm request', loss=0) * 1e3, 0)} [{fmt(get(p, 'warm request', 'ci95_low', loss=0) * 1e3, 0)}, {fmt(get(p, 'warm request', 'ci95_high', loss=0) * 1e3, 0)}] / {fmt(get(p, 'warm request', 'p99', loss=0) * 1e3, 0)}",
                       f"{fmt(get(p, 'warm request', rtt=80, loss=0), 2)} [{fmt(get(p, 'warm request', 'ci95_low', 80, 0), 2)}, {fmt(get(p, 'warm request', 'ci95_high', 80, 0), 2)}] / {fmt(get(p, 'warm request', 'p99', 80, 0), 2)}"] for p in PATHS]))

    cases = [("rotation", 0, "steady streams, no loss"), ("rotation", 1, "steady streams, 1 % loss"), ("rotation, full link", 0, "full link")]
    cases = [c for c in cases if get("b4", c[0], rtt=80, loss=c[1]) is not None]
    if cases:
        t.append("## Key rotation\n\nAt 80 ms round trip: 48 steady streams at a time, or 8 downloads that fill the link. The keys age 8 times faster than normal, which leaves the exchange itself unchanged. \"Pause\" is the longest gap between two arrivals around a rotation; \"at other times\" is the same for an equally long window without one.\n")
        t.append(table(["Suite", "Traffic", "Rotations", "Duration p50 / p95 / p99 (ms)", "Pause p50 [interval] / p99 (ms)", "Pause at other times p50 [interval] / p99 (ms)", "Broken downloads"],
                       [[SUITE[p], text, fmt(get(p, m, "n", 80, l), 0), " / ".join(fmt(get(p, m, q, 80, l), 0) for q in ("p50", "p95", "p99")),
                         *(f"{fmt(get(p, m + k, 'p50', 80, l))} [{fmt(get(p, m + k, 'ci95_low', 80, l))}, {fmt(get(p, m + k, 'ci95_high', 80, l))}] / {fmt(get(p, m + k, 'p99', 80, l), 0)}" for k in (": pause", ": pause at other times")),
                         fmt(get(p, m + ": broken downloads", rtt=80, loss=l), 0)] for m, l, text in cases for p in ("b4", "b5")]))

    everything = {(s["path"], s["metric"]): s["values"] for s in json.load(gzip.open(os.path.join(folder, "samples.json.gz"), "rt"))} if os.path.exists(os.path.join(folder, "samples.json.gz")) else {}
    bins, turns = everything.get(("b4", "trace: bytes in each tenth of a second")), everything.get(("b4", "trace: time of a rotation"))
    if bins and turns:
        mbit = [b * 8 / 1e5 for b in bins]
        near = [x for k, x in enumerate(mbit) if any(0 <= k / 10 - at + 0.5 < 1 for at in turns)]
        far = [x for k, x in enumerate(mbit) if k > 50 and not any(-1 < k / 10 - at < 2 for at in turns)]
        t.append(f"**With the real timing.** One download on the 100 Mbit/s link with 40 ms round trip ran for {len(bins) / 10:.0f} seconds and through {len(turns)} rotations. In the second around a rotation it carried {statistics.fmean(near):.1f} Mbit/s, at other times {statistics.fmean(far):.1f} Mbit/s.\n")

    if get("b4", "whole exchange") is not None:
        steps = ["client first message", "server", "client answer", "whole exchange", "KEM encapsulate", "KEM decapsulate, keys ready", "KEM decapsulate, keys from seed"]
        t.append("## Key exchange, processor time\n\nMicroseconds on one core, p50 / p99. The X-Wing library rebuilds its keys from the seed every time, so only the last line compares like with like.\n")
        t.append(table(["Step", "X-Wing", "X-Wing-1024"], [[s[0].upper() + s[1:]] + [" / ".join(fmt(get(p, s, q), 0) for q in ("p50", "p99")) for p in ("b4", "b5")] for s in steps]))
        size = [get(p, m) for p in ("b4", "b5") for m in ("first message size", "answer size")]
        t.append(f"The two messages are {size[0]:,.0f} and {size[1]:,.0f} bytes with X-Wing, {size[2]:,.0f} and {size[3]:,.0f} with X-Wing-1024.\n")

    cells = [("", "0")] + [("40", l) for l in ("0", "0.1", "1", "5")]
    cells = [c for c in cells if get("b4", "throughput", rtt=c[0], loss=c[1]) is not None]
    if cells:
        head = ["Path"] + ["no limit" if not r else f"40 ms, {l} % loss" for r, l in cells]
        t.append("## Throughput\n\nMbit/s of one download, mean and interval. \"No limit\" is a direct link between two namespaces. The other columns go through a link of 100 Mbit/s with 40 ms round trip and a 50 ms queue.\n")
        small = ["b2s"] if get("b2s", "throughput", rtt=40, loss=1) is not None else []
        t.append(table(head, [[NAMES[p]] + [pm(p, "throughput", r, l) if (r or p != "b2s") else "" for r, l in cells] for p in PATHS + small]))
        t.append("## Cost\n\nProcessor seconds per GiB (client + server) and peak memory without a rate limit; bytes on the wire beyond the payload, both directions, on the 100 Mbit/s link without loss.\n")
        t.append(table(["Path", "Processor (s/GiB)", "Memory client / server (MiB)", "Wire overhead (%)"],
                       [[NAMES[p], f"({pm(p, 'client processor', loss='0')}) + ({pm(p, 'server processor', loss='0')})",
                         f"{fmt(get(p, 'client memory', 'max', loss='0'), 0)} / {fmt(get(p, 'server memory', 'max', loss='0'), 0)}", pm(p, "wire overhead", 40, 0)] for p in PATHS]))

    if get("xwing", "whole exchange") is not None:
        kems = [("x25519", "X25519 alone"), ("mlkem768", "ML-KEM-768 alone"), ("xwing", "X-Wing")]
        t.append("## What the post-quantum part costs\n\nThe same work with X25519 alone, ML-KEM-768 alone and X-Wing, measured in one loop: microseconds on one core, p50. One key exchange performs one key generation, three encapsulations and three decapsulations. Only X-Wing's complete exchange is measured; the programs contain no other suite.\n")
        t.append(table(["KEM", "Public key / ciphertext (bytes)", "Key generation", "Encapsulation", "Decapsulation", "Decapsulation, key from seed", "Whole exchange"],
                       [[label, f"{fmt(get(k, 'public key size'), 0)} / {fmt(get(k, 'ciphertext size'), 0)}"] + [fmt(get(k, m), 1) for m in ("keygen", "encapsulate", "decapsulate", "decapsulate, keys from seed")] + [fmt(get(k, "whole exchange"), 0) if k == "xwing" else ""] for k, label in kems]))
    cells = [c for c in ("", "20", "150") if get("b1-hybrid", "cold start", rtt=c, loss=0) is not None]
    if cells:
        t.append("## TLS with each key exchange group\n\nCold starts of HTTPS and QUIC with X25519, ML-KEM-768 and X25519MLKEM768 as the only group, taking turns: p50 [interval] in milliseconds, and the bytes on the wire per cold start (mean of the blocks).\n")
        t.append(table(["Path", "Group"] + [("direct link" if not c else f"{c} ms round trip") for c in cells] + ["Bytes per cold start (direct link)"],
                       [[NAMES[p], g] + [f"{fmt(get(f'{p}-{g}', 'cold start', rtt=c, loss=0), 2)} [{fmt(get(f'{p}-{g}', 'cold start', 'ci95_low', c, 0), 2)}, {fmt(get(f'{p}-{g}', 'cold start', 'ci95_high', c, 0), 2)}]" for c in cells]
                        + [fmt(get(f"{p}-{g}", "bytes per cold start", "mean", "", 0), 0)] for p in ("b1", "b2") for g in GROUPS]))

    sizes = [r["metric"] for r in rows if r["path"] == "chrome"]
    if sizes:
        t.append("## Extension and local program\n\nMilliseconds for a message from the extension to pqn-bridge and back, p50 / p95 / p99. The second column leaves Chrome out and talks to pqn-host directly. Page data does not take this way; only control messages do.\n")
        t.append(table(["Message", "Extension in Chrome", "Without Chrome"], [[m.replace("round trip, ", "")] + [" / ".join(fmt(get(p, m, q), 2) for q in ("p50", "p95", "p99")) for p in ("chrome", "pipe")] for m in sizes]))
    if any(r["path"] == "attack" for r in rows):
        ok = lambda p, m: {1.0: "passed", 0.0: "**failed**"}.get(get(p, m), "not run")
        t.append("## Interference and bad networks\n\nEach line is a test that plays the attack against the real code. None of them may lead to a weaker connection, and the site must not see a byte.\n")
        t.append(table(["What happens on the way", "Outcome", "Test"], [[text, code, ok("attack", text)] for text, code, _ in ATTACKS]))
        n = lambda k: fmt(get("simulation", k), 0)
        t.append(f"**Rotation races.** {n('sessions')} simulated sessions of up to ten minutes with random delay, reordering, duplicates, blackouts and up to 60 % loss: {n('rotations')} rotations. At no moment did the two ends hold different keys for one epoch, use a key past its age, or send without a key.\n")
        t.append(f"**Lost packets.** {n('networks')} simulated networks with up to 30 % loss: {n('bytes')} bytes arrived and every one was right.\n")
        lines = []
        for p in ("b4", "b5"):
            for r in rows:
                if r["path"] == p and r["metric"] == "soak: minutes":
                    g = lambda m, q="p50": get(p, m, q, r["rtt_ms"], r["loss_pct"])
                    lines.append([SUITE[p], f"{r['rtt_ms']} ms, {r['loss_pct']} % loss", fmt(float(r["p50"]), 0)] + [f"{fmt(g(f'soak: rotations, {k}'), 0)} / {fmt(g(f'soak: broken sessions, {k}'), 0)}" for k in ("busy", "idle")]
                                 + [" / ".join(fmt(g("soak: rotation", q), 0) for q in ("p50", "p95", "p99"))])
        if lines:
            t.append("**The real programs with the real timing.** 64 sessions at a time, half of them with a steady stream and half completely silent. Keys rotate every 95 to 110 seconds.\n")
            t.append(table(["Suite", "Network", "Minutes", "Busy: rotations / broken", "Idle: rotations / broken", "Rotation p50 / p95 / p99 (ms)"], lines))
    open(os.path.join(folder, "report.md"), "w").write("\n".join(t))
    print("report:", os.path.join(folder, "report.md"))


def libraries():
    """The versions of what does the work, from Cargo.lock."""
    names = "quinn", "quinn-proto", "quinn-udp", "rustls", "aws-lc-rs", "wtransport", "boringtun", "tokio", "x-wing", "ml-kem", "x25519-dalek", "curve25519-dalek", "chacha20poly1305", "sha2"
    found = re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"', open(os.path.join(ROOT, "Cargo.lock")).read())
    return {n: ", ".join(v for m, v in found if m == n) for n in names}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--quick", action="store_true")
    a.add_argument("--only", default=PARTS)
    a.add_argument("--report")
    a.add_argument("--out")
    a = a.parse_args()
    if a.report:
        return report(a.report)
    if os.geteuid() != 0:
        sys.exit("This needs root, for the network namespaces.")
    if not os.path.exists(BENCH):
        sys.exit("Build first: cargo build --release")
    version = re.search(r'^version = "(.+)"', open(os.path.join(ROOT, "Cargo.toml")).read(), re.M).group(1)
    commit = sh("git", "-C", ROOT, "rev-parse", "--short", "HEAD", check=False).strip() or f"v{version}"
    folder = a.out or os.path.join(ROOT, "benchmarks/results", commit)
    os.makedirs(folder, exist_ok=True)
    cpu = re.search(r"model name\s*:\s*(.+)", open("/proc/cpuinfo").read())
    memory = int(re.search(r"MemTotal:\s+(\d+)", open("/proc/meminfo").read()).group(1)) / 2**20
    json.dump(dict(commit=commit, date=time.strftime("%Y-%m-%d"), cpu=cpu.group(1) if cpu else platform.machine(), cores=os.cpu_count(), memory=f"{memory:.0f} GiB",
                   system=f"Linux {platform.release()}", tcp=sh(BENCH, "tcp").strip(), quick=a.quick, rustc=sh("rustc", "--version").strip(),
                   libraries=libraries()), open(os.path.join(folder, "machine.json"), "w"), indent=1)
    out = Out(folder)
    previous = os.path.join(folder, "raw.csv")
    if a.only != PARTS and os.path.exists(previous):
        out.load()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    for name in a.only.split(","):
        print(name, flush=True)
        {"link": link, "cold": cold, "warm": warm, "throughput": throughput, "rotate": rotate, "trace": trace, "kem": kem, "messaging": messaging, "stress": stress,
         "compare": compare, "groups": groups}[name](out, a.quick)
        out.save_samples()
    report(folder)


main()
