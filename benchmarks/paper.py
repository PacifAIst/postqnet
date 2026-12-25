#!/usr/bin/env python3
# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.

"""Every number, table and plot of the paper, from the stored measurements.

    python3 benchmarks/paper.py benchmarks/results/v0.2.0 OUT

Needs NumPy, SciPy and Matplotlib. Writes OUT/numbers.tex, OUT/tables/*.tex and
OUT/figures/phases.png. Nothing is random but the bootstrap, whose seed is fixed.
"""

import csv, gzip, json, math, os, sys

import numpy as np
from scipy import stats

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

PATHS = ["b1", "b2", "b3", "b4", "b5"]
KEY = dict(b1="Tls", b2="Quic", b3="Vpn", b4="Pqn", b5="Xp")
NAME = dict(b1="HTTPS", b2="QUIC", b2s="QUIC, 1,200\\,B", b3="Classical VPN", b4="\\pqn", b5="\\pqn 1024")
# The interference tests as benchmarks/run.py calls them, as the paper calls them, and the outcome.
ATTACKS = [
    ("A proxy with a certificate of its own", "A proxy presents its own certificate", "E101"),
    ("A server or proxy that only offers classical key exchange", "Only classical key exchange is offered", "E102"),
    ("A proxy whose certificate the client accepts, passing everything on", "An accepted proxy passes every byte on", "E103"),
    ("UDP is swallowed", "UDP is swallowed", "E104, E107"),
    ("WebTransport is removed", "WebTransport is removed", "E105"),
    ("Only the datagrams are removed", "Only the datagrams are removed", "E106"),
    ("The other set of algorithms is written into the first message", "The suite in PQ-INIT is changed", "E202, E203"),
    ("Any single byte of either message is changed", "Any one byte of either message is changed", "E202--E204"),
    ("The two ends hold different roots of the last epoch", "The ends hold different previous roots", "E204"),
    ("No rotation ever gets through", "No rotation ever gets through", "E301"),
    ("A delayed or repeated exchange arrives", "An exchange is delayed or repeated", "ignored"),
    ("A client asks for exchanges without end", "A client asks for endless exchanges", "slowed down"),
    ("A client opens and cancels streams without end", "A client opens and cancels streams endlessly", "memory bounded"),
]

S, N = {}, {}
OUT = "."


def load(folder):
    for r in json.load(gzip.open(os.path.join(folder, "samples.json.gz"), "rt")):
        S[r["path"], str(r["rtt_ms"]), str(r["loss_pct"]), r["metric"]] = np.asarray(r["values"], float)


def get(path, metric, rtt="", loss=""):
    return S[path, str(rtt), str(loss), metric]


# --- statistics ---------------------------------------------------------------


def median_ci(v, level=0.95):
    """The median and an interval for it from order statistics, which assumes
    nothing about the distribution (the same method as in run.py)."""
    v = np.sort(np.asarray(v, float))
    n = len(v)
    k = int(stats.binom.ppf((1 - level) / 2, n, 0.5))
    while k > 0 and stats.binom.cdf(k - 1, n, 0.5) > (1 - level) / 2:
        k -= 1
    lo, hi = (v[k - 1], v[n - k]) if k > 0 else (v[0], v[-1])
    return float(np.median(v)), float(lo), float(hi)


def mean_ci(v, level=0.95):
    """The mean of independent runs and the half-width of Student's interval."""
    v = np.asarray(v, float)
    return float(v.mean()), float(stats.t.ppf((1 + level) / 2, len(v) - 1) * v.std(ddof=1) / math.sqrt(len(v)))


def ratio(a, b):
    """The mean of the ratios run by run, in per cent: run i of every candidate
    meets the same sequence of drops."""
    m, h = mean_ci(np.asarray(a, float) / np.asarray(b, float))
    return 100 * m, 100 * h


def difference(a, b, q=0.5, n=10_000):
    """The difference of a quantile between two samples, with a bootstrap interval."""
    rng = np.random.default_rng(1)
    draw = lambda v: np.quantile(v[rng.integers(0, len(v), (n, len(v)))], q, axis=1)
    d = draw(a) - draw(b)
    return float(np.quantile(a, q) - np.quantile(b, q)), float(np.quantile(d, 0.025)), float(np.quantile(d, 0.975))


# --- text ---------------------------------------------------------------------


def f(x, d=1):
    return f"{x:,.{d}f}"


def signed(x, d=1):
    return ("$-$" if round(x, d) < 0 else "+" if round(x, d) > 0 else "") + f(abs(x), d)


def pm(v, d=None):
    """Mean and half-width. The half-width is rounded up, so that a printed
    interval is never too narrow."""
    m, h = mean_ci(v)
    if d is None:
        d = 1 if m >= 2 else 2
    return f"{f(m, d)} $\\pm$ {f(math.ceil(h * 10**d - 1e-9) / 10**d, d)}"


def words(x):
    for k, w in ((1e9, "billion"), (1e6, "million")):
        if x >= k:
            return f(x / k, 0 if x % k == 0 else 1) + " " + w
    return f(x, 0)


def table(name, caption, spec, head, body):
    t = ["\\begin{table}[t]", "\\centering", f"\\caption{{{caption}}}", f"\\label{{tab:{name}}}", "\\small", f"\\begin{{tabular}}{{@{{}}{spec}@{{}}}}", "\\toprule"]
    t += [" & ".join(r) + " \\\\" for r in head] + ["\\midrule"]
    t += ["\\midrule" if r == "MID" else " & ".join(r) + " \\\\" for r in body]
    t += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    with open(f"{OUT}/tables/{name}.tex", "w") as o:
        o.write("\n".join(t) + "\n")


# --- the paper ----------------------------------------------------------------


def link():
    ping = {r: get("link", "ping", r, 0) for r in (20, 40, 80, 150)}
    loss = [get("link", "loss in one direction", 40, l)[0] for l in (0.1, 1, 5)]
    N["linkOver"] = f(max(np.median(v) - r for r, v in ping.items()), 1)
    N["linkTail"] = f(max(np.quantile(v, 0.99) - r for r, v in ping.items()), 1)
    N["linkLoss"] = f"{f(loss[0], 2)}, {f(loss[1], 2)} and {f(loss[2], 2)}"


def cold():
    body, widest = [], 0
    for p in PATHS:
        cells = []
        for r in (20, 80, 150):
            v = get(p, "cold start", r, 0)
            m, lo, hi = median_ci(v)
            widest = max(widest, m - lo, hi - m)
            cells.append(f"{f(m)} / {f(np.quantile(v, 0.99), 0)}")
        rtts = np.median(get(p, "cold start", 150, 0)) / 150
        N[f"rtt{KEY[p]}"] = f(rtts, 1)
        body.append([NAME[p], *cells, f(rtts, 2)])
    assert widest <= 0.2, widest
    table("cold", "Cold start: milliseconds from nothing to the first byte of an answer, median / 99th percentile of 1,000 starts per cell (400 for the VPN). The 95\\,\\% intervals of the medians reach at most 0.2\\,ms to either side. The last column is the median at 150\\,ms in round trips.",
          "lrrrr", [["Round trip", "20\\,ms", "80\\,ms", "150\\,ms", "RTTs"]], body)
    outer, ready, end = (get("b4", k, 150, 0) for k in ("cold start: outer connection", "cold start: ready for a request", "cold start"))
    N["phaseOuter"], N["phaseKeys"] = f(np.median(outer) / 150, 1), f(np.median(ready - outer) / 150, 1)


def phases():
    """Where the time of a cold start goes, in round trips."""
    plt.rcParams.update({"font.size": 9, "axes.labelsize": 9, "xtick.labelsize": 7, "ytick.labelsize": 8, "legend.fontsize": 8, "hatch.linewidth": 0.6,
                         "axes.spines.top": False, "axes.spines.right": False, "savefig.dpi": 400, "savefig.bbox": "tight"})
    order = ["b4", "b5", "b3", "b1", "b2"]
    label = dict(b1="HTTPS", b2="QUIC", b3="Classical VPN", b4="pqn://", b5="pqn:// 1024")
    y = np.arange(len(order))[::-1]
    width = {}
    for p in order:
        outer, ready, end = (get(p, k, 150, 0) for k in ("cold start: outer connection", "cold start: ready for a request", "cold start"))
        width[p] = [np.median(x) / 150 for x in (outer, ready - outer, end - ready)] + [np.median(end) / 150]
        assert max(abs(x - m) for v in (outer, ready - outer, end - ready, end) for m, *ci in [median_ci(v)] for x in ci) / 150 < 0.01
    fig, ax = plt.subplots(figsize=(3.38, 1.8), layout="constrained")
    for i, (name, colour, hatch) in enumerate([("Outer connection", "#3B6FB6", ""), ("Keys", "#E08A2C", "////"), ("Request", "#8C8C8C", "....")]):
        ax.barh(y, [width[p][i] for p in order], left=[sum(width[p][:i]) for p in order], height=0.62, color=colour, hatch=hatch, edgecolor="white", linewidth=0.6, label=name)
    for yi, p in zip(y, order):
        ax.text(width[p][3] + 0.08, yi, f"{width[p][3]:.2f}", va="center", ha="left", fontsize=7)
    ax.set_yticks(y, [label[p] for p in order])
    ax.set_xlabel("Round trips to the first byte (median)")
    ax.set_xlim(0, 7)
    ax.xaxis.set_major_locator(plt.MultipleLocator(1))
    fig.legend(loc="outside lower center", ncols=3, frameon=False)
    fig.savefig(f"{OUT}/figures/phases.png")
    return fig


def warm():
    for p in ("b1", "b3", "b4"):
        N[f"warm{KEY[p]}Direct"] = f(np.median(get(p, "warm request", "", 0)) * 1e3, 0)
        N[f"warm{KEY[p]}Eighty"] = f(np.median(get(p, "warm request", 80, 0)), 2)


def throughput():
    t = lambda p, l: get(p, "throughput", 40, l)
    table("throughput", "Throughput of one download over the 100\\,Mbit/s link with 40\\,ms round trip, in Mbit/s: mean $\\pm$ half-width of the 95\\,\\% interval over ten runs. Run $i$ of every candidate meets the same sequence of drops, so candidates can be compared run by run.",
          "lrrrr", [["Loss", "0\\,\\%", "0.1\\,\\%", "1\\,\\%", "5\\,\\%"]], [[NAME[p]] + [pm(t(p, l)) for l in (0, 0.1, 1, 5)] for p in ("b1", "b2", "b2s", "b3", "b4", "b5")])
    N["tputPqnLink"], N["tputTlsLink"] = f(t("b4", 0).mean(), 0), f(t("b1", 0).mean(), 0)
    N["tputCostLink"] = f(100 - ratio(t("b4", 0), t("b1", 0))[0], 0)
    for name, (m, h) in dict(TlsLow=ratio(t("b4", 0.1), t("b1", 0.1)), TlsHigh=ratio(t("b4", 5), t("b1", 5)), Small=ratio(t("b2s", 0.1), t("b2", 0.1))).items():
        N[f"ratio{name}"], N[f"ratio{name}Ci"] = f(m, 0), f"{f(m - h, 0)} to {f(m + h, 0)}"
    fall = [t(p, 0).mean() / t(p, 0.1).mean() for p in PATHS]
    N["tputFallLow"], N["tputFallHigh"] = f(min(fall), 0), f(max(fall), 0)


def cost():
    g = lambda p, k: get(p, k, "", 0)
    wire = lambda p: mean_ci(get(p, "wire overhead", 40, 0))
    assert max(wire(p)[1] for p in PATHS) <= 0.15
    table("cost", "Cost of one download. Throughput and processor time on the direct link, where nothing but the processor limits it; bytes on the wire beyond the payload, both directions together, on the 100\\,Mbit/s link without loss. Mean $\\pm$ half-width of the 95\\,\\% interval over ten runs; for the wire it is at most 0.15.",
          "lrrrr", [["", "Gbit/s", "Client", "Server", "Wire"], ["", "", "s/GiB", "s/GiB", "\\%"]],
          [[NAME[p], pm(g(p, "throughput") / 1000, 1 if p in ("b1", "b2") else 2), pm(g(p, "client processor"), 1), pm(g(p, "server processor"), 1), f(wire(p)[0], 1)] for p in PATHS])
    cpu = {p: g(p, "client processor").mean() + g(p, "server processor").mean() for p in PATHS}
    N["cpuVpn"], N["cpuPqn"], N["cpuTimes"] = f(cpu["b3"], 1), f(cpu["b4"], 1), f(cpu["b4"] / cpu["b1"], 0)
    N["tputTlsFree"], N["tputPqnFree"] = f(g("b1", "throughput").mean() / 1000, 1), f(g("b4", "throughput").mean() / 1000, 1)
    N["memPqnClient"] = f(max(g("b4", "client memory").max(), g("b4", "server memory").max()), 0)


def kem():
    steps = [("client first message", "Client: first message"), ("server", "Edge: reply"), ("client answer", "Client: reply read"), ("whole exchange", "Whole exchange"), None,
             ("KEM encapsulate", "Encapsulate"), ("KEM decapsulate, keys ready", "Decapsulate, keys ready"), ("KEM decapsulate, keys from seed", "Decapsulate, keys from seed")]
    cell = lambda p, k: f"{f(np.median(get(p, k)), 0)} / {f(np.quantile(get(p, k), 0.99), 0)}"
    table("kem", "Processor time of one key exchange, and of the KEM alone, in microseconds on one core: median / 99th percentile of 10,000 runs, the two suites taking turns.",
          "lrr", [["", "X-Wing", "X-Wing-1024"]], ["MID" if s is None else [s[1], cell("b4", s[0]), cell("b5", s[0])] for s in steps])
    N["kexPqn"] = f(np.median(get("b4", "whole exchange")) / 1e3, 2)
    N["kexPqnXp"] = f(np.median(get("b5", "whole exchange")) / 1e3, 2)
    # Bytes of one rotation for a 22-byte origin, five more than the benchmark's:
    # two messages, the tunnel's handshake, and a two-byte length before each of the four.
    size = lambda p: int(get(p, "first message size")[0]) + 5 + int(get(p, "answer size")[0]) + 148 + 92 + 4 * 2
    N["kexBytes"], N["kexBytesXp"], N["kexRate"] = f(size("b4"), 0), f(size("b5"), 0), f(size("b4") / 102.5, 0)


def rotation():
    body, total = [], 0
    for m, l, text in (("rotation", 0, "48 streams of 0.5\\,Mbit/s, no loss"), ("rotation", 1, "48 streams of 0.5\\,Mbit/s, 1\\,\\% loss"), ("rotation, full link", 0, "8 downloads that fill the link, no loss")):
        body.append([f"\\multicolumn{{5}}{{@{{}}l}}{{\\emph{{{text}}}}}"])
        for p in ("b4", "b5"):
            d, gap, calm = (get(p, m + k, 80, l) for k in ("", ": pause", ": pause at other times"))
            assert get(p, m + ": broken downloads", 80, l)[0] == 0
            total += len(d)
            x, lo, hi = difference(gap, calm)
            body.append(["X-Wing" if p == "b4" else "X-Wing-1024", f(len(d), 0), f"{f(np.median(d), 0)} / {f(np.quantile(d, 0.99), 0)}", f"{f(np.median(gap))} / {f(np.median(calm))}", f"{signed(x)} [{signed(lo)}, {signed(hi)}]"])
            if (p, l, m) == ("b4", 0, "rotation"):
                N["rotDuration"], N["gapDiff"], N["gapHigh"] = f(np.median(d), 0), f(x), f(hi)
            if (p, l) == ("b4", 1):
                N["gapTail"], N["calmTail"] = f(np.quantile(gap, 0.95), 0), f(np.quantile(calm, 0.95), 0)
                _, lo, hi = difference(gap, calm, 0.95)
                N["tailLow"], N["tailHigh"] = signed(lo, 0), f(hi, 0)
                assert lo < 0 < hi  # the text says that this difference cannot be told from zero
    table("rotation", "Key rotations at 80\\,ms round trip, with keys that age eight times faster than normal. Duration: median / 99th percentile. Gap: median of the longest gap between two arrivals of data, in the window of a rotation / in an equally long window without one; then the difference of the two medians with its 95\\,\\% interval (bootstrap). All times in milliseconds.",
          "l@{\\hspace{8pt}}r@{\\hspace{8pt}}r@{\\hspace{8pt}}r@{\\hspace{8pt}}r", [["", "$n$", "Duration", "Gap", "Difference"]], body)  # narrower gaps: the column fits

    # One long download with the real timing: the seconds around its rotations against all others.
    mbit, times = get("b4", "trace: bytes in each tenth of a second", 40, 0) * 8 / 0.1 / 1e6, get("b4", "trace: time of a rotation", 40, 0)
    t = (np.arange(len(mbit)) + 0.5) / 10
    near = np.any([np.abs(t - r) <= 0.5 for r in times], axis=0)
    other = np.array([mbit[i : i + 10].mean() for i in range(20, len(mbit) - 10) if not near[i : i + 10].any()])
    as_slow = np.random.default_rng(1).choice(other, (200_000, len(times))).mean(axis=1) <= mbit[near].mean()
    N["traceNear"], N["traceFar"], N["traceRotations"], N["traceShare"] = f(mbit[near].mean(), 0), f(mbit[~near & (t >= 2)].mean(), 0), f(len(times), 0), f(100 * as_slow.mean(), 0)

    # The endurance test, and all rotations together.
    count = lambda what: sum(int(get(p, f"soak: {what}, {k}", 80, 5)[0]) for p in ("b4", "b5") for k in ("busy", "idle"))
    assert count("broken sessions") == 0
    N["soakRotations"] = f(count("rotations"), 0)
    N["rotTotal"] = f(total + len(times) + count("rotations"), 0)


def attacks():
    assert all(get("attack", a)[0] == 1 for a, _, _ in ATTACKS)
    table("attacks", "The interference tests and how each ends. Each plays the attack against the real code. All sixteen end as listed.", "lr", [["What happens on the way", "Outcome"]], [[t, c] for _, t, c in ATTACKS])
    n = lambda k: get("simulation", k)[0]
    N["simSessions"], N["simRotations"], N["simNetworks"], N["simBytes"] = words(n("sessions")), words(n("rotations")), f(n("networks"), 0), words(n("bytes"))


def postquantum():
    """What the post-quantum part costs: the same key exchange with X25519 alone,
    ML-KEM-768 alone and the hybrid, inside (the pqIK exchange) and outside (TLS)."""
    med = lambda k, m: float(np.median(get(k, m)))
    ops = lambda k, dec="decapsulate": med(k, "keygen") + 3 * med(k, "encapsulate") + 3 * med(k, dec)
    whole = med("xwing", "whole exchange")
    rest = whole - ops("xwing")  # hashing, key derivation and sealing: the same for every KEM
    kem = {k: ops(k) for k in ("x25519", "mlkem768", "xwing")}
    exchange = {k: rest + v for k, v in kem.items()}
    exchange["xwing"] = whole
    size = {k: (int(get(k, "public key size")[0]), int(get(k, "ciphertext size")[0])) for k in kem}
    # One rotation: both messages for a 22-byte origin, the tunnel's handshake, four length fields (docs/PROTOCOL.md, 6.2).
    rotation = {k: (28 + 2 + 22 + ct + pk + pk + 16 + 80) + (28 + ct + ct + 16 + 50) + 148 + 92 + 8 for k, (pk, ct) in size.items()}
    assert f(rotation["xwing"], 0) == N["kexBytes"]  # the same formula gives the measured size
    groups = ("x25519", "mlkem768", "hybrid")
    cold = lambda p, g, r: get(f"{p}-{g}", "cold start", r, 0)
    halfwidth = lambda cells: max(max(m - lo, hi - m) for c in cells for m, lo, hi in [median_ci(c)])
    rows = [["\\multicolumn{4}{@{}l}{\\emph{Inside: one key exchange}}"],
            ["Key/ciphertext (B)"] + [f"{f(size[k][0], 0)}/{f(size[k][1], 0)}" for k in kem],
            ["KEM operations ($\\mu$s)"] + [f(kem[k], 0) for k in kem],
            ["Whole exchange ($\\mu$s)"] + [f(exchange[k], 0) for k in kem],
            ["Bytes per rotation"] + [f(rotation[k], 0) for k in kem],
            ["\\multicolumn{4}{@{}l}{\\emph{Outside: TLS cold start (ms)}}"]]
    for p, name in (("b1", "HTTPS"), ("b2", "QUIC")):
        for r, at in (("", "direct link"), (20, "20\\,ms"), (150, "150\\,ms")):
            rows.append([f"{name}, {at}"] + [f(np.median(cold(p, g, r)), 2) for g in groups])
    tls_bytes = {g: float(np.mean(get(f"b1-{g}", "bytes per cold start", "", 0))) for g in groups}
    rows.append(["HTTPS bytes per start"] + [f(tls_bytes[g], 0) for g in groups])
    widest = halfwidth([cold(p, g, r) for p in ("b1", "b2") for g in groups for r in ("", 20, 150)])
    table("pqcost", "What the post-quantum part costs. The hybrid is X-Wing inside and X25519MLKEM768 outside. Inside: the key exchange with each KEM. Key generation, encapsulation and decapsulation were measured in one loop of 10,000 rounds; one exchange performs one, three and three of them. The whole exchange is measured for X-Wing and, for the others, composed of their operations and the rest of the exchange, "
          f"{f(rest, 0)}\\,$\\mu$s. Outside: cold starts with each TLS group as the only group, the groups taking turns; medians of 2,000, 1,000 and 300 starts, whose 95\\,\\% intervals reach at most {f(math.ceil(widest * 10) / 10, 1)}\\,ms to either side.",
          "lrrr", [["", "X25519", "ML-KEM-768", "Hybrid"]], rows)
    N["pqRest"], N["pqKemX"], N["pqKemM"], N["pqKemH"] = f(rest, 0), f(kem["x25519"], 0), f(kem["mlkem768"], 0), f(kem["xwing"], 0)
    N["pqExX"], N["pqExM"], N["pqExH"] = f(exchange["x25519"], 0), f(exchange["mlkem768"], 0), f(whole, 0)
    N["pqBytesX"], N["pqBytesM"] = f(rotation["x25519"], 0), f(rotation["mlkem768"], 0)
    N["pqTlsBytesM"], N["pqTlsBytesH"] = f(tls_bytes["mlkem768"] - tls_bytes["x25519"], 0), f(tls_bytes["hybrid"] - tls_bytes["x25519"], 0)
    # The hybrid TLS group against X25519 at 20 ms, where a difference shows: medians and a bootstrap interval.
    for p, k in (("b1", "Tls"), ("b2", "Quic")):
        x, lo, hi = difference(cold(p, "hybrid", 20), cold(p, "x25519", 20))
        N[f"pqHyb{k}"], N[f"pqHyb{k}Ci"] = f(x, 2), f"{f(lo, 2)} to {f(hi, 2)}"
        x, lo, hi = difference(cold(p, "mlkem768", 20), cold(p, "x25519", 20))
        N[f"pqMl{k}"], N[f"pqMl{k}Ci"] = f(x, 2), f"{signed(lo, 2)} to {signed(hi, 2)}"
    # Opening a site at 150 ms: what pqn:// adds to HTTPS, how much of it is round trips,
    # and how much would go away with X25519 alone outside and inside.
    rtt = float(np.median(get("link", "ping", 150, 0)))
    extra = float(np.median(get("b4", "cold start", 150, 0)) - np.median(get("b1", "cold start", 150, 0)))
    trips = 3 * rtt
    wire = (rotation["xwing"] - rotation["x25519"]) * 8 / 100e6 * 1e3  # the larger messages cross the 100 Mbit/s link once each
    pq = difference(cold("b2", "hybrid", 20), cold("b2", "x25519", 20))[0] + (whole - exchange["x25519"]) / 1e3 + wire
    N["pqExtra"], N["pqTrips"], N["pqOther"], N["pqWire"] = f(extra, 1), f(trips, 1), f(extra - trips, 1), f(wire, 2)
    N["pqTotal"], N["pqShare"] = f(pq, 1), f(100 * pq / extra, 1)
    N["pqTripShare"] = f(100 * trips / extra, 0)
    N["pqInner"] = f((whole - exchange["x25519"]) / 1e3, 2)
    N["pqBytesDiff"] = f(rotation["xwing"] - rotation["x25519"], 0)


def messaging():
    N["nmSmall"], N["nmLarge"] = (f(np.median(get("chrome", f"round trip, {n} bytes")), 1) for n in (100, 60000))


def machine(folder):
    m = json.load(open(os.path.join(folder, "machine.json")))
    for k, lib in dict(Wtransport="wtransport", Quinn="quinn", Rustls="rustls", Awslc="aws-lc-rs", Xwing="x-wing", Mlkem="ml-kem").items():
        N[f"version{k}"] = m["libraries"][lib]
    N["rustcVersion"] = "rustc~" + m["rustc"].split()[1]


def main(folder, out):
    global OUT
    OUT = out
    for d in ("tables", "figures"):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    load(folder)
    link(), cold(), warm(), throughput(), cost(), kem(), rotation(), attacks(), messaging(), machine(folder), postquantum()
    with open(os.path.join(out, "numbers.tex"), "w") as o:
        o.writelines(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in sorted(N.items()))
    return phases()


if __name__ == "__main__":
    main(*sys.argv[1:3])
