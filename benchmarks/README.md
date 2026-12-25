<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Benchmarks

```sh
cargo build --release
sudo python3 benchmarks/run.py            # everything, about 2.5 hours
sudo python3 benchmarks/run.py --quick    # smaller samples, about 15 minutes
sudo python3 benchmarks/run.py --only cold,throughput
```

It needs Linux, root (for network namespaces) and Python 3, and Node.js with a Chromium for the part about native messaging (see [BUILD.md](../docs/BUILD.md)). Leave the machine alone while it runs. Results go to `benchmarks/results/<version>/`: `samples.json.gz` with every single measurement, `raw.csv` with a summary of each cell, `report.md` with tables, and `machine.json` with the machine and the versions of the libraries that do the work.

**Latest results:** [version 0.2.0](results/v0.2.0/report.md), measured on 25 December 2026. Version 0.2.1 has the same program code: only the license, its texts and the version number changed. Version 0.2.0 itself, and with it the commit that the report names, is no longer published.

## Who is compared

| | Path | Outer keys |
|---|---|---|
| B1 | HTTPS: TLS 1.3 over the system's TCP | X25519MLKEM768 |
| B2 | QUIC streams, as in HTTP/3 | X25519MLKEM768 |
| B2s | The same with packets of 1,200 bytes, as in `pqn://` (on the slow link only) | X25519MLKEM768 |
| B3 | A classical VPN: BoringTun over UDP, a TUN device, the system's TCP | X25519 |
| B4 | `pqn://` with X-Wing | X25519MLKEM768, X-Wing inside |
| B5 | `pqn://` with the experimental X-Wing-1024 | X25519MLKEM768, X-Wing-1024 inside |

All of them carry the same thing: the client asks for a number of bytes and the server sends them. B1, B2, B4 and B5 use the same TLS library with the same settings. B4 minus B3 shows what the carrier and the post-quantum layer cost, B5 minus B4 what the larger algorithms cost.

## What is measured

| Part | What it does |
|---|---|
| `link` | The emulated link itself: round trips of small UDP echoes, and the loss they see |
| `kem` | Processor time of a complete key exchange, step by step, 10,000 times on one core. The two suites take turns |
| `cold` | Time from nothing to the first byte of an answer, 1,000 times, at 20, 80 and 150 ms round trip, split into the outer connection, the keys and the request |
| `warm` | Requests one after the other on a connection that is already open |
| `throughput` | Speed, processor time, memory and bytes on the wire, without a limit and at 0, 0.1, 1 and 5 % loss: ten runs of ten seconds per cell, each with its own pattern of lost packets |
| `rotate` | How long a key rotation takes, and the longest pause in the data around it compared with other moments |
| `trace` | One download at full speed for five and a half minutes, through rotations with the real timing |
| `messaging` | Round trips between the extension and the bridge, with Chrome and without |
| `stress` | Every interference test, a million simulated rotation races, 1,500 simulated bad networks, and the real programs with the real timing on a link that loses 5 % |
| `compare` | The work of one key exchange with X25519 alone, ML-KEM-768 alone and X-Wing, in one loop, beside the complete exchange with X-Wing. Only in the benchmark: the programs contain no other suite |
| `groups` | Cold starts of HTTPS and QUIC with X25519, ML-KEM-768 and X25519MLKEM768 as the TLS group, taking turns, on the direct link and at 20 and 150 ms, with the bytes on the wire. Only in the benchmark: the programs offer X25519MLKEM768 alone |

## How to read it

- **One machine plays everything.** Client, server and network share its processor. The speeds without a limit say what the processor allows, not what a network does.
- **The network is our own emulator** (`src/emulate.rs`), because the usual one (netem) is missing in many kernels. It works on IP packets: half of the round trip in each direction, random loss, a rate of 100 Mbit/s and a queue of 50 ms.
- **Rotations are sped up** in `rotate`: keys age 8 times faster than normal. The exchange itself stays the same. `stress` uses the real timing.
- **A fair comparison of the two algorithms.** The X-Wing library rebuilds its keys from the seed for every use, which makes it look slow. The table therefore shows X-Wing-1024 with keys ready and with keys rebuilt.
- **Intervals** are 95 % intervals. For single events, such as times, they are intervals for the median from order statistics, which assume nothing about the distribution. For throughput and cost they are Student's intervals for the mean of the independent runs.
- **The report and the paper** compute percentiles slightly differently: `report.md` takes the nearest single measurement, while `paper.py`, which writes the paper's tables, interpolates between the two nearest ones, as numpy does. Their numbers can therefore differ in the last digit.
