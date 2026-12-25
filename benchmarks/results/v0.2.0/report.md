<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Benchmark report

PostQNet `3c44c93`, 2026-12-25. Intel(R) Xeon(R) Processor @ 2.80GHz, 2 cores, 16 GiB, Linux 6.18.44-fc-v5705. Client, server and network ran on this one machine, so the speeds without a rate limit show what the processor allows, not what a network does. `raw.csv` has every number of these tables, `samples.json.gz` every single measurement.

**Intervals.** Every interval is one of 95 %. For single events (times) it is an interval for the median, from order statistics, without an assumption about the distribution. For throughput and cost it is Student's interval for the mean of independent runs, each with another pattern of lost packets.

**Who is compared.** B1: HTTPS (TLS over TCP); B2: QUIC streams (as HTTP/3); B3: BoringTun VPN (UDP + TUN); B4: pqn://, X-Wing; B5: pqn://, X-Wing-1024. B1, B2, B4 and B5 use the same TLS library and only the group X25519MLKEM768 for the outer connection. B3 is classical. TCP and QUIC both use CUBIC.

## The emulated link

What was set and what 2,000 small UDP echoes (for loss: 100,000) measured.

| Set | Measured |
|---|---|
| 20 ms round trip | 20.39 ms (p99 20.85 ms) |
| 40 ms round trip | 40.29 ms (p99 40.57 ms) |
| 80 ms round trip | 80.30 ms (p99 80.58 ms) |
| 150 ms round trip | 150.30 ms (p99 150.58 ms) |
| 0.1 % loss in each direction | 0.10 % |
| 1 % loss in each direction | 0.99 % |
| 5 % loss in each direction | 5.03 % |

## Cold start

Milliseconds from nothing to the first byte of an answer: p50 [interval] / p99. The last column is the time in round trips, from the slowest link. Looking up the key file is not included; it happens once, on the consent page.

| Path | 20 ms round trip | 80 ms round trip | 150 ms round trip | Round trips |
|---|---|---|---|---|
| HTTPS (TLS over TCP) | 62.9 [62.8, 62.9] / 65 | 243.1 [243.1, 243.2] / 245 | 453.1 [453.1, 453.2] / 457 | 3.02 |
| QUIC streams (as HTTP/3) | 43.0 [43.0, 43.1] / 47 | 163.1 [163.0, 163.1] / 166 | 303.4 [303.4, 303.5] / 307 | 2.02 |
| BoringTun VPN (UDP + TUN) | 62.8 [62.7, 62.8] / 64 | 243.1 [243.1, 243.2] / 244 | 453.6 [453.5, 453.6] / 455 | 3.02 |
| pqn://, X-Wing | 127.4 [127.3, 127.4] / 132 | 490.5 [490.4, 490.7] / 497 | 908.8 [908.7, 909.0] / 917 | 6.06 |
| pqn://, X-Wing-1024 | 129.1 [128.9, 129.2] / 135 | 490.1 [489.9, 490.2] / 495 | 908.2 [908.1, 908.3] / 914 | 6.05 |

Where the time goes, at 150 ms, medians in round trips. The outer connection is TCP for HTTPS, QUIC with TLS for QUIC, TCP through the tunnel for the VPN, and QUIC with TLS, HTTP/3 and WebTransport for pqn://. The keys are TLS for HTTPS, and the key exchange and the tunnel handshake for pqn://.

| Path | Outer connection | Keys | Request | Sum |
|---|---|---|---|---|
| HTTPS (TLS over TCP) | 1.00 | 1.01 | 1.00 | 3.02 |
| QUIC streams (as HTTP/3) | 1.02 | 0.00 | 1.01 | 2.02 |
| BoringTun VPN (UDP + TUN) | 2.02 | 0.00 | 1.01 | 3.02 |
| pqn://, X-Wing | 3.02 | 2.03 | 1.01 | 6.06 |
| pqn://, X-Wing-1024 | 3.02 | 2.02 | 1.01 | 6.05 |

## Requests on an open connection

Time to the first byte of 1 KiB, one request after the other: p50 [interval] / p99. The direct link has no delay, so this is what the programs add.

| Path | Direct link (µs) | 80 ms round trip (ms) |
|---|---|---|
| HTTPS (TLS over TCP) | 46 [46, 46] / 87 | 80.78 [80.77, 80.79] / 81.04 |
| QUIC streams (as HTTP/3) | 64 [64, 64] / 108 | 80.94 [80.92, 80.95] / 81.27 |
| BoringTun VPN (UDP + TUN) | 118 [117, 118] / 195 | 81.04 [81.03, 81.06] / 81.46 |
| pqn://, X-Wing | 94 [94, 94] / 149 | 81.08 [81.07, 81.10] / 81.47 |
| pqn://, X-Wing-1024 | 96 [95, 96] / 147 | 81.06 [81.04, 81.07] / 81.38 |

## Key rotation

At 80 ms round trip: 48 steady streams at a time, or 8 downloads that fill the link. The keys age 8 times faster than normal, which leaves the exchange itself unchanged. "Pause" is the longest gap between two arrivals around a rotation; "at other times" is the same for an equally long window without one.

| Suite | Traffic | Rotations | Duration p50 / p95 / p99 (ms) | Pause p50 [interval] / p99 (ms) | Pause at other times p50 [interval] / p99 (ms) | Broken downloads |
|---|---|---|---|---|---|---|
| X-Wing | steady streams, no loss | 688 | 163 / 165 / 166 | 5.3 [5.3, 5.4] / 7 | 5.3 [5.3, 5.3] / 9 | 0 |
| X-Wing-1024 | steady streams, no loss | 688 | 163 / 164 / 165 | 5.3 [5.3, 5.3] / 7 | 5.3 [5.3, 5.3] / 7 | 0 |
| X-Wing | steady streams, 1 % loss | 688 | 280 / 470 / 541 | 96.2 [86.5, 98.1] / 328 | 106.2 [105.5, 106.7] / 324 | 0 |
| X-Wing-1024 | steady streams, 1 % loss | 688 | 327 / 556 / 639 | 96.9 [95.8, 98.8] / 356 | 106.6 [106.0, 107.7] / 323 | 0 |
| X-Wing | full link | 148 | 310 / 389 / 432 | 13.0 [11.9, 14.2] / 243 | 12.6 [11.6, 13.7] / 291 | 0 |
| X-Wing-1024 | full link | 148 | 312 / 395 / 456 | 12.3 [11.5, 13.1] / 252 | 13.4 [12.4, 14.3] / 263 | 0 |

**With the real timing.** One download on the 100 Mbit/s link with 40 ms round trip ran for 330 seconds and through 3 rotations. In the second around a rotation it carried 88.8 Mbit/s, at other times 89.0 Mbit/s.

## Key exchange, processor time

Microseconds on one core, p50 / p99. The X-Wing library rebuilds its keys from the seed every time, so only the last line compares like with like.

| Step | X-Wing | X-Wing-1024 |
|---|---|---|
| Client first message | 137 / 259 | 158 / 279 |
| Server | 300 / 547 | 319 / 532 |
| Client answer | 205 / 392 | 164 / 339 |
| Whole exchange | 656 / 1,176 | 642 / 1,004 |
| KEM encapsulate | 82 / 141 | 96 / 195 |
| KEM decapsulate, keys ready | 91 / 159 | 69 / 144 |
| KEM decapsulate, keys from seed | 91 / 155 | 88 / 188 |

The two messages are 3,695 and 2,334 bytes with X-Wing, 4,943 and 3,294 with X-Wing-1024.

## Throughput

Mbit/s of one download, mean and interval. "No limit" is a direct link between two namespaces. The other columns go through a link of 100 Mbit/s with 40 ms round trip and a 50 ms queue.

| Path | no limit | 40 ms, 0 % loss | 40 ms, 0.1 % loss | 40 ms, 1 % loss | 40 ms, 5 % loss |
|---|---|---|---|---|---|
| HTTPS (TLS over TCP) | 17,741 ± 1,354 | 95 ± 0.0 | 16.5 ± 4.0 | 3.8 ± 0.6 | 1.07 ± 0.13 |
| QUIC streams (as HTTP/3) | 5,995 ± 344 | 93 ± 0.0 | 15.5 ± 3.6 | 4.0 ± 0.5 | 1.50 ± 0.06 |
| BoringTun VPN (UDP + TUN) | 1,049 ± 71 | 91 ± 0.0 | 15.6 ± 3.8 | 3.6 ± 0.5 | 1.02 ± 0.11 |
| pqn://, X-Wing | 1,081 ± 73 | 87 ± 0.0 | 11.4 ± 2.7 | 2.9 ± 0.4 | 1.07 ± 0.06 |
| pqn://, X-Wing-1024 | 1,180 ± 20 | 87 ± 0.0 | 11.4 ± 2.8 | 2.9 ± 0.4 | 1.05 ± 0.06 |
| QUIC streams, 1,200-byte packets |  | 92 ± 0.0 | 13.0 ± 3.1 | 3.3 ± 0.4 | 1.25 ± 0.05 |

## Cost

Processor seconds per GiB (client + server) and peak memory without a rate limit; bytes on the wire beyond the payload, both directions, on the 100 Mbit/s link without loss.

| Path | Processor (s/GiB) | Memory client / server (MiB) | Wire overhead (%) |
|---|---|---|---|
| HTTPS (TLS over TCP) | (0.48 ± 0.03) + (0.49 ± 0.04) | 8 / 8 | 5.6 ± 0.0 |
| QUIC streams (as HTTP/3) | (1.24 ± 0.07) + (1.43 ± 0.09) | 10 / 11 | 6.8 ± 0.0 |
| BoringTun VPN (UDP + TUN) | (6.9 ± 0.4) + (5.8 ± 0.3) | 6 / 8 | 12.8 ± 0.1 |
| pqn://, X-Wing | (8.0 ± 0.6) + (5.7 ± 0.4) | 12 / 11 | 13.0 ± 0.0 |
| pqn://, X-Wing-1024 | (7.3 ± 0.1) + (5.1 ± 0.1) | 12 / 11 | 12.9 ± 0.0 |

## What the post-quantum part costs

The same work with X25519 alone, ML-KEM-768 alone and X-Wing, measured in one loop: microseconds on one core, p50. One key exchange performs one key generation, three encapsulations and three decapsulations. Only X-Wing's complete exchange is measured; the programs contain no other suite.

| KEM | Public key / ciphertext (bytes) | Key generation | Encapsulation | Decapsulation | Decapsulation, key from seed | Whole exchange |
|---|---|---|---|---|---|---|
| X25519 alone | 32 / 32 | 17.0 | 66.1 | 49.2 | 49.2 |  |
| ML-KEM-768 alone | 1,184 / 1,088 | 14.4 | 16.0 | 10.6 | 23.4 |  |
| X-Wing | 1,216 / 1,120 | 32.6 | 82.5 | 90.7 | 90.7 | 655 |

## TLS with each key exchange group

Cold starts of HTTPS and QUIC with X25519, ML-KEM-768 and X25519MLKEM768 as the only group, taking turns: p50 [interval] in milliseconds, and the bytes on the wire per cold start (mean of the blocks).

| Path | Group | direct link | 20 ms round trip | 150 ms round trip | Bytes per cold start (direct link) |
|---|---|---|---|---|---|
| HTTPS (TLS over TCP) | x25519 | 1.81 [1.81, 1.81] | 62.03 [61.98, 62.07] | 452.37 [452.23, 452.61] | 2,920 |
| HTTPS (TLS over TCP) | mlkem768 | 1.98 [1.98, 1.98] | 62.07 [62.05, 62.10] | 452.41 [452.32, 452.48] | 5,128 |
| HTTPS (TLS over TCP) | hybrid | 2.26 [2.26, 2.26] | 62.36 [62.32, 62.40] | 452.44 [452.37, 452.50] | 5,192 |
| QUIC streams (as HTTP/3) | x25519 | 5.63 [5.54, 5.73] | 42.56 [42.51, 42.62] | 302.74 [302.59, 302.92] | 13,045 |
| QUIC streams (as HTTP/3) | mlkem768 | 5.91 [5.85, 6.04] | 42.61 [42.55, 42.66] | 302.59 [302.50, 302.69] | 15,585 |
| QUIC streams (as HTTP/3) | hybrid | 6.49 [6.36, 6.62] | 42.85 [42.79, 42.92] | 302.56 [302.46, 302.68] | 15,493 |

## Extension and local program

Milliseconds for a message from the extension to pqn-bridge and back, p50 / p95 / p99. The second column leaves Chrome out and talks to pqn-host directly. Page data does not take this way; only control messages do.

| Message | Extension in Chrome | Without Chrome |
|---|---|---|
| 100 bytes | 0.30 / 0.50 / 0.60 | 0.11 / 0.18 / 0.21 |
| 1024 bytes | 0.30 / 0.50 / 0.60 | 0.12 / 0.19 / 0.23 |
| 16384 bytes | 0.50 / 0.70 / 1.80 | 0.18 / 0.24 / 0.28 |
| 60000 bytes | 1.10 / 1.90 / 4.70 | 0.35 / 0.42 / 0.63 |

## Interference and bad networks

Each line is a test that plays the attack against the real code. None of them may lead to a weaker connection, and the site must not see a byte.

| What happens on the way | Outcome | Test |
|---|---|---|
| A proxy with a certificate of its own | E101 | passed |
| A server or proxy that only offers classical key exchange | E102 | passed |
| A proxy whose certificate the client accepts, passing everything on | E103, reported to both ends | passed |
| The server tries to open a stream to the client | impossible | passed |
| UDP is swallowed | E104, E107 | passed |
| WebTransport is removed | E105 | passed |
| Only the datagrams are removed | E106 | passed |
| The other set of algorithms is written into the first message | E202, E203 | passed |
| Any single byte of either message is changed | E202 to E204 | passed |
| The two ends hold different roots of the last epoch | E204 | passed |
| No rotation ever gets through | E301 | passed |
| A delayed or repeated exchange arrives | ignored | passed |
| A client asks for exchanges without end | slowed down | passed |
| A client opens and cancels streams without end | bounded | passed |
| Any failure code in any state, results of attempts that never ran | closed, nothing sent | passed |

**Rotation races.** 1,000,000 simulated sessions of up to ten minutes with random delay, reordering, duplicates, blackouts and up to 60 % loss: 4,082,510 rotations. At no moment did the two ends hold different keys for one epoch, use a key past its age, or send without a key.

**Lost packets.** 1,500 simulated networks with up to 30 % loss: 1,830,040,000 bytes arrived and every one was right.

**The real programs with the real timing.** 64 sessions at a time, half of them with a steady stream and half completely silent. Keys rotate every 95 to 110 seconds.

| Suite | Network | Minutes | Busy: rotations / broken | Idle: rotations / broken | Rotation p50 / p95 / p99 (ms) |
|---|---|---|---|---|---|
| X-Wing | 80 ms, 5 % loss | 10 | 128 / 0 | 128 / 0 | 421 / 877 / 1,128 |
| X-Wing-1024 | 80 ms, 5 % loss | 4 | 64 / 0 | 64 / 0 | 532 / 919 / 1,015 |
