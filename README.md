<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

<p align="center"><img src="brand/logo.svg" width="96" alt=""></p>

# PostQNet

**Web pages through a post-quantum tunnel.** Click a `pqn://` address in Chrome or Edge, and the page comes straight from the site's own server, through a tunnel with keys that change about every two minutes. If the connection cannot be protected, the page does not open.

- Demo: <https://postqnet.pages.dev>
- Paper: [Beyond Hybrid TLS](https://arxiv.org/abs/2612.42945), arXiv:2612.42945
- License: [Business Source License 1.1](LICENSE), free in production for up to 5 users
- State: first version, experimental, not audited

<p align="center"><img src="docs/images/consent.png" width="640" alt="The consent page: it shows the address, the identity of the site and for how long this tab may open it"></p>

## Try it

You need Windows 10 or 11 and Chrome or Edge 152 or newer.

1. Download [PostQNet for Windows](https://postqnet.pages.dev/download/PostQNet-Windows.zip) and unzip it.
2. Double-click `install.cmd`. It needs no administrator rights.
3. Open `chrome://extensions`, switch on **Developer mode**, choose **Load unpacked** and pick the folder that the installer shows.
4. Open <https://postqnet.pages.dev> and click the blue sign.

**Your own site:** any Linux VPS, a free Cloudflare account and a Windows PC are enough. [START-HERE.md](deploy/START-HERE.md) has the three steps, all of them on the PC, and [TESTING.md](docs/TESTING.md) the checks after that.

The demo page then tries to get out of the tunnel in six ways, and each one has to be blocked. This is Chrome on Windows 10, with the server on a rented VPS:

<p align="center"><img src="docs/images/demo.png" width="360" alt="The demo page after it came through the tunnel. All six attempts to reach something else are marked as blocked, and below them it says: Nothing got out."></p>

## How it works

```text
 your computer                                                  the site's server
+-----------------------+   +------------------------+         +------------------+
| Chrome or Edge        |   | pqn-bridge             |  UDP    | pqn-edge         |
|  extension: asks you  |-->|  holds the keys        |=========|  other end of    |
|  tab: shows the page  |   |  serves the page on    |  443    |  the tunnel      |
|                       |   |  a private local name  |         |   -> the site    |
+-----------------------+   +------------------------+         +------------------+
```

- **Keys** come from X25519 and ML-KEM-768 together (X-Wing), in a published pattern (pqIK). They hold as long as one of the two does.
- **Rotation** happens at a random moment between 95 and 110 seconds. The old keys receive for up to 30 seconds more and are then erased, so downloads keep going.
- **Interception is caught, and both ends learn of it.** If something between you and the site ends the encrypted connection, even with a certificate your computer was made to accept, the key exchange notices before one byte of the page moves (E103). You see a warning with what both ends saw and a report to copy; the site's server is told, sealed, where you were sent, and its log names the cause.
- **Identity:** your browser profile remembers each site's keys. If they change, nothing opens. A first visit without a fingerprint in the link is a weaker mode that you have to choose, or switch off.
- **Access** is for one site, in one tab, for the time you pick.
- **Private sites** open only for the browsers on their list. All other sites see new keys on every visit, so they cannot recognise you by them.
- **The page** can connect to its own site and to nothing else: the browser enforces that, and the extension enforces it a second time by itself.
- **No fallback.** Every failure ends in an [error code](docs/PROTOCOL.md#12-codes) with a plain explanation.

An experimental variant with ML-KEM-1024 can be chosen on the consent page. It is our own construction, not part of the X-Wing draft, and marked as such.

## What it does not do

It is not a VPN and not an anonymity tool. The site's server sees your address, and the name of the site is visible when its key file is looked up. It does not protect against malware on your computer. Cookies, WebSockets and workers do not work on `pqn://` pages yet. The [threat model](docs/THREAT-MODEL.md) has the complete list.

For your whole computer there is [PostQPN](https://postqpn.com), from the same author.

## How fast it is

Measured on 25 December 2026 with version 0.2.0, whose program code is the same as that of 0.2.1, on one small machine (two cores at 2.8 GHz) that played browser, server and network at once:

| | HTTPS | QUIC | Classical VPN | `pqn://` |
|---|---|---|---|---|
| First byte of a site, 80 ms round trip | 243 ms | 163 ms | 243 ms | 491 ms |
| Download over a 100 Mbit/s link | 95 Mbit/s | 93 Mbit/s | 91 Mbit/s | 87 Mbit/s |
| The same, losing 0.1 % of the packets | 16.5 Mbit/s | 15.5 Mbit/s | 15.6 Mbit/s | 11.4 Mbit/s |
| Download without a limit | 17.7 Gbit/s | 6.0 Gbit/s | 1.0 Gbit/s | 1.1 Gbit/s |
| Extra bytes on the wire | 5.6 % | 6.8 % | 12.8 % | 13.0 % |

- **Opening a site takes twice as long as with HTTPS:** six round trips instead of three. After that, requests use the open tunnel.
- **On lossy links, downloads are up to a third slower.**
- **Key rotations hardly show.** Without loss, the typical pause in a download is the same around one as at other times (the 95 % interval of the difference ends at 0.1 ms), and none of 3,435 rotations broke a connection, on links that lost up to 5 % of the packets.
- **The experimental variant is as fast.** Each of its key exchanges is 2 KB larger.

The [benchmark report](benchmarks/results/v0.2.0/report.md) has the rest, with 95 % intervals and every single measurement.

## Read more

| | |
|---|---|
| [PROTOCOL.md](docs/PROTOCOL.md) | Every message, tag, limit and code |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | What is protected, against whom, and the five worst cases |
| [PLAN.md](docs/PLAN.md) | Decisions, hosting, what comes next |
| [BUILD.md](docs/BUILD.md) | Building, testing, packaging, and a map of the code |
| [SECURITY.md](SECURITY.md) | How to report a flaw |
| [STRATEGY.md](docs/STRATEGY.md) | Who it is for, and what has to be true before critical industries can rely on it |

## License and credits

PostQNet is source-available under the [Business Source License 1.1](LICENSE). It is not open source, but every version becomes so four years after its publication, under the Apache License 2.0.

| What you do | What it takes |
|---|---|
| Read, change and share the code; evaluate, test, research, teach | Nothing, for any number of users |
| Use it in production with up to 5 users | Nothing |
| Use it in production with 6 users or more | A commercial license. [LICENSE](LICENSE) defines "user" and has the list prices |

There is no technical support, with or without a commercial license, unless a separate support agreement is signed. [NOTICE](NOTICE) names the people whose work PostQNet builds on, and [LICENSE-BOUNDARIES.md](LICENSE-BOUNDARIES.md) explains which license covers what.

<p align="center"><b><a href="https://whydonate.com/en/fundraising/support-100-free-open-source-github-repositories/">♥ Donate</a></b><br>Made by PacifAIst.</p>
