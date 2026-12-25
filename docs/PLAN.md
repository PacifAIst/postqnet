<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# PostQNet MVP: plan

Updated on 24 December 2026, now that the first version exists. Details have moved to where they are maintained: [PROTOCOL.md](PROTOCOL.md), [THREAT-MODEL.md](THREAT-MODEL.md), [BUILD.md](BUILD.md) and [LICENSE-BOUNDARIES.md](../LICENSE-BOUNDARIES.md).

## 1. Where it stands

| | Milestone | State |
|---|---|---|
| M0 | Workspace, licenses, `NOTICE`, checks | Done. A planted GPL-2.0-only library and a planted protected name both fail the checks |
| M1 | Algorithms, key exchange, epochs | Done. Draft-11 test vectors pass, and a million simulated sessions kept every rule |
| M2 | Carrier and server | Done against a simulated VPS (Ubuntu 24.04 with systemd). **Not yet on the real VPS** |
| M3 | Windows programs and extension | Done with Chrome on Linux. The Windows programs pass the same tests under Wine, except that Wine lacks two socket options, which the test skipped. **Not yet on a real Windows PC** |
| M4 | Sandboxing, memory, padding, random input | Done |
| M5 | Benchmarks | Done: [benchmarks](../benchmarks/README.md) |
| M6 | Going public | Open, see section 7 |

## 2. Decisions

| Topic | Decision | Why |
|---|---|---|
| Address scheme | `pqn://host/path` | `wg://` leans on a registered trademark, and other programs already use it for configuration links |
| First client | **Windows 10 and 11** with Chrome or Edge 152 or newer. Linux builds from source | Your PCs run Windows |
| Tunnel engine | BoringTun 0.7.1 (BSD-3-Clause), unchanged | If our post-quantum layer has a flaw, its classical protection remains |
| Post-quantum layer | The published pqIK pattern over X-Wing, at every epoch. Its result is the tunnel's pre-shared key | The pattern has a security proof, and first contact and rotation share one code path |
| Carrier | WebTransport on UDP 443: key exchange on streams, data on datagrams | Runs without kernel changes, on the port that HTTP/3 uses |
| Pages | The bridge serves each site on its own `*.localhost` address | An extension cannot implement an address scheme. This gives each site a real, separate origin |
| Native messaging | Control messages only | The browser refuses answers above 1 MB |
| Fallback | None | Every failure ends in an error code |
| GPLv2 code | None linked, copied or shipped | No license conflict to manage |
| License | Business Source License 1.1 from version 0.2.1 on: free in production for up to 5 users, a commercial license above that, Apache 2.0 after four years | Organizations that depend on it pay for it, and the code stays readable for everyone |

## 3. Hosting the demo

It costs nothing beyond the VPS and needs no domain.

| Part | Where | Address |
|---|---|---|
| Project page, Windows download, public key file | Cloudflare Pages, free plan | `https://postqnet.pages.dev` |
| Tunnel server and the demo site behind it | Your VPS | Reached by IP address. Links say `pqn://postqnet.pages.dev/` |

- Cloudflare Pages cannot run the tunnel server, because it passes on neither UDP nor WebTransport. It only publishes **where** the server is and **which keys** it has.
- The server's certificate is self-signed and pinned in the key file. No Let's Encrypt, no Caddy, no TCP port.
- The key file makes the **IP address of the VPS public**.
- Later, `postqnet.com` can take over: run the set-up again with the new name. The server keeps its keys. Users accept the site once more, because the saved identity belongs to the name.

**Ports on the VPS**

| Port | Used by |
|---|---|
| UDP 443 | PostQNet |
| UDP 51900 | PostQPN's tunnel |
| UDP 3478 | PostQPN's relay, if you run it |
| TCP 80 and 443 | Nobody here. A web server on the same VPS can have them, but it must leave UDP 443 alone (Caddy: `protocols h1 h2`) |

**VPS:** Ubuntu 24.04 or Debian 13 on x86-64, with systemd. IPv4 is enough, IPv6 is used if it is there. The server program needs about 10 MB of memory and is capped at 512 MB. Set-up is one double-click on `deploy.bat`; see [START-HERE.md](../deploy/START-HERE.md).

## 4. What you asked for and where it is

| Request | Place |
|---|---|
| Fail-closed connection with explicit codes | `crates/pqn-carrier`, [codes](PROTOCOL.md#12-codes) |
| Peer keys pinned per origin and profile, short-lived access | `crates/pqn-bridge/src/{store,grant}.rs`, [section 10](PROTOCOL.md#10-the-browsers-side) |
| 120-second epochs with overlap, replay window, counters, jitter, padding | `crates/pqn-epoch`, `crates/pqn-tunnel`, [sections 7 and 8](PROTOCOL.md#7-epochs) |
| Keys away from page scripts, extension separate from the Rust programs | `crates/pqn-host`, `crates/pqn-bridge`, `crates/pqn-guard` |
| Server, systemd units, firewall | `deploy/server/vps-setup.sh` |
| MV3 manifest, service worker, consent page | `extension/` |
| Native messaging schema | [native-messaging.schema.json](native-messaging.schema.json) |
| X-Wing and the marked experimental ML-KEM-1024 variant | `crates/pqn-kem`, [section 6.1](PROTOCOL.md#61-suites) |
| KDF tags, epoch state machine | [sections 6.5](PROTOCOL.md#65-tags) and [7](PROTOCOL.md#7-epochs) |
| Top five adversarial failure modes | [THREAT-MODEL.md](THREAT-MODEL.md#the-five-worst-cases) |
| License boundary, `NOTICE` | `NOTICE`, `LICENSE-BOUNDARIES.md`, `deny.toml`, `LICENSES/` |
| Benchmarks and stress tests | `benchmarks/` |
| Donation button in every interface | Extension popup, consent page, project page, demo page. The installer prints the link |

## 5. What changed while building

| First plan | Now | Why |
|---|---|---|
| `smoltcp`, a TCP/IP stack inside the bridge | A small stream layer of our own, after RFC 9002 | `smoltcp` repairs one lost packet per round trip and then waits for whole seconds. At 1 % loss, downloads stood still again and again |
| Caddy, a domain and Let's Encrypt on the VPS | Pages on Cloudflare, a pinned self-signed certificate | You asked for the free Pages address. It also removes a program and two open ports |
| WebRTC switched off by a script in the page | The browser's own `Connection-Allowlist` header, Chrome 152 or newer | The script did not cover connection hints: a page could still open a bare connection past the tunnel. The header covers both |
| No check of the browser | A page of the bridge tries to break out before each visit (E406) | Older browsers ignore that header without a word |
| A lasting client key for each site | New client keys for every visit. Only private sites get a lasting one, and the consent page shows it | A lasting key works like a cookie that nobody can see |
| One fingerprint per algorithm set | One for all keys of a site | Nobody can add or remove an algorithm set on the way |
| Limits and lifetimes inside the exchange | Fixed by the protocol version | Less to negotiate, less to get wrong |
| Attempts told apart by their ephemeral key only | An attempt number in the message | A delayed message can no longer replace keys that are in use |
| The server answers a confirmation once | It answers every one | A single lost packet ended one idle session in a hundred at 1 % loss |
| Several threads | One per program | 1.7 times as fast with less than half the processor time |

## 6. Names and license

This is an engineer's reading, not legal advice.

- "WireGuard" is a registered trademark of Jason A. Donenfeld. His [policy](https://wireguard.com/trademark-policy) rules it out in product names and in software that does not come from wireguard.com. PostQNet uses it for nothing but the credit in `NOTICE`, the license notes, this plan, and the one source file whose library has it in an error type. `cargo xtask lint` checks that.
- `pqn` was not in the [IANA scheme registry](https://iana.org/assignments/uri-schemes/uri-schemes.xhtml) on 23 December 2026.
- The credit line names the trademark. Its owner's policy allows naming the project but not anything that suggests a connection, so ask for a written OK before the code is published. The address is `wireguard-trademark-usage` at `zx2c4.com`.

> Hello Jason,
>
> PostQNet is a small source-available project (Business Source License 1.1, with paid licenses for larger organizations) whose tunnel runs on Cloudflare's BoringTun, so it rests on your protocol design and we want to credit you properly. Our name, address scheme and interface do not use your marks. The one place we would like to name WireGuard is the NOTICE file below, which credits you and says that we are independent and not endorsed by you.
>
> Is that wording all right with you? If you would prefer a change, we will make it at once.
>
> Thank you for your work, and for your time.

## 7. What comes next

1. Set up the real VPS, the Pages project and one Windows PC ([START-HERE.md](../deploy/START-HERE.md)), and fix what only shows there.
2. Send the trademark question above. The code is public since 24 December 2026. Switch on **Private vulnerability reporting** in the repository's settings, because [SECURITY.md](../SECURITY.md) sends people there.
3. Register `pqn` with IANA (provisional, first come first served).
4. Get an outside review of [PROTOCOL.md](PROTOCOL.md) and of the [formal model](../formal/), before anyone relies on them.
5. Publish the extension in the Chrome Web Store, so that nobody needs developer mode, and sign the Windows programs, so that Windows does not warn.
6. Later: cookies kept by the bridge, Linux packages, larger packets on paths that allow them, and one round trip less at the start by merging the key exchange with the tunnel handshake.

## 8. Known limits

- The address bar shows the `*.localhost` address, never `pqn://`. The toolbar button shows the verified site. Only a changed browser could do better.
- `pqn://` works in links and as a typed address (`pqn`, space, address). An image or a script on an ordinary web page cannot use it.
- No cookies, WebSockets, workers or `eval` on `pqn://` pages.
- Networks that block UDP 443 get E104.
- The server's web host learns who looks up the key file, and the server sees its visitors' addresses. This is not an anonymity tool.
- A new identity for the server means that every user has to accept it again. Keep a private copy of `/etc/postqnet/identity.json`.
- Snap and Flatpak versions of Chromium are not supported: they keep the browser from starting local programs.
- WebTransport over HTTP/3 is still an Internet-Draft. We ship both ends, so the version is fixed.

## References

- [X-Wing, draft 11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [Post Quantum Noise](https://www.cryptojedi.org/papers/pqnoise-20220519.pdf)
- [RFC 9002, loss detection in QUIC](https://www.rfc-editor.org/rfc/rfc9002)
- [WebTransport over HTTP/3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/)
- [Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [URI scheme registration, RFC 7595](https://www.rfc-editor.org/rfc/rfc7595)
