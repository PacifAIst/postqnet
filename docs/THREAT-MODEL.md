<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Threat model

Current browsers already use hybrid post-quantum key exchange (X25519MLKEM768) in TLS 1.3. PostQNet claims nothing new there. It is about what remains open next to it.

**Status:** experimental software without an outside review. Do not trust it with anything that could hurt you.

## What it protects

| Goal | What stays open with ordinary HTTPS | What PostQNet does |
|---|---|---|
| No downgrade | A company or antivirus certificate makes interception look valid. A server without post-quantum support gets a classical connection without a word | One algorithm set for the outer connection, built-in roots, and both ends compare their outer connection inside the sealed exchange. No other way to connect exists in the program |
| Identity | Any certificate authority can vouch for a site. Access to a page belongs to the whole browser | Hybrid identity keys, pinned per site and browser profile. Access for one tab, for a fixed time |
| Short-lived keys | Traffic keys can live as long as the connection | A new hybrid exchange before every 120 seconds, at a random moment |
| Keys away from the page | Not applicable: the browser does it all | Keys exist only in the bridge and in the server program, never in the extension or a page |

## Who attacks

| | Attacker | In scope |
|---|---|---|
| A1 | Records traffic today and decrypts it with a future quantum computer | yes |
| A2 | Controls the network: ends TLS, strips WebTransport, drops, delays, repeats or changes packets | yes |
| A3 | A hostile website in the same browser | yes |
| A4 | Another browser profile, or another extension | yes |
| A5 | Another user of the same computer | yes |
| A6 | A hostile or taken-over `pqn://` site | yes |
| A7 | A hostile visitor of the server | yes |
| | Malware running as the same user, a taken-over browser, operating system or server | no |
| | Someone who watches both ends and compares timing; anonymity | no |

## The five worst cases

### 1. Something on the way ends or strips the outer connection

**Attack.** A proxy presents its own certificate, offers only classical algorithms, removes WebTransport or its datagrams, or drops UDP, and waits for the browser to fall back to something weaker.

**Defence.** The bridge offers one key exchange group and one TLS version. It knows the server's certificate by its hash and takes no roots from the operating system. Both ends export a value from their TLS session and send it inside the exchange, sealed under the server's pinned key. If something decrypts one connection and opens another, the values differ. There is no fallback, because the program contains no other way to connect.

**Outcome.** E101 to E107, each with its own explanation. Nothing of the page is sent. For E103 both ends learn what happened, before a single byte of the site moved: the server tells the visitor, sealed under its pinned key, which certificate it really has and from which address the connection reached it; the visitor's browser shows a critical warning with a report to copy, and tells the server, sealed, which certificate and address it had been given. The server's log then names the cause: a changed key file, or its own certificate key in other hands.

**What the report is not.** The visitor's half is authentic to the exchange it belongs to: nobody in between can read, change or forge it in an honest visitor's name. But anyone can play a visitor, start an exchange over an interceptor of their own and report whatever they like about it. One report is a lead, many from different places are evidence; nothing is sent to any third party.

**Tested by** `crates/pqn-carrier/tests/carrier.rs` and the Chrome tests. One case is a proxy whose certificate the client accepts and which passes on every byte unchanged. It is noticed (E103), both reports arrive with the right contents, and the site never sees a connection. The Tamarin model shows that both reports are authentic.

### 2. A key rotation leaves the two ends with different keys

**Attack.** Someone drops, delays or repeats exactly those packets that matter at a rotation, to split the two ends or to keep an old key in use.

**Defence.** Only the client starts rotations. The server keeps the old epoch until the first valid packet under the new one arrives, and it accepts only the next number. Every attempt has a new ephemeral key and a higher attempt number, so a delayed message cannot replace keys that are already in use. The client asks until it gets an answer. Both ends erase keys at 150 seconds without asking each other.

**Outcome.** At worst nothing is sent for up to 30 seconds and the session ends with E301. The next request starts a new one.

**Tested by** a simulation of a million sessions on networks with loss, blackouts, reordering and duplicates (`crates/pqn-epoch/tests/simulation.rs`), random walks through the failure state machine (`crates/pqn-epoch/tests/fsm.rs`), the real programs with the real timing on a link that loses 5 % of its packets, and the Tamarin model of two consecutive epochs (`formal/pqn1-epochs.spthy`): never two keys for one epoch, abandoned attempts never commit, a stolen server key cannot take over a running session. Numbers: [benchmark report](../benchmarks/README.md).

### 3. Somebody else on the computer uses the open site

**Attack.** A website links to the local address, embeds it, or points its own name at it. Another tab, another profile or another user's program tries to use the tunnel, or takes the local port first.

**Defence.** The host name contains 128 random bits. Every request needs the capability, which the extension adds only in the tab that asked, and the browser must say that it comes from the site itself. The one entry from outside works once. Access ends when the tab leaves the site. The bridge owns its port alone, or does not start.

**Outcome.** E401, E402, E403 or E503.

**Tested by** the Chrome tests in `tests/e2e/run.mjs`: hostile pages, other tabs, a second profile, raw requests to the port, an occupied port, pages from the back-forward cache.

### 4. A site from the tunnel attacks the computer or phones home

**Attack.** Pages from the tunnel come from a local address, and the browser gives local pages more rights. A hostile site could use that to reach other programs on the computer or in the home network. Or it could open connections that go around the tunnel, which would reveal the visitor's address.

**Defence.** Two headers that the site cannot weaken: a content security policy, and a connection allowlist that limits the page to its own address, WebRTC included. Because older browsers ignore the second one, a page of the bridge tries to break it before each visit. If that works, the site does not open. Every redirect is checked. Because that header is one vendor's, the extension confines the tab a second time by itself: its rules block every request and navigation of the page that does not go to its own address, and a script in the page's own world removes WebRTC before the page's scripts run.

**Outcome.** The browser blocks the attempt. In a browser that would not, the visit ends with E406.

**Tested by** the Chrome tests: about twenty kinds of requests, WebRTC in the page and in five kinds of frames, connection hints, forms, redirects, and scripts that send the tab elsewhere. The same attempts on an ordinary page do get through, which shows that the test can fail. A second test runs the extension's own layer alone, in a browser with the allowlist switched off. The demo site runs six of them live.

### 5. The wrong identity is accepted

**Attack.** Someone who controls the site's web host or its certificate on the first visit supplies their own keys. Or someone exchanges the keys later.

**Defence.** A link can carry the fingerprint, and then nothing else counts. The fingerprint covers every key and algorithm set of the site. The first accepted identity is saved per profile and site, but only after the server has proven that it holds the keys. If it changes, nothing opens and there is no button to go on.

**Outcome.** E201. The user has to delete the old identity by hand, and the page says when that is reasonable.

**What remains.** On a first visit without a fingerprint, one web certificate vouches for the site, as with any website. This is a weaker mode and never a silent one: the visitor has to tick that they trust the site without a fingerprint, the bridge refuses a grant without that tick (E210), and "Fingerprint links only" in the toolbar button refuses first contact altogether.

## What a stolen key is worth

| Stolen | Opens | Does not open |
|---|---|---|
| Traffic keys of one epoch | That epoch, 120 seconds of traffic at most | Any other epoch |
| The server's identity keys | The thief can play the server until visitors accept a new identity, and can tell from recorded first messages which client keys were used | Recorded traffic. Each exchange also needs a key that existed for seconds and is gone |
| A visitor's keys for a private site | The thief can play this visitor there | Recorded traffic, and other sites |
| Everything in the memory of one end | The epochs whose keys are there | Later epochs, for someone who only listens |

## Also covered

- **A flaw in one algorithm or library.** Every secret depends on X25519 and ML-KEM together. The outer connection uses AWS-LC and the inner exchange RustCrypto, two separate implementations. Below our exchange, the tunnel engine's own classical handshake still counts.
- **Hostile visitors (A7).** Whoever cannot form a valid first message gets no answer. Exchanges, sessions, streams and memory are limited per session and per address. The server reaches one Unix socket and nothing else: it runs as its own user in an empty network. A visitor cannot use it as a way into the server.
- **Restored server snapshots.** Packet counters could repeat after one. A jump between the wall clock and the time since boot ends every session.
- **Sleep.** Key ages keep growing while the computer sleeps, so old keys are gone when it wakes up.
- **Memory.** All programs wipe every block of memory before giving it back, write no crash dumps, and refuse debuggers where the system allows that. Tunnel keys, roots and capabilities never reach the disk.
- **Local programs.** The JSON from the browser is read by a process without keys. On Linux that process has neither network nor files, and the bridge can read only its own folder. On Windows both run as ordinary programs of the user.

## What it does not do

- **It does not hide that you visit a site.** The lookup of the key file shows the site's name (DNS, TLS server name) and your address to its web host. The server sees your address too. Sizes and times of packets are visible; padding blunts sizes only, and a rotation can be recognised.
- **Private sites know you.** A site with a visitor list sees the same key on every visit, until you choose "Forget this site". The consent page shows that key. All other sites see new keys each time, but every site sees your address.
- **It does not protect against programs that run as you.** They can read the browser's memory and files, including the saved keys.
- **Keys in swap space.** The system may write memory to the page file or the hibernation file.
- **The site's owner sees everything the site sees.** The tunnel ends on the server.
- **The proofs cover the design, not the programs.** [formal/](../formal/) has two machine-checked models: one key exchange with the detection of a party in between, and the chain of two epochs with retries. Time, the programs themselves and everything below the TLS exporter are outside them.
- **X-Wing-1024 is an experiment.** It is our own construction, not part of the X-Wing draft, and has not been reviewed. X-Wing itself is an Internet-Draft, and neither RustCrypto crate has had an independent audit.
