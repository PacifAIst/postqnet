<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# PQN/1

This is what the programs in this repository speak. Unit tests compare the tag table, the code table, the message sizes and the native-messaging schema with the code. Changing a tag, a layout or a limit that both ends rely on makes it PQN/2.

**Status:** experimental. Nobody outside the project has reviewed it.

Numbers are big-endian unless marked LE. `‖` joins byte strings.

## 1. Parts

| Name | Program | Role |
|---|---|---|
| Extension | Chrome or Edge, 152 or newer | Catches `pqn://` links, asks the user, ties each grant to one tab. Never sees a key |
| Host | `pqn-host` | Started by the browser. Checks the extension's JSON and passes it on as typed binary messages |
| Bridge | `pqn-bridge` | Started by the host. Holds the keys, runs the tunnels, serves the pages on loopback |
| Edge | `pqn-edge serve` | The server's end of the tunnel. Forwards to one site on the same machine |
| Site | any HTTP/1.1 server | Reachable for the edge only |

A page load passes through these layers:

```text
HTTP/1.1                 browser to bridge on loopback, then bridge to site
streams                  section 9
tunnel, one per epoch    BoringTun, keyed by section 6
WebTransport datagrams   section 5
QUIC, UDP                TLS 1.3 with X25519MLKEM768
```

Key exchanges travel beside it, on WebTransport streams.

## 2. Addresses

```text
pqn://[fingerprint@]host[:port][/path][?query][#fragment]
```

- `host` has at least two labels of `a-z`, `0-9` and `-`, 200 characters at most. No IP addresses, no `localhost`, no other scripts (use the `xn--` form).
- `port` belongs to the **web host that serves the key file**, not to the tunnel. The default is 443.
- Only a fingerprint (52 characters, section 4) may stand before the `@`. `pqn://bank.example@evil.example/` is an error, not a trick.
- The whole address has 2,000 printable ASCII characters at most, without `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|` and `}`.

Below, **origin** means `host:port` in lower case, always with the port.

## 3. Key file

The site's web host serves `https://host[:port]/.well-known/pqn.json`:

```json
{
  "v": 1,
  "origin": "postqnet.pages.dev",
  "fingerprint": "52 base32 characters",
  "edge": {
    "addrs": ["203.0.113.10:443", "[2001:db8::10]:443"],
    "path": "/pqn/1",
    "cert_sha256": "64 hex digits"
  },
  "keys": [
    { "suite": "01", "kem": "base64, 1,216 bytes", "tunnel": "base64, 32 bytes" },
    { "suite": "e1", "kem": "base64, 1,600 bytes", "tunnel": "base64, 32 bytes" }
  ],
  "private": true,
  "source": "https://github.com/PacifAIst/postqnet"
}
```

`private` is only there if the server accepts nobody but the clients on its list (section 4). `source` names the place of the server's source code.

The bridge fetches it over TLS 1.3 with X25519MLKEM768 as the only group and Mozilla's roots, which are built in. It ignores the system's certificate store and proxy settings, follows no redirects, sends no cookies and reads 64 KiB at most.

A file is valid (else E206) if it has no unknown fields, `origin` is the address that was asked for, there are 1 to 8 addresses that belong to the public Internet, no suite appears twice, suite `01` is there, and `fingerprint` matches the keys.

Hosts that cannot serve a folder that starts with a dot may answer this path from another file, but not with a redirect.

The file needs no protection of its own. Whoever changes it can only make the connection fail, because the keys have to match the fingerprint that the user accepted, and the server has to prove that it holds them.

## 4. Identities

A site has one X25519 key for the tunnel and one KEM key **per suite**. A client has the same, for one suite.

**Clients use new keys for every grant**, so a site cannot recognise a returning visitor by them. Private sites are the exception: they open only for clients on their list, so the browser profile shows them the same keys on every visit. The consent page says so and shows the fingerprint, which the visitor sends to the owner of the site. Every private site sees different keys, and "Forget this site" deletes them.

```text
fingerprint = first 32 bytes of
              SHA-512(D8 ‖ for each key pair in suite order: suite ‖ KEM key ‖ tunnel key)
```

It is written as 52 lower-case base32 characters (RFC 4648 alphabet, no padding, unused bits zero). It covers the complete list, so nobody can add, remove or swap a suite on the way.

| Trust | When | What the bridge does |
|---|---|---|
| `pinned` | This profile accepted the site before | The fingerprint must be the saved one, else E201. **Strong** |
| `link` | The link names a fingerprint | It must match the key file, else E201. **Strong** |
| `first_contact` | Neither | Only the web certificate of the key file vouches for the keys. **Weak, and never silent**: the consent page says so and the user has to tick that they trust the site without a fingerprint; the grant then carries `first_contact: true`, and without it the bridge refuses (E210). With "Fingerprint links only" switched on, first contact is refused outright (E210) |

The fingerprint covers the site's keys but not the certificate hash of the outer connection (section 5), which comes from the same key file. An interceptor that changed the key file can therefore end the outer connection, but it cannot finish the exchange: E103 catches it and reports it to both ends (6.2).

The bridge saves a pin after the first exchange has succeeded, because only then has the server proven that it holds the keys. A pin is never replaced. The user has to delete it.

## 5. Outer connection

- WebTransport over HTTP/3 to one of `addrs`, path `/pqn/1`. TLS 1.3 only, X25519MLKEM768 (`0x11ec`) as the only group, no tickets, no early data. There is no code for any other way to connect.
- The bridge connects by IP address, so no server name crosses the network. It accepts the edge's self-signed certificate by its SHA-256 (else E101).
- Both ends export 32 bytes from the TLS session with label D11 and an empty context: the **exporter**. The key exchange compares them.
- Datagrams carry tunnel data packets and nothing else. Bidirectional streams, opened by the client, carry key exchanges and nothing else.
- **Only the client starts anything.** The client grants the edge no bidirectional streams (`initial_max_streams_bidi` 0) and only the three one-way streams HTTP/3 itself needs, so an edge cannot start a stream, whatever its code says. No message of section 6 has a form that the edge could send first: PQ-INIT exists only in the client's direction and PQ-RESP only as an answer on the client's stream. So rotations never cross, and an edge, or anyone who took it over, cannot push a key, an epoch or a page.
- Every UDP payload has 1,200 bytes at most. Path MTU discovery is off.

## 6. Key exchange

### 6.1 Suites

| Byte | Name | Public key | Ciphertext | Status |
|---|---|---|---|---|
| `01` | X-Wing: X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-11 | 1,216 | 1,120 | Default |
| `e1` | PQN-XP1024: X25519 + ML-KEM-1024, shown to users as "X-Wing-1024" | 1,600 | 1,600 | **Experimental, not X-Wing** |

Both use ChaCha20-Poly1305 and HKDF-SHA-512. The user picks the suite on the consent page before anything is sent, and there is no negotiation. The other suite's byte in any message is an error (E202).

**PQN-XP1024** has no specification, code point or review outside this file. It deviates from X-Wing like this:

| | X-Wing | PQN-XP1024 |
|---|---|---|
| ML-KEM | 768 | 1024 |
| Seed expansion | SHAKE256(seed), 96 bytes | SHAKE256(seed ‖ X1), 96 bytes |
| Shared secret | SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label) | SHA3-256(ss_M ‖ ss_X ‖ ct_M ‖ ct_X ‖ pk_M ‖ pk_X ‖ X2) |

It hashes the ML-KEM ciphertext and public key too, because X-Wing's argument for leaving them out covers ML-KEM-768 only. The expanded seed is `d ‖ z` (64 bytes) for ML-KEM and then the X25519 key. The X25519 half keeps its strength of about 128 bits, so this is not a 256-bit hybrid.

### 6.2 Messages

Each attempt uses a stream of its own and a new ephemeral key. Four messages go back and forth, each behind a two-byte length: PQ-INIT, PQ-RESP, tunnel handshake (148 bytes), tunnel answer (92 bytes). No message may be longer than 8,192 bytes.

**PQ-INIT**

| Bytes | Field |
|---|---|
| 1 | `01` |
| 1 | Suite |
| 1 | Attempt, counted from 0 within an epoch |
| 1 | Padding: 0 off, 1 bucket, 2 full |
| 16 | Session ID, random |
| 8 | Epoch |
| 2 + n | Length and text of the origin |
| ct | `ct1` |
| pk | Client's ephemeral KEM key |
| pk + 16 | Sealed: client's KEM key |
| 64 + 16 | Sealed: client's tunnel key ‖ client's exporter |

**PQ-RESP**

| Bytes | Field |
|---|---|
| 28 | `02`, then suite, attempt, padding, session ID and epoch as in PQ-INIT |
| ct | `ct2` |
| ct + 16 | Sealed: `ct3` |
| 34 + 16 | Sealed: status (2 bytes) ‖ edge's exporter |
| 34 + 50 + 16 | Instead, when status is 103: status ‖ edge's exporter ‖ **interception report** (50 bytes): SHA-256 of the edge's certificate (32) ‖ address the outer connection came from, IPv4 as IPv4-mapped IPv6 (16) ‖ port (2) |

**After E103 the client answers** on the same stream with one more message, 66 bytes: ChaCha20-Poly1305 under the report key (D13, below), nonce 0, aad `PQN/1 client report`, over what it had been told to connect to: SHA-256 of the certificate it accepted (32) ‖ address it dialled (16) ‖ port (2). Then it closes the stream. The report key comes from the exchange, so the interceptor relays this message unread and unchanged, or not at all.

The report is the only thing an E103 adds to the wire, and only on refusals: accepted exchanges keep their sizes. What the two reports allow, both ends knowing it before a single byte of the site moved:

| Visitor accepted | Edge's own certificate | Meaning, for the site's operator |
|---|---|---|
| another certificate | differs | **key file altered**: pqn.json was changed at the web host, on the way, or before it was published. Whoever changed it now stands between visitors and the edge |
| the edge's certificate | the same | **edge key compromised**: someone else holds the edge's TLS private key. Replace the certificate (`pqn-edge certificate`), publish the key file again |
| no answer arrived | | unknown: the interceptor dropped the client's report |

The edge writes this to its log at once, in words and as one JSON line, with the address the interception came from. The browser shows the visitor a critical warning with the same facts and a report to copy. Neither sends anything to a third party.

With a 22-byte origin, X-Wing needs 3,700 and 2,334 bytes, PQN-XP1024 4,948 and 3,294. A complete rotation costs 6,282 or 8,490 bytes, about 61 or 83 bytes per second.

### 6.3 Steps

The pattern is pqIK from "Post Quantum Noise" (Angel, Dowling, Hülsing, Schwabe, Weber, CCS 2022), with a chained root (D5) and a status field added. Random numbers come straight from the operating system; the paper's extra protection against a weak generator (SEEC) is not used.

```text
MixHash(x):      h = SHA-512(h ‖ x)
MixKey(tag, x):  ck[64] ‖ k[32] = HKDF-SHA-512(salt = ck, ikm = x, info = tag);  n = 0
Seal(p):         c = ChaCha20-Poly1305(k, nonce = 0[4] ‖ LE64(n), aad = h, p);  n += 1;  MixHash(c)

start            ck = h = SHA-512(D0 of the suite)

PQ-INIT          MixHash(D1 ‖ everything up to and including the origin)
                 MixHash(server's KEM key ‖ server's tunnel key)
                 ct1, ss1 = Encaps(server's KEM key);   MixHash(ct1);  MixKey(D2, ss1)
                 MixHash(ephemeral KEM key)
                 Seal(client's KEM key)
                 Seal(client's tunnel key ‖ client's exporter)

PQ-RESP          MixHash(the 28 header bytes)
                 ct2, ss2 = Encaps(ephemeral KEM key);  MixHash(ct2);  MixKey(D3, ss2)
                 ct3, ss3 = Encaps(client's KEM key);   Seal(ct3);     MixKey(D4, ss3)
                 MixKey(D5, root of the previous epoch, or 64 zero bytes for epoch 0)
                 Seal(status ‖ edge's exporter)

results          psk  = HKDF-Expand(ck, D6 ‖ h, 32)
                 root = HKDF-Expand(ck, D7 ‖ h, 64)
after E103       report key = HKDF-Expand(ck, D13 ‖ h, 32), at the same point, nothing else derived
```

**Key domains.** Every secret comes out of `ck` under its own tag, and no tag is a prefix of another (a test checks this). In the code each has its own type, so that one cannot be passed where another is expected: the tunnel's pre-shared key (D6) can only enter the tunnel engine, the root (D7) only the next exchange (D5), the report key (D13) only the report. The native-messaging host that the browser starts links no cryptography at all; `cargo xtask lint` fails if its dependency tree ever contains a cryptographic crate. It relays messages; the bridge holds the keys and offers operations, never key material.

### 6.4 Checks

An edge that cannot open PQ-INIT ends the stream without a word, so whoever does not know the site's keys learns nothing. If it can, it answers with PQ-RESP and one of these in `status`, in this order. Zero means accepted.

1. The client's exporter differs from its own: 103.
2. The origin is not the one it serves: 208.
3. It has an allow-list and the client is not on it: 205.
4. The epoch is not the next one: 204.
5. The session belongs to other keys, another session ID or another padding: 205.

The client checks the header, opens every sealed field, reads the status and compares the edge's exporter with its own. If something in between ended the outer connection and opened another, the two exporters differ. Both ends notice, and the message that says so is sealed under the server's pinned key (E103). This holds even when the interceptor's certificate was accepted, because the certificate hash comes from the key file (section 4) and is not covered by the fingerprint: an interceptor that can change the key file can terminate TLS, but it cannot complete the exchange, which is bound to the site's KEM key and to both exporters. E103 is final: no retry, no other route, nothing of the page.

`psk` then becomes the pre-shared key of a fresh BoringTun instance for this epoch (Noise IKpsk2 with X25519, ChaCha20-Poly1305 and BLAKE2s). If our own layer had a flaw, that classical handshake would still protect the traffic, and the other way round.

### 6.5 Tags

ASCII, without a terminator. No tag is a prefix of another.

| ID | Tag | Use |
|---|---|---|
| D0-01 | `PQN/1 pqIK X-Wing ChaCha20Poly1305 SHA-512` | Initial `ck` and `h`, suite `01` |
| D0-E1 | `PQN/1 pqIK PQN-XP1024 ChaCha20Poly1305 SHA-512` | Initial `ck` and `h`, suite `e1` |
| D1 | `PQN/1 prologue` | Binds the clear header |
| D2 | `PQN/1 mix: server static` | After ct1 |
| D3 | `PQN/1 mix: client ephemeral` | After ct2 |
| D4 | `PQN/1 mix: client static` | After ct3 |
| D5 | `PQN/1 mix: previous root` | Chains epochs |
| D6 | `PQN/1 out: tunnel psk` | Pre-shared key of this epoch, 32 B |
| D7 | `PQN/1 out: next root` | Root for the next epoch, 64 B |
| D8 | `PQN/1 fingerprint` | Peer fingerprint, 32 B |
| D9 | `PQN/1 loopback label` | Per-peer loopback name, 16 B |
| D10 | `PQN/1 profile store` | Key that encrypts a profile's key file, 32 B |
| D11 | `EXPERIMENTAL PQN/1 outer binding` | TLS exporter label, 32 B |
| D12 | `PQN/1 profile folder` | Folder name of a profile, 15 B |
| D13 | `PQN/1 out: interception report` | Key of the client's report after E103, 32 B |
| X1 | `PQN-XP1024/0 expand` | Seed expansion of PQN-XP1024 |
| X2 | `PQN-XP1024/0 combine` | Combiner of PQN-XP1024 |

D9, D10 and D12 are used as `info` of HKDF-SHA-512 without a salt.

## 7. Epochs

An epoch is one key exchange and the tunnel keys that come out of it. 120 seconds is a ceiling: a rotation starts at a random moment before that, which leaves time for retries and gives an observer no beat to follow.

| Limit | Value |
|---|---|
| A rotation starts at a key age of | 95 to 110 s, uniformly random |
| Last moment to send under a key | 120 s |
| Keys are erased at an age of | 150 s, whatever happens |
| The previous epoch still receives after a switch for | 30 s |
| An attempt without an answer is given up after | 1, 2, then 4 s, each up to 25 % more |
| Pause after a failed attempt | 1, 2, then 4 s, each ±25 % |
| Confirm packets | Every 100 ms until the edge answers |
| Epoch 0 stays unanswered for | 3 s, then E106 |
| From connecting to the end of the first exchange | 10 s |
| A session without data is closed after | 300 s (edge: 330 s) |
| Packets under one key, per direction | 2^32, then E302 |

Ages are measured with a clock that keeps running while the computer sleeps. Only the client starts rotations, so two can never cross.

**Client**

| State | Event | Action | Next |
|---|---|---|---|
| Boot | Exchange for epoch 0 done | Send under it, confirm | Steady |
| Boot | Attempt fails or gets no answer | Next attempt | Boot |
| Boot | 10 s, or a final reason | Erase everything | Closed, last reason |
| Steady | Age reaches the random moment | Start exchange n+1 | Rekey |
| Rekey, Stalled | Attempt fails or gets no answer | Next attempt: same epoch, same root, new ephemeral key | unchanged |
| Rekey, Stalled | Exchange n+1 done | Send under n+1 and confirm; n only receives | Overlap |
| Rekey | Age 120 s | Send nothing | Stalled |
| Stalled | Age 150 s | Erase everything | Closed, E301 |
| Overlap | 30 s since the switch, or n is 150 s old | Erase n | Steady |
| any | No answer under a new epoch for 30 s | Erase everything | Closed, E301 |
| any | A terminal code (7.2), a local code, or 203 twice before epoch 0 | Erase everything | Closed |
| any | 300 s without data, or the grant ends | Erase everything | Closed |

A **confirm** is an empty packet under the new epoch. It proves to the edge that the client has the keys, and the edge answers every one of them with an empty packet.

**Edge**

| State | Event | Action |
|---|---|---|
| Epoch n in use | Valid PQ-INIT for n+1 | Keep the result as a candidate. Epoch n stays in use |
| Candidate | PQ-INIT for the same epoch with a higher attempt number | Replace the candidate |
| Candidate | The same with an equal or lower number | Ignore it: the client has moved on |
| Candidate | First valid packet under its keys | **Commit:** its root counts from now on, it sends, n only receives for 30 s, answer |
| Candidate | 30 s without such a packet | Erase the candidate |
| any | PQ-INIT for any other epoch | Refuse with 204 |
| any | Empty packet under the current epoch | Answer with an empty packet |
| any | Key age 120 s | Send nothing |
| any | Key age 150 s | Erase everything, close with 301 |
| any | Wall clock and boot clock drift apart by 10 s | Close. This is what a restored memory snapshot looks like, after which packet counters could repeat |

The simulation in `crates/pqn-epoch/tests` checks after every event that

1. each end holds two epochs at most, and the edge one candidate besides,
2. both ends hold the same keys for the same epoch number,
3. nothing is sent under a key older than 120 s, and no key exists after 150 s,
4. nothing is sent without a key.

### 7.1 Invariants of the chain

These hold in every state, and the formal model (`formal/pqn1-epochs.spthy`) and the simulation check them:

1. **Monotone epochs.** The client installs epochs 0, 1, 2, … in order, each once. The edge commits each epoch at most once and then expects the next; a PQ-INIT for any other epoch is refused (204).
2. **Chained roots.** Epoch n's keys depend on epoch n−1's root (D5), so they can only be known by someone who knew that root, and the root that epoch n hands on is secret as long as epoch n's keys are.
3. **Atomic commit.** The edge's candidate becomes its epoch only on the first packet under the candidate's keys, which only the client that ran that attempt can send. Until then the old epoch and root stay in force; a candidate that is never confirmed is erased and leaves no trace.
4. **Attempts never mix.** Each attempt has its own ephemeral key. A candidate is replaced only by a higher attempt, and the client takes only the result of its running attempt, so a delayed, repeated or abandoned PQ-INIT can never become the edge's key.
5. **One key per epoch.** Whatever the network does, the client and the edge hold the same key and the same previous root for the same epoch number, or the edge holds none.

### 7.2 Failure state machine

Failures are not a list but a state machine with one terminal state. Every code has exactly one class (the third column of section 12); the client's engine decides by the class, and the code does not compile with a code that has none.

| Class | From | Transition |
|---|---|---|
| terminal | any state | Closed at once, every key erased, the code shown |
| retry | an attempt running | the attempt is dropped; after the pause, the same epoch with the next attempt and a new ephemeral key. The state is otherwise unchanged |
| local | | never a session's failure: a request, the host or the store. If a session ever got one, it would close |

1. **Closed is absorbing.** No event leaves it, nothing is sent from it, and every later result is ignored.
2. **No way into sending without a complete exchange.** A key is used only after the exchange of the running attempt completed: the status was 0, both exporters matched, every seal opened. A failed, late or foreign result never installs a key.
3. **No retry sends.** A retry changes only which attempt runs.
4. **Nothing weaker.** No transition leads to a classical-only, unpadded or unauthenticated connection; there is no code for one.

A random-walk test (`crates/pqn-epoch/tests/fsm.rs`) drives both engines with random events and codes and checks these four after every step.

**Limits of the edge.** Per session: 3 exchanges running at a time, 8 in quick succession, then one per second. For the whole server: 2 exchanges computing at a time and 64 sessions. Per source, which is an IPv4 address or an IPv6 /64: 16 sessions, and 60 new ones per minute.

## 8. Data packets

```text
datagram      WebTransport session prefix (1 byte) ‖ tunnel packet
tunnel packet 04 00 00 00 ‖ receiver index (LE32) ‖ counter (LE64) ‖ ciphertext ‖ tag (16)
plaintext     20-byte header ‖ stream packet (section 9) ‖ zero padding
```

- The receiver index picks the epoch. Anything that is not a data packet is dropped: handshakes are accepted on streams only.
- Counters start at zero with every epoch, live in memory only, and are never restored.
- **Replays:** each epoch has a window of 1,024 packets. Repeated and older packets are dropped.
- The engine wants an IP packet, so the plaintext starts with an IPv4 header that says only its version, its length and protocol 253, the number for experiments. No operating system sees it.
- **Padding:** `off` sends packets as they are, `bucket` rounds the plaintext up to 256, 512 or 1,120 bytes, `full` always sends 1,120. Empty packets are not padded.
- The largest tunnel packet has 1,152 bytes and fits any path that can carry QUIC. While an exchange runs, data packets stay 300 bytes smaller, so that its messages travel along in the same UDP packets.

## 9. Streams

One stream carries one HTTP connection to the site. The client opens streams 0, 1, 2 and so on; the edge opens none. Opening costs no round trip: the first data opens the stream.

A stream packet has 1,100 bytes at most: a packet number, then frames until the end. Packet numbers grow by one, are never reused, and go on across epochs. All numbers use QUIC's variable-length encoding (RFC 9000, section 16).

| Frame | Byte | Fields |
|---|---|---|
| ACK | 1 | Largest number; delay in µs; count of further ranges; length of the first range; then for each further range the gap and the length, going down |
| WINDOW | 2 | Stream; offset up to which the other end may send |
| RESET | 3 | Stream. Both directions end. Data that has already arrived completely stays valid |
| DATA | 4 | Stream; offset; length; bytes |
| DATA_END | 5 | The same, and nothing follows after these bytes |

Any frame but ACK opens a stream that does not exist yet. A packet that breaks the format or a limit is treated as if it had never arrived.

**Windows.** Each direction of a stream starts with 64 KiB. The receiver grants more with WINDOW, up to 1 MiB in the client and 128 KiB in the edge.

**Lost packets** are found as in RFC 9002: by number (3 later packets have arrived) or by time (9/8 of the round trip). Their contents leave again in new packets. After a silence of `srtt + max(4 · rttvar, 1 ms) + 5 ms`, doubling up to 2 s, the two oldest packets are sent again.

**Acknowledgements** leave with the next data, after 10 packets, after 5 ms, or at once if a packet is missing. Packets with nothing but an ACK are not acknowledged.

There is **no congestion control** here. The QUIC connection below already controls every datagram, and a second control loop would only fight with it.

Limits: 24 open streams for the client; 40 for the edge, 16 of them connected to the site; 32 ACK ranges; 256 gaps; 256 unconfirmed resets; 16,384 packets in flight.

## 10. The browser's side

The bridge serves each site at

```text
http://host.label.localhost:port/
```

- `label` is 16 bytes (128 bits) in base32, 26 characters, derived with D9 from a random secret of the browser profile: `info = D9 ‖ fingerprint ‖ length of the origin (2 bytes) ‖ origin`. Nobody can guess it, and it changes with the site's identity. It is not a credential: requests are authenticated by the grant's capability (10.1). It keeps other pages on this computer from naming the site's loopback origin at all.
- A copied browser profile is the same profile: it carries the label secret, the pins and the keys for private sites, so a copy shows the same labels and, to a private site, the same visitor. Two copies cannot run on one computer at once, because both want the profile's port (E503). Forgetting a site (`forget`) or removing the profile's folder ends that; a profile that may have been copied should be replaced, not kept.
- `port` is picked at random between 20,000 and 44,999 when a profile first uses PostQNet, and never changes. The bridge binds it on 127.0.0.1 and, if the computer has IPv6, on ::1. It shares neither with another program, or refuses to start (E503).

A **grant** is the user's consent for one site, in one tab, for 15 minutes, 1 hour or 8 hours. It comes with a random 256-bit **capability**. The extension adds it as the header `X-PQN-Cap`, only in that tab, and for everything but the page itself only if the request comes from the same site.

### 10.1 Requests

The bridge answers only if all of these hold, checked in this order:

1. There is exactly one `Host`, and it is that of an open grant (E403).
2. There is exactly one `X-PQN-Cap`, and it matches one of that site's live grants. The comparison takes constant time (E401).
3. `Sec-Fetch-Site` is `same-origin` or `none` (E402). The one exception is the entry page `/.pqn/enter`, once per grant and only as a page in a tab.
4. The method is GET, HEAD or POST over HTTP/1.1, with a plain path, no upgrade and no service worker (E404).

Paths below `/.pqn/` belong to the bridge and never reach a site.

On the way to the site the bridge removes `X-PQN-Cap`, `Cookie`, `Referer`, `Origin` and hop-by-hop headers and sets `Host` to the site's name. On the way back it removes `Set-Cookie`, `Alt-Svc`, `Strict-Transport-Security`, `Service-Worker-Allowed`, `Refresh`, `Link` and hop-by-hop headers. Redirects within the site are rewritten, all others end with E405.

### 10.2 What a page may do

Pages come from loopback, which the browser trusts more than the Internet. So every answer carries these two headers on top of the site's own:

```text
Content-Security-Policy: default-src 'self' 'unsafe-inline' data: blob:; form-action 'self';
                         base-uri 'none'; frame-ancestors 'self'; worker-src 'none'
Connection-Allowlist: (response-origin); redirects=allow; webrtc=block
```

It also carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin` and `X-DNS-Prefetch-Control: off`.

`Connection-Allowlist` limits the page to its own address, including WebRTC, connection hints and navigation by scripts. Browsers before version 152 ignore it. So every visit starts on `/.pqn/enter`, a page of the bridge that tries to reach `http://127.0.0.1:port/.pqn/reach`. The bridge listens there and always answers. If the page gets through, this browser does not hold pages back, the grant ends, and nothing of the site is loaded (E406).

When the user clicks a link to another website, the extension ends the grant and then opens it. Scripts cannot do that.

**Two layers.** `Connection-Allowlist` is one vendor's header, so the extension confines the tab a second time, by itself, and a browser that lacks the first layer is still refused (E406), never served with the second alone:

| Layer | What it does |
|---|---|
| The browser's Connection-Allowlist | Limits the page to its own address, WebRTC included |
| The extension's rules for the granted tab | Block every request the page makes that is not to its own loopback origin, block every navigation the page starts to another place, and let through only the site and the bridge's self-test. The capability header is added only after these rules |
| A script in the page's own world | Runs before the page's scripts, in every frame, and removes `RTCPeerConnection` and its relatives |

The end-to-end tests check the second and third layers in a browser whose Connection-Allowlist is switched off.

### 10.3 Saved data

`profiles/<folder>/keys` below `%LOCALAPPDATA%\PostQNet` (Linux: `~/.local/share/postqnet`) holds pins, the lasting keys for private sites, the port and the label secret:

```text
"PQNSTOR1" ‖ nonce (24) ‖ XChaCha20-Poly1305(key = D10 of the profile ID, aad = "PQNSTOR1", data)
```

The profile ID is 32 random bytes in the extension's own storage. The folder name comes from it too (D12), so one browser profile can neither find nor read another's keys. Tunnel keys, roots and capabilities are never written to disk.

## 11. Native messaging

The browser and `pqn-host` exchange JSON, each message behind its length as four bytes, little-endian. The formal schema is [native-messaging.schema.json](native-messaging.schema.json).

```json
{ "v": 1, "id": 7, "type": "status", "body": { "grant_id": 1 } }
```

Messages have 64 KiB at most. IDs go up with every request. Unknown types, unknown fields and values out of range end the connection with E501.

| Request | Body | Reply |
|---|---|---|
| `hello` (first) | `ext_version`, `profile_id` | `hello`: `host_version`, `port` |
| `resolve` | `url` | `resolved`: `origin`, `path`, `fragment`, `fingerprint`, `suites`, `trust` |
| `grant` | `origin`, `fingerprint`, `suite`, `tab_id`, `ttl_s` (60 to 28,800), `padding` | `granted`: `grant_id`, `loopback_origin`, `domain`, `capability`, `ttl_s` |
| `status` | `grant_id` | `status`: `connected`, `epoch`, `age_s`, `suite`, `rtt_ms`, `bytes_in`, `bytes_out`, `expires_in_s` |
| `revoke` | `grant_id` | `done` |
| `forget` | `origin` | `done`. Deletes the pin and, for a private site, this profile's keys |
| `ping` | `pad` (60 KiB at most) | `pong`: `pad` |

Each entry of `suites` has `id`, `label`, `experimental` and `you`, the fingerprint under which a private site knows this profile.

Any request can be answered with `error`: `code`, `name`, `text`, `detail`. The bridge also sends `event` messages with ID 0: `grant_id`, `kind` (`epoch`, `stalled`, `closed` or `expired`), `epoch`, `code`, `text`.

No message carries a key in either direction. The only secret among them is the capability.

`pqn-host` and `pqn-bridge` use the same framing over a pipe, with binary messages (postcard). When a pipe closes, the bridge erases its keys and ends.

## 12. Codes

Every failure ends in exactly one of these, and none of them leads to a weaker connection. The page shows `PQN-E` and the number.

| Code | Name | Class | Meaning |
|---|---|---|---|
| E101 | OUTER_CERT_UNTRUSTED | terminal | The outer connection presented a certificate that is not the expected one. Something between you and the server may be intercepting it. |
| E102 | OUTER_PQ_REFUSED | terminal | The other end would not use post-quantum key agreement for the outer connection. |
| E103 | OUTER_INTERCEPTED | terminal | The server reports a different outer connection than yours. Something in between ended your connection and opened its own. |
| E104 | UDP_BLOCKED | terminal | This PC or its network does not let UDP port 443 through. |
| E105 | WEBTRANSPORT_STRIPPED | terminal | The connection works, but WebTransport or its datagrams were refused or removed. |
| E106 | DATAGRAMS_LOST | terminal | Control messages arrive but data packets do not. |
| E107 | UNREACHABLE | retry | The server does not answer. |
| E201 | PIN_MISMATCH | terminal | The server's identity is not the one in the link or the one saved earlier. |
| E202 | SUITE_NOT_PINNED | terminal | The other end uses a different set of algorithms than the one agreed. |
| E203 | EXCHANGE_AUTH | retry | The key exchange failed its authenticity check. |
| E204 | EPOCH_MISMATCH | terminal | The two ends disagree about the current key epoch. |
| E205 | CLIENT_NOT_ALLOWED | terminal | The server does not accept this client. |
| E206 | DESCRIPTOR_INVALID | terminal | The site's key file is missing or malformed. |
| E207 | EDGE_BUSY | retry | The server has no room for another session right now. |
| E208 | ORIGIN_UNKNOWN | terminal | The server does not serve this site. |
| E209 | SITE_UNAVAILABLE | local | The tunnel works, but the site behind it did not answer. |
| E210 | IDENTITY_UNVERIFIED | terminal | Nothing vouches for this site's identity but its own web server. Open it with a link that carries its fingerprint, or confirm first contact yourself. |
| E301 | REKEY_DEADLINE | terminal | No new keys were agreed in time, so the old ones were erased. |
| E302 | MESSAGE_CAP | terminal | Too many packets were sent under one key. |
| E303 | TUNNEL_AUTH | retry | The tunnel handshake failed. |
| E401 | CAPABILITY_INVALID | local | This tab has no valid permission for this address, or it has run out. Open the pqn:// link again. |
| E402 | CROSS_SITE | local | Another website tried to use this address. |
| E403 | UNKNOWN_HOST | local | No open pqn:// site has this address. Open the pqn:// link again. |
| E404 | UNSUPPORTED | local | This kind of request is not supported on pqn:// pages. |
| E405 | REDIRECT_BLOCKED | local | The site tried to send you outside the tunnel. |
| E406 | BROWSER_OPEN | local | This browser does not stop pages from connecting to other places, so nothing was opened. Use a current version of Chrome or Edge (152 or newer). |
| E407 | TOO_MANY_TABS | local | Sixteen tabs with pqn:// sites are open, which is the limit. Close one of them and try again. |
| E501 | HOST_SCHEMA | local | The extension and its local program do not understand each other. |
| E502 | VERSION_SKEW | local | The extension and its local program have different versions. Install both again. |
| E503 | PORT_TAKEN | local | Another program is using the local port that belongs to this browser profile. |
| E504 | STORE_FAILED | local | The saved keys of this browser profile cannot be read or written. |
| E505 | ADDRESS_INVALID | local | This is not a valid pqn:// address. |
| E506 | HOST_MISSING | local | The local PostQNet program is not installed, or the browser cannot start it. |
