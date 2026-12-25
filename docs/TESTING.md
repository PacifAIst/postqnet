<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Testing version 0.2

Everything below is what the project's own checks do, in the order that finds a problem soonest. The local part needs Linux (or WSL) with Rust stable, Node.js 24 and Chrome for Testing; the server part a VPS with the demo installed ([START-HERE.md](../deploy/START-HERE.md)).

## On your computer

```sh
git clone https://github.com/PacifAIst/postqnet && cd postqnet
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                  # 85 tests, about 3 minutes
cargo xtask lint                                        # also: pqn-host links no cryptography
PQN_SIM_RUNS=1000000 cargo test --release -p pqn-epoch --test simulation -- --nocapture
PQN_FSM_RUNS=200000 cargo test --release -p pqn-epoch --test fsm -- --nocapture
```

The simulation prints `1000000 runs: … key switches`; the random walks print how many installs, closes and retries they saw.

**In a real browser** (25 tests, about 4 minutes; one of them plays a real interceptor):

```sh
cargo build -p pqn-edge -p pqn-host -p pqn-bench
cargo build -p pqn-bridge --features test-hooks
cd tests/e2e && npm ci
CHROME=/path/to/chrome-for-testing node run.mjs
node run.mjs "interceptor"                              # just the E103 test
```

The test "keys rotate and access expires" runs the keys 60 times faster than normal; on a machine that is busy with something else, give it the machine to itself.

**The formal models** (Tamarin 1.10, Maude 3.5):

```sh
tamarin-prover --prove formal/pqn1.spthy
tamarin-prover --prove formal/pqn1-epochs.spthy
tamarin-prover -D=EXECUTABLE --stop-on-trace=BFS --prove='runs_*' formal/pqn1-epochs.spthy
```

Every lemma should say `verified`. If Tamarin cannot decode the files, run `export LC_ALL=C.UTF-8` first. On one core the first takes about 14 minutes and the second about 8; the third, about three minutes, checks that the chain model can run at all.

## On the VPS

**1. The server.** Unzip the download (or build the packages, see [BUILD.md](BUILD.md)) and run `deploy.bat` in its `server` folder. For an update it is the same: the keys stay. Then upload the `website` folder to Cloudflare Pages, so that it has the key file and visitors download this version.

**2. The PC.** Run `install.cmd` in the `windows` folder and load the extension in `chrome://extensions`, or click its reload arrow if it is there already. The extension and the programs must have the same version (otherwise E502).

**3. What to check by hand.**

| Check | How | Expected |
|---|---|---|
| A normal visit | Open https://postqnet.pages.dev and click the blue sign | The consent page; after "Open", the demo; the toolbar badge says PQ |
| First contact is a choice | In a new browser profile (load the extension there too), type `pqn://postqnet.pages.dev` | A tick "I have no fingerprint…" that you must set before "Open" works |
| Fingerprint links only | PostQNet button, tick "Fingerprint links only", then the same address in a new profile | PQN-E210. The link with the fingerprint (`pqn-edge link --dir /etc/postqnet`) still opens |
| Rotation | Leave the demo open for five minutes, watch "Keys" in the PostQNet button | The set number grows about every 100 s, the page keeps working |
| The edge cannot start a stream | Nothing to do by hand: the carrier test `the_edge_cannot_open_a_stream` | |

**4. The interception drill (E103).** An interceptor whose certificate the browser accepts, because the key file names it. It runs on the VPS beside the edge. The download has the tool ready-built in its `drill` folder. Copy it over from your PC:

```sh
scp drill/pqn-bench root@VPS-IP:
```

Without the download, run `cargo build --release -p pqn-bench` in a checkout of the repository on the VPS and take `target/release/pqn-bench`. Then, on the VPS:

```sh
chmod +x pqn-bench
HASH=$(sudo pqn-edge descriptor --dir /etc/postqnet | python3 -c 'import json,sys; print(json.load(sys.stdin)["edge"]["cert_sha256"])')
./pqn-bench intercept --listen 0.0.0.0:8443 --to VPS-IP:443 --hash "$HASH"
# prints {"addr":"0.0.0.0:8443","hash":"<the interceptor's certificate>"}
```

`VPS-IP` is the address in the key file's `edge.addrs`.

Allow UDP 8443 in the VPS provider's panel.

**The quick version** needs no second website. In a copy of `website\.well-known\pqn.json`, say `altered.json`, change `edge.addrs` to `["VPS-IP:8443"]` and `edge.cert_sha256` to the hash the interceptor printed, and leave the rest alone. Then, in a terminal in the download's folder, `windows\pqn-bridge.exe check altered.json` ends with `PQN-E103 OUTER_INTERCEPTED`, and the VPS logs the report shown below.

**The full version** shows what a visitor sees. Publish the changed key file under another name, as an attacker who controls a web host would:

1. Copy the `website` folder to `website-mitm`. In its `.well-known/pqn.json`, change `origin` to the new Pages name (for example `postqnet-mitm.pages.dev`), `edge.addrs` to `["VPS-IP:8443"]` and `edge.cert_sha256` to the hash the interceptor printed. Leave the keys and the fingerprint alone.
2. Upload `website-mitm` as a second Pages project with that name.
3. In Chrome, type `pqn://postqnet-mitm.pages.dev`, tick first contact, and open.

Expected:
- The page says **"Stopped: your connection is being intercepted"**, with the address you dialled (the VPS on 8443), the certificate you accepted, the server's real certificate and the address it saw (the VPS itself, from the interceptor), and a **Copy the report** button. No "Try again".
- On the VPS, `journalctl -u pqn-edge -n 5` shows `pqn-edge: INTERCEPTION (E103) from …: the visitor was given another certificate than this edge's…` and a JSON line with `"diagnosis":"key-file-altered"`.
- The site behind the edge logged no request.

Stop the interceptor with Ctrl-C and delete the second Pages project afterwards.
