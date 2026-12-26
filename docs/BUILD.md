<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Building PostQNet

You need [Rust](https://rustup.rs) and a C compiler. `rust-toolchain.toml` picks the Rust version. The browser tests also need Node.js 22, OpenSSL and a Chromium.

## Programs

**Server, on Linux**

```sh
cargo build --profile server -p pqn-edge
```

This profile is like `release`, but a fault in one session ends only that session. The program is in `target/server`. It needs the C library of the system it was built on, or a newer one. Build on Ubuntu 24.04 if it should run there and on Debian 13.

**Windows programs, on Windows** (with the Visual Studio C++ build tools)

```bat
set AWS_LC_SYS_PREBUILT_NASM=1
cargo build --release -p pqn-host -p pqn-bridge
```

**Windows programs, on Linux** (with the package `gcc-mingw-w64-x86-64`)

```sh
rustup target add x86_64-pc-windows-gnu
export AWS_LC_SYS_PREBUILT_NASM=1 CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
cargo build --release --target x86_64-pc-windows-gnu -p pqn-host -p pqn-bridge
```

**Client on Linux.** Build `pqn-host` and `pqn-bridge` and put both in one folder. Tell the browser about them with a file named `com.postqnet.host.json` in `~/.config/google-chrome/NativeMessagingHosts/` (Chromium: `~/.config/chromium/NativeMessagingHosts/`), then load the folder `extension` as an unpacked extension:

```json
{
  "name": "com.postqnet.host",
  "description": "PostQNet",
  "path": "/full/path/to/pqn-host",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://locjepcpcifphbifeeocopjfolbhhcok/"]
}
```

## Tests

```sh
cargo test --workspace                                # everything, a few minutes
PQN_SIM_RUNS=1000000 cargo test --release -p pqn-epoch   # a million simulated sessions
cargo xtask lint                                      # headers, names, copied files, versions
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check                                      # licenses and known flaws (cargo install cargo-deny)
```

**In a real browser.** The tests start their own web host, site and server. The bridge needs its test hooks for that, which let it trust one more certificate. Release builds do not contain them, and `cargo xtask package` refuses programs that do.

```sh
cargo build -p pqn-edge -p pqn-host -p pqn-bench      # pqn-bench plays the interceptor for E103
cargo build -p pqn-bridge --features test-hooks
cd tests/e2e && npm ci && node run.mjs                 # add part of a name to run one test
```

Google Chrome itself no longer loads extensions from the command line, so the tests need Chrome for Testing: `npx -y @puppeteer/browsers install chrome@stable --path ~/chrome`. They find it there. For another place, or for Chromium, set `CHROME` to the full path of the program. [TESTING.md](TESTING.md) goes through all of this from an empty computer.

**Random input.** `cargo install cargo-fuzz`, then for example `cd fuzz && cargo +nightly fuzz run streams`. `fuzz/fuzz_targets` has one target for each thing that reads data from outside.

**Benchmarks:** [benchmarks/README.md](../benchmarks/README.md).

## Release

```sh
cargo build --release -p pqn-bench
cargo xtask package --edge target/server/pqn-edge --windows target/x86_64-pc-windows-gnu/release --drill target/release/pqn-bench
```

This writes `dist/PostQNet`: the server kit, the folder for Windows, the website with the Windows download, the interception drill, and the two guides. [START-HERE.md](../deploy/START-HERE.md) says what to do with it.

- Set `PQN_COMMIT` to the commit while building. The server then names it in its key file as the place of its source. If you run a changed server, point `repository` in `Cargo.toml` to your copy. Every copy has to show the [LICENSE](../LICENSE).
- Version numbers are in `Cargo.toml` and `extension/manifest.json`. They have to be equal: the extension and the local program refuse to work with different ones.
- The extension's ID comes from `key` in its manifest. `pqn-host` answers only to that ID.

## Map

| Folder | What it is |
|---|---|
| `crates/pqn-kem` | X-Wing, and the experimental variant with ML-KEM-1024 |
| `crates/pqn-proto` | Messages, key schedule, identities, addresses, codes, local messages |
| `crates/pqn-epoch` | When keys start, overlap and end. No clock and no I/O |
| `crates/pqn-tunnel` | One tunnel per epoch, and the byte streams inside |
| `crates/pqn-carrier` | WebTransport and TLS, and the download of the key file |
| `crates/pqn-guard` | The only `unsafe` code: memory wiping, sandbox, sockets |
| `crates/pqn-host`, `crates/pqn-bridge`, `crates/pqn-edge` | The three programs |
| `extension` | The browser extension |
| `website`, `site`, `brand` | Project page, demo site, and what they share |
| `deploy` | Set-up for the VPS and for Windows, and the interception drill |
| `formal` | A model of the key exchange for the Tamarin prover |
| `benchmarks`, `tests/e2e`, `tests/windows`, `tests/vps`, `fuzz` | Measurements, browser tests, tests of the installers on Windows and of the server on a real system, random input |
| `xtask` | Checks and packaging |
