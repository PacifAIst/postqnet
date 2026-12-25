<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Which license covers what

From version 0.2.1 on, PostQNet is licensed under the **Business Source License 1.1** ([LICENSE](LICENSE), SPDX name `BUSL-1.1`). Four years after a version is published, it moves to the Apache License 2.0.

| Part | License | How PostQNet uses it |
|---|---|---|
| All crates, the extension, both websites, scripts, benchmarks and documents in this repository | BUSL-1.1 | Our own work |
| BoringTun 0.7.1 | BSD-3-Clause | Linked, unchanged |
| `x-wing`, `ml-kem`, `x25519-dalek`, `sha2`, `sha3`, `hkdf`, `chacha20poly1305` | MIT, Apache-2.0 or BSD-3-Clause | Linked |
| `rustls`, `aws-lc-rs`, `aws-lc-sys` | Apache-2.0, ISC, MIT, BSD-3-Clause | Linked |
| `quinn`, `wtransport`, `tokio`, `hyper` and their dependencies | MIT, Apache-2.0, BSD-2-Clause and the like | Linked. `THIRD-PARTY.txt` in every package has the full list |
| `webpki-roots` | CDLA-Permissive-2.0 | Linked data: the list of web certificate authorities |
| Overpass and Overpass Mono | OFL-1.1 | Separate font files |
| X-Wing test vectors, `crates/pqn-kem/tests/xwing-draft-11.json` | From draft-connolly-cfrg-xwing-kem-11 | Read by a test, not shipped |
| The compiler's own support code, in Windows programs built with MinGW | GPL-3.0 with the GCC Runtime Library Exception, and permissive licenses | The exception allows it in programs under any license |
| The Linux kernel's own WireGuard module and `wireguard-tools` | GPL-2.0-only | **Not used**, not linked, not called |
| `ssh`, `scp`, `systemctl`, `ufw`, `ip` | GPL-2.0 family and others | Separate programs of the operating system that our scripts start; never shipped by us |

## Rules

1. **Permissive libraries only.** `cargo deny check licenses` runs in CI with a list of accepted licenses (`deny.toml`). No version of the GPL, LGPL or AGPL is on it, and neither is the BSL, so a library under one of them fails the build.
2. **A kernel backend would stay outside.** If PostQNet ever offers one, it will be a separate process. It will be reached over the operating system's configuration interface (generic netlink) or a local socket, share no memory and no headers with our programs, and come from the user's distribution.
3. **BoringTun stays unpatched.** Its published package has no license file, so its text is kept in `LICENSES/`.
4. **One owner.** Commercial licenses are possible only while one person holds all rights in the code. Code from others needs a written agreement about that before it is merged.
5. **The BSL text stays as it is.** Its covenants forbid changes, so everything we add stands in the notices at the end of `LICENSE`, outside the BSL.

## Files without our header

`cargo xtask lint` checks the header of every source file. These files do not have it: the license texts, the fonts and the X-Wing vectors, because they are not ours; `Cargo.lock` and `package-lock.json`, because tools write them; the raw measurements in `benchmarks/results`, images and `extension/ID`, because they are plain data.

## Names

"WireGuard" is a registered trademark of Jason A. Donenfeld. PostQNet does not use it for its name, its address scheme, its programs, its interface or its marketing. The word appears in `NOTICE`, in this file, in the project plan and in the one source file that wraps BoringTun, whose error type carries it. `cargo xtask lint` fails if it appears anywhere else. BoringTun's license also rules out using Cloudflare's name to promote PostQNet.
