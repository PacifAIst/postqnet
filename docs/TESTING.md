<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Testing version 0.2

Parts 1 to 3 run the project's own checks on your computer. Parts 4 to 6 try the real thing: your VPS, your website, your browser. You can do parts 4 to 6 without parts 1 to 3.

> ## Check the machine before you paste
>
> **Every step below names the machine it belongs to. Compare the name with the prompt in your window, and go on only if they match.** A command in the wrong window fails at best. At worst it changes the wrong machine.
>
> | The step says | The window | Its prompt looks like |
> |---|---|---|
> | **WINDOWS PC** | Your PC. You double-click a file; where a command is needed, open PowerShell from the Start menu | `PS C:\Users\you>` |
> | **WSL** | Ubuntu inside your Windows PC. Open **Ubuntu** from the Start menu | `you@DESKTOP-ABC123:~$` |
> | **VPS** | Your server on the internet, after `ssh root@…` | `root@your-server:~#` |
> | **BROWSER** | Chrome or Edge on your PC | |
>
> - WSL and the VPS look alike. The name after the `@` is the machine: your PC's name in WSL, your server's name on the VPS.
> - **Files that end in `.bat` or `.cmd` run on the Windows PC**, also when they set up the VPS. They log in to the VPS by themselves. Never copy them to the VPS, and never start `vps-setup.sh` or `drill.sh` by hand.
> - **Paste a grey block as it is.** There is nothing to fill in. Every line is complete, so you can paste a block at once or line by line.
> - **Stop at the first line that is not what this guide says,** and look at [part 7](#7-when-something-is-different).

## 1. Set up your computer (once)

### 1.1 WINDOWS PC: Ubuntu

Skip this if the Start menu already finds "Ubuntu". Otherwise right-click the Start button, choose **Windows PowerShell (Admin)** (in Windows 11 **Terminal (Admin)**), and run:

```powershell
wsl --install -d Ubuntu
```

Restart the PC, open **Ubuntu** from the Start menu, and choose a user name and a password. This window is what the guide calls WSL. (On a Linux computer, use a normal terminal instead.)

### 1.2 WSL: compiler, Rust and Node.js

```sh
sudo apt update && sudo apt install -y build-essential pkg-config curl git unzip openssl
```

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . "$HOME/.cargo/env"
```

```sh
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash && . "$HOME/.nvm/nvm.sh" && nvm install 24
```

**Good if** `cargo --version` and `node --version` each print a version (Node 22 or newer).

### 1.3 WSL: the code

```sh
git clone https://github.com/PacifAIst/postqnet ~/postqnet
```

Leave it there. Under `/mnt/c` everything would be several times slower. If you have it already, update it with `cd ~/postqnet && git pull`.

### 1.4 WSL: a browser for the tests

The tests drive a Chrome without a window, so it does not matter that Ubuntu has no desktop. It is called Chrome for Testing and has nothing to do with the Chrome on your Windows.

```sh
npx -y @puppeteer/browsers install chrome@stable --path ~/chrome
cd ~/postqnet/tests/e2e && npm ci && npx playwright-core install-deps chromium
```

The second line installs the libraries that Chrome needs and may ask for your Ubuntu password. The tests find this Chrome by themselves: there is no path to type.

## 2. WSL: the project's own tests

```sh
cd ~/postqnet
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask lint
PQN_SIM_RUNS=1000000 cargo test --release -p pqn-epoch --test simulation -- --nocapture
PQN_FSM_RUNS=200000 cargo test --release -p pqn-epoch --test fsm -- --nocapture
```

| Line | Good if |
|---|---|
| `cargo fmt … clippy` | it ends with `Finished` |
| `cargo test --workspace` (85 tests, about 3 minutes after building) | every block says `test result: ok`, none says `FAILED` |
| `cargo xtask lint` | `lint: … files are fine` (it also checks that `pqn-host` links no cryptography) |
| `PQN_SIM_RUNS …` | `1000000 runs: … key switches` |
| `PQN_FSM_RUNS …` | it prints how many installs, closes and retries the random walks saw |

**In a real browser** (25 tests, about 4 minutes; one of them plays a real interceptor):

```sh
cd ~/postqnet
cargo build -p pqn-edge -p pqn-host -p pqn-bench
cargo build -p pqn-bridge --features test-hooks
cd tests/e2e && npm ci && node run.mjs
```

**Good if** every line starts with `ok` and the last one says `all passed`. For one test alone, stay in that folder and add a part of its name: `node run.mjs "interceptor"`.

- Run the block as a whole each time. The third line builds the bridge with the switches that these tests need, and a plain `cargo build` in between would undo that.
- The test "keys rotate and access expires" runs the keys 60 times faster than normal. Give it the machine to itself.

## 3. WSL: the formal models (optional)

They need Tamarin and Maude. Ubuntu's own Maude (3.2) does not work with Tamarin, so take both from their makers. This needs no `sudo`:

```sh
mkdir -p ~/tamarin && cd ~/tamarin
curl -fLO https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz
curl -fLO https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip
tar xzf tamarin-prover-1.12.0-linux64-ubuntu.tar.gz && unzip -oq Maude-3.5.1-linux-x86_64.zip && chmod +x tamarin-prover maude
echo 'export PATH="$HOME/tamarin:$PATH"' >> ~/.bashrc && export PATH="$HOME/tamarin:$PATH"
tamarin-prover --version
```

**Good if** it names Tamarin 1.12.0 and Maude 3.5.1 and there is no `WARNING`. Then:

```sh
cd ~/postqnet && export LC_ALL=C.UTF-8
tamarin-prover --derivcheck-timeout=300 --prove formal/pqn1.spthy
tamarin-prover --derivcheck-timeout=300 --prove formal/pqn1-epochs.spthy
tamarin-prover --derivcheck-timeout=300 -D=EXECUTABLE --stop-on-trace=BFS --prove='runs_*' formal/pqn1-epochs.spthy
```

| Line | Takes, on one core | Good if the summary at its end says |
|---|---|---|
| first | about 14 minutes | `verified` at every lemma |
| second | about 8 minutes | `verified` at every lemma |
| third | about 4 minutes | `verified` at the three `runs_…` lemmas. **The other 17 say `analysis incomplete`, and that is right:** this line does not ask for them, and the second line has proved them |

None of the three should print a `WARNING`.

## 4. WINDOWS PC: server, website and extension

Do the three steps of [START-HERE.md](../deploy/START-HERE.md), in their order:

1. **WINDOWS PC:** `server\deploy.bat` sets up the VPS. **Good if** it ends with `OK: The server is ready.`
2. **BROWSER:** the folder `website` goes to Cloudflare Pages. **Good if** <https://postqnet.pages.dev/.well-known/pqn.json> shows the IP address of your VPS.
3. **WINDOWS PC:** `windows\install.cmd` and the extension. **Good if** <https://postqnet.pages.dev> says "PostQNet is installed. Click the sign."

For an update, do the same three steps again. The keys stay the same. The extension and the programs must have the same version (otherwise `PQN-E502`).

There is nothing to type on the VPS. If you want to look: **VPS:** `systemctl status pqn-edge --no-pager` says `active (running)`.

## 5. BROWSER: five things to check by hand

First put the PostQNet button where you can see it: click the puzzle piece in the toolbar, then the pin beside PostQNet.

| | Do this | Good if |
|---|---|---|
| **1. A normal visit** | Open <https://postqnet.pages.dev>, click the blue sign, then **Open for 15 minutes** | The demo page opens and the PostQNet button shows **PQ** |
| **2. New keys** | Click the PostQNet button on the demo's tab and look at **Keys**. Leave the page alone and look again after four minutes | "Set 1, … s old" at first, and "Set 3" after four minutes: the keys change about every 100 seconds. After five minutes without traffic it says "Resting" and "Erased". That is right, too: reload the page, and it goes on |
| **3. First contact is a choice** | In the demo's tab, click the PostQNet button, then **Forget this site** twice. Open a new tab, click the PostQNet button, type `postqnet.pages.dev` under "Open an address" and choose **Open** | There is a box "I have no fingerprint for this site…", and **Open for 15 minutes** stays grey until you tick it |
| **4. Fingerprint links only** | Open the site as in check 3, then forget it again in the same way. Open a new tab, click the PostQNet button, tick **Fingerprint links only**, type the same address and choose **Open** | "This site did not open" with `PQN-E210`. Then open <https://postqnet.pages.dev> and click the blue sign: that one opens, because its link carries the fingerprint. Take the tick away again |
| **5. The server cannot start a stream** | Nothing. The automatic test `the_edge_cannot_open_a_stream` covers it | |

## 6. WINDOWS PC: the interception drill (PQN-E103)

The drill plays an attacker who controls the web host and hands out a changed key file. The visitor's connection then ends at an interceptor, with a certificate that the PC accepts. PostQNet has to stop, and tell both ends.

1. In the unpacked download, open the folder `drill` and double-click **`drill.bat`**. It starts an interceptor beside your server, connects through it and shows what both ends say.
2. If it says `NOT YET`, allow **UDP port 8443** in the web panel of your VPS provider and press Enter in that window.
3. **Good if** it says both of these, with the server's report under the second one:

   ```
   OK: your PC noticed: PQN-E103 OUTER_INTERCEPTED. Not one byte of the site was sent.
   OK: your server was told, too. Its log says:
   ```

4. If you like, see what a visitor sees. Leave the window open and follow the lines it shows: they need a second, free project on Cloudflare Pages. **Good if** the page says "Stopped: your connection is being intercepted", lists the address you were sent to, both certificates and the address the server saw, offers **Copy the report**, and has no "Try again".
5. Press Enter in the window. It stops the interceptor and closes the port on the VPS. Then delete the second Cloudflare project, and close UDP 8443 in the provider's panel if you opened it.

The interceptor ends by itself after two hours. If you closed the window too early, double-click `drill.bat` again: it cleans up first.

Without a Windows PC: copy `drill.sh` and `pqn-bench` (`cargo build --release -p pqn-bench`) into one folder on the VPS and run `bash drill.sh start` there. It prints the interceptor's certificate. On your computer, put it into a copy of the key file as `edge.cert_sha256`, change the port in `edge.addrs` to 8443, and run `pqn-bridge check` on that copy.

## 7. When something is different

| You see | Where | What to do |
|---|---|---|
| `cargo`, `node` or `tamarin-prover`: `command not found` | WSL | Close the window and open a new one. If it stays, repeat the step that installs it (1.2 or 3) |
| `There is no Chrome at …` | WSL | Do step 1.4. If you once set `CHROME` by hand: `unset CHROME` |
| The browser tests wait and then say `timed out waiting for Chrome` | WSL | Repeat the second line of step 1.4 |
| `unsupported version '3.2'` | WSL | Ubuntu's old Maude comes first. `which maude` has to print a path that ends in `/tamarin/maude`. Repeat the line with `echo` in part 3 and open a new window |
| `unable to locate file: prelude.maude` | WSL | Maude needs the files beside it. Do not copy the program elsewhere, and leave it in `~/tamarin` |
| `1 wellformedness check failed`, and further up `Derivation checks timed out` | WSL | One of Tamarin's checks needs 10 to 20 seconds here and stops after 5 by default. Use the lines of part 3 with `--derivcheck-timeout=300` |
| `cannot decode byte sequence` | WSL | `export LC_ALL=C.UTF-8`, then again |
| `This folder is incomplete` | WINDOWS PC | You started the file inside the zip. Extract the zip first |
| `The login to … does not work` | WINDOWS PC | Check the address and the password. Some VPS accept only keys: then add the key that the message names in your provider's panel |
| `UDP port 443 is used by another program` | WINDOWS PC | Another web server on the VPS speaks HTTP/3. Switch that off there |
| `PQN-E104` | WINDOWS PC, BROWSER | Something blocks UDP: allow UDP 443 in your VPS provider's panel, or try another network, such as a phone |
| `PQN-E502` | BROWSER | Extension and programs have different versions. Run `install.cmd` again and click the reload arrow of PostQNet in `chrome://extensions` |
| `PQN-E506` | BROWSER | The browser does not find the program. Run `install.cmd` again |
| "The demo server is not set up yet." | BROWSER | The website was uploaded before `deploy.bat` had run. Upload the folder `website` again |
| "The key file on this page belongs to …" | BROWSER | Run `deploy.bat` again with the name of this page and upload the folder once more |
| Anything else that starts with `PROBLEM:` | anywhere | The line `What to do:` under it helps. If not, send both lines as they are |
