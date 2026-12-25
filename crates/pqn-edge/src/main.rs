// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pqn_edge::{Config, Keys, Limits, Upstream, serve, serve_site};
use pqn_proto::Fingerprint;

#[global_allocator]
static ALLOCATOR: pqn_guard::ZeroOnFree = pqn_guard::ZeroOnFree;

const HELP: &str = "\
pqn-edge: the PostQNet server

  pqn-edge init --dir DIR --origin HOST --addr IP:PORT [--addr IP:PORT]
                [--experimental yes]
      Creates the server's keys if there are none, and saves where it can be
      reached. Running it again keeps the keys. With --experimental yes the
      new keys include the experimental ML-KEM-1024 suite.
  pqn-edge descriptor --dir DIR
      Prints the public key file for HOST/.well-known/pqn.json.
  pqn-edge certificate --dir DIR
      Replaces the TLS certificate and keeps the identity, after an
      interception report that says its key was taken. Publish the key file
      again and restart the server.
  pqn-edge link --dir DIR
      Prints the pqn:// link that carries the server's fingerprint.
  pqn-edge clients --dir DIR [--private yes|no] [--add KEY] [--remove KEY]
      A private site opens only for the browser profiles on its list. Each
      visitor sees their key when they try to open it. Prints the state.
  pqn-edge serve --identity FILE --config FILE --site SITE [--listen IP:PORT]
      Runs the server. Without --listen it uses the socket systemd hands over.
      SITE is tcp:127.0.0.1:PORT or unix:/PATH on this machine.
  pqn-edge site --root DIR --at SITE
      Serves a folder as the demo site.
  pqn-edge version

Business Source License 1.1: free in production for up to 5 users, a commercial
license above that. No technical support. Terms: LICENSE in the source code,
https://github.com/PacifAIst/postqnet
";

type Failure = Box<dyn std::error::Error>;

struct Args(HashMap<String, Vec<String>>);

impl Args {
    fn parse(mut it: impl Iterator<Item = String>, known: &[&str]) -> Result<Self, Failure> {
        let mut m: HashMap<String, Vec<String>> = HashMap::new();
        while let Some(k) = it.next() {
            let name = k.strip_prefix("--").filter(|n| known.contains(n)).ok_or_else(|| format!("unknown option {k}"))?;
            m.entry(name.to_owned()).or_default().push(it.next().ok_or_else(|| format!("{k} needs a value"))?);
        }
        Ok(Self(m))
    }

    fn all(&self, k: &str) -> &[String] {
        self.0.get(k).map_or(&[], Vec::as_slice)
    }

    fn one(&self, k: &str) -> Result<&str, Failure> {
        match self.all(k) {
            [v] => Ok(v),
            [] => Err(format!("--{k} is missing").into()),
            _ => Err(format!("--{k} was given more than once").into()),
        }
    }
}

fn files(dir: &str) -> (PathBuf, PathBuf) {
    (Path::new(dir).join("identity.json"), Path::new(dir).join("edge.json"))
}

fn run() -> Result<(), Failure> {
    let mut argv = std::env::args().skip(1);
    let command = argv.next().unwrap_or_default();
    match command.as_str() {
        "init" => {
            let a = Args::parse(argv, &["dir", "origin", "addr", "experimental"])?;
            let (identity, config) = files(a.one("dir")?);
            let addrs: Vec<SocketAddr> =
                a.all("addr").iter().map(|s| s.parse().map_err(|_| format!("not an address: {s}"))).collect::<Result<_, _>>()?;
            if addrs.is_empty() {
                return Err("--addr is missing".into());
            }
            let (private, allow) = Config::load(&config).map(|c| (c.private, c.allow)).unwrap_or_default();
            let c = Config { origin: a.one("origin")?.to_owned(), addrs, source: Some(source()), private, allow };
            c.origin()?;
            std::fs::create_dir_all(a.one("dir")?)?;
            if identity.exists() {
                Keys::load(&identity)?;
                eprintln!("Keeping the existing keys in {}", identity.display());
            } else {
                Keys::generate(a.all("experimental") == ["yes"]).save(&identity)?;
                eprintln!(
                    "New keys in {}. Keep a private copy: without them, every user has to accept a new identity.",
                    identity.display()
                );
            }
            c.save(&config)?;
        }
        "certificate" => {
            let a = Args::parse(argv, &["dir"])?;
            let (identity, _) = files(a.one("dir")?);
            let mut keys = Keys::load(&identity)?;
            keys.new_certificate();
            keys.save(&identity)?;
            eprintln!(
                "New certificate in {}. Now publish the key file again (pqn-edge descriptor) and restart the server.",
                identity.display()
            );
        }
        "descriptor" | "link" => {
            let a = Args::parse(argv, &["dir"])?;
            let (identity, config) = files(a.one("dir")?);
            let c = Config::load(&config)?;
            let d = Keys::load(&identity)?.descriptor(&c)?;
            if command == "descriptor" {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                println!("pqn://{}@{}/", d.fingerprint, c.origin);
            }
        }
        "clients" => {
            let a = Args::parse(argv, &["dir", "private", "add", "remove"])?;
            let (_, config) = files(a.one("dir")?);
            let mut c = Config::load(&config)?;
            let before = c.private;
            match a.all("private") {
                [] => {}
                [v] if v == "yes" || v == "no" => c.private = v == "yes",
                _ => return Err("--private takes yes or no".into()),
            }
            for f in a.all("add") {
                f.parse::<Fingerprint>().map_err(|_| format!("not a key: {f}"))?;
                if !c.allow.contains(f) {
                    c.allow.push(f.clone());
                }
            }
            c.allow.retain(|f| !a.all("remove").contains(f));
            c.save(&config)?;
            println!("private: {}", if c.private { "yes" } else { "no" });
            c.allow.iter().for_each(|f| println!("{f}"));
            if c.private != before {
                eprintln!("Now publish the key file again (pqn-edge descriptor) and restart the server.");
            } else if a.0.len() > 1 {
                eprintln!("Now restart the server.");
            }
        }
        "serve" => {
            let a = Args::parse(argv, &["identity", "config", "site", "listen"])?;
            let keys = Keys::load(Path::new(a.one("identity")?))?;
            let config = Config::load(Path::new(a.one("config")?))?;
            let site: Upstream = a.one("site")?.parse()?;
            let socket = match a.all("listen") {
                [] => pqn_guard::inherited_udp_socket().ok_or("no socket from systemd; use --listen IP:PORT")?,
                _ => UdpSocket::bind(a.one("listen")?.parse::<SocketAddr>()?)?,
            };
            run_to_end(serve(socket, keys, &config, site, Limits::default(), stop_signal()))?;
        }
        "site" => {
            let a = Args::parse(argv, &["root", "at"])?;
            let at: Upstream = a.one("at")?.parse()?;
            let root = PathBuf::from(a.one("root")?);
            run_to_end(async {
                tokio::select! { r = serve_site(&root, &at) => r, _ = stop_signal() => Ok(()) }
            })?;
        }
        "version" => println!("pqn-edge {} ({})", env!("CARGO_PKG_VERSION"), option_env!("PQN_COMMIT").unwrap_or("local build")),
        "help" | "--help" | "-h" | "" => print!("{HELP}"),
        other => return Err(format!("unknown command {other}; try pqn-edge help").into()),
    }
    Ok(())
}

/// Where users find the code that runs here.
fn source() -> String {
    let base = env!("CARGO_PKG_REPOSITORY");
    option_env!("PQN_COMMIT").map_or(base.to_owned(), |c| format!("{base}/tree/{c}"))
}

/// Runs one future on one thread. That is faster than several here: a packet
/// passes through several tasks, and none of them has to wake another core. One
/// core moves about one gigabit per second. The runtime is left as it is afterwards, because the
/// process ends anyway: taking it apart would cancel tasks in an order that
/// the carrier's libraries do not expect.
fn run_to_end(f: impl Future<Output = std::io::Result<()>>) -> std::io::Result<()> {
    let runtime = std::mem::ManuallyDrop::new(tokio::runtime::Builder::new_current_thread().enable_all().build()?);
    runtime.block_on(f)
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = term.recv() => {} _ = tokio::signal::ctrl_c() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> ExitCode {
    pqn_guard::protect_process();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pqn-edge: {e}");
            ExitCode::FAILURE
        }
    }
}
