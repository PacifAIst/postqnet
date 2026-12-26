// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Started by pqn-host with pipes for input and output. It has no other
//! control channel, and it ends when the input closes. The one exception is
//! `pqn-bridge check FILE`, which tests a server from the command line.

use std::io::{BufReader, stdin, stdout};
use std::process::ExitCode;

use pqn_bridge::{Bridge, Store, data_folder};
use pqn_proto::Code;
use pqn_proto::ipc::{self, FromBridge, Reply, Request, ToBridge};

#[global_allocator]
static ALLOCATOR: pqn_guard::ZeroOnFree = pqn_guard::ZeroOnFree;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn refuse(id: u32, code: Code) -> ExitCode {
    let m = FromBridge::Reply { id, reply: Reply::Error { code, detail: format!("pqn-bridge {VERSION}") } };
    let _ = ipc::write_frame(&mut stdout().lock(), &ipc::encode(&m));
    ExitCode::FAILURE
}

/// The bridge needs its own folder, the resolver's files and the libraries
/// that the resolver may load. It never starts programs.
#[cfg(target_os = "linux")]
fn confine(folder: &std::path::Path) {
    let mut read = ["/etc", "/usr", "/lib", "/lib64", "/run/systemd/resolve", "/run/resolvconf", "/run/NetworkManager", "/dev/urandom"]
        .map(std::path::Path::new)
        .to_vec();
    // The name servers can be written down anywhere: /etc/resolv.conf is often
    // a link, on WSL to /mnt/wsl/resolv.conf. Only that one file is added.
    let name_servers = std::fs::canonicalize("/etc/resolv.conf").ok();
    read.extend(name_servers.as_deref());
    pqn_guard::only_these_files(&read, &[folder]);
    pqn_guard::no_exec();
}

fn check(path: Option<String>) -> ExitCode {
    let Some(file) = path.and_then(|p| std::fs::read(p).ok()) else {
        println!("PROBLEM: give the site's key file, such as website/.well-known/pqn.json");
        return ExitCode::FAILURE;
    };
    let runtime = std::mem::ManuallyDrop::new(tokio::runtime::Runtime::new().expect("runtime"));
    match runtime.block_on(pqn_bridge::check(&file)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            println!("PROBLEM: {code}: {}", code.explain());
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    pqn_guard::protect_process();
    if std::env::args().nth(1).as_deref() == Some("check") {
        return check(std::env::args().nth(2));
    }
    let mut input = BufReader::new(stdin());
    // Everything up to the sandbox runs on this one thread, because Landlock
    // covers only the threads that are started after it.
    let Ok(Some(first)) = ipc::read_frame(&mut input, ipc::MAX * 2) else { return ExitCode::SUCCESS };
    let Ok(ToBridge { id, request: Request::Hello { ext_version, profile_id } }) = ipc::decode(&first) else {
        return refuse(0, Code::HostSchema);
    };
    if ext_version != VERSION {
        return refuse(id, Code::VersionSkew);
    }
    let Some(base) = data_folder() else { return refuse(id, Code::StoreFailed) };
    let folder = Store::folder(&base, &profile_id);
    let mut make = std::fs::DirBuilder::new();
    make.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
    if make.create(&folder).is_err() {
        return refuse(id, Code::StoreFailed);
    }
    let fetch = pqn_carrier::FetchOptions::from_environment();
    #[cfg(all(target_os = "linux", not(feature = "test-hooks")))]
    confine(&folder);
    #[cfg(all(target_os = "linux", feature = "test-hooks"))]
    if std::env::var_os("PQN_TEST_NO_SANDBOX").is_none() {
        confine(&folder);
    }

    // One thread is faster than two here: a packet passes through several
    // tasks, and none of them has to wake another core.
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return refuse(id, Code::StoreFailed) };
    runtime.block_on(async move {
        let (out, mut replies) = tokio::sync::mpsc::unbounded_channel::<FromBridge>();
        std::thread::spawn(move || {
            while let Some(m) = replies.blocking_recv() {
                if ipc::write_frame(&mut stdout().lock(), &ipc::encode(&m)).is_err() {
                    std::process::exit(0);
                }
            }
        });
        let bridge = match Bridge::start(&base, &profile_id, fetch, out.clone()) {
            Ok(b) => b,
            Err(code) => return refuse(id, code),
        };
        let _ = out.send(FromBridge::Reply { id, reply: Reply::Hello { host_version: VERSION.into(), port: bridge.port() } });
        let (tx, mut requests) = tokio::sync::mpsc::channel(32);
        std::thread::spawn(move || {
            // An end of input, a broken frame or an unknown message all mean
            // the same: the other side is gone or cannot be trusted.
            while let Ok(Some(raw)) = ipc::read_frame(&mut input, ipc::MAX * 2) {
                let Ok(m) = ipc::decode::<ToBridge>(&raw) else { break };
                if tx.blocking_send(m).is_err() {
                    break;
                }
            }
        });
        while let Some(m) = requests.recv().await {
            tokio::spawn(bridge.clone().answer(m));
        }
        bridge.stop().await;
        // Leaves at once. Taking the runtime apart would cancel tasks in an
        // order that the carrier's libraries do not expect.
        std::process::exit(0)
    })
}
