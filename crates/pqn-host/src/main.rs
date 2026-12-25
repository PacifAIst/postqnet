// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Chrome starts this program and talks JSON to it. It checks every message
//! and passes it on to pqn-bridge as typed binary data. Whatever a flaw in
//! JSON handling might do, it happens in a process without keys, without
//! network access and, on Linux, without file access.

use std::io::{BufReader, stdin, stdout};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};

use pqn_ipc::Code;
use pqn_ipc::ipc::{self, FromBridge, Reply};

#[global_allocator]
static ALLOCATOR: pqn_guard::ZeroOnFree = pqn_guard::ZeroOnFree;

/// Fixed by the public key in the extension's manifest.
const EXTENSION: &str = include_str!("../../../extension/ID");

fn send(m: &FromBridge) -> bool {
    ipc::write_frame(&mut stdout().lock(), &ipc::to_extension(m)).is_ok()
}

fn refuse(id: u32, code: Code, detail: &str) -> bool {
    send(&FromBridge::Reply { id, reply: Reply::Error { code, detail: detail.into() } })
}

fn main() -> ExitCode {
    pqn_guard::protect_process();
    // Chrome passes the caller's origin as the first argument.
    let expected = format!("chrome-extension://{}/", EXTENSION.trim());
    if std::env::args().nth(1).as_deref() != Some(expected.as_str()) {
        eprintln!("pqn-host {} is started by the PostQNet browser extension.", env!("CARGO_PKG_VERSION"));
        return ExitCode::FAILURE;
    }

    let name = if cfg!(windows) { "pqn-bridge.exe" } else { "pqn-bridge" };
    let bridge = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join(name)));
    let mut command = Command::new(bridge.unwrap_or_else(|| name.into()));
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let Ok(mut child) = command.spawn() else {
        refuse(0, Code::HostSchema, "pqn-bridge is missing; install PostQNet again");
        return ExitCode::FAILURE;
    };
    let (mut to_bridge, from_bridge) = (child.stdin.take().expect("piped"), child.stdout.take().expect("piped"));

    #[cfg(target_os = "linux")]
    {
        pqn_guard::only_these_files(&[], &[]);
        pqn_guard::no_network_no_exec();
    }

    let last = Arc::new(Mutex::new(0u32));
    let seen = last.clone();
    std::thread::spawn(move || {
        let mut input = BufReader::new(stdin());
        while let Ok(Some(raw)) = ipc::read_frame(&mut input, ipc::MAX) {
            match ipc::from_extension(&raw) {
                Ok(m) => {
                    // Numbers only go up, so no answer can be mistaken for
                    // that of another request.
                    let mut last = seen.lock().unwrap_or_else(|e| e.into_inner());
                    if m.id <= *last {
                        refuse(m.id, Code::HostSchema, "message numbers must increase");
                        break;
                    }
                    *last = m.id;
                    if ipc::write_frame(&mut to_bridge, &ipc::encode(&m)).is_err() {
                        break;
                    }
                }
                Err(code) => {
                    refuse(0, code, "message refused");
                    break;
                }
            }
        }
        // Closing the pipe ends the bridge, which erases its keys.
        drop(to_bridge);
    });

    let mut from_bridge = BufReader::new(from_bridge);
    while let Ok(Some(raw)) = ipc::read_frame(&mut from_bridge, ipc::MAX * 2) {
        match ipc::decode::<FromBridge>(&raw) {
            Ok(m) if send(&m) => {}
            _ => break,
        }
    }
    drop(from_bridge);
    let _ = child.wait();
    ExitCode::SUCCESS
}
