// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! One program for every role in a benchmark. run.py starts it several times
//! and collects one line of JSON from each.
//!
//!   emulate   a network link with delay, loss, a rate limit and a queue
//!   echo      the far end of a test of that link, and
//!   ping      its near end
//!   serve     the server of one candidate
//!   load      the client of one candidate
//!   kem       processor time of the key exchange
//!   kems      the same work with X25519 alone, ML-KEM-768 alone and X-Wing
//!   intercept a middlebox for the browser tests of E103

#[cfg(target_os = "linux")]
mod emulate;
#[cfg(target_os = "linux")]
mod groups;
#[cfg(target_os = "linux")]
mod intercept;
#[cfg(target_os = "linux")]
mod kem;
#[cfg(target_os = "linux")]
mod load;
#[cfg(target_os = "linux")]
mod paths;
#[cfg(target_os = "linux")]
mod tun;

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: pqn_guard::ZeroOnFree = pqn_guard::ZeroOnFree;

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let need = |k: &str| get(k).unwrap_or_else(|| panic!("{k} is missing"));
    match args.first().map(String::as_str) {
        Some("emulate") => emulate::run(
            &need("--left"),
            &need("--right"),
            need("--rtt").parse().unwrap(),
            need("--loss").parse().unwrap(),
            need("--rate").parse().unwrap(),
            need("--seed").parse().unwrap(),
        ),
        Some("echo") => emulate::echo(need("--at").parse().unwrap()),
        Some("intercept") => intercept::run(need("--listen").parse().unwrap(), need("--to").parse().unwrap(), &need("--hash")),
        Some("ping") => emulate::ping(
            need("--server").parse().unwrap(),
            need("--n").parse().unwrap(),
            std::time::Duration::from_micros(need("--gap-us").parse().unwrap()),
        ),
        Some("serve") => paths::serve(need("--path").parse().unwrap(), need("--at").parse().unwrap()),
        Some("load") => load::run(
            need("--path").parse().unwrap(),
            need("--server").parse().unwrap(),
            &need("--mode"),
            need("--n").parse().unwrap(),
            &need("--info"),
        ),
        // Prints the congestion control that a TCP connection gets here.
        Some("tcp") => {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let _ = rustix::net::sockopt::set_tcp_congestion(&s, "cubic");
            println!("{}", rustix::net::sockopt::tcp_congestion(&s).unwrap());
        }
        Some("kem") => kem::run(need("--n").parse().unwrap()),
        Some("kems") => kem::compare(need("--n").parse().unwrap()),
        _ => panic!("see benchmarks/README.md"),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("The benchmarks need Linux network namespaces.");
}
