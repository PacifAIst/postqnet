// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pqn_tunnel::Event;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::paths::{Client, KEEP, PACED, Path};

const PARALLEL: usize = 8;

pub fn run(path: Path, server: SocketAddr, mode: &str, n: usize, info: &str) {
    let client = Arc::new(Client::new(path, server, info));
    crate::paths::runtime().block_on(async {
        match mode {
            // The VPN has one tunnel for everything, so it goes one by one.
            "cold" => cold(client, n, if path == Path::Vpn { 1 } else { PARALLEL }).await,
            "warm" => warm(&client, n).await,
            "throughput" => throughput(&client, n as u64).await,
            "trace" => trace(&client, n as u64).await,
            "rotate" => rotate(client, n, 48, PACED).await,
            "rotate-full" => rotate(client, n, PARALLEL, 0).await,
            "soak" => soak(client, Duration::from_secs(n as u64)).await,
            _ => panic!("unknown mode {mode}"),
        }
    });
    std::process::exit(0);
}

/// Milliseconds from nothing to the outer connection, to a stream that can
/// carry a request, and to the first byte of the answer.
async fn cold(client: Arc<Client>, n: usize, parallel: usize) {
    let next = Arc::new(AtomicUsize::new(0));
    let samples = Arc::new(Mutex::new(vec![]));
    let errors = Arc::new(AtomicUsize::new(0));
    let mut all = vec![];
    for i in 0..parallel {
        let (client, next, samples, errors) = (client.clone(), next.clone(), samples.clone(), errors.clone());
        all.push(tokio::spawn(async move {
            // Spread the starts, so that not all handshakes meet.
            tokio::time::sleep(Duration::from_millis(7 * i as u64)).await;
            while next.fetch_add(1, Relaxed) < n {
                if parallel == 1 {
                    // BoringTun answers ten handshakes per second from one peer.
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                let t = Instant::now();
                let ms = || t.elapsed().as_secs_f64() * 1e3;
                let one = async {
                    let mut outer = 0.0;
                    let (mut s, held) = client.open_marked(|_| {}, || outer = ms()).await?;
                    let open = ms();
                    s.write_u64(1024).await?;
                    s.flush().await?;
                    s.read_u8().await?;
                    let first = ms();
                    drop((s, held));
                    Ok::<_, std::io::Error>([outer, open, first])
                };
                match tokio::time::timeout(Duration::from_secs(30), one).await {
                    Ok(Ok(all)) => samples.lock().unwrap().push(all),
                    _ => drop(errors.fetch_add(1, Relaxed)),
                }
            }
        }));
    }
    for t in all {
        t.await.unwrap();
    }
    let samples = samples.lock().unwrap();
    let column = |k: usize| samples.iter().map(|s| s[k]).collect::<Vec<f64>>();
    println!("{}", json!({ "outer": column(0), "open": column(1), "ms": column(2), "errors": errors.load(Relaxed) }));
}

/// Requests one after the other on one open connection, for 1 KiB each:
/// milliseconds to the first byte of each answer.
async fn warm(client: &Client, n: usize) {
    let (mut s, held) = client.open(|_| {}).await.unwrap();
    let mut buf = vec![0u8; 1024];
    let mut ms = Vec::with_capacity(n);
    // The first ones warm up caches and the estimate of the round trip.
    for i in 0..n + 20 {
        let t = Instant::now();
        s.write_u64(KEEP | 1024).await.unwrap();
        s.flush().await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
        if i >= 20 {
            ms.push(t.elapsed().as_secs_f64() * 1e3);
        }
        s.read_exact(&mut buf[1..]).await.unwrap();
    }
    println!("{}", json!({ "ms": ms }));
    drop(held);
}

/// One download without end, across real rotations: the bytes that arrive in
/// every tenth of a second, and when new keys took over.
async fn trace(client: &Client, seconds: u64) {
    let start = Instant::now();
    let rotations: Arc<Mutex<Vec<(f64, f64)>>> = Arc::default();
    let r = rotations.clone();
    let (mut s, held) = client
        .open(move |ev| {
            if let Event::Epoch { epoch, took } = ev
                && epoch > 0
            {
                r.lock().unwrap().push((start.elapsed().as_secs_f64(), took.as_secs_f64()));
            }
        })
        .await
        .unwrap();
    s.write_u64(0).await.unwrap();
    s.flush().await.unwrap();
    let mut bins = vec![0u64; seconds as usize * 10];
    let mut buf = vec![0u8; 256 * 1024];
    while start.elapsed().as_secs() < seconds {
        let k = s.read(&mut buf).await.unwrap();
        assert!(k > 0, "the download broke off");
        if let Some(b) = bins.get_mut((start.elapsed().as_secs_f64() * 10.0) as usize) {
            *b += k as u64;
        }
    }
    println!("{}", json!({ "bytes": bins, "rotations": *rotations.lock().unwrap() }));
    drop(held);
}

/// One download without end. Prints the bytes that arrived and the time from
/// the first byte.
async fn throughput(client: &Client, seconds: u64) {
    let (mut s, held) = client.open(|_| {}).await.unwrap();
    s.write_u64(0).await.unwrap();
    s.flush().await.unwrap();
    let mut buf = vec![0u8; 256 * 1024];
    let mut bytes = s.read(&mut buf).await.unwrap() as u64;
    println!("{}", json!({ "started": true }));
    let t = Instant::now();
    let end = Duration::from_secs(seconds);
    while let Some(left) = end.checked_sub(t.elapsed()) {
        match tokio::time::timeout(left, s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => panic!("the download broke off after {bytes} bytes"),
            Ok(Ok(k)) => bytes += k as u64,
            Err(_) => break,
        }
    }
    println!("{}", json!({ "bytes": bytes, "seconds": t.elapsed().as_secs_f64() }));
    drop(held);
}

/// Rotations during a download, with keys that age faster than normal
/// (PQN_BENCH_SPEED). Prints how long each took and the longest pause in the
/// data around it, next to the longest pause in an equal window without one.
async fn rotate(client: Arc<Client>, n: usize, parallel: usize, request: u64) {
    let took = Arc::new(Mutex::new(vec![]));
    let (during, quiet) = (Arc::new(Mutex::new(vec![])), Arc::new(Mutex::new(vec![])));
    let broken = Arc::new(AtomicUsize::new(0));
    let mut all = vec![];
    for i in 0..parallel {
        let (client, took, during, quiet, broken) = (client.clone(), took.clone(), during.clone(), quiet.clone(), broken.clone());
        all.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(97 * i as u64)).await;
            while took.lock().unwrap().len() < n {
                // (moment, duration) of each rotation in this session.
                let events: Arc<Mutex<Vec<(Instant, Duration)>>> = Arc::default();
                let alive = Arc::new(AtomicBool::new(true));
                let (e, a) = (events.clone(), alive.clone());
                let opened = client
                    .open(move |ev| match ev {
                        Event::Epoch { epoch, took } if epoch > 0 => e.lock().unwrap().push((Instant::now(), took)),
                        Event::Closed(_) => a.store(false, Relaxed),
                        _ => {}
                    })
                    .await;
                let Ok((mut s, held)) = opened else {
                    broken.fetch_add(1, Relaxed);
                    continue;
                };
                let _ = s.write_u64(request).await;
                let _ = s.flush().await;
                let mut buf = vec![0u8; 64 * 1024];
                let mut arrivals: Vec<(Instant, Duration)> = vec![];
                let mut last = Instant::now();
                let until = last + Duration::from_secs(56);
                while alive.load(Relaxed) && Instant::now() < until {
                    if !matches!(tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await, Ok(Ok(k)) if k > 0) {
                        broken.fetch_add(1, Relaxed);
                        break;
                    }
                    let now = Instant::now();
                    arrivals.push((now, now - last));
                    last = now;
                }
                drop((s, held));
                let longest = |from: Instant, to: Instant| {
                    arrivals.iter().filter(|(t, _)| *t >= from && *t <= to).map(|(_, g)| g.as_secs_f64() * 1e3).fold(0.0, f64::max)
                };
                for (at, d) in events.lock().unwrap().iter() {
                    took.lock().unwrap().push(d.as_secs_f64() * 1e3);
                    let window = *d + Duration::from_millis(200);
                    during.lock().unwrap().push(longest(*at - *d, *at - *d + window));
                    // A little earlier, nothing special happens.
                    let Some(calm) = at.checked_sub(Duration::from_millis(800) + *d) else { continue };
                    if arrivals.first().is_some_and(|(t, _)| *t < calm) {
                        quiet.lock().unwrap().push(longest(calm, calm + window));
                    }
                }
            }
        }));
    }
    for t in all {
        t.await.unwrap();
    }
    println!(
        "{}",
        json!({ "ms": *took.lock().unwrap(), "gap": *during.lock().unwrap(), "calm": *quiet.lock().unwrap(), "broken": broken.load(Relaxed) })
    );
}

/// Sessions of the soak test.
const MANY: usize = 64;
/// An idle session closes by itself after five minutes, so stop before that.
const NAP: Duration = Duration::from_secs(285);

/// Many sessions at the real key age. Half of them carry a steady stream, the
/// other half say nothing at all after the first byte. Counts the rotations
/// and the sessions that ended when they should not.
async fn soak(client: Arc<Client>, time: Duration) {
    let took = Arc::new(Mutex::new(vec![]));
    let (rotations, broken) = (Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]), Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]));
    let end = Instant::now() + time;
    let mut all = vec![];
    for i in 0..MANY {
        let (client, took, rotations, broken) = (client.clone(), took.clone(), rotations.clone(), broken.clone());
        all.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(31 * i as u64)).await;
            let idle = i % 2;
            while Instant::now() + Duration::from_secs(1) < end {
                let until = end.min(Instant::now() + NAP);
                let alive = Arc::new(AtomicBool::new(true));
                let (t, r, a) = (took.clone(), rotations.clone(), alive.clone());
                let opened = client
                    .open(move |ev| match ev {
                        Event::Epoch { epoch, took } if epoch > 0 => {
                            r[idle].fetch_add(1, Relaxed);
                            t.lock().unwrap().push(took.as_secs_f64() * 1e3);
                        }
                        Event::Closed(_) => a.store(false, Relaxed),
                        _ => {}
                    })
                    .await;
                let Ok((mut s, held)) = opened else {
                    broken[idle].fetch_add(1, Relaxed);
                    continue;
                };
                let ask = async {
                    s.write_u64(if idle == 1 { 1 } else { PACED }).await?;
                    s.flush().await?;
                    s.read_u8().await
                };
                let mut fine = tokio::time::timeout(Duration::from_secs(20), ask).await.is_ok_and(|r| r.is_ok());
                let mut buf = vec![0u8; 4096];
                while fine && Instant::now() < until {
                    if idle == 1 {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    } else {
                        let r = tokio::time::timeout(Duration::from_secs(20), s.read(&mut buf)).await;
                        fine = matches!(r, Ok(Ok(k)) if k > 0 && buf[..k].iter().all(|b| *b == 0x5a));
                    }
                    fine &= alive.load(Relaxed);
                }
                if !fine {
                    broken[idle].fetch_add(1, Relaxed);
                }
                drop((s, held));
            }
        }));
    }
    for t in all {
        t.await.unwrap();
    }
    let two = |a: &[AtomicUsize; 2]| [a[0].load(Relaxed), a[1].load(Relaxed)];
    println!("{}", json!({ "ms": *took.lock().unwrap(), "rotations": two(&rotations), "broken": two(&broken) }));
}
