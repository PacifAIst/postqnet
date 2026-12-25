// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Two ends, a bad network and impatient applications, all from one seed.
//! `PQN_SIM_RUNS` sets the number of networks to try. The default is 150, or
//! 25 without optimization, which makes this slow.

use std::collections::BTreeMap;
use std::task::{Poll, Waker};
use std::time::Duration;

use super::StreamOptions;
use super::core::{Core, MAX_PACKET};
use super::wire::put;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }
}

#[derive(Clone, Copy, Debug)]
struct Network {
    delay: Duration,
    jitter: Duration,
    /// Per 1,000 packets.
    loss: u64,
    twice: u64,
    /// After a loss, nothing gets through for a random time up to this.
    burst: Duration,
    /// Time one packet occupies the line, and packets that may queue for it.
    slot: Duration,
    queue: u32,
}

/// What byte `i` of a stream has to be.
fn byte(id: u64, answer: bool, i: u64) -> u8 {
    let x = (id << 1 | u64::from(answer)).wrapping_mul(0x9e37_79b9).wrapping_add(i);
    (x ^ (x >> 8)) as u8
}

/// One application's end of a stream.
struct App {
    id: u64,
    /// The edge's end answers, the client's asks.
    answer: bool,
    to_send: u64,
    sent: u64,
    finished: bool,
    got: u64,
    expect: u64,
    eof: bool,
    /// Lets go after this many bytes, without finishing.
    quit_at: Option<u64>,
    done: bool,
}

impl App {
    fn step(&mut self, core: &mut Core, rng: &mut Rng, broken: &mut bool) {
        if self.done {
            return;
        }
        let w = Waker::noop();
        while self.sent < self.to_send {
            let n = (self.to_send - self.sent).min(1 + rng.below(30_000));
            let data: Vec<u8> = (self.sent..self.sent + n).map(|i| byte(self.id, self.answer, i)).collect();
            match core.write(self.id, &data, w) {
                Poll::Ready(Ok(k)) => self.sent += k as u64,
                Poll::Ready(Err(_)) => return self.fail(core, broken),
                Poll::Pending => break,
            }
        }
        if self.sent == self.to_send && !self.finished {
            core.finish(self.id);
            self.finished = true;
        }
        let mut buf = vec![0u8; 1 + rng.below(20_000) as usize];
        // Slow readers leave data behind for later.
        while !self.eof && !rng.percent(10) {
            match core.read(self.id, &mut buf, w) {
                Poll::Ready(Ok(0)) => {
                    assert_eq!(self.got, self.expect, "stream {} ended early", self.id);
                    self.eof = true;
                }
                Poll::Ready(Ok(n)) => {
                    for (i, b) in buf[..n].iter().enumerate() {
                        assert_eq!(*b, byte(self.id, !self.answer, self.got + i as u64), "stream {} byte {}", self.id, self.got + i as u64);
                    }
                    self.got += n as u64;
                }
                Poll::Ready(Err(_)) => return self.fail(core, broken),
                Poll::Pending => break,
            }
        }
        if self.quit_at.is_some_and(|q| self.got >= q) || self.eof && self.finished {
            core.release(self.id);
            self.done = true;
        }
    }

    fn fail(&mut self, core: &mut Core, broken: &mut bool) {
        *broken = true;
        core.release(self.id);
        self.done = true;
    }
}

struct World {
    net: Network,
    rng: Rng,
    now: Duration,
    ends: [Core; 2],
    /// Packets on the way, by arrival time.
    line: BTreeMap<(Duration, u64), (usize, Vec<u8>)>,
    count: u64,
    free: [Duration; 2],
    dark: [Duration; 2],
}

impl World {
    fn new(net: Network, seed: u64, options: (StreamOptions, StreamOptions)) -> Self {
        Self {
            net,
            rng: Rng(seed),
            now: Duration::ZERO,
            ends: [Core::new(options.0, false), Core::new(options.1, true)],
            line: BTreeMap::new(),
            count: 0,
            free: [Duration::ZERO; 2],
            dark: [Duration::ZERO; 2],
        }
    }

    fn send(&mut self, from: usize, p: Vec<u8>) {
        assert!(p.len() <= MAX_PACKET);
        self.count += 1;
        let n = self.net;
        let start = self.free[from].max(self.now);
        if start - self.now > n.slot * n.queue {
            return; // the queue is full
        }
        self.free[from] = start + n.slot;
        if start < self.dark[from] {
            return;
        }
        if self.rng.below(1000) < n.loss {
            self.dark[from] = start + Duration::from_micros(self.rng.below(n.burst.as_micros() as u64 + 1));
            return;
        }
        for _ in 0..1 + u32::from(self.rng.below(1000) < n.twice) {
            let jitter = Duration::from_micros(self.rng.below(n.jitter.as_micros() as u64 + 1));
            let at = start + n.slot + n.delay + jitter;
            self.count += 1;
            self.line.insert((at, self.count), (1 - from, p.clone()));
        }
    }

    /// Lets both ends work until they have nothing to do right now. Returns
    /// the time of the next event.
    fn work(&mut self) -> Option<Duration> {
        let mut next = self.line.keys().next().map(|k| k.0);
        for e in 0..2 {
            let t = self.ends[e].poll(self.now);
            // Like the real carrier, take no more than fits.
            while self.free[e].saturating_sub(self.now) <= self.net.slot * (self.net.queue + 8) {
                let Some(p) = self.ends[e].pop(self.now, 0, 0) else { break };
                self.send(e, p);
            }
            let t = [t, self.ends[e].poll(self.now)].into_iter().flatten().min();
            if self.free[e] > self.now {
                next = next.into_iter().chain([self.free[e]]).min();
            }
            next = next.into_iter().chain(t.map(|t| t.max(self.now + Duration::from_micros(50)))).min();
        }
        next
    }

    fn deliver(&mut self) {
        while let Some(e) = self.line.first_entry().filter(|e| e.key().0 <= self.now) {
            let (to, p) = e.remove();
            let _ = self.ends[to].push(self.now, &p);
        }
    }
}

fn plan(id: u64, seed: u64) -> (u64, u64, Option<u64>, Option<u64>) {
    let mut r = Rng(seed ^ id.wrapping_mul(77));
    let size = |r: &mut Rng| match r.below(4) {
        0 => 0,
        1 => r.below(300),
        2 => r.below(20_000),
        _ => r.below(400_000),
    };
    let (ask, answer) = (size(&mut r), size(&mut r));
    let quit = |r: &mut Rng, n: u64| r.percent(8).then(|| r.below(n + 1));
    let (a, b) = (quit(&mut r, answer), quit(&mut r, ask));
    (ask, answer, a, b)
}

/// Runs a number of streams to their end. Every byte that arrives is compared
/// with what it has to be. Returns how many there were.
fn run(net: Network, seed: u64, streams: u64) -> u64 {
    let mut w = World::new(net, seed, (StreamOptions::CLIENT, StreamOptions::EDGE));
    let (mut clients, mut servers): (Vec<App>, Vec<App>) = (vec![], vec![]);
    let mut opened = 0;
    loop {
        w.deliver();
        while opened < streams && clients.iter().filter(|a| !a.done).count() < 8 {
            let Ok(id) = w.ends[0].open() else { break };
            let (ask, answer, quit_at, _) = plan(id, seed);
            clients.push(App {
                id,
                answer: false,
                to_send: ask,
                sent: 0,
                finished: false,
                got: 0,
                expect: answer,
                eof: false,
                quit_at,
                done: false,
            });
            opened += 1;
        }
        while let Some(id) = w.ends[1].accept() {
            let (ask, answer, _, quit_at) = plan(id, seed);
            servers.push(App {
                id,
                answer: true,
                to_send: answer,
                sent: 0,
                finished: false,
                got: 0,
                expect: ask,
                eof: false,
                quit_at,
                done: false,
            });
        }
        for (e, apps) in [(0, &mut clients), (1, &mut servers)] {
            for a in apps.iter_mut() {
                let (_, _, x, y) = plan(a.id, seed);
                let mut broken = false;
                a.step(&mut w.ends[e], &mut w.rng, &mut broken);
                assert!(!broken || x.is_some() || y.is_some(), "stream {} broke for no reason", a.id);
            }
        }
        let next = w.work();
        let quiet = opened == streams && clients.iter().chain(&servers).all(|a| a.done);
        if quiet && w.line.is_empty() && w.ends.iter().all(|e| e.idle() && e.live() == 0) {
            return clients.iter().chain(&servers).map(|a| a.got).sum();
        }
        // Applications that left data unread come back a little later.
        let next = next.unwrap_or(Duration::MAX).min(w.now + Duration::from_millis(20));
        w.now = w.now.max(next);
        assert!(
            w.now < Duration::from_secs(600),
            "no end in sight, seed {seed}, {net:?}: {} + {} streams, {} unfinished",
            w.ends[0].live(),
            w.ends[1].live(),
            clients.iter().filter(|a| !a.done).count()
        );
    }
}

fn random_network(r: &mut Rng) -> Network {
    let ms = Duration::from_millis;
    let loss = [0, 5, 20, 100, 300][r.below(5) as usize];
    Network {
        delay: ms(r.below(120)),
        jitter: if r.percent(50) { ms(r.below(30)) } else { Duration::ZERO },
        loss,
        twice: if r.percent(30) { 50 } else { 0 },
        // Together with 30 % loss, nothing would be left.
        burst: if loss < 300 && r.percent(40) { ms(r.below(40)) } else { Duration::ZERO },
        slot: Duration::from_micros([0, 10, 100, 1000][r.below(4) as usize]),
        queue: [20, 100, 1000][r.below(3) as usize],
    }
}

#[test]
fn every_byte_arrives_on_any_network() {
    let default = if cfg!(debug_assertions) { 25 } else { 150 };
    let runs: u64 = std::env::var("PQN_SIM_RUNS").ok().and_then(|s| s.parse().ok()).unwrap_or(default);
    let mut bytes = 0;
    for seed in 0..runs {
        let mut r = Rng(seed);
        let net = random_network(&mut r);
        bytes += run(net, seed, 12);
    }
    eprintln!("{runs} networks: {bytes} bytes compared");
}

/// One download over a network that loses packets. A stall would show here.
fn download(net: Network, seed: u64, size: u64) -> Duration {
    let mut w = World::new(net, seed, (StreamOptions::CLIENT, StreamOptions::EDGE));
    let id = w.ends[0].open().unwrap();
    let app = |answer, to_send, expect| App {
        id,
        answer,
        to_send,
        sent: 0,
        finished: false,
        got: 0,
        expect,
        eof: false,
        quit_at: None,
        done: false,
    };
    let (mut c, mut s) = (app(false, 100, size), None);
    while !c.done {
        w.deliver();
        if w.ends[1].accept().is_some() {
            s = Some(app(true, size, 100));
        }
        let mut broken = false;
        c.step(&mut w.ends[0], &mut w.rng, &mut broken);
        if let Some(s) = s.as_mut() {
            s.step(&mut w.ends[1], &mut w.rng, &mut broken);
        }
        assert!(!broken);
        let next = w.work().unwrap_or(Duration::MAX).min(w.now + Duration::from_millis(5));
        w.now = w.now.max(next);
        assert!(w.now < Duration::from_secs(600));
    }
    w.now
}

#[test]
fn loss_costs_round_trips_and_not_seconds() {
    // 40 ms round trip, 100 Mbit/s. Without loss, 5 MB take about 0.5 s.
    let base = Network {
        delay: Duration::from_millis(20),
        jitter: Duration::ZERO,
        loss: 0,
        twice: 0,
        burst: Duration::ZERO,
        slot: Duration::from_micros(88),
        queue: 400,
    };
    let average = |net: Network| (0..3).map(|s| download(net, s, 5_000_000)).sum::<Duration>() / 3;
    let clean = average(base);
    let light = average(Network { loss: 10, ..base });
    let heavy = average(Network { loss: 2, burst: Duration::from_millis(20), ..base });
    println!("5 MB at 100 Mbit/s, 40 ms: clean {clean:?}, 1 % loss {light:?}, losses of up to 20 ms {heavy:?}");
    assert!(clean < Duration::from_millis(900), "{clean:?}");
    assert!(light < Duration::from_millis(1400), "{light:?}");
    assert!(heavy < Duration::from_millis(2500), "{heavy:?}");
}

/// The other end is authenticated but may still be malicious.
#[test]
fn nonsense_does_no_harm() {
    let mut r = Rng(5);
    for accepts in [false, true] {
        let mut c = Core::new(StreamOptions::EDGE, accepts);
        if !accepts {
            let id = c.open().unwrap();
            let _ = c.write(id, &[1; 5000], Waker::noop());
        }
        for i in 0..200_000u64 {
            let mut p: Vec<u8> = (0..r.below(60)).map(|_| r.next() as u8).collect();
            if r.percent(80) && p.len() > 6 {
                // Close to valid: small numbers and known kinds.
                p[0] &= 0x3f;
                p[1] = 1 + (p[1] % 5);
                p[2] &= 0x3f;
                p[3] &= 0x7f;
                p[4] &= 0x3f;
            }
            let now = Duration::from_micros(i * 100);
            let _ = c.push(now, &p);
            if i % 7 == 0 {
                c.poll(now);
                c.pop(now, 0, 0);
            }
            if i % 1000 == 0 {
                while let Some(id) = c.accept() {
                    c.release(id);
                }
            }
        }
        assert!(c.live() <= 40);
    }
}

/// A client that opens, cancels and names streams as fast as it can and never
/// acknowledges anything. The edge must not remember more and more of it.
#[test]
fn a_hostile_client_cannot_fill_the_memory() {
    let w = Waker::noop();
    let mut r = Rng(11);
    let mut core = Core::new(StreamOptions::EDGE, true);
    let (mut now, mut id, mut most) = (Duration::ZERO, 0u64, 0);
    let mut held = vec![];
    for number in 0..30_000u64 {
        now += Duration::from_micros(200);
        let mut p = vec![];
        put(&mut p, number);
        while p.len() < MAX_PACKET - 20 {
            let old = r.below(id);
            match r.below(5) {
                0 => {
                    p.push(3);
                    put(&mut p, id);
                    id += 1;
                }
                1 => {
                    p.push(5);
                    put(&mut p, id);
                    p.extend([0, 0]);
                    id += 1;
                }
                // Late data for a stream that is long gone.
                2 | 3 => {
                    p.push(4);
                    put(&mut p, old);
                    p.extend([0, 0]);
                }
                _ => {
                    p.push(2);
                    put(&mut p, old);
                    put(&mut p, 1 << 40);
                }
            }
        }
        let _ = core.push(now, &p);
        held.extend(core.accept());
        while held.len() > 16 {
            let id = held.remove(0);
            let _ = core.write(id, b"answer", w);
            core.finish(id);
            core.release(id);
        }
        core.poll(now);
        while core.pop(now, 20, 0).is_some() {}
        most = most.max(core.remembered());
    }
    eprintln!("{id} streams named, at most {most} entries");
    assert!(most < 40_000, "{most} entries");
}
