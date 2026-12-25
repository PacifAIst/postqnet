// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Both engines on a simulated network with random delay, loss, reordering,
//! duplication and blackouts. After every event the invariants of
//! docs/PROTOCOL.md must hold. The number of runs is 3,000, or PQN_SIM_RUNS.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::time::Duration;

use pqn_epoch::{Act, Client, EdgeAct, Key, Offer, Phase, Server, Timing};
use pqn_proto::Code;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, permille: u64) -> bool {
        self.below(1000) < permille
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Msg {
    /// An exchange arrives at the edge, built on this root.
    Init {
        epoch: u64,
        attempt: u8,
        root: u64,
    },
    /// Its answer arrives at the client.
    Resp {
        epoch: u64,
        attempt: u8,
        root: u64,
        ok: bool,
    },
    ToEdge {
        key: u64,
        data: bool,
    },
    ToClient {
        key: u64,
        data: bool,
    },
    /// The application wants to send.
    App,
}

/// A key set is named by the number of the exchange that made it.
struct World {
    rng: Rng,
    t: Timing,
    now: Duration,
    queue: BinaryHeap<Reverse<(Duration, u64, Msg)>>,
    order: u64,
    loss: u64,
    /// The real carrier repeats lost exchange messages. Most tests are harder
    /// than that and lose them for good.
    reliable: bool,
    dark: Vec<(Duration, Duration)>,
    c: Client,
    s: Server,
    next_key: u64,
    born: BTreeMap<u64, Duration>,
    // Client side: epoch -> key, and the root of the current epoch.
    c_keys: BTreeMap<u64, u64>,
    c_root: u64,
    // Edge side.
    s_keys: BTreeMap<u64, u64>,
    s_candidate: Option<(u64, u64)>,
    s_root: u64,
    c_closed: Option<Option<Code>>,
    s_closed: Option<Option<Code>>,
    delivered: u64,
    switches: u64,
}

impl World {
    /// With `busy` unset nobody has anything to say, so that the engines have
    /// to manage with their own packets.
    fn new(seed: u64, loss: u64, dark: Vec<(Duration, Duration)>, busy: bool) -> Self {
        let t = Timing::default();
        let (c, acts) = Client::start(t, seed, Duration::ZERO);
        let mut w = Self {
            rng: Rng(seed | 1),
            t,
            now: Duration::ZERO,
            queue: BinaryHeap::new(),
            order: 0,
            loss,
            reliable: false,
            dark,
            c,
            s: Server::new(t, Duration::ZERO),
            next_key: 1,
            born: BTreeMap::new(),
            c_keys: BTreeMap::new(),
            c_root: 0,
            s_keys: BTreeMap::new(),
            s_candidate: None,
            s_root: 0,
            c_closed: None,
            s_closed: None,
            delivered: 0,
            switches: 0,
        };
        w.client_acts(acts);
        if busy {
            w.post(Duration::from_millis(5), Msg::App);
        }
        w
    }

    fn post(&mut self, after: Duration, m: Msg) {
        self.order += 1;
        self.queue.push(Reverse((self.now + after, self.order, m)));
    }

    fn is_dark(&self) -> bool {
        self.dark.iter().any(|(a, b)| self.now >= *a && self.now < *b)
    }

    fn network(&mut self, m: Msg) {
        let safe = self.reliable && matches!(m, Msg::Init { .. } | Msg::Resp { .. });
        if self.is_dark() || self.rng.chance(self.loss) && !safe {
            return;
        }
        let delay = Duration::from_millis(1 + self.rng.below(300));
        self.post(delay, m);
        if self.rng.chance(20) {
            self.post(delay * 2, m);
        }
    }

    fn client_acts(&mut self, acts: Vec<Act>) {
        for a in acts {
            match a {
                Act::Exchange { epoch, attempt } => {
                    let root = self.c_root;
                    self.network(Msg::Init { epoch, attempt, root });
                }
                Act::Confirm(e) => {
                    let key = self.c_keys[&e];
                    self.c.sent(self.now, false);
                    self.network(Msg::ToEdge { key, data: false });
                }
                Act::Erase(e) => assert!(self.c_keys.remove(&e).is_some(), "client erased epoch {e} twice"),
                Act::Stalled => assert_eq!(self.c.can_send(self.now), None),
                Act::Close(code) => {
                    self.c_keys.clear();
                    self.c_closed = Some(code);
                }
            }
        }
    }

    fn edge_acts(&mut self, acts: Vec<EdgeAct>) {
        for a in acts {
            match a {
                EdgeAct::Commit { epoch, id } => {
                    let (cid, key) = self.s_candidate.take().unwrap();
                    assert_eq!(cid, id);
                    self.s_keys.insert(epoch, key);
                    // A commit can only follow a packet from a client that
                    // finished the same exchange, so the roots must match.
                    if let Some(k) = self.c_keys.get(&epoch) {
                        assert_eq!(*k, key, "the two ends hold different keys for epoch {epoch}");
                    }
                    self.s_root = key;
                }
                EdgeAct::Answer(e) => {
                    let key = self.s_keys[&e];
                    self.s.sent(self.now, false);
                    self.network(Msg::ToClient { key, data: false });
                }
                EdgeAct::EraseCandidate(id) => {
                    if self.s_candidate.is_some_and(|(c, _)| c == id) {
                        self.s_candidate = None;
                    }
                }
                EdgeAct::Erase(e) => assert!(self.s_keys.remove(&e).is_some(), "edge erased epoch {e} twice"),
                EdgeAct::Close(code) => {
                    self.s_keys.clear();
                    self.s_candidate = None;
                    self.s_closed = Some(code);
                }
            }
        }
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Init { epoch, attempt, root } if self.s_closed.is_none() => {
                // The real edge refuses a wrong root inside PQ-RESP.
                let key = self.next_key;
                let ok = match self.s.offer(self.now, epoch, attempt, key) {
                    Offer::Stale => return,
                    Offer::WrongEpoch => false,
                    Offer::Accepted(acts) => {
                        assert_eq!(root, self.s_root, "a client in step with us holds our root");
                        self.next_key += 1;
                        self.born.insert(key, self.now);
                        self.edge_acts(acts);
                        self.s_candidate = Some((key, key));
                        true
                    }
                };
                self.network(Msg::Resp { epoch, attempt, root: key, ok });
            }
            Msg::Resp { epoch, attempt, root, ok } if self.c_closed.is_none() => {
                if !ok {
                    let acts = self.c.exchange_failed(self.now, epoch, attempt, Code::EpochMismatch);
                    self.client_acts(acts);
                } else if let Some(acts) = self.c.exchange_done(self.now, epoch, attempt) {
                    self.c_keys.insert(epoch, root);
                    self.c_root = root;
                    self.switches += 1;
                    self.client_acts(acts);
                }
            }
            Msg::ToEdge { key, data } if self.s_closed.is_none() => {
                let k = if self.s_candidate.is_some_and(|(_, c)| c == key) {
                    Key::Candidate(key)
                } else if let Some((e, _)) = self.s_keys.iter().find(|(_, k)| **k == key) {
                    Key::Epoch(*e)
                } else {
                    return; // Keys already erased: the packet cannot be opened.
                };
                self.delivered += 1;
                let acts = self.s.received(self.now, k, data);
                self.edge_acts(acts);
            }
            Msg::ToClient { key, data } if self.c_closed.is_none() => {
                if let Some((e, _)) = self.c_keys.iter().find(|(_, k)| **k == key) {
                    self.c.received(self.now, *e, data);
                    self.delivered += 1;
                }
            }
            Msg::App => {
                if self.c_closed.is_none()
                    && let Some(e) = self.c.can_send(self.now)
                {
                    self.c.sent(self.now, true);
                    let key = self.c_keys[&e];
                    self.network(Msg::ToEdge { key, data: true });
                }
                if self.s_closed.is_none()
                    && let Some(e) = self.s.can_send(self.now)
                {
                    self.s.sent(self.now, true);
                    let key = self.s_keys[&e];
                    self.network(Msg::ToClient { key, data: true });
                }
                let next = Duration::from_millis(500 + self.rng.below(6000));
                self.post(next, Msg::App);
            }
            _ => {}
        }
    }

    fn check(&self) {
        let age = |key: &u64| self.now - self.born[key];
        assert!(self.c_keys.len() <= 2, "client holds {:?}", self.c_keys);
        assert!(self.s_keys.len() <= 2, "edge holds {:?}", self.s_keys);
        // The client's clock for a key starts when the answer arrives, at most
        // one network delay after the edge made it.
        let slack = Duration::from_millis(700);
        for k in self.c_keys.values() {
            assert!(age(k) <= self.t.hard_stop + slack, "client key is {:?} old", age(k));
        }
        for k in self.s_keys.values().chain(self.s_candidate.iter().map(|(_, k)| k)) {
            assert!(age(k) <= self.t.hard_stop, "edge key is {:?} old", age(k));
        }
        if let Some(e) = self.c.can_send(self.now) {
            assert!(age(&self.c_keys[&e]) < self.t.send_max + slack);
        }
        if let Some(e) = self.s.can_send(self.now) {
            assert!(age(&self.s_keys[&e]) < self.t.send_max);
        }
        if self.c_closed.is_some() {
            assert_eq!((self.c.phase(self.now), self.c.can_send(self.now)), (Phase::Closed, None));
        }
    }

    fn run(&mut self, until: Duration) {
        while self.now < until && !(self.c_closed.is_some() && self.s_closed.is_some()) {
            let mut next = until;
            if self.c_closed.is_none() {
                next = next.min(self.c.deadline());
            }
            if self.s_closed.is_none() {
                next = next.min(self.s.deadline());
            }
            let due = self.queue.peek().map(|Reverse((at, ..))| *at).filter(|at| *at <= next);
            if let Some(at) = due {
                self.now = self.now.max(at);
                let Reverse((_, _, m)) = self.queue.pop().unwrap();
                self.handle(m);
            } else {
                self.now = self.now.max(next);
            }
            if self.c_closed.is_none() {
                let acts = self.c.tick(self.now);
                self.client_acts(acts);
                assert!(self.c_closed.is_some() || self.c.deadline() > self.now, "client timer would spin");
            }
            if self.s_closed.is_none() {
                let acts = self.s.tick(self.now);
                self.edge_acts(acts);
                assert!(self.s_closed.is_some() || self.s.deadline() > self.now, "edge timer would spin");
            }
            self.check();
        }
    }
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn invariants_hold_on_bad_networks() {
    let runs: u64 = std::env::var("PQN_SIM_RUNS").ok().and_then(|s| s.parse().ok()).unwrap_or(3000);
    let (mut switches, mut survived, mut delivered) = (0, 0, 0);
    for seed in 1..=runs {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let loss = [0, 10, 50, 200, 600][r.below(5) as usize];
        let dark = (0..r.below(4))
            .map(|_| {
                let a = Duration::from_millis(r.below(500_000));
                (a, a + Duration::from_millis(r.below(90_000)))
            })
            .collect();
        let busy = r.chance(700);
        let mut w = World::new(seed.wrapping_mul(0xa076_1d64_78bd_642f), loss, dark, busy);
        w.run(secs(600));
        switches += w.switches;
        delivered += w.delivered;
        survived += u64::from(w.c_closed.is_none());
    }
    eprintln!("{runs} runs: {switches} key switches, {delivered} packets, {survived} sessions still open after 10 minutes");
    assert!(switches > runs, "the simulation should rotate keys");
}

#[test]
fn a_healthy_session_rotates_for_hours() {
    for loss in [0, 20] {
        let mut w = World::new(42, loss, vec![], true);
        w.run(secs(4 * 3600));
        assert_eq!((w.c_closed, w.s_closed), (None, None));
        // 95 to 110 s per epoch.
        assert!((128..=152).contains(&w.switches), "{} switches in 4 h", w.switches);
    }
}

/// Nobody clicks for a while and one packet in ten gets lost. The session has
/// to rotate all the same, and ends only because it is idle.
#[test]
fn an_idle_session_rotates_on_a_lossy_network() {
    for seed in 1..=500 {
        let mut w = World::new(seed, 100, vec![], false);
        w.reliable = true;
        w.run(secs(299));
        assert_eq!((w.c_closed, w.s_closed), (None, None), "seed {seed}, {:?}", w.now);
        assert!(w.switches >= 3, "seed {seed}: {} switches", w.switches);
        w.run(secs(340));
        assert_eq!((w.c_closed, w.s_closed), (Some(None), Some(None)), "seed {seed}");
    }
}

#[test]
fn a_blackout_at_rotation_time_stalls_and_then_ends() {
    // Nothing gets through from second 90 on.
    let mut w = World::new(7, 0, vec![(secs(90), secs(10_000))], true);
    w.run(secs(119));
    assert!(w.c.can_send(w.now).is_some(), "keys younger than 120 s still send");
    w.run(secs(125));
    assert_eq!((w.c.can_send(w.now), w.c.phase(w.now)), (None, Phase::Stalled));
    w.run(secs(200));
    assert_eq!(w.c_closed, Some(Some(Code::RekeyDeadline)));
    assert_eq!(w.s_closed, Some(Some(Code::RekeyDeadline)));
}

#[test]
fn a_short_blackout_is_survived() {
    let mut w = World::new(9, 0, vec![(secs(94), secs(135))], true);
    w.run(secs(400));
    assert_eq!(w.c_closed, None);
    assert!(w.switches >= 3);
}

#[test]
fn no_answer_at_all_reports_the_last_reason() {
    let mut w = World::new(3, 1000, vec![], true);
    w.run(secs(60));
    assert_eq!(w.c_closed, Some(Some(Code::Unreachable)));
}

#[test]
fn final_reasons_end_at_once_and_others_retry() {
    let (mut c, acts) = Client::start(Timing::default(), 1, Duration::ZERO);
    assert_eq!(acts, [Act::Exchange { epoch: 0, attempt: 0 }]);
    assert!(c.exchange_failed(secs(0), 0, 0, Code::ExchangeAuth).is_empty());
    let acts = c.tick(Duration::from_millis(1300));
    assert_eq!(acts, [Act::Exchange { epoch: 0, attempt: 1 }]);
    assert_eq!(c.exchange_done(secs(2), 0, 0), None, "a late answer to an old attempt is dropped");
    assert_eq!(c.exchange_failed(secs(2), 0, 1, Code::OuterIntercepted), [Act::Close(Some(Code::OuterIntercepted))]);
}

#[test]
fn lost_data_packets_are_reported_as_such() {
    let (mut c, _) = Client::start(Timing::default(), 1, Duration::ZERO);
    assert_eq!(c.exchange_done(secs(0), 0, 0), Some(vec![Act::Confirm(0)]));
    let mut confirms = 0;
    for ms in (0..3000).step_by(50) {
        confirms += c.tick(Duration::from_millis(ms)).iter().filter(|a| **a == Act::Confirm(0)).count();
    }
    assert!(confirms >= 25);
    assert_eq!(c.tick(secs(3)), [Act::Close(Some(Code::DatagramsLost))]);
}

#[test]
fn the_edge_takes_only_the_next_epoch() {
    let mut s = Server::new(Timing::default(), Duration::ZERO);
    assert_eq!(s.offer(secs(0), 1, 0, 9), Offer::WrongEpoch);
    assert_eq!(s.offer(secs(0), 0, 0, 1), Offer::Accepted(vec![]));
    assert_eq!(s.offer(secs(1), 0, 0, 2), Offer::Stale, "a repeated attempt changes nothing");
    assert_eq!(s.offer(secs(1), 0, 1, 2), Offer::Accepted(vec![EdgeAct::EraseCandidate(1)]));
    assert_eq!(s.offer(secs(1), 0, 0, 3), Offer::Stale, "nor does a delayed older one");
    assert_eq!(s.received(secs(1), Key::Candidate(1), false), [], "the replaced candidate is gone");
    assert_eq!(s.can_send(secs(1)), None, "nothing is sent before the client confirms");
    assert_eq!(s.received(secs(1), Key::Candidate(2), false), [EdgeAct::Commit { epoch: 0, id: 2 }, EdgeAct::Answer(0)]);
    assert_eq!(s.received(secs(1), Key::Epoch(0), false), [EdgeAct::Answer(0)], "the first answer may have got lost");
    assert_eq!(s.received(secs(1), Key::Epoch(0), true), []);
    assert_eq!((s.can_send(secs(1)), s.expects()), (Some(0), 1));
    assert_eq!(s.offer(secs(2), 0, 5, 3), Offer::WrongEpoch);
    assert_eq!(s.offer(secs(2), 2, 0, 3), Offer::WrongEpoch);
    assert_eq!(s.offer(secs(2), 1, 0, 3), Offer::Accepted(vec![]));
    assert_eq!(s.tick(secs(32)), [EdgeAct::EraseCandidate(3)]);
    assert_eq!(s.can_send(secs(32)), Some(0));
}

#[test]
fn the_packet_cap_ends_the_session() {
    let t = Timing { packet_cap: 10, ..Timing::default() };
    let (mut c, _) = Client::start(t, 1, Duration::ZERO);
    c.exchange_done(secs(0), 0, 0).unwrap();
    c.received(secs(0), 0, false);
    for _ in 0..10 {
        assert!(c.can_send(secs(0)).is_some());
        c.sent(secs(0), true);
    }
    assert_eq!(c.can_send(secs(0)), None);
    assert_eq!(c.tick(secs(0)), [Act::Close(Some(Code::MessageCap))]);
}
