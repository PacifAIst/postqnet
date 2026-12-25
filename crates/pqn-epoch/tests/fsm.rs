// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The failure state machine of docs/PROTOCOL.md, section 7.2, and the chain
//! invariants of section 7.1, checked by random walks. Unlike the simulation,
//! the events here need not make sense: results for attempts that never ran,
//! every code in every state, packets under epochs that do not exist. The
//! number of walks is 20,000, or PQN_FSM_RUNS.

use std::collections::BTreeSet;
use std::time::Duration;

use pqn_epoch::{Act, Client, EdgeAct, Key, Offer, Phase, Server, Timing};
use pqn_proto::{Class, Code};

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
}

fn runs() -> u64 {
    std::env::var("PQN_FSM_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

fn timing() -> Timing {
    Timing::faster(10)
}

#[test]
fn client_failures_follow_the_state_machine() {
    let mut stats = [0u64; 4];
    for seed in 1..=runs() {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut now = Duration::from_secs(1);
        let (mut c, acts) = Client::start(timing(), seed, now);
        let mut running = None;
        let mut installed: Vec<u64> = vec![];
        let mut closed = false;
        let mut closes = 0;
        let note = |acts: &[Act], running: &mut Option<(u64, u8)>, closes: &mut u32| {
            for a in acts {
                match *a {
                    Act::Exchange { epoch, attempt } => *running = Some((epoch, attempt)),
                    Act::Close(_) => *closes += 1,
                    _ => {}
                }
            }
        };
        note(&acts, &mut running, &mut closes);
        for _ in 0..300 {
            let before = c.can_send(now);
            let step = r.below(10);
            let acts = match step {
                0..=2 => {
                    now += Duration::from_millis(r.below(1_500));
                    c.tick(now)
                }
                3 | 4 => {
                    // The running attempt's result, or one for any attempt.
                    let (epoch, attempt) = match (running, r.below(3)) {
                        (Some(x), 0 | 1) => x,
                        _ => (r.below(6), r.below(4) as u8),
                    };
                    let is_running = running == Some((epoch, attempt)) && !closed;
                    let result = c.exchange_done(now, epoch, attempt);
                    if let Some(acts) = &result {
                        // 2: only a complete exchange of the running attempt
                        // installs a key, and epochs come in order, once each.
                        assert!(is_running, "seed {seed}: a result for ({epoch}, {attempt}) installed keys");
                        assert_eq!(epoch, installed.len() as u64, "seed {seed}: epochs out of order");
                        installed.push(epoch);
                        running = None;
                        stats[0] += 1;
                        acts.clone()
                    } else {
                        assert_eq!(c.can_send(now), before, "seed {seed}: an ignored result changed sending");
                        vec![]
                    }
                }
                5 | 6 => {
                    // Mostly codes that retry, so that walks go deep.
                    let retry = [Code::Unreachable, Code::ExchangeAuth, Code::EdgeBusy, Code::TunnelAuth];
                    let code =
                        if r.below(5) == 0 { Code::ALL[r.below(Code::ALL.len() as u64) as usize] } else { retry[r.below(4) as usize] };
                    let (epoch, attempt) = match (running, r.below(3)) {
                        (Some(x), 0 | 1) => x,
                        _ => (r.below(6), r.below(4) as u8),
                    };
                    let is_running = running == Some((epoch, attempt)) && !closed;
                    let had_live = c.current(now).is_some();
                    let acts = c.exchange_failed(now, epoch, attempt, code);
                    if !is_running {
                        assert!(acts.is_empty(), "seed {seed}: a failure of an attempt that does not run did something");
                    } else {
                        match code.class() {
                            // Terminal and local codes: closed at once.
                            Class::Terminal | Class::Local => {
                                assert_eq!(acts, vec![Act::Close(Some(code))], "seed {seed}: {code} did not close");
                                stats[1] += 1;
                            }
                            // 3: a retry changes only which attempt runs.
                            Class::Retry if code == Code::ExchangeAuth && !had_live && attempt > 0 => {
                                assert_eq!(acts, vec![Act::Close(Some(code))]);
                            }
                            Class::Retry => {
                                assert!(acts.is_empty(), "seed {seed}: a retry acted");
                                assert_eq!(c.can_send(now), before, "seed {seed}: a retry changed sending");
                                stats[2] += 1;
                            }
                        }
                        running = None;
                    }
                    acts
                }
                7 => {
                    // Mostly the edge's answer under the newest epoch.
                    let epoch = match (installed.last(), r.below(3)) {
                        (Some(&e), 0 | 1) => e,
                        _ => r.below(6),
                    };
                    c.received(now, epoch, r.below(2) == 0);
                    vec![]
                }
                _ => {
                    if c.can_send(now).is_some() {
                        c.sent(now, r.below(2) == 0);
                    }
                    vec![]
                }
            };
            if closed {
                // 1: closed is absorbing.
                assert!(acts.is_empty(), "seed {seed}: acted after closing: {acts:?}");
                assert_eq!(c.phase(now), Phase::Closed);
            }
            note(&acts, &mut running, &mut closes);
            for a in &acts {
                if let Act::Erase(e) = a {
                    assert!(installed.last().is_some_and(|l| e < l), "seed {seed}: erased epoch {e}, which still sends");
                }
            }
            closed |= acts.iter().any(|a| matches!(a, Act::Close(_)));
            assert!(closes <= 1, "seed {seed}: closed twice");
            // 2: nothing is sent except under the newest installed epoch.
            if let Some(e) = c.can_send(now) {
                assert_eq!(installed.last(), Some(&e), "seed {seed}: sends under {e}");
            }
            if closed {
                assert_eq!(c.can_send(now), None);
                assert_eq!(c.phase(now), Phase::Closed);
                stats[3] += 1;
            }
        }
    }
    eprintln!("installs {}, terminal or local closes {}, retries {}, steps after closing {}", stats[0], stats[1], stats[2], stats[3]);
    assert!(stats.iter().all(|&n| n > 0), "every branch was taken");
}

#[test]
fn the_edge_commits_each_epoch_once_in_order() {
    let mut commits_seen = 0u64;
    for seed in 1..=runs() {
        let mut r = Rng(seed.wrapping_mul(0xd1b5_4a32_d192_ed03) | 1);
        let mut now = Duration::from_secs(1);
        let mut s = Server::new(timing(), now);
        let mut next_id = 0u64;
        // The newest accepted candidate: (epoch, attempt, id).
        let mut candidate: Option<(u64, u8, u64)> = None;
        let mut erased: BTreeSet<u64> = BTreeSet::new();
        let mut committed: Vec<u64> = vec![];
        let mut closed = false;
        for _ in 0..300 {
            let acts = match r.below(8) {
                0 | 1 => {
                    now += Duration::from_millis(r.below(4_000));
                    s.tick(now)
                }
                2 | 3 => {
                    let expects = s.expects();
                    let epoch = if r.below(3) == 0 { r.below(6) } else { expects };
                    let attempt = r.below(5) as u8;
                    next_id += 1;
                    match s.offer(now, epoch, attempt, next_id) {
                        Offer::Accepted(acts) => {
                            // 4: only the next epoch, and only a newer attempt.
                            assert!(!closed && epoch == expects, "seed {seed}: accepted epoch {epoch}, expected {expects}");
                            if let Some((e, a, _)) = candidate.filter(|c| c.0 == epoch && !erased.contains(&c.2)) {
                                assert!(attempt > a, "seed {seed}: attempt {attempt} replaced {a} of epoch {e}");
                            }
                            candidate = Some((epoch, attempt, next_id));
                            acts
                        }
                        Offer::WrongEpoch => {
                            assert!(closed || epoch != expects);
                            vec![]
                        }
                        Offer::Stale => vec![],
                    }
                }
                4 | 5 => {
                    // A packet under some candidate's keys, real or not.
                    let id = if r.below(3) == 0 { r.below(next_id + 2) } else { candidate.map_or(0, |c| c.2) };
                    s.received(now, Key::Candidate(id), r.below(2) == 0)
                }
                6 => s.received(now, Key::Epoch(r.below(6)), r.below(2) == 0),
                _ => {
                    if s.can_send(now).is_some() {
                        s.sent(now, true);
                    }
                    vec![]
                }
            };
            if closed {
                assert!(acts.is_empty(), "seed {seed}: the edge acted after closing");
            }
            for a in &acts {
                match *a {
                    EdgeAct::Commit { epoch, id } => {
                        // 1 and 3: each epoch once, in order, and only the
                        // newest candidate, confirmed under its own keys.
                        assert_eq!(epoch, committed.len() as u64, "seed {seed}: committed {epoch} after {committed:?}");
                        assert_eq!(
                            candidate.map(|c| (c.0, c.2)),
                            Some((epoch, id)),
                            "seed {seed}: committed a candidate that is not the newest"
                        );
                        assert!(!erased.contains(&id), "seed {seed}: committed an erased candidate");
                        committed.push(epoch);
                        commits_seen += 1;
                    }
                    EdgeAct::EraseCandidate(id) => {
                        erased.insert(id);
                    }
                    EdgeAct::Close(_) => closed = true,
                    _ => {}
                }
            }
            if let Some(e) = s.can_send(now) {
                assert_eq!(committed.last(), Some(&e), "seed {seed}: the edge sends under {e}");
            }
            if closed {
                assert_eq!(s.can_send(now), None);
            }
        }
    }
    assert!(commits_seen > 0);
}
