// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::time::Duration;

use pqn_proto::{Class, Code};

use crate::{Jitter, Old, Timing};

/// What the client's driver has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Run a key exchange for `epoch`. Drop any earlier attempt.
    Exchange { epoch: u64, attempt: u8 },
    /// Send an empty packet under `epoch`, which the edge answers.
    Confirm(u64),
    /// Erase this epoch's keys.
    Erase(u64),
    /// Sending is on hold until the next epoch starts.
    Stalled,
    /// Close the session and erase everything.
    Close(Option<Code>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// No epoch yet.
    Boot,
    /// One epoch, no rotation running.
    Steady,
    /// The next exchange is running; the current epoch still sends.
    Rekey,
    /// The current epoch is too old to send and the next is not ready.
    Stalled,
    /// A new epoch sends while the previous one still receives.
    Overlap,
    Closed,
}

#[derive(Debug)]
struct Live {
    epoch: u64,
    since: Duration,
    rekey_at: Duration,
    sent: u64,
    confirmed: bool,
    next_confirm: Duration,
    confirm_until: Duration,
}

#[derive(Debug)]
struct Exchange {
    epoch: u64,
    attempt: u8,
    /// Running: give up at this time. Waiting: start the next attempt then.
    at: Duration,
    running: bool,
}

#[derive(Debug)]
pub struct Client {
    t: Timing,
    jitter: Jitter,
    began: Duration,
    live: Option<Live>,
    old: Option<Old>,
    exchange: Option<Exchange>,
    last_error: Code,
    last_data: Duration,
    stalled: bool,
    closed: bool,
}

impl Client {
    /// Starts a session. The returned action is the first exchange.
    pub fn start(t: Timing, seed: u64, now: Duration) -> (Self, Vec<Act>) {
        let mut c = Self {
            t,
            jitter: Jitter(seed),
            began: now,
            live: None,
            old: None,
            exchange: None,
            last_error: Code::Unreachable,
            last_data: now,
            stalled: false,
            closed: false,
        };
        let first = c.begin(now, 0, 0);
        (c, vec![first])
    }

    fn begin(&mut self, now: Duration, epoch: u64, attempt: u8) -> Act {
        let wait = self.t.retry[(attempt as usize).min(2)];
        let at = now + self.jitter.around(wait).max(wait);
        self.exchange = Some(Exchange { epoch, attempt, at, running: true });
        Act::Exchange { epoch, attempt }
    }

    fn close(&mut self, code: Option<Code>) -> Act {
        self.closed = true;
        self.live = None;
        self.old = None;
        self.exchange = None;
        Act::Close(code)
    }

    pub fn phase(&self, now: Duration) -> Phase {
        match &self.live {
            _ if self.closed => Phase::Closed,
            None => Phase::Boot,
            Some(l) if now - l.since >= self.t.send_max => Phase::Stalled,
            Some(_) if self.exchange.is_some() => Phase::Rekey,
            Some(_) if self.old.is_some() => Phase::Overlap,
            Some(_) => Phase::Steady,
        }
    }

    /// The epoch to send under right now, if any key is young enough.
    pub fn can_send(&self, now: Duration) -> Option<u64> {
        self.live.as_ref().filter(|l| now - l.since < self.t.send_max && l.sent < self.t.packet_cap).map(|l| l.epoch)
    }

    /// Current epoch and its age.
    pub fn current(&self, now: Duration) -> Option<(u64, Duration)> {
        self.live.as_ref().map(|l| (l.epoch, now - l.since))
    }

    /// The exchange finished. `None` means its result came too late and its
    /// keys must be dropped; otherwise sending moves to the new epoch.
    pub fn exchange_done(&mut self, now: Duration, epoch: u64, attempt: u8) -> Option<Vec<Act>> {
        let current = self.exchange.as_ref().is_some_and(|e| e.running && e.epoch == epoch && e.attempt == attempt);
        if self.closed || !current {
            return None;
        }
        self.exchange = None;
        let mut acts = vec![];
        if let Some(o) = self.old.take() {
            acts.push(Act::Erase(o.epoch));
        }
        if let Some(l) = self.live.take() {
            self.old = Some(Old { epoch: l.epoch, erase_at: (now + self.t.grace).min(l.since + self.t.hard_stop) });
        }
        let first = epoch == 0;
        self.live = Some(Live {
            epoch,
            since: now,
            rekey_at: now + self.jitter.between(self.t.rekey.0, self.t.rekey.1),
            sent: 0,
            confirmed: false,
            next_confirm: now + self.t.confirm_every,
            confirm_until: now + if first { self.t.confirm_first } else { self.t.grace },
        });
        self.stalled = false;
        acts.push(Act::Confirm(epoch));
        Some(acts)
    }

    /// The exchange failed. What happens is decided by the code's class
    /// (docs/PROTOCOL.md, 7.2): terminal and local codes end the session,
    /// retry codes pause and retry the same epoch. A result for an attempt
    /// that is not the running one changes nothing.
    pub fn exchange_failed(&mut self, now: Duration, epoch: u64, attempt: u8, code: Code) -> Vec<Act> {
        let Some(e) = self.exchange.as_mut().filter(|e| e.running && e.epoch == epoch && e.attempt == attempt) else { return vec![] };
        self.last_error = code;
        // The one guard on a retry: an edge that cannot read our first
        // message twice does not have the key.
        let ends = match code.class() {
            Class::Terminal | Class::Local => true,
            Class::Retry => code == Code::ExchangeAuth && self.live.is_none() && attempt > 0,
        };
        if ends {
            return vec![self.close(Some(code))];
        }
        e.running = false;
        e.at = now + self.jitter.around(self.t.retry[(attempt as usize).min(2)]);
        vec![]
    }

    /// An authentic packet arrived under `epoch`. `data` is false for empty ones.
    pub fn received(&mut self, now: Duration, epoch: u64, data: bool) {
        if let Some(l) = self.live.as_mut().filter(|l| l.epoch == epoch) {
            l.confirmed = true;
        }
        if data {
            self.last_data = now;
        }
    }

    /// A packet is about to leave under the current epoch.
    pub fn sent(&mut self, now: Duration, data: bool) {
        if let Some(l) = self.live.as_mut() {
            l.sent += 1;
        }
        if data {
            self.last_data = now;
        }
    }

    /// Call whenever [`deadline`](Self::deadline) passes, and freely otherwise.
    pub fn tick(&mut self, now: Duration) -> Vec<Act> {
        if self.closed {
            return vec![];
        }
        let mut acts = vec![];
        if let Some(o) = self.old.filter(|o| now >= o.erase_at) {
            self.old = None;
            acts.push(Act::Erase(o.epoch));
        }
        if self.live.is_none() && now - self.began >= self.t.boot {
            let code = self.last_error;
            acts.push(self.close(Some(code)));
            return acts;
        }
        if now.saturating_sub(self.last_data) >= self.t.idle {
            acts.push(self.close(None));
            return acts;
        }
        if let Some(l) = self.live.as_mut() {
            let age = now - l.since;
            let failed = if age >= self.t.hard_stop {
                Some(Code::RekeyDeadline)
            } else if l.sent >= self.t.packet_cap {
                Some(Code::MessageCap)
            } else if !l.confirmed && now >= l.confirm_until {
                Some(if l.epoch == 0 { Code::DatagramsLost } else { Code::RekeyDeadline })
            } else {
                None
            };
            if failed.is_some() {
                acts.push(self.close(failed));
                return acts;
            }
            if !l.confirmed && now >= l.next_confirm {
                l.next_confirm = now + self.t.confirm_every;
                acts.push(Act::Confirm(l.epoch));
            }
            let (epoch, due) = (l.epoch, now >= l.rekey_at);
            if due && self.exchange.is_none() {
                acts.push(self.begin(now, epoch + 1, 0));
            }
            if age >= self.t.send_max && !self.stalled {
                self.stalled = true;
                acts.push(Act::Stalled);
            }
        }
        // An attempt that got no answer in time, or a pause that has ended.
        if let Some((epoch, attempt)) = self.exchange.as_ref().filter(|e| now >= e.at).map(|e| (e.epoch, e.attempt)) {
            acts.push(self.begin(now, epoch, attempt.saturating_add(1)));
        }
        acts
    }

    /// When [`tick`](Self::tick) next has something to do.
    pub fn deadline(&self) -> Duration {
        let mut d = self.last_data + self.t.idle;
        let mut at = |x: Duration| d = d.min(x);
        if self.live.is_none() {
            at(self.began + self.t.boot);
        }
        if let Some(o) = &self.old {
            at(o.erase_at);
        }
        if let Some(e) = &self.exchange {
            at(e.at);
        }
        if let Some(l) = &self.live {
            at(l.since + self.t.hard_stop);
            if !l.confirmed {
                at(l.next_confirm);
                at(l.confirm_until);
            }
            if self.exchange.is_none() {
                at(l.rekey_at);
            }
            if !self.stalled {
                at(l.since + self.t.send_max);
            }
        }
        d
    }
}
