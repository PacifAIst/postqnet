// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::time::Duration;

use pqn_proto::Code;

use crate::{Old, Timing};

/// Which key set opened a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Epoch(u64),
    Candidate(u64),
}

/// What the edge's driver has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeAct {
    /// Candidate `id` becomes `epoch`: keep its root and send under it.
    Commit {
        epoch: u64,
        id: u64,
    },
    /// Send an empty packet under `epoch`, so that the client stops asking.
    Answer(u64),
    /// Erase an unconfirmed candidate.
    EraseCandidate(u64),
    Erase(u64),
    Close(Option<Code>),
}

/// The edge's answer to a valid PQ-INIT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offer {
    Accepted(Vec<EdgeAct>),
    /// Not the epoch that comes next. The client has to be told.
    WrongEpoch,
    /// Same epoch, but an attempt that is not newer than the one we have. The
    /// client has moved on, so there is nobody to answer.
    Stale,
}

#[derive(Debug, Clone, Copy)]
struct Live {
    epoch: u64,
    since: Duration,
    sent: u64,
}

#[derive(Debug, Clone, Copy)]
struct Candidate {
    epoch: u64,
    attempt: u8,
    id: u64,
    since: Duration,
}

#[derive(Debug)]
pub struct Server {
    t: Timing,
    began: Duration,
    live: Option<Live>,
    old: Option<Old>,
    candidate: Option<Candidate>,
    last_data: Duration,
    closed: bool,
}

impl Server {
    pub fn new(t: Timing, now: Duration) -> Self {
        Self { t, began: now, live: None, old: None, candidate: None, last_data: now, closed: false }
    }

    /// The only epoch number the next PQ-INIT may carry.
    pub fn expects(&self) -> u64 {
        self.live.map_or(0, |l| l.epoch + 1)
    }

    /// A valid exchange for `epoch` produced candidate `id`. It replaces an
    /// earlier candidate; the current epoch stays in use.
    pub fn offer(&mut self, now: Duration, epoch: u64, attempt: u8, id: u64) -> Offer {
        if self.closed || epoch != self.expects() {
            return Offer::WrongEpoch;
        }
        if self.candidate.is_some_and(|c| attempt <= c.attempt) {
            return Offer::Stale;
        }
        let old = self.candidate.replace(Candidate { epoch, attempt, id, since: now });
        Offer::Accepted(old.map(|c| EdgeAct::EraseCandidate(c.id)).into_iter().collect())
    }

    /// An authentic packet arrived.
    pub fn received(&mut self, now: Duration, key: Key, data: bool) -> Vec<EdgeAct> {
        if data {
            self.last_data = now;
        }
        let id = match key {
            Key::Candidate(id) => id,
            // An empty packet asks for an answer, because our last one may
            // have got lost.
            Key::Epoch(e) if !data && self.live.is_some_and(|l| l.epoch == e) => return vec![EdgeAct::Answer(e)],
            Key::Epoch(_) => return vec![],
        };
        let Some(c) = self.candidate.take_if(|c| c.id == id) else { return vec![] };
        let mut acts = vec![];
        if let Some(o) = self.old.take() {
            acts.push(EdgeAct::Erase(o.epoch));
        }
        if let Some(l) = self.live {
            self.old = Some(Old { epoch: l.epoch, erase_at: (now + self.t.grace).min(l.since + self.t.hard_stop) });
        }
        self.live = Some(Live { epoch: c.epoch, since: c.since, sent: 0 });
        acts.extend([EdgeAct::Commit { epoch: c.epoch, id }, EdgeAct::Answer(c.epoch)]);
        acts
    }

    pub fn can_send(&self, now: Duration) -> Option<u64> {
        self.live.filter(|l| now - l.since < self.t.send_max && l.sent < self.t.packet_cap).map(|l| l.epoch)
    }

    pub fn sent(&mut self, now: Duration, data: bool) {
        if let Some(l) = self.live.as_mut() {
            l.sent += 1;
        }
        if data {
            self.last_data = now;
        }
    }

    fn close(&mut self, code: Option<Code>) -> EdgeAct {
        self.closed = true;
        self.live = None;
        self.old = None;
        self.candidate = None;
        EdgeAct::Close(code)
    }

    pub fn tick(&mut self, now: Duration) -> Vec<EdgeAct> {
        if self.closed {
            return vec![];
        }
        let mut acts = vec![];
        if let Some(o) = self.old.filter(|o| now >= o.erase_at) {
            self.old = None;
            acts.push(EdgeAct::Erase(o.epoch));
        }
        if let Some(c) = self.candidate.filter(|c| now - c.since >= self.t.grace) {
            self.candidate = None;
            acts.push(EdgeAct::EraseCandidate(c.id));
        }
        match self.live {
            None if now - self.began >= self.t.boot => acts.push(self.close(None)),
            Some(l) if now - l.since >= self.t.hard_stop => acts.push(self.close(Some(Code::RekeyDeadline))),
            Some(l) if l.sent >= self.t.packet_cap => acts.push(self.close(Some(Code::MessageCap))),
            // The client closes idle sessions first; this covers a client that
            // went away without a word.
            _ if now.saturating_sub(self.last_data) >= self.t.idle + self.t.grace => acts.push(self.close(None)),
            _ => {}
        }
        acts
    }

    pub fn deadline(&self) -> Duration {
        let mut d = self.last_data + self.t.idle + self.t.grace;
        let mut at = |x: Duration| d = d.min(x);
        if let Some(o) = &self.old {
            at(o.erase_at);
        }
        if let Some(c) = &self.candidate {
            at(c.since + self.t.grace);
        }
        match &self.live {
            None => at(self.began + self.t.boot),
            Some(l) => at(l.since + self.t.hard_stop),
        }
        d
    }
}
