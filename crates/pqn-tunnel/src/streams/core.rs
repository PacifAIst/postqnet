// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Reliable byte streams over packets that may get lost or overtake each
//! other. No I/O and no clock: callers pass the time in, so tests can replay
//! any network. `docs/PROTOCOL.md` describes the format.
//!
//! Recovery follows RFC 9002. Every packet has its own number, losses are
//! found by number and by time, and lost data leaves again in a new packet.
//! There is no congestion control, because the carrier below controls every
//! datagram already.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::task::{Poll, Waker};
use std::time::Duration;

use super::StreamOptions;
use super::wire::{Ranges, Reader, put};

/// Most bytes in one packet.
pub const MAX_PACKET: usize = 1100;
/// Bytes a stream may send before the other end has granted more.
const FIRST_WINDOW: u64 = 64 * 1024;
/// Streams the client may have open at the same time. The edge takes a few
/// more, because it may still be cleaning up the last ones.
const MAX_OPEN: usize = 24;
const MAX_ACCEPTED: usize = 40;
/// Gaps that are remembered, per stream and for acknowledgements.
const MAX_GAPS: usize = 256;
const MAX_ACK_RANGES: usize = 32;
/// Cancelled streams the other end has not confirmed yet, and packets it has
/// not acknowledged. An honest one stays far below both. Without limits, one
/// that never answers could fill our memory.
const MAX_RESETS: usize = 256;
const MAX_FLIGHT: usize = 16 * 1024;
/// An acknowledgement waits for this many packets or this long, whichever
/// comes first. After a gap it leaves at once.
const ACK_EVERY: u32 = 10;
const ACK_DELAY: Duration = Duration::from_millis(5);
/// A packet counts as lost once this many later ones have arrived.
const REORDER: u64 = 3;
/// Round-trip time to assume before the first measurement.
const FIRST_RTT: Duration = Duration::from_millis(100);
const LONGEST_PROBE: Duration = Duration::from_secs(2);

const ACK: u8 = 1;
const WINDOW: u8 = 2;
const RESET: u8 = 3;
const DATA: u8 = 4;
const DATA_END: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fin {
    No,
    /// Has to be sent, for the first time or again.
    Due,
    Sent,
    Arrived,
}

/// What a packet carried, to know what to repeat if it gets lost.
#[derive(Clone, Copy, Debug)]
enum Item {
    Data { id: u64, from: u64, to: u64, fin: bool },
    Window(u64),
    Reset(u64),
}

struct Flight {
    at: Duration,
    items: Vec<Item>,
}

struct Stream {
    // Towards the other end.
    /// Bytes from `acked` on.
    out: VecDeque<u8>,
    /// Everything below has arrived.
    acked: u64,
    /// Everything below has been sent at least once.
    sent: u64,
    /// Parts above `acked` that have arrived.
    arrived: Ranges,
    /// Parts that got lost.
    again: Ranges,
    /// The other end takes bytes up to here.
    limit: u64,
    fin: Fin,
    // From the other end.
    /// Bytes from `read` on. May have holes; `have` says which parts are real.
    data: VecDeque<u8>,
    read: u64,
    have: Ranges,
    end: Option<u64>,
    /// What we told the other end it may send.
    granted: u64,
    grant: bool,
    // Both.
    /// Cancelled by either side, or the session is over.
    dead: bool,
    /// The application still holds the stream.
    owned: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Stream {
    fn new(window: u64) -> Self {
        Self {
            out: VecDeque::new(),
            acked: 0,
            sent: 0,
            arrived: Ranges::default(),
            again: Ranges::default(),
            limit: FIRST_WINDOW,
            fin: Fin::No,
            data: VecDeque::new(),
            read: 0,
            have: Ranges::default(),
            end: None,
            granted: window.max(FIRST_WINDOW),
            grant: window > FIRST_WINDOW,
            dead: false,
            owned: true,
            reader: None,
            writer: None,
        }
    }

    fn total(&self) -> u64 {
        self.acked + self.out.len() as u64
    }

    /// Bytes that can be read now.
    fn ready(&self) -> usize {
        self.have.first().filter(|r| r.0 == self.read).map_or(0, |r| (r.1 - r.0) as usize)
    }

    /// Everything the other end will ever send has arrived.
    fn complete(&self) -> bool {
        self.end.is_some_and(|e| e == self.read + self.ready() as u64)
    }

    fn wake(&mut self) {
        for w in [self.reader.take(), self.writer.take()].into_iter().flatten() {
            w.wake();
        }
    }
}

pub struct Core {
    options: StreamOptions,
    /// The edge accepts streams, the client opens them.
    accepts: bool,
    next_id: u64,
    /// Streams that exist or existed.
    opened: Ranges,
    streams: BTreeMap<u64, Stream>,
    accepted: VecDeque<u64>,
    /// Streams whose end the other side has to learn about.
    resets: BTreeSet<u64>,
    /// Those it has been told about, but has not acknowledged.
    told: BTreeSet<u64>,
    /// The stream that sent last.
    turn: u64,
    /// Unacknowledged bytes in all streams.
    buffered: usize,
    closed: bool,

    next: u64,
    flight: BTreeMap<u64, Flight>,
    largest_acked: Option<u64>,
    loss_at: Option<Duration>,
    /// When the last packet left that has to be acknowledged.
    last_sent: Duration,
    probes: u32,
    srtt: Option<Duration>,
    rttvar: Duration,
    latest: Duration,
    fastest: Duration,

    seen: Ranges,
    unacknowledged: u32,
    ack_now: bool,
    ack_at: Option<Duration>,
    /// When the newest packet arrived, for the delay field.
    newest_at: Duration,
}

/// The packet breaks the format or a limit. It is treated as if it had never
/// arrived.
#[derive(Debug)]
pub struct Bad;

impl Core {
    pub fn new(options: StreamOptions, accepts: bool) -> Self {
        Self {
            options,
            accepts,
            next_id: 0,
            opened: Ranges::default(),
            streams: BTreeMap::new(),
            accepted: VecDeque::new(),
            resets: BTreeSet::new(),
            told: BTreeSet::new(),
            turn: 0,
            buffered: 0,
            closed: false,
            next: 0,
            flight: BTreeMap::new(),
            largest_acked: None,
            loss_at: None,
            last_sent: Duration::ZERO,
            probes: 0,
            srtt: None,
            rttvar: FIRST_RTT / 2,
            latest: FIRST_RTT,
            fastest: Duration::MAX,
            seen: Ranges::default(),
            unacknowledged: 0,
            ack_now: false,
            ack_at: None,
            newest_at: Duration::ZERO,
        }
    }

    // --- the application's side -------------------------------------------

    /// Opens a stream. The other end learns of it with the first data.
    pub fn open(&mut self) -> io::Result<u64> {
        if self.closed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.streams.len() >= MAX_OPEN {
            return Err(io::ErrorKind::QuotaExceeded.into());
        }
        let id = self.next_id;
        self.next_id += 1;
        self.opened.insert(id, id + 1);
        self.streams.insert(id, Stream::new(self.options.receive as u64));
        Ok(id)
    }

    /// The next stream the other end opened.
    pub fn accept(&mut self) -> Option<u64> {
        self.accepted.pop_front()
    }

    pub fn has_arrivals(&self) -> bool {
        !self.accepted.is_empty()
    }

    pub fn read(&mut self, id: u64, buf: &mut [u8], waker: &Waker) -> Poll<io::Result<usize>> {
        let window = self.options.receive as u64;
        let Some(s) = self.streams.get_mut(&id) else { return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())) };
        let n = s.ready().min(buf.len());
        if n == 0 {
            if s.end == Some(s.read) {
                return Poll::Ready(Ok(0));
            }
            if s.dead {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            s.reader = Some(waker.clone());
            return Poll::Pending;
        }
        let (a, b) = s.data.as_slices();
        let k = n.min(a.len());
        buf[..k].copy_from_slice(&a[..k]);
        buf[k..n].copy_from_slice(&b[..n - k]);
        s.data.drain(..n);
        s.have.remove(s.read, s.read + n as u64);
        s.read += n as u64;
        // Grant more once half of the window is used up.
        if s.end.is_none() && !s.dead && s.granted - s.read < window / 2 {
            s.granted = s.read + window;
            s.grant = true;
        }
        Poll::Ready(Ok(n))
    }

    /// Whether something waits that the driver should send soon.
    pub fn grants_window(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|s| s.grant)
    }

    pub fn write(&mut self, id: u64, data: &[u8], waker: &Waker) -> Poll<io::Result<usize>> {
        let left = self.options.send_total - self.buffered.min(self.options.send_total);
        let Some(s) = self.streams.get_mut(&id).filter(|s| !s.dead && s.fin == Fin::No) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let n = data.len().min(self.options.send - s.out.len().min(self.options.send)).min(left);
        if n == 0 && !data.is_empty() {
            s.writer = Some(waker.clone());
            return Poll::Pending;
        }
        s.out.extend(&data[..n]);
        self.buffered += n;
        Poll::Ready(Ok(n))
    }

    /// No more data will follow. What is buffered still arrives.
    pub fn finish(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id).filter(|s| s.fin == Fin::No) {
            s.fin = Fin::Due;
        }
    }

    /// The application let go of the stream. If it was not done with it, both
    /// ends stop.
    pub fn release(&mut self, id: u64) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        s.owned = false;
        s.reader = None;
        s.writer = None;
        if s.dead {
            self.streams.remove(&id);
        } else if s.fin == Fin::No || s.ready() > 0 {
            self.cancel(id);
        } else {
            self.tidy(id);
        }
    }

    /// Ends every stream. Readers and writers see an error.
    pub fn close(&mut self) {
        self.closed = true;
        self.flight.clear();
        self.resets.clear();
        self.told.clear();
        self.loss_at = None;
        for s in self.streams.values_mut() {
            s.dead = true;
            s.out.clear();
            s.wake();
        }
        self.buffered = 0;
        self.streams.retain(|_, s| s.owned);
    }

    /// Tells the other end that the stream is over, once.
    fn reset(&mut self, id: u64) {
        if !self.told.contains(&id) {
            self.resets.insert(id);
        }
    }

    fn too_many_resets(&self) -> bool {
        self.resets.len() + self.told.len() >= MAX_RESETS
    }

    /// Tells the other end that the stream is over, and forgets it.
    fn cancel(&mut self, id: u64) {
        self.reset(id);
        self.end(id);
    }

    /// Ends a stream at this end.
    fn end(&mut self, id: u64) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        s.dead = true;
        self.buffered -= s.out.len();
        s.out.clear();
        s.again = Ranges::default();
        s.fin = Fin::Arrived;
        s.wake();
        if !s.owned {
            self.streams.remove(&id);
        }
        self.wake_writers();
    }

    /// Forgets a stream once nobody needs it any more.
    fn tidy(&mut self, id: u64) {
        let Some(s) = self.streams.get(&id) else { return };
        if s.owned || s.fin != Fin::Arrived || !s.out.is_empty() {
            return;
        }
        // Our side has arrived completely. If the other end is still sending,
        // it has to learn that nobody reads that.
        if !s.dead && s.end.is_none() {
            self.reset(id);
        }
        self.streams.remove(&id);
    }

    fn wake_writers(&mut self) {
        for s in self.streams.values_mut() {
            if let Some(w) = s.writer.take() {
                w.wake();
            }
        }
    }

    // --- the tunnel's side --------------------------------------------------

    /// Takes in one packet. Harmless if the packet comes twice.
    pub fn push(&mut self, now: Duration, packet: &[u8]) -> Result<(), Bad> {
        if self.closed {
            return Ok(());
        }
        let mut r = Reader(packet);
        let number = r.number().ok_or(Bad)?;
        if self.seen.contains(number) {
            return Ok(());
        }
        let mut answer = false;
        while let Some(kind) = r.byte() {
            answer |= kind != ACK;
            match kind {
                ACK => self.read_ack(now, &mut r)?,
                WINDOW => {
                    let (id, limit) = (r.number().ok_or(Bad)?, r.number().ok_or(Bad)?);
                    self.admit(id)?;
                    if let Some(s) = self.streams.get_mut(&id) {
                        s.limit = s.limit.max(limit);
                    }
                }
                RESET => {
                    let id = r.number().ok_or(Bad)?;
                    // Its data may still arrive, and must not open it then.
                    self.admit(id)?;
                    self.end(id);
                }
                DATA | DATA_END => {
                    let (id, from, len) = (r.number().ok_or(Bad)?, r.number().ok_or(Bad)?, r.number().ok_or(Bad)?);
                    let data = r.take(usize::try_from(len).map_err(|_| Bad)?).ok_or(Bad)?;
                    self.read_data(id, from, data, kind == DATA_END)?;
                }
                _ => return Err(Bad),
            }
        }
        let newest = self.seen.iter_back().next().map_or(0, |r| r.1);
        self.seen.insert(number, number + 1);
        if self.seen.len() > MAX_ACK_RANGES {
            self.seen.forget_oldest();
        }
        if number >= newest {
            self.newest_at = now;
        }
        if answer {
            self.unacknowledged += 1;
            if number != newest || self.unacknowledged >= ACK_EVERY {
                self.ack_now = true;
            } else {
                self.ack_at.get_or_insert(now + ACK_DELAY);
            }
        }
        Ok(())
    }

    /// Every kind of frame opens the stream it names, whichever comes first.
    fn admit(&mut self, id: u64) -> Result<(), Bad> {
        if self.opened.contains(id) {
            return Ok(());
        }
        if !self.accepts || id > 1 << 40 || self.opened.len() > MAX_GAPS || self.too_many_resets() {
            return Err(Bad);
        }
        self.opened.insert(id, id + 1);
        if self.streams.len() >= MAX_ACCEPTED {
            self.reset(id);
        } else {
            self.streams.insert(id, Stream::new(self.options.receive as u64));
            self.accepted.push_back(id);
        }
        Ok(())
    }

    fn read_data(&mut self, id: u64, from: u64, data: &[u8], last: bool) -> Result<(), Bad> {
        self.admit(id)?;
        if !self.streams.contains_key(&id) && self.too_many_resets() {
            return Err(Bad);
        }
        let Some(s) = self.streams.get_mut(&id) else {
            self.reset(id);
            return Ok(());
        };
        if s.dead {
            return Ok(());
        }
        let to = from + data.len() as u64;
        let known = s.have.iter_back().next().map_or(s.read, |r| r.1);
        if to > s.granted || s.end.is_some_and(|e| to > e || last && to != e) || last && to < known {
            // Breaks the rules of this protocol.
            self.cancel(id);
            return Ok(());
        }
        if last {
            s.end = Some(to);
        }
        if s.owned && to > s.read {
            let start = from.max(s.read);
            let data = &data[(start - from) as usize..];
            let at = (start - s.read) as usize;
            if s.data.len() < at + data.len() {
                s.data.resize(at + data.len(), 0);
            }
            let (a, b) = s.data.as_mut_slices();
            let k = a.len().saturating_sub(at).min(data.len());
            if k > 0 {
                a[at..at + k].copy_from_slice(&data[..k]);
            }
            if k < data.len() {
                let at = at + k - a.len();
                b[at..at + data.len() - k].copy_from_slice(&data[k..]);
            }
            s.have.insert(start, to);
            if s.have.len() > MAX_GAPS {
                // Not acknowledged, so it comes again when there is order.
                s.have.remove(start, to);
                return Err(Bad);
            }
        }
        if (s.ready() > 0 || s.complete())
            && let Some(w) = s.reader.take()
        {
            w.wake();
        }
        Ok(())
    }

    fn read_ack(&mut self, now: Duration, r: &mut Reader<'_>) -> Result<(), Bad> {
        let largest = r.number().ok_or(Bad)?;
        let delay = Duration::from_micros(r.number().ok_or(Bad)?);
        let more = r.number().ok_or(Bad)?;
        if largest >= self.next || more > MAX_ACK_RANGES as u64 {
            return Err(Bad);
        }
        let mut news = false;
        let mut to = largest + 1;
        for i in 0..=more {
            if i > 0 {
                to = to.checked_sub(r.number().ok_or(Bad)?).ok_or(Bad)?;
            }
            let from = to.checked_sub(r.number().ok_or(Bad)?).ok_or(Bad)?;
            while let Some((&n, _)) = self.flight.range(from..to).next() {
                let Some(f) = self.flight.remove(&n) else { break };
                news = true;
                if n == largest {
                    self.measure(now.saturating_sub(f.at), delay);
                }
                for item in f.items {
                    self.arrived(item);
                }
            }
            to = from;
        }
        if news {
            self.probes = 0;
        }
        self.largest_acked = self.largest_acked.max(Some(largest));
        self.find_losses(now);
        Ok(())
    }

    fn measure(&mut self, raw: Duration, delay: Duration) {
        self.fastest = self.fastest.min(raw);
        let delay = delay.min(ACK_DELAY * 4);
        let rtt = if raw >= self.fastest.saturating_add(delay) { raw - delay } else { raw };
        self.latest = rtt;
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(s) => {
                self.rttvar = (self.rttvar * 3 + s.abs_diff(rtt)) / 4;
                self.srtt = Some((s * 7 + rtt) / 8);
            }
        }
    }

    fn arrived(&mut self, item: Item) {
        if let Item::Reset(id) = item {
            self.told.remove(&id);
        }
        let Item::Data { id, from, to, fin } = item else { return };
        let Some(s) = self.streams.get_mut(&id) else { return };
        if s.dead {
            return;
        }
        s.again.remove(from, to);
        s.arrived.insert(from.max(s.acked), to);
        if let Some((a, b)) = s.arrived.first().filter(|r| r.0 <= s.acked) {
            let n = (b - s.acked) as usize;
            s.out.drain(..n);
            s.acked = b;
            s.arrived.remove(a, b);
            self.buffered -= n;
            if n > 0 {
                self.wake_writers();
            }
        }
        if let Some(s) = self.streams.get_mut(&id).filter(|_| fin) {
            s.fin = Fin::Arrived;
        }
        self.tidy(id);
    }

    fn lost(&mut self, number: u64) {
        let Some(f) = self.flight.remove(&number) else { return };
        for item in f.items {
            match item {
                Item::Reset(id) => {
                    self.told.remove(&id);
                    self.resets.insert(id);
                }
                Item::Window(id) => {
                    if let Some(s) = self.streams.get_mut(&id).filter(|s| s.end.is_none() && !s.dead) {
                        s.grant = true;
                    }
                }
                Item::Data { id, from, to, fin } => {
                    let Some(s) = self.streams.get_mut(&id).filter(|s| !s.dead) else { continue };
                    s.again.insert(from.max(s.acked), to);
                    for (a, b) in s.arrived.iter() {
                        s.again.remove(a, b);
                    }
                    if fin && s.fin == Fin::Sent {
                        s.fin = Fin::Due;
                    }
                }
            }
        }
    }

    fn find_losses(&mut self, now: Duration) {
        self.loss_at = None;
        let Some(largest) = self.largest_acked else { return };
        let patience = (self.srtt.unwrap_or(FIRST_RTT).max(self.latest) * 9 / 8).max(Duration::from_millis(1));
        let mut lost = vec![];
        for (&n, f) in self.flight.range(..largest) {
            if n + REORDER <= largest || now >= f.at + patience {
                lost.push(n);
            } else {
                self.loss_at = Some(f.at + patience);
                break;
            }
        }
        for n in lost {
            self.lost(n);
        }
    }

    fn probe_at(&self) -> Option<Duration> {
        if self.flight.is_empty() {
            return None;
        }
        let base = self.srtt.unwrap_or(FIRST_RTT) + (self.rttvar * 4).max(Duration::from_millis(1)) + ACK_DELAY;
        Some(self.last_sent + (base * 2u32.pow(self.probes.min(10))).min(LONGEST_PROBE.max(base)))
    }

    /// Runs the timers. Returns the time at which to call again.
    pub fn poll(&mut self, now: Duration) -> Option<Duration> {
        if self.closed {
            return None;
        }
        if self.loss_at.is_some_and(|t| now >= t) {
            self.find_losses(now);
        }
        if self.loss_at.is_none() && self.probe_at().is_some_and(|t| now >= t) {
            // Silence. Send the oldest data again to provoke an answer.
            self.probes += 1;
            self.last_sent = now;
            let oldest: Vec<u64> = self.flight.keys().take(2).copied().collect();
            for n in oldest {
                self.lost(n);
            }
        }
        [self.loss_at.or_else(|| self.probe_at()), self.ack_at.filter(|_| !self.ack_now)].into_iter().flatten().min()
    }

    /// Builds the next packet, if there is anything to say. It starts with
    /// `head` free bytes and stays `spare` bytes below the full size.
    pub fn pop(&mut self, now: Duration, head: usize, spare: usize) -> Option<Vec<u8>> {
        if self.closed {
            return None;
        }
        let mut p = Vec::with_capacity(head + MAX_PACKET);
        p.resize(head, 0);
        put(&mut p, self.next);
        let max = head + MAX_PACKET - spare;
        let news = self.unacknowledged > 0;
        if news {
            self.put_ack(&mut p, now);
        }
        let mut items = vec![];
        if self.flight.len() < MAX_FLIGHT {
            self.put_resets(&mut p, max, &mut items);
            self.put_windows(&mut p, max, &mut items);
            self.put_data(&mut p, max, &mut items);
        }
        if items.is_empty() && !(news && (self.ack_now || self.ack_at.is_some_and(|t| now >= t))) {
            return None;
        }
        if news {
            self.unacknowledged = 0;
            self.ack_now = false;
            self.ack_at = None;
        }
        if !items.is_empty() {
            self.flight.insert(self.next, Flight { at: now, items });
            self.last_sent = now;
        }
        self.next += 1;
        Some(p)
    }

    fn put_ack(&self, p: &mut Vec<u8>, now: Duration) {
        let mut all = self.seen.iter_back();
        let Some((mut low, high)) = all.next() else { return };
        p.push(ACK);
        put(p, high - 1);
        put(p, now.saturating_sub(self.newest_at).as_micros() as u64);
        put(p, self.seen.len() as u64 - 1);
        put(p, high - low);
        for (a, b) in all {
            put(p, low - b);
            put(p, b - a);
            low = a;
        }
    }

    fn put_resets(&mut self, p: &mut Vec<u8>, max: usize, items: &mut Vec<Item>) {
        while p.len() + 9 <= max
            && let Some(id) = self.resets.pop_first()
        {
            self.told.insert(id);
            p.push(RESET);
            put(p, id);
            items.push(Item::Reset(id));
        }
    }

    fn put_windows(&mut self, p: &mut Vec<u8>, max: usize, items: &mut Vec<Item>) {
        for (&id, s) in self.streams.iter_mut().filter(|(_, s)| s.grant) {
            if p.len() + 17 > max {
                break;
            }
            s.grant = false;
            p.push(WINDOW);
            put(p, id);
            put(p, s.granted);
            items.push(Item::Window(id));
        }
    }

    /// Fills the packet with data, one stream after the other. The stream that
    /// comes after the last sender starts.
    fn put_data(&mut self, p: &mut Vec<u8>, max: usize, items: &mut Vec<Item>) {
        let ids: Vec<u64> = self.streams.range(self.turn + 1..).chain(self.streams.range(..=self.turn)).map(|(id, _)| *id).collect();
        let mut first = None;
        for id in ids {
            let Some(s) = self.streams.get_mut(&id).filter(|s| !s.dead) else { continue };
            loop {
                // Kind, stream, offset and length take 19 bytes at most.
                let Some(room) = max.checked_sub(p.len() + 19).filter(|r| *r > 0) else { return self.turn = first.unwrap_or(self.turn) };
                let total = s.total();
                let (from, to) = match s.again.first() {
                    Some((a, b)) => (a, b.min(a + room as u64)),
                    None => (s.sent, total.min(s.limit).min(s.sent + room as u64).max(s.sent)),
                };
                let fin = to == total && matches!(s.fin, Fin::Due | Fin::Sent);
                if from == to && !(fin && s.fin == Fin::Due) {
                    break;
                }
                p.push(if fin { DATA_END } else { DATA });
                put(p, id);
                put(p, from);
                put(p, to - from);
                let (a, b) = s.out.as_slices();
                let (x, y) = ((from - s.acked) as usize, (to - s.acked) as usize);
                p.extend_from_slice(&a[x.min(a.len())..y.min(a.len())]);
                p.extend_from_slice(&b[x.saturating_sub(a.len())..y.saturating_sub(a.len())]);
                s.again.remove(from, to);
                s.sent = s.sent.max(to);
                if fin {
                    s.fin = Fin::Sent;
                }
                items.push(Item::Data { id, from, to, fin });
                first.get_or_insert(id);
            }
        }
        self.turn = first.unwrap_or(self.turn);
    }

    /// Streams that still exist, for tests.
    #[cfg(test)]
    pub fn live(&self) -> usize {
        self.streams.len()
    }

    /// Entries in all the lists that the other end can make longer.
    #[cfg(test)]
    pub fn remembered(&self) -> usize {
        let streams = self.streams.values().map(|s| 1 + s.have.len() + s.arrived.len() + s.again.len());
        self.flight.values().map(|f| 1 + f.items.len()).sum::<usize>()
            + streams.sum::<usize>()
            + self.resets.len()
            + self.told.len()
            + self.opened.len()
            + self.seen.len()
            + self.accepted.len()
    }

    #[cfg(test)]
    pub fn idle(&self) -> bool {
        self.flight.is_empty() && self.resets.is_empty() && self.buffered == 0
    }
}
