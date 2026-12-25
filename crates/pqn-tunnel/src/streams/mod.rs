// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Byte streams through the tunnel, one for each connection to the site.

mod core;
#[cfg(test)]
mod simulation;
mod wire;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use self::core::Core;
pub use self::core::MAX_PACKET;

/// Buffer sizes. They are upper limits; memory is used only as needed.
#[derive(Clone, Copy, Debug)]
pub struct StreamOptions {
    /// Bytes one stream may have on the way to us.
    pub receive: usize,
    /// Unacknowledged bytes one stream may hold.
    pub send: usize,
    /// The same for all streams of a session together.
    pub send_total: usize,
}

impl StreamOptions {
    /// A browser mostly downloads.
    pub const CLIENT: Self = Self { receive: 1024 * 1024, send: 256 * 1024, send_total: 1024 * 1024 };
    pub const EDGE: Self = Self { receive: 128 * 1024, send: 1024 * 1024, send_total: 4 * 1024 * 1024 };
}

/// All streams of one session.
pub struct Streams {
    core: Mutex<Core>,
    start: Instant,
    kick: Notify,
    arrival: Notify,
}

impl Streams {
    fn new(options: StreamOptions, accepts: bool) -> Arc<Self> {
        Arc::new(Self { core: Mutex::new(Core::new(options, accepts)), start: Instant::now(), kick: Notify::new(), arrival: Notify::new() })
    }

    pub fn client(options: StreamOptions) -> Arc<Self> {
        Self::new(options, false)
    }

    pub fn edge(options: StreamOptions) -> Arc<Self> {
        Self::new(options, true)
    }

    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hands in what came out of the tunnel.
    pub fn push(&self, packet: &[u8]) {
        let mut core = self.lock();
        // A malformed packet is dropped like one that never arrived.
        let _ = core.push(self.start.elapsed(), packet);
        if core.has_arrivals() {
            self.arrival.notify_one();
        }
    }

    /// Takes the next packet for the tunnel, with `head` empty bytes in front
    /// and `spare` bytes below the full size.
    pub fn pop(&self, head: usize, spare: usize) -> Option<Vec<u8>> {
        self.lock().pop(self.start.elapsed(), head, spare)
    }

    /// Runs the timers and returns how long the next one takes.
    pub fn poll(&self) -> Option<Duration> {
        let now = self.start.elapsed();
        self.lock().poll(now).map(|t| t.saturating_sub(now))
    }

    /// Completes when a stream has something new to send.
    pub async fn kicked(&self) {
        self.kick.notified().await;
    }

    /// Ends every stream. Readers and writers see an error.
    pub fn shut_down(&self) {
        self.lock().close();
    }

    /// Opens a stream to the site. This costs no round trip.
    pub fn open(self: &Arc<Self>) -> io::Result<Stream> {
        let id = self.lock().open()?;
        Ok(Stream { streams: self.clone(), id })
    }

    /// The next stream the other end opened. Safe to cancel.
    pub async fn accept(self: &Arc<Self>) -> Stream {
        loop {
            let id = self.lock().accept();
            if let Some(id) = id {
                return Stream { streams: self.clone(), id };
            }
            self.arrival.notified().await;
        }
    }
}

/// One connection through the tunnel.
pub struct Stream {
    streams: Arc<Streams>,
    id: u64,
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut core = self.streams.lock();
        let r = core.read(self.id, buf.initialize_unfilled(), cx.waker());
        let grant = core.grants_window(self.id);
        drop(core);
        if grant {
            self.streams.kick.notify_one();
        }
        r.map_ok(|n| buf.advance(n))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let r = self.streams.lock().write(self.id, data, cx.waker());
        if r.is_ready() {
            self.streams.kick.notify_one();
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.streams.lock().finish(self.id);
        self.streams.kick.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.streams.lock().release(self.id);
        self.streams.kick.notify_one();
    }
}
