// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Packets of an authenticated but malicious other end, for both sides.
#![no_main]

use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use futures_util::FutureExt;
use libfuzzer_sys::fuzz_target;
use pqn_tunnel::{Stream, StreamOptions, Streams};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What an application does with its end: reads a little, answers a little,
/// and sometimes lets go.
fn use_stream(s: &mut Stream, how: u8) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut buf = [0u8; 700];
    if how & 1 != 0 {
        let mut b = ReadBuf::new(&mut buf);
        if matches!(Pin::new(&mut *s).poll_read(&mut cx, &mut b), Poll::Ready(Err(_))) {
            return false;
        }
    }
    if how & 2 != 0 && matches!(Pin::new(&mut *s).poll_write(&mut cx, &[7; 900]), Poll::Ready(Err(_))) {
        return false;
    }
    if how & 4 != 0 {
        let _ = Pin::new(&mut *s).poll_shutdown(&mut cx);
    }
    how & 24 != 24
}

fuzz_target!(|data: &[u8]| {
    let Some((side, mut rest)) = data.split_first() else { return };
    let edge = side & 1 == 0;
    let streams = if edge { Streams::edge(StreamOptions::EDGE) } else { Streams::client(StreamOptions::CLIENT) };
    let mut held: Vec<Stream> = vec![];
    if !edge {
        held.extend((0..3).map(|_| streams.open().unwrap()));
    }
    let mut number = 0u8;
    while let [how, len, tail @ ..] = rest {
        let (packet, left) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = left;
        if how & 32 == 0 {
            // Numbered in order, so that it is not dropped as a repetition.
            streams.push(&[&[number & 0x3f], packet].concat());
            number = number.wrapping_add(1);
        } else {
            streams.push(packet);
        }
        while let Some(s) = streams.accept().now_or_never() {
            held.push(s);
        }
        let mut i = 0;
        held.retain_mut(|s| {
            i += 1;
            use_stream(s, how.rotate_left(i))
        });
        streams.poll();
        for _ in 0..50 {
            let Some(p) = streams.pop(20, usize::from(how & 64) * 4) else { break };
            assert!(p.len() <= 20 + 1100);
        }
    }
    streams.shut_down();
});
