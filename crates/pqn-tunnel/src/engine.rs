// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The only file that touches BoringTun. One instance lives for one epoch:
//! one pre-shared key, one handshake, one pair of transport keys. Its internal
//! timers are not used; `pqn-epoch` is the only clock.

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use pqn_proto::{Code, TunnelPsk};

const TYPE_START: [u8; 4] = [1, 0, 0, 0];
const TYPE_ANSWER: [u8; 4] = [2, 0, 0, 0];
const TYPE_DATA: [u8; 4] = [4, 0, 0, 0];
/// The engine carries nothing but IP packets, and finds the end of a padded
/// one by its length field. So every packet starts with an IPv4 header that
/// says only that: version, length, and protocol 253, which RFC 3692 sets
/// aside for uses like this. No system ever sees or routes it.
pub const HEADER: usize = 20;
const PROTOCOL: u8 = 253;
/// Size of every full packet with its header. With `OVERHEAD` it fits into a
/// QUIC datagram on any path that can carry QUIC at all (1,200 bytes).
pub const INNER_MTU: usize = HEADER + crate::streams::MAX_PACKET;
/// Header and authentication tag added to every packet.
pub const OVERHEAD: usize = 32;

pub struct EpochKeys {
    tunn: Box<Tunn>,
    index: u32,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Seen before, or older than the 1,024-packet window.
    Replay,
    /// Anything else: forged, damaged or malformed.
    Invalid,
}

/// The 24-bit key-set index a data packet is addressed to. `None` for any
/// other kind of message: datagrams carry data packets only.
pub fn receiver_index(d: &[u8]) -> Option<u32> {
    (d.len() >= OVERHEAD && d[..4] == TYPE_DATA).then(|| u32::from_le_bytes([d[4], d[5], d[6], d[7]]) >> 8)
}

/// A random index that is not in use.
pub(crate) fn fresh_index(used: impl Fn(u32) -> bool) -> u32 {
    loop {
        let i = u32::from_le_bytes(crate::random()) >> 8;
        if !used(i) {
            return i;
        }
    }
}

impl EpochKeys {
    fn new(me: &[u8; 32], peer: &[u8; 32], psk: &TunnelPsk, epoch: u64, index: u32) -> Self {
        let tunn = Tunn::new(StaticSecret::from(*me), PublicKey::from(*peer), Some(*psk.bytes()), None, index, None);
        Self { tunn: Box::new(tunn), index, epoch }
    }

    /// Client: creates the instance and its handshake message.
    pub fn start(me: &[u8; 32], peer: &[u8; 32], psk: &TunnelPsk, epoch: u64, index: u32) -> Result<(Self, Vec<u8>), Code> {
        let mut k = Self::new(me, peer, psk, epoch, index);
        let mut buf = [0u8; 256];
        match k.tunn.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(m) => {
                let m = m.to_vec();
                Ok((k, m))
            }
            _ => Err(Code::TunnelAuth),
        }
    }

    /// Edge: answers the client's handshake message.
    pub fn accept(me: &[u8; 32], peer: &[u8; 32], psk: &TunnelPsk, epoch: u64, index: u32, msg: &[u8]) -> Result<(Self, Vec<u8>), Code> {
        if !msg.starts_with(&TYPE_START) {
            return Err(Code::TunnelAuth);
        }
        let mut k = Self::new(me, peer, psk, epoch, index);
        let mut buf = [0u8; 256];
        match k.tunn.decapsulate(None, msg, &mut buf) {
            TunnResult::WriteToNetwork(m) => {
                let m = m.to_vec();
                Ok((k, m))
            }
            _ => Err(Code::TunnelAuth),
        }
    }

    /// Client: reads the edge's answer. A wrong pre-shared key fails here.
    pub fn finish(&mut self, msg: &[u8]) -> Result<(), Code> {
        // The engine takes an empty message for a question and is happy.
        if !msg.starts_with(&TYPE_ANSWER) {
            return Err(Code::TunnelAuth);
        }
        let mut buf = [0u8; 256];
        match self.tunn.decapsulate(None, msg, &mut buf) {
            TunnResult::WriteToNetwork(_) => Ok(()),
            _ => Err(Code::TunnelAuth),
        }
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    /// Encrypts a packet whose first `HEADER` bytes are still free, padded to
    /// `size`. An empty packet only proves that the keys work.
    pub fn seal<'a>(&mut self, packet: &mut Vec<u8>, size: usize, out: &'a mut [u8]) -> Option<&'a [u8]> {
        if !packet.is_empty() {
            let len = u16::try_from(packet.len()).ok()?;
            packet[..HEADER].fill(0);
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            packet[9] = PROTOCOL;
            packet.resize(size.max(packet.len()), 0);
        }
        match self.tunn.encapsulate(packet, out) {
            TunnResult::WriteToNetwork(d) if d.starts_with(&TYPE_DATA) => Some(d),
            _ => None,
        }
    }

    /// Decrypts one data packet and takes off header and padding. `None` is an
    /// empty packet.
    pub fn open<'a>(&mut self, d: &[u8], out: &'a mut [u8]) -> Result<Option<&'a [u8]>, OpenError> {
        if receiver_index(d).is_none() {
            return Err(OpenError::Invalid);
        }
        match self.tunn.decapsulate(None, d, out) {
            TunnResult::WriteToTunnelV4(p, _) if p[0] == 0x45 && p[9] == PROTOCOL => Ok(Some(&p[HEADER..])),
            TunnResult::Done => Ok(None),
            TunnResult::Err(WireGuardError::DuplicateCounter | WireGuardError::InvalidCounter) => Err(OpenError::Replay),
            _ => Err(OpenError::Invalid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(psk_c: u8, psk_s: u8) -> Result<(EpochKeys, EpochKeys), Code> {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let public = |s: &[u8; 32]| PublicKey::from(&StaticSecret::from(*s)).to_bytes();
        let (mut c, m1) = EpochKeys::start(&a, &public(&b), &TunnelPsk::for_tests([psk_c; 32]), 0, 7)?;
        let (s, m2) = EpochKeys::accept(&b, &public(&a), &TunnelPsk::for_tests([psk_s; 32]), 0, 9, &m1)?;
        assert_eq!((m1.len(), m2.len()), (148, 92));
        c.finish(&m2)?;
        Ok((c, s))
    }

    fn packet(len: usize, id: u8) -> Vec<u8> {
        let mut p = vec![0u8; HEADER + len];
        p[30] = id;
        p
    }

    #[test]
    fn a_wrong_pre_shared_key_fails_the_handshake() {
        assert!(pair(5, 5).is_ok());
        assert_eq!(pair(5, 6).err(), Some(Code::TunnelAuth));
    }

    #[test]
    fn empty_and_misplaced_messages_are_refused() {
        let (mut c, m1) = EpochKeys::start(&[1; 32], &[2; 32], &TunnelPsk::for_tests([5; 32]), 0, 7).unwrap();
        let mut out = [0u8; 2048];
        for m in [&[][..], &m1, &[4, 0, 0, 0], &[2, 0, 0, 0]] {
            assert_eq!(c.finish(m), Err(Code::TunnelAuth));
            assert_eq!(c.open(m, &mut out), Err(OpenError::Invalid));
        }
        assert!(c.seal(&mut packet(60, 1), 0, &mut out).is_none(), "nothing leaves before the handshake is done");
        assert!(EpochKeys::accept(&[2; 32], &[1; 32], &TunnelPsk::for_tests([5; 32]), 0, 9, &[]).is_err());
    }

    #[test]
    fn data_padding_replay_and_damage() {
        let (mut c, mut s) = pair(5, 5).unwrap();
        let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
        let d = c.seal(&mut packet(100, 1), 512, &mut a).unwrap().to_vec();
        assert_eq!((d.len(), receiver_index(&d)), (512 + OVERHEAD, Some(9)));
        assert_eq!(s.open(&d, &mut b).unwrap(), Some(&packet(100, 1)[HEADER..]));
        assert_eq!(s.open(&d, &mut b), Err(OpenError::Replay));
        let mut d2 = c.seal(&mut packet(100, 1), 0, &mut a).unwrap().to_vec();
        assert_eq!(d2.len(), HEADER + 100 + OVERHEAD);
        d2[40] ^= 1;
        assert_eq!(s.open(&d2, &mut b), Err(OpenError::Invalid));
        // An empty packet confirms keys and carries nothing.
        let d = c.seal(&mut vec![], 512, &mut a).unwrap().to_vec();
        assert_eq!((d.len(), s.open(&d, &mut b)), (OVERHEAD, Ok(None)));
    }

    #[test]
    fn packets_older_than_the_window_are_dropped() {
        let (mut c, mut s) = pair(5, 5).unwrap();
        let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
        let all: Vec<_> = (0..2000).map(|_| c.seal(&mut packet(60, 0), 0, &mut a).unwrap().to_vec()).collect();
        assert!(s.open(&all[1999], &mut b).is_ok());
        assert!(s.open(&all[1999 - 900], &mut b).is_ok());
        assert_eq!(s.open(&all[1999 - 1100], &mut b), Err(OpenError::Replay));
    }

    #[test]
    fn only_data_packets_have_an_index() {
        assert_eq!(receiver_index(&[]), None);
        assert_eq!(receiver_index(&[1; 148]), None);
        assert_eq!(receiver_index(&[4, 0, 0, 1, 0, 0, 0, 0]), None);
    }
}
