// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Numbers and ranges. The encoding of numbers is QUIC's (RFC 9000, 16).

pub fn put(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Reads from the front of a packet. `None` once it is too short.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    pub fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn number(&mut self) -> Option<u64> {
        let first = *self.0.first()?;
        let b = self.take(1 << (first >> 6))?;
        Some(b[1..].iter().fold(u64::from(first & 0x3f), |v, x| v << 8 | u64::from(*x)))
    }
}

/// Sorted half-open ranges that neither overlap nor touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    pub fn insert(&mut self, from: u64, to: u64) {
        if from >= to {
            return;
        }
        let i = self.0.partition_point(|r| r.1 < from);
        let j = self.0.partition_point(|r| r.0 <= to);
        if i < j {
            self.0[i] = (self.0[i].0.min(from), self.0[j - 1].1.max(to));
            self.0.drain(i + 1..j);
        } else {
            self.0.insert(i, (from, to));
        }
    }

    pub fn remove(&mut self, from: u64, to: u64) {
        let i = self.0.partition_point(|r| r.1 <= from);
        let j = self.0.partition_point(|r| r.0 < to);
        if from >= to || i >= j {
            return;
        }
        let (a, b) = (self.0[i].0, self.0[j - 1].1);
        let keep = [(a, from), (to, b)].into_iter().filter(|r| r.0 < r.1);
        self.0.splice(i..j, keep);
    }

    pub fn first(&self) -> Option<(u64, u64)> {
        self.0.first().copied()
    }

    pub fn contains(&self, v: u64) -> bool {
        let i = self.0.partition_point(|r| r.1 <= v);
        self.0.get(i).is_some_and(|r| r.0 <= v)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Newest first.
    pub fn iter_back(&self) -> impl Iterator<Item = (u64, u64)> {
        self.0.iter().rev().copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> {
        self.0.iter().copied()
    }

    pub fn forget_oldest(&mut self) {
        self.0.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_have_quic_sizes() {
        for (v, n) in [(0, 1), (63, 1), (64, 2), (16_383, 2), (16_384, 4), ((1 << 30) - 1, 4), (1 << 30, 8), ((1 << 62) - 1, 8)] {
            let mut b = vec![];
            put(&mut b, v);
            assert_eq!((b.len(), Reader(&b).number()), (n, Some(v)));
            assert_eq!(Reader(&b[..n - 1]).number(), None);
        }
        // The examples of RFC 9000, A.1.
        assert_eq!(Reader(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]).number(), Some(151_288_809_941_952_652));
        assert_eq!(Reader(&[0x9d, 0x7f, 0x3e, 0x7d]).number(), Some(494_878_333));
        assert_eq!(Reader(&[0x7b, 0xbd]).number(), Some(15_293));
    }

    /// Compares every operation with a plain list of booleans.
    #[test]
    fn ranges_match_a_bitmap() {
        let mut seed = 1u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        for _ in 0..400 {
            let (mut r, mut map) = (Ranges::default(), [false; 40]);
            for _ in 0..60 {
                let (a, b) = (next(40), next(41));
                let add = next(3) > 0;
                if add {
                    r.insert(a, b)
                } else {
                    r.remove(a, b)
                }
                for i in a..b.max(a) {
                    map[i as usize] = add;
                }
                for (i, v) in map.iter().enumerate() {
                    assert_eq!(r.contains(i as u64), *v);
                }
                assert!(r.0.windows(2).all(|w| w[0].1 < w[1].0) && r.0.iter().all(|x| x.0 < x.1), "{r:?}");
            }
        }
    }
}
