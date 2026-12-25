// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

/// How inner packets are padded. Part of the authenticated header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Padding {
    #[default]
    Off = 0,
    Bucket = 1,
    Full = 2,
}

impl Padding {
    pub fn from_byte(b: u8) -> Option<Self> {
        [Padding::Off, Padding::Bucket, Padding::Full].into_iter().find(|p| *p as u8 == b)
    }

    /// Length after padding a packet of `len` bytes, never above `max`.
    pub fn padded(self, len: usize, max: usize) -> usize {
        match self {
            Padding::Off => len,
            Padding::Bucket => [256, 512].into_iter().find(|b| len <= *b).unwrap_or(max).min(max).max(len),
            Padding::Full => max.max(len),
        }
    }
}
