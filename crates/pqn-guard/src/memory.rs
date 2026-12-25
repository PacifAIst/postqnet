// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{Ordering, compiler_fence};

/// Overwrites every heap block before giving it back.
///
/// Our own key types wipe themselves, but BoringTun keeps its transport keys
/// in objects that do not. Dropping an epoch frees them, and this allocator
/// makes sure that freeing also erases.
pub struct ZeroOnFree;

/// # Safety
/// `p` must point to `len` writable bytes that nobody else uses.
unsafe fn wipe(p: *mut u8, len: usize) {
    // Volatile, so that the compiler cannot drop writes to memory that is
    // about to be freed. Whole words first, then the rest.
    let words = if (p as usize).is_multiple_of(8) { len / 8 } else { 0 };
    for i in 0..words {
        // SAFETY: inside the block, and aligned as checked above.
        unsafe { p.cast::<u64>().add(i).write_volatile(0) };
    }
    for i in words * 8..len {
        // SAFETY: inside the block.
        unsafe { p.add(i).write_volatile(0) };
    }
    compiler_fence(Ordering::SeqCst);
}

// SAFETY: every call goes to the system allocator with the same layout.
unsafe impl GlobalAlloc for ZeroOnFree {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded from the caller.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded from the caller.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: the caller owns this block of exactly this size.
        unsafe {
            wipe(p, l.size());
            System.dealloc(p, l);
        }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        // The system's realloc could move the block and leave a copy behind.
        // SAFETY: the new layout has a valid alignment and a size the caller
        // vouches for; both blocks are at least as long as what is copied.
        unsafe {
            let q = System.alloc(Layout::from_size_align_unchecked(new, l.align()));
            if !q.is_null() {
                q.copy_from_nonoverlapping(p, l.size().min(new));
                self.dealloc(p, l);
            }
            q
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipes_every_length_and_alignment() {
        for offset in 0..9 {
            for len in 0..70 {
                let mut b = [0xaau8; 96];
                // SAFETY: offset + len is below 96.
                unsafe { wipe(b.as_mut_ptr().add(offset), len) };
                assert!(b[offset..offset + len].iter().all(|x| *x == 0));
                assert!(b[..offset].iter().chain(&b[offset + len..]).all(|x| *x == 0xaa));
            }
        }
    }

    #[test]
    fn growing_and_shrinking_keeps_the_contents() {
        let l = Layout::from_size_align(16, 8).unwrap();
        // SAFETY: ordinary use of the allocator with matching layouts.
        unsafe {
            let p = ZeroOnFree.alloc(l);
            p.write_bytes(7, 16);
            let p = ZeroOnFree.realloc(p, l, 64);
            assert!(std::slice::from_raw_parts(p, 16).iter().all(|b| *b == 7));
            let p = ZeroOnFree.realloc(p, Layout::from_size_align(64, 8).unwrap(), 4);
            assert!(std::slice::from_raw_parts(p, 4).iter().all(|b| *b == 7));
            ZeroOnFree.dealloc(p, Layout::from_size_align(4, 8).unwrap());
        }
    }
}
