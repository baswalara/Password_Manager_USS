//! Memory-locked storage for 256-bit keys.
//!
//! Keys (the vault data key and the wrapping keys) are kept in one small,
//! page-aligned pool that is
//! * **locked into RAM** (`mlock` / `VirtualLock`) so it is never written to
//!   swap or the hibernation file, and
//! * **excluded from core dumps** on Linux (`MADV_DONTDUMP`).
//!
//! The pool is allocated once and lives for the whole process; slots are
//! zeroized when a key is dropped and then reused. If the OS refuses to lock
//! the pages (memory-lock limits), the pool still works but
//! [`memory_locking_active`] reports `false`; if the pool is full or cannot be
//! allocated, callers fall back to ordinary zeroizing heap memory.
//!
//! This is the only module of `aegis-crypto` that contains `unsafe` code
//! (raw access to the pool); every block documents why it is sound.

#![allow(unsafe_code)]

use std::ptr::NonNull;
use std::sync::{Mutex, OnceLock, PoisonError};

use zeroize::Zeroize;

use crate::KEY_LEN;

/// Pool size: 4 pages, room for 512 keys (a session needs fewer than 10).
const POOL_BYTES: usize = 16 * 1024;
const SLOTS: usize = POOL_BYTES / KEY_LEN;

struct Pool {
    /// Owns the page-aligned mapping. Never dropped (stored in a static).
    _alloc: region::Allocation,
    base: NonNull<u8>,
    free: Vec<u16>,
    locked: bool,
}

// SAFETY: `Pool` is only ever accessed through the `Mutex` below; the raw
// pointer refers to a private mapping owned by `_alloc` that lives for the
// rest of the process.
unsafe impl Send for Pool {}

static POOL: OnceLock<Option<Mutex<Pool>>> = OnceLock::new();

fn pool() -> Option<&'static Mutex<Pool>> {
    POOL.get_or_init(|| {
        let mut alloc = region::alloc(POOL_BYTES, region::Protection::READ_WRITE).ok()?;
        let base = NonNull::new(alloc.as_mut_ptr::<u8>())?;
        let locked = match region::lock(base.as_ptr(), POOL_BYTES) {
            Ok(guard) => {
                // Keep the pages locked for the lifetime of the process.
                std::mem::forget(guard);
                true
            }
            Err(_) => false,
        };
        #[cfg(target_os = "linux")]
        // SAFETY: `base` is the start of a private mapping of exactly
        // POOL_BYTES bytes; MADV_DONTDUMP only changes core-dump behaviour.
        unsafe {
            libc::madvise(base.as_ptr().cast(), POOL_BYTES, libc::MADV_DONTDUMP);
        }
        let free = (0..u16::try_from(SLOTS).ok()?).rev().collect();
        Some(Mutex::new(Pool { _alloc: alloc, base, free, locked }))
    })
    .as_ref()
}

/// True if keys are being kept in memory that is locked into RAM.
pub fn memory_locking_active() -> bool {
    pool().is_some_and(|p| p.lock().unwrap_or_else(PoisonError::into_inner).locked)
}

/// Exclusive ownership of one zero-initialised key slot in the pool.
pub(crate) struct LockedSlot {
    index: u16,
    ptr: NonNull<[u8; KEY_LEN]>,
}

// SAFETY: a slot is handed out to exactly one `LockedSlot` at a time (its
// index is removed from the free list until `Drop` returns it), so the memory
// behind `ptr` is never aliased; moving or sharing the handle across threads
// is like moving or sharing a `Box<[u8; KEY_LEN]>`.
unsafe impl Send for LockedSlot {}
// SAFETY: see `Send`; shared access only reads through `&self`.
unsafe impl Sync for LockedSlot {}

impl LockedSlot {
    /// Takes a free slot, or `None` if the pool is unavailable or full.
    pub(crate) fn alloc() -> Option<Self> {
        let pool = pool()?;
        let mut guard = pool.lock().unwrap_or_else(PoisonError::into_inner);
        let index = guard.free.pop()?;
        // SAFETY: index < SLOTS, so the offset stays inside the POOL_BYTES
        // mapping; the mapping is page-aligned, so every 32-byte slot is
        // suitably aligned for `[u8; 32]` (alignment 1).
        let ptr = unsafe { guard.base.as_ptr().add(usize::from(index) * KEY_LEN) }.cast::<[u8; KEY_LEN]>();
        let ptr = NonNull::new(ptr)?;
        drop(guard);
        let mut slot = LockedSlot { index, ptr };
        slot.as_mut().zeroize(); // slots are zeroized on release; be defensive
        Some(slot)
    }

    pub(crate) fn as_ref(&self) -> &[u8; KEY_LEN] {
        // SAFETY: `ptr` points to our exclusively owned, initialised slot,
        // valid for the lifetime of the process (see `LockedSlot` safety).
        unsafe { self.ptr.as_ref() }
    }

    pub(crate) fn as_mut(&mut self) -> &mut [u8; KEY_LEN] {
        // SAFETY: as in `as_ref`; `&mut self` guarantees exclusive access.
        unsafe { self.ptr.as_mut() }
    }
}

impl Drop for LockedSlot {
    fn drop(&mut self) {
        self.as_mut().zeroize();
        if let Some(pool) = pool() {
            pool.lock().unwrap_or_else(PoisonError::into_inner).free.push(self.index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_unique_zeroed_and_wiped_on_release() {
        let mut a = LockedSlot::alloc().expect("pool available");
        let b = LockedSlot::alloc().expect("pool available");
        assert_ne!(a.ptr, b.ptr);
        assert_eq!(a.as_ref(), &[0u8; KEY_LEN]);
        a.as_mut().copy_from_slice(&[0xAB; KEY_LEN]);
        let (index, ptr) = (a.index, a.ptr);
        drop(a);
        // Inspect the released slot under the pool lock, unless another test
        // thread has already re-allocated it.
        let guard = pool().unwrap().lock().unwrap();
        if guard.free.contains(&index) {
            // SAFETY: the pool mapping lives for the whole process and the slot
            // is free (nobody else can write it while we hold the lock).
            let bytes = unsafe { ptr.as_ref() };
            assert_eq!(bytes, &[0u8; KEY_LEN], "released slot was not wiped");
        }
    }

    #[test]
    fn pool_locks_memory_where_the_os_allows_it() {
        // RLIMIT_MEMLOCK is at least 64 KiB on every supported Linux; the pool is 16 KiB.
        #[cfg(target_os = "linux")]
        assert!(memory_locking_active(), "mlock of the key pool failed");
        let _ = memory_locking_active();
    }
}
