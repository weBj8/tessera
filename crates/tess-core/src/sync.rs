//! Safe lock-backend abstraction for the sharded file system core (§1.5, §11.2).
//!
//! `tess-core` stays `no_std` and free of `unsafe`. Embedders supply a
//! [`LockBackend`] implementation:
//! - `tess-kabi` implements it over Linux kernel `struct mutex` and
//!   `struct rw_semaphore` (sleeping locks compatible with `GFP_NOFS`
//!   allocations and `CONFIG_LOCKDEP`);
//! - userspace tests implement it over `std::sync::Mutex` and
//!   `std::sync::RwLock` for multi-threaded concurrency testing;
//! - single-threaded offline tools and unit tests default to [`CellLock`].

use core::cell::{Ref, RefCell, RefMut};
use core::ops::{Deref, DerefMut};

/// Maximum number of same-class locks held simultaneously in ascending
/// order (stays below Linux `MAX_LOCKDEP_SUBCLASSES = 8`).
pub const MAX_NESTED_LOCKS: usize = 7;

/// Lock class identifiers in strictly ascending lock-order (§11.10).
pub mod lock_class {
    pub const TX_COMMIT: u8 = 0;
    pub const ALLOC_STRIPE: u8 = 1;
    pub const CACHE_BUCKET: u8 = 2;
    pub const CACHE_TAG: u8 = 3;
    pub const LOCKS_BUCKET: u8 = 4;
    pub const CACHE_META: u8 = 5;
    pub const QUOTA_SHARD: u8 = 6;
    pub const ALLOC_GLOBAL: u8 = 7;
    pub const JNL_STATE: u8 = 8;
}

/// Sleeping mutual-exclusion lock injected by a [`LockBackend`].
pub trait CoreMutex<T> {
    type Guard<'a>: DerefMut<Target = T>
    where
        Self: 'a,
        T: 'a;

    /// Create a mutex in `class` (one of [`lock_class`]).
    fn new_in(val: T, class: u8) -> Self;

    /// Acquire the lock at default nesting depth 0.
    #[inline]
    fn lock(&self) -> Self::Guard<'_> {
        self.lock_nested(0)
    }

    /// Acquire the lock at explicit `subclass` depth (`0..MAX_NESTED_LOCKS`)
    /// when holding multiple locks of the same class in ascending order.
    fn lock_nested(&self, subclass: u32) -> Self::Guard<'_>;

    /// Exclusive access when the caller already owns `&mut self`.
    fn get_mut(&mut self) -> &mut T;
}

/// Sleeping reader-writer lock injected by a [`LockBackend`].
pub trait CoreRwLock<T> {
    type ReadGuard<'a>: Deref<Target = T>
    where
        Self: 'a,
        T: 'a;
    type WriteGuard<'a>: DerefMut<Target = T>
    where
        Self: 'a,
        T: 'a;

    /// Create an rwlock in `class` (one of [`lock_class`]).
    fn new_in(val: T, class: u8) -> Self;

    /// Acquire shared read access.
    fn read(&self) -> Self::ReadGuard<'_>;

    /// Acquire exclusive write access.
    fn write(&self) -> Self::WriteGuard<'_>;

    /// Exclusive access when the caller already owns `&mut self`.
    fn get_mut(&mut self) -> &mut T;
}

/// Factory for the sleeping synchronization primitives used by [`crate::fs::Fs`].
pub trait LockBackend: 'static {
    type Mutex<T: Send>: CoreMutex<T>;
    type RwLock<T: Send + Sync>: CoreRwLock<T>;
}

/// Single-threaded `no_std` lock backend backed by [`RefCell`].
///
/// Used as the default backend for offline tools and single-threaded unit
/// tests without pulling in `std` or `unsafe`.
#[derive(Debug, Default, Clone, Copy)]
pub struct CellLock;

/// Single-threaded [`CoreMutex`] and [`CoreRwLock`] implementation over [`RefCell`].
#[derive(Debug, Default)]
pub struct CellMutex<T>(RefCell<T>);

impl<T> CoreMutex<T> for CellMutex<T> {
    type Guard<'a>
        = RefMut<'a, T>
    where
        Self: 'a,
        T: 'a;

    #[inline]
    fn new_in(val: T, _class: u8) -> Self {
        Self(RefCell::new(val))
    }

    #[inline]
    fn lock_nested(&self, _subclass: u32) -> Self::Guard<'_> {
        self.0.borrow_mut()
    }

    #[inline]
    fn get_mut(&mut self) -> &mut T {
        self.0.get_mut()
    }
}

impl<T> CoreRwLock<T> for CellMutex<T> {
    type ReadGuard<'a>
        = Ref<'a, T>
    where
        Self: 'a,
        T: 'a;
    type WriteGuard<'a>
        = RefMut<'a, T>
    where
        Self: 'a,
        T: 'a;

    #[inline]
    fn new_in(val: T, _class: u8) -> Self {
        Self(RefCell::new(val))
    }

    #[inline]
    fn read(&self) -> Self::ReadGuard<'_> {
        self.0.borrow()
    }

    #[inline]
    fn write(&self) -> Self::WriteGuard<'_> {
        self.0.borrow_mut()
    }

    #[inline]
    fn get_mut(&mut self) -> &mut T {
        self.0.get_mut()
    }
}

impl LockBackend for CellLock {
    type Mutex<T: Send> = CellMutex<T>;
    type RwLock<T: Send + Sync> = CellMutex<T>;
}
