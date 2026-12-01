//! Kernel-backed sleeping lock backend for `tess-core` (§11.1, §11.2, §11.10).
//!
//! In the Linux kernel build (`target_os = "none"`), `KernelLock` delegates to
//! C-allocated Linux `struct mutex` (with `lockdep` class keys and
//! `mutex_lock_nested`) and `struct rw_semaphore`. In host builds, it uses
//! `std::sync::{Mutex, RwLock}` so workspace tests exercise real OS threads.

use tess_core::sync::LockBackend;

/// Lock backend wired into [`tess_core::fs::Fs`] by `tess-kabi`.
pub struct KernelLock;

#[cfg(target_os = "none")]
mod imp {
    use core::cell::UnsafeCell;
    use core::ffi::c_void;
    use core::ops::{Deref, DerefMut};

    use tess_core::sync::{CoreMutex, CoreRwLock};

    unsafe extern "C" {
        fn tess_kmutex_alloc(class_id: u32) -> *mut c_void;
        fn tess_kmutex_free(m: *mut c_void);
        fn tess_kmutex_lock_nested(m: *mut c_void, subclass: u32);
        fn tess_kmutex_unlock(m: *mut c_void);

        fn tess_krwsem_alloc(class_id: u32) -> *mut c_void;
        fn tess_krwsem_free(r: *mut c_void);
        fn tess_krwsem_rd_lock(r: *mut c_void);
        fn tess_krwsem_rd_unlock(r: *mut c_void);
        fn tess_krwsem_wr_lock(r: *mut c_void);
        fn tess_krwsem_wr_unlock(r: *mut c_void);
    }

    pub struct KernelMutex<T> {
        raw: *mut c_void,
        data: UnsafeCell<T>,
    }

    // SAFETY: `KernelMutex` serializes access to `T` via Linux `struct mutex`.
    unsafe impl<T: Send> Send for KernelMutex<T> {}
    // SAFETY: `KernelMutex` serializes access to `T` via Linux `struct mutex`.
    unsafe impl<T: Send> Sync for KernelMutex<T> {}

    impl<T> Drop for KernelMutex<T> {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `self.raw` was returned by `tess_kmutex_alloc` and is owned by `self`.
                unsafe { tess_kmutex_free(self.raw) };
            }
        }
    }

    pub struct KernelMutexGuard<'a, T> {
        lock: &'a KernelMutex<T>,
    }

    impl<T> Deref for KernelMutexGuard<'_, T> {
        type Target = T;

        #[inline]
        fn deref(&self) -> &T {
            // SAFETY: mutex is held exclusively for the lifetime of this guard.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> DerefMut for KernelMutexGuard<'_, T> {
        #[inline]
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: mutex is held exclusively for the lifetime of this guard.
            unsafe { &mut *self.lock.data.get() }
        }
    }

    impl<T> Drop for KernelMutexGuard<'_, T> {
        #[inline]
        fn drop(&mut self) {
            // SAFETY: mutex was acquired when constructing this guard.
            unsafe { tess_kmutex_unlock(self.lock.raw) };
        }
    }

    impl<T: Send> CoreMutex<T> for KernelMutex<T> {
        type Guard<'a>
            = KernelMutexGuard<'a, T>
        where
            Self: 'a;

        fn new_in(val: T, class_id: u8) -> Self {
            // SAFETY: C helper allocates and initializes a `struct mutex` in `class_id`.
            let raw = unsafe { tess_kmutex_alloc(u32::from(class_id)) };
            if raw.is_null() {
                crate::kernel::oom();
            }
            Self {
                raw,
                data: UnsafeCell::new(val),
            }
        }

        #[inline]
        fn lock_nested(&self, subclass: u32) -> Self::Guard<'_> {
            // SAFETY: `self.raw` is a live initialized Linux `struct mutex`.
            unsafe { tess_kmutex_lock_nested(self.raw, subclass.min(7)) };
            KernelMutexGuard { lock: self }
        }

        #[inline]
        fn get_mut(&mut self) -> &mut T {
            self.data.get_mut()
        }
    }

    pub struct KernelRwLock<T> {
        raw: *mut c_void,
        data: UnsafeCell<T>,
    }

    // SAFETY: `KernelRwLock` protects `T` with Linux `struct rw_semaphore`.
    unsafe impl<T: Send> Send for KernelRwLock<T> {}
    // SAFETY: shared read guards hand out `&T`, exclusive write guards `&mut T`.
    unsafe impl<T: Send + Sync> Sync for KernelRwLock<T> {}

    impl<T> Drop for KernelRwLock<T> {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `self.raw` was returned by `tess_krwsem_alloc` and is owned by `self`.
                unsafe { tess_krwsem_free(self.raw) };
            }
        }
    }

    pub struct KernelRwReadGuard<'a, T> {
        lock: &'a KernelRwLock<T>,
    }

    impl<T> Deref for KernelRwReadGuard<'_, T> {
        type Target = T;

        #[inline]
        fn deref(&self) -> &T {
            // SAFETY: read lock is held for the lifetime of this guard.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> Drop for KernelRwReadGuard<'_, T> {
        #[inline]
        fn drop(&mut self) {
            // SAFETY: read lock was acquired when constructing this guard.
            unsafe { tess_krwsem_rd_unlock(self.lock.raw) };
        }
    }

    pub struct KernelRwWriteGuard<'a, T> {
        lock: &'a KernelRwLock<T>,
    }

    impl<T> Deref for KernelRwWriteGuard<'_, T> {
        type Target = T;

        #[inline]
        fn deref(&self) -> &T {
            // SAFETY: write lock is held exclusively for the lifetime of this guard.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> DerefMut for KernelRwWriteGuard<'_, T> {
        #[inline]
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: write lock is held exclusively for the lifetime of this guard.
            unsafe { &mut *self.lock.data.get() }
        }
    }

    impl<T> Drop for KernelRwWriteGuard<'_, T> {
        #[inline]
        fn drop(&mut self) {
            // SAFETY: write lock was acquired when constructing this guard.
            unsafe { tess_krwsem_wr_unlock(self.lock.raw) };
        }
    }

    impl<T: Send + Sync> CoreRwLock<T> for KernelRwLock<T> {
        type ReadGuard<'a>
            = KernelRwReadGuard<'a, T>
        where
            Self: 'a;
        type WriteGuard<'a>
            = KernelRwWriteGuard<'a, T>
        where
            Self: 'a;

        fn new_in(val: T, class_id: u8) -> Self {
            // SAFETY: C helper allocates and initializes a `struct rw_semaphore`.
            let raw = unsafe { tess_krwsem_alloc(u32::from(class_id)) };
            if raw.is_null() {
                crate::kernel::oom();
            }
            Self {
                raw,
                data: UnsafeCell::new(val),
            }
        }

        #[inline]
        fn read(&self) -> Self::ReadGuard<'_> {
            // SAFETY: `self.raw` is a live initialized Linux `struct rw_semaphore`.
            unsafe { tess_krwsem_rd_lock(self.raw) };
            KernelRwReadGuard { lock: self }
        }

        #[inline]
        fn write(&self) -> Self::WriteGuard<'_> {
            // SAFETY: `self.raw` is a live initialized Linux `struct rw_semaphore`.
            unsafe { tess_krwsem_wr_lock(self.raw) };
            KernelRwWriteGuard { lock: self }
        }

        #[inline]
        fn get_mut(&mut self) -> &mut T {
            self.data.get_mut()
        }
    }
}

#[cfg(not(target_os = "none"))]
mod imp {
    extern crate std;

    use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
    use tess_core::sync::{CoreMutex, CoreRwLock};

    pub struct KernelMutex<T>(Mutex<T>);

    impl<T: Send> CoreMutex<T> for KernelMutex<T> {
        type Guard<'a>
            = MutexGuard<'a, T>
        where
            Self: 'a;

        #[inline]
        fn new_in(val: T, _class_id: u8) -> Self {
            Self(Mutex::new(val))
        }

        #[inline]
        fn lock_nested(&self, _subclass: u32) -> Self::Guard<'_> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }

        #[inline]
        fn get_mut(&mut self) -> &mut T {
            self.0.get_mut().unwrap_or_else(|e| e.into_inner())
        }
    }

    pub struct KernelRwLock<T>(RwLock<T>);

    impl<T: Send + Sync> CoreRwLock<T> for KernelRwLock<T> {
        type ReadGuard<'a>
            = RwLockReadGuard<'a, T>
        where
            Self: 'a;
        type WriteGuard<'a>
            = RwLockWriteGuard<'a, T>
        where
            Self: 'a;

        #[inline]
        fn new_in(val: T, _class_id: u8) -> Self {
            Self(RwLock::new(val))
        }

        #[inline]
        fn read(&self) -> Self::ReadGuard<'_> {
            self.0.read().unwrap_or_else(|e| e.into_inner())
        }

        #[inline]
        fn write(&self) -> Self::WriteGuard<'_> {
            self.0.write().unwrap_or_else(|e| e.into_inner())
        }

        #[inline]
        fn get_mut(&mut self) -> &mut T {
            self.0.get_mut().unwrap_or_else(|e| e.into_inner())
        }
    }
}

pub use imp::{KernelMutex, KernelRwLock};

impl LockBackend for KernelLock {
    type Mutex<T: Send> = KernelMutex<T>;
    type RwLock<T: Send + Sync> = KernelRwLock<T>;
}
