//! Kernel runtime for the `no_std` build: global allocator over the C
//! helpers `tess_kmalloc`/`tess_kfree` and a panic handler that calls
//! `tess_rust_panic` (which `BUG()`s, §1.5 rules 5–6).

use core::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    /// `kmalloc(size, GFP_NOFS)` with at least `align` alignment, or NULL.
    fn tess_kmalloc(size: usize, align: usize) -> *mut u8;
    /// Free what `tess_kmalloc(size, _)` returned.
    fn tess_kfree(p: *mut u8, size: usize);
    /// Never returns (the task parks for good, §15.6). objtool sees that
    /// too (it ends in a loop), so nothing may follow a call to it.
    fn tess_rust_panic(msg: *const u8, len: usize) -> !;
    fn tess_rust_log(msg: *const u8, len: usize);
}

/// Log a line (warning level).
pub fn klog(s: &str) {
    // SAFETY: plain C call on a valid slice.
    unsafe { tess_rust_log(s.as_ptr(), s.len()) }
}

struct KernelAlloc;

// SAFETY: `tess_kmalloc` returns memory aligned to `align` (C side uses
// kmalloc, whose power-of-two size classes are naturally aligned, and
// rejects alignments above PAGE_SIZE), and `tess_kfree` frees it.
unsafe impl GlobalAlloc for KernelAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: plain C call; NULL is a valid failure return.
        unsafe { tess_kmalloc(layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `alloc` above with this size.
        unsafe { tess_kfree(ptr, layout.size()) }
    }
}

#[global_allocator]
static ALLOC: KernelAlloc = KernelAlloc;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let (p, n) = match info.location() {
        Some(l) => (l.file().as_ptr(), l.file().len()),
        None => (b"?".as_ptr(), 1),
    };
    // SAFETY: `p` points to `n` bytes of a static string.
    unsafe { tess_rust_panic(p, n) }
}

/// An allocation that cannot fail failed: the same as a panic. The default
/// handler ends in a call objtool does not know never returns ("unexpected
/// end of section" in `handle_alloc_error`); this one ends in
/// `tess_rust_panic`, which objtool sees never returns.
#[alloc_error_handler]
fn alloc_failed(_: Layout) -> ! {
    let m = b"allocation failure";
    // SAFETY: `m` is a static string of that length.
    unsafe { tess_rust_panic(m.as_ptr(), m.len()) }
}

/// Panic on kernel lock allocation failure (same non-returning exit as OOM).
pub fn oom() -> ! {
    let m = b"lock allocation failure";
    // SAFETY: `m` is a static string of that length.
    unsafe { tess_rust_panic(m.as_ptr(), m.len()) }
}

/// Panic on purpose (the module's `inject_panic` test hook, §15.6).
#[unsafe(no_mangle)]
#[allow(clippy::panic)]
pub extern "C" fn tess_debug_panic() {
    panic!("injected panic (inject_panic)");
}
