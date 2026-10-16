//! Tessera core logic (architecture §10.1, Appendix E.2).
//!
//! `no_std` + `alloc`, no `unsafe`, no panics on data-dependent paths. All
//! code is written as synchronous state machines: callers feed events
//! (bytes received, connection state, time) and drain [`net::Action`]s, so
//! the same logic runs under C-held locks in the kernel module and in
//! userspace tests without an async runtime (§E.2, §E.3).

#![no_std]

extern crate alloc;

pub mod fs;
pub mod net;
pub mod plock;
pub mod policy;
pub mod svc;
pub mod tok;
