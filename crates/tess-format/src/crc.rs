//! CRC32C (Castagnoli), as used by every checksummed on-disk structure.
//!
//! The SSE4.2 `crc32` instruction where the CPU has it (found once with
//! `cpuid`), else a table-driven slice-by-8 software implementation; both
//! give the same result, which the tests check. Every metadata block is
//! checksummed when it is sealed and when it is read: in software this was
//! a third of the CPU time of a file create.

const POLY: u32 = 0x82F6_3B78; // reflected Castagnoli polynomial

// Compile-time table construction; indices are loop-bounded constants.
#[allow(clippy::indexing_slicing)]
const fn make_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut s = 1;
        while s < 8 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            s += 1;
        }
        i += 1;
    }
    t
}

static TABLES: [[u32; 256]; 8] = make_tables();

#[inline]
fn tab(s: usize, b: u32) -> u32 {
    // `s < 8` and `b <= 0xff` by construction at every call site.
    TABLES
        .get(s)
        .and_then(|t| t.get((b & 0xff) as usize))
        .copied()
        .unwrap_or(0)
}

/// Continue a CRC32C over `data`. Start with `crc = 0`.
pub fn crc32c_update(crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if hw::present() {
        return hw::update(crc, data);
    }
    sw_update(crc, data)
}

#[cfg(target_arch = "x86_64")]
mod hw {
    use core::sync::atomic::{AtomicU8, Ordering};

    /// 0: not looked up yet, 1: no SSE4.2, 2: SSE4.2.
    static STATE: AtomicU8 = AtomicU8::new(0);

    pub fn present() -> bool {
        match STATE.load(Ordering::Relaxed) {
            0 => {
                let yes = sse42();
                STATE.store(if yes { 2 } else { 1 }, Ordering::Relaxed);
                yes
            }
            s => s == 2,
        }
    }

    // The only unsafe code of the crate: `cpuid` and `crc32`, which touch
    // no memory and no vector registers (fine in the kernel too).
    #[allow(unsafe_code, unused_unsafe)]
    fn sse42() -> bool {
        // SAFETY: `cpuid` leaf 1 exists on every x86-64 CPU.
        let r = unsafe { core::arch::x86_64::__cpuid(1) };
        r.ecx & (1 << 20) != 0
    }

    /// The instruction computes the reflected CRC32C without the final
    /// inversions; `crc32c_update`'s contract adds them.
    #[allow(unsafe_code)]
    pub fn update(crc: u32, data: &[u8]) -> u32 {
        let mut c = u64::from(!crc);
        let (words, rest) = data.as_chunks::<8>();
        for w in words {
            let v = u64::from_le_bytes(*w);
            // SAFETY: SSE4.2 is present (`present`); register operands only.
            unsafe {
                core::arch::asm!("crc32 {c}, {v}", c = inout(reg) c, v = in(reg) v,
                    options(pure, nomem, nostack, preserves_flags));
            }
        }
        let mut c = c as u32;
        for b in rest {
            // SAFETY: as above.
            unsafe {
                core::arch::asm!("crc32 {c:e}, {b}", c = inout(reg) c, b = in(reg_byte) *b,
                    options(pure, nomem, nostack, preserves_flags));
            }
        }
        !c
    }
}

/// The software CRC32C (also where the instruction is missing).
pub fn sw_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    let (chunks, rest) = data.as_chunks::<8>();
    for w in chunks {
        let lo = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) ^ c;
        let hi = u32::from_le_bytes([w[4], w[5], w[6], w[7]]);
        c = tab(7, lo)
            ^ tab(6, lo >> 8)
            ^ tab(5, lo >> 16)
            ^ tab(4, lo >> 24)
            ^ tab(3, hi)
            ^ tab(2, hi >> 8)
            ^ tab(1, hi >> 16)
            ^ tab(0, hi >> 24);
    }
    for b in rest {
        c = (c >> 8) ^ tab(0, c ^ u32::from(*b));
    }
    !c
}

/// CRC32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// CRC32C of `data` with the 4 bytes at `field_off` treated as zero.
/// Used for structures whose checksum field lies inside the covered range.
pub fn crc32c_skip(data: &[u8], field_off: usize) -> u32 {
    let end = field_off.saturating_add(4).min(data.len());
    let head = data.get(..field_off.min(data.len())).unwrap_or(&[]);
    let tail = data.get(end..).unwrap_or(&[]);
    let c = crc32c_update(0, head);
    let zeros = [0u8; 4];
    let c = crc32c_update(
        c,
        zeros
            .get(..end.saturating_sub(field_off.min(end)))
            .unwrap_or(&[]),
    );
    crc32c_update(c, tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // RFC 3720 B.4 test vectors.
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xffu8; 32]), 0x62A8_AB43);
        let inc: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(crc32c(&inc), 0x46DD_794E);
    }

    #[test]
    fn hardware_matches_software() {
        let d: [u8; 4099] = core::array::from_fn(|i| (i * 131 + 7) as u8);
        for (a, b) in [(0, 0), (0, 1), (3, 100), (0, 4099), (17, 4000)] {
            let s = d.get(a..b).unwrap_or(&[]);
            assert_eq!(crc32c_update(0x1234_5678, s), sw_update(0x1234_5678, s));
            assert_eq!(crc32c_update(0, s), sw_update(0, s));
        }
    }

    #[test]
    fn incremental_matches() {
        let d: [u8; 100] = core::array::from_fn(|i| (i * 7) as u8);
        for split in 0..d.len() {
            let (a, b) = d.split_at(split);
            assert_eq!(crc32c_update(crc32c_update(0, a), b), crc32c(&d));
        }
    }

    #[test]
    fn skip_equals_zeroed() {
        let mut d: [u8; 64] = core::array::from_fn(|i| (i * 13 + 1) as u8);
        let s = crc32c_skip(&d, 20);
        d[20..24].fill(0);
        assert_eq!(s, crc32c(&d));
    }
}
