//! Message authentication for the kernel transport and the config store
//! (§20.2, `kernelTransportSecurity = auth`).
//!
//! Every node holds the 32-byte cluster key. A connection derives fresh
//! session keys from it and two nonces, one from each side, so recorded
//! traffic cannot be replayed on a new connection; frames then carry a
//! 16-byte MAC over a per-direction sequence number and the header and
//! body (bulk data is covered by its CRC only, as specified).
//!
//! The primitive is keyed BLAKE2s (RFC 7693), implemented here because the
//! crate is `no_std` and linked into the kernel module.

/// Cluster key length.
pub const KEY_LEN: usize = 32;
/// Nonce length in handshakes.
pub const NONCE_LEN: usize = 16;
/// Length of a frame MAC.
pub const MAC_LEN: usize = 16;

pub type Key = [u8; KEY_LEN];

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// Incremental BLAKE2s with a 32-byte output and an optional key.
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    len: usize,
    out_len: usize,
}

impl Blake2s {
    /// A hasher with `out_len` (1..=32) output bytes, keyed with `key`
    /// (at most 32 bytes; empty for plain hashing).
    pub fn new(key: &[u8], out_len: usize) -> Self {
        let out_len = out_len.clamp(1, 32);
        let klen = key.len().min(32);
        let mut h = IV;
        if let Some(h0) = h.first_mut() {
            *h0 ^= 0x0101_0000 ^ ((klen as u32) << 8) ^ out_len as u32;
        }
        let mut s = Self {
            h,
            t: 0,
            buf: [0; 64],
            len: 0,
            out_len,
        };
        if klen > 0 {
            let mut block = [0u8; 64];
            for (d, k) in block.iter_mut().zip(key.iter().take(klen)) {
                *d = *k;
            }
            s.update(&block);
        }
        s
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.len > 0 {
            if self.len == 64 {
                self.t = self.t.wrapping_add(64);
                let b = self.buf;
                self.compress(&b, false);
                self.len = 0;
            } else {
                let take = (64 - self.len).min(data.len());
                if let (Some(dst), Some(src)) = (
                    self.buf.get_mut(self.len..self.len + take),
                    data.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }
                self.len += take;
                data = data.get(take..).unwrap_or(&[]);
                if data.is_empty() {
                    return;
                }
                self.t = self.t.wrapping_add(64);
                let b = self.buf;
                self.compress(&b, false);
                self.len = 0;
            }
        }
        // Keep the last 1..=64 bytes buffered so `finalize` compresses the final block.
        let full_bytes = (data.len() - 1) & !63;
        if let Some((head, tail)) = data.split_at_checked(full_bytes) {
            let (blocks, _) = head.as_chunks::<64>();
            for block in blocks {
                self.t = self.t.wrapping_add(64);
                self.compress(block, false);
            }
            let n = tail.len();
            if let Some(dst) = self.buf.get_mut(..n) {
                dst.copy_from_slice(tail);
            }
            self.len = n;
        }
    }

    /// The digest; its first `out_len` bytes are meaningful.
    pub fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.len as u64);
        let mut b = [0u8; 64];
        if let (Some(dst), Some(src)) = (b.get_mut(..self.len), self.buf.get(..self.len)) {
            dst.copy_from_slice(src);
        }
        self.compress(&b, true);
        let mut out = [0u8; 32];
        let [h0, h1, h2, h3, h4, h5, h6, h7] = self.h;
        let words = [
            h0.to_le_bytes(),
            h1.to_le_bytes(),
            h2.to_le_bytes(),
            h3.to_le_bytes(),
            h4.to_le_bytes(),
            h5.to_le_bytes(),
            h6.to_le_bytes(),
            h7.to_le_bytes(),
        ];
        for (i, w) in words.iter().enumerate() {
            if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
                dst.copy_from_slice(w);
            }
        }
        if let Some(rest) = out.get_mut(self.out_len..) {
            rest.fill(0);
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let &[
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
            b16,
            b17,
            b18,
            b19,
            b20,
            b21,
            b22,
            b23,
            b24,
            b25,
            b26,
            b27,
            b28,
            b29,
            b30,
            b31,
            b32,
            b33,
            b34,
            b35,
            b36,
            b37,
            b38,
            b39,
            b40,
            b41,
            b42,
            b43,
            b44,
            b45,
            b46,
            b47,
            b48,
            b49,
            b50,
            b51,
            b52,
            b53,
            b54,
            b55,
            b56,
            b57,
            b58,
            b59,
            b60,
            b61,
            b62,
            b63,
        ] = block;
        let m0 = u32::from_le_bytes([b0, b1, b2, b3]);
        let m1 = u32::from_le_bytes([b4, b5, b6, b7]);
        let m2 = u32::from_le_bytes([b8, b9, b10, b11]);
        let m3 = u32::from_le_bytes([b12, b13, b14, b15]);
        let m4 = u32::from_le_bytes([b16, b17, b18, b19]);
        let m5 = u32::from_le_bytes([b20, b21, b22, b23]);
        let m6 = u32::from_le_bytes([b24, b25, b26, b27]);
        let m7 = u32::from_le_bytes([b28, b29, b30, b31]);
        let m8 = u32::from_le_bytes([b32, b33, b34, b35]);
        let m9 = u32::from_le_bytes([b36, b37, b38, b39]);
        let m10 = u32::from_le_bytes([b40, b41, b42, b43]);
        let m11 = u32::from_le_bytes([b44, b45, b46, b47]);
        let m12 = u32::from_le_bytes([b48, b49, b50, b51]);
        let m13 = u32::from_le_bytes([b52, b53, b54, b55]);
        let m14 = u32::from_le_bytes([b56, b57, b58, b59]);
        let m15 = u32::from_le_bytes([b60, b61, b62, b63]);

        let [
            mut v0,
            mut v1,
            mut v2,
            mut v3,
            mut v4,
            mut v5,
            mut v6,
            mut v7,
        ] = self.h;
        let [
            mut v8,
            mut v9,
            mut v10,
            mut v11,
            mut v12,
            mut v13,
            mut v14,
            mut v15,
        ] = IV;
        v12 ^= self.t as u32;
        v13 ^= (self.t >> 32) as u32;
        if last {
            v14 = !v14;
        }

        macro_rules! round {
            (
                $p0:expr, $p1:expr, $p2:expr, $p3:expr,
                $p4:expr, $p5:expr, $p6:expr, $p7:expr,
                $p8:expr, $p9:expr, $p10:expr, $p11:expr,
                $p12:expr, $p13:expr, $p14:expr, $p15:expr
            ) => {
                g(&mut v0, &mut v4, &mut v8, &mut v12, $p0, $p1);
                g(&mut v1, &mut v5, &mut v9, &mut v13, $p2, $p3);
                g(&mut v2, &mut v6, &mut v10, &mut v14, $p4, $p5);
                g(&mut v3, &mut v7, &mut v11, &mut v15, $p6, $p7);
                g(&mut v0, &mut v5, &mut v10, &mut v15, $p8, $p9);
                g(&mut v1, &mut v6, &mut v11, &mut v12, $p10, $p11);
                g(&mut v2, &mut v7, &mut v8, &mut v13, $p12, $p13);
                g(&mut v3, &mut v4, &mut v9, &mut v14, $p14, $p15);
            };
        }

        round!(
            m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15
        );
        round!(
            m14, m10, m4, m8, m9, m15, m13, m6, m1, m12, m0, m2, m11, m7, m5, m3
        );
        round!(
            m11, m8, m12, m0, m5, m2, m15, m13, m10, m14, m3, m6, m7, m1, m9, m4
        );
        round!(
            m7, m9, m3, m1, m13, m12, m11, m14, m2, m6, m5, m10, m4, m0, m15, m8
        );
        round!(
            m9, m0, m5, m7, m2, m4, m10, m15, m14, m1, m11, m12, m6, m8, m3, m13
        );
        round!(
            m2, m12, m6, m10, m0, m11, m8, m3, m4, m13, m7, m5, m15, m14, m1, m9
        );
        round!(
            m12, m5, m1, m15, m14, m13, m4, m10, m0, m7, m6, m3, m9, m2, m8, m11
        );
        round!(
            m13, m11, m7, m14, m12, m1, m3, m9, m5, m0, m15, m4, m8, m6, m2, m10
        );
        round!(
            m6, m15, m14, m9, m11, m3, m0, m8, m12, m2, m13, m7, m1, m4, m10, m5
        );
        round!(
            m10, m2, m8, m4, m7, m6, m1, m5, m15, m11, m9, m14, m3, m12, m13, m0
        );

        let [h0, h1, h2, h3, h4, h5, h6, h7] = &mut self.h;
        *h0 ^= v0 ^ v8;
        *h1 ^= v1 ^ v9;
        *h2 ^= v2 ^ v10;
        *h3 ^= v3 ^ v11;
        *h4 ^= v4 ^ v12;
        *h5 ^= v5 ^ v13;
        *h6 ^= v6 ^ v14;
        *h7 ^= v7 ^ v15;
    }
}

#[inline(always)]
fn g(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32, x: u32, y: u32) {
    *a = a.wrapping_add(*b).wrapping_add(x);
    *d = (*d ^ *a).rotate_right(16);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_right(12);
    *a = a.wrapping_add(*b).wrapping_add(y);
    *d = (*d ^ *a).rotate_right(8);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_right(7);
}

/// Keyed BLAKE2s-256 of the concatenation of `parts`.
pub fn kdf(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut h = Blake2s::new(key, 32);
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// 16-byte MAC (keyed BLAKE2s-128) of the concatenation of `parts`.
pub fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut h = Blake2s::new(key, MAC_LEN);
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut m = [0u8; MAC_LEN];
    for (x, y) in m.iter_mut().zip(d.iter()) {
        *x = *y;
    }
    m
}

/// Constant-time comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Keys of one authenticated connection, one per direction.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub tx: Key,
    pub rx: Key,
    pub tx_seq: u64,
    pub rx_seq: u64,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .finish_non_exhaustive()
    }
}

/// Unkeyed BLAKE2s-256 digest of a bulk payload, bound into the frame MAC
/// (§20.2) so scatter-gather senders and direct-RX receivers can authenticate
/// bulk payloads without extra copies or holding transport locks.
pub fn hash_bulk(bulk: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(&[], 32);
    h.update(bulk);
    h.finalize()
}

/// Streaming BLAKE2s-256 hasher for bulk payloads discarded chunk-by-chunk
/// (e.g. cancelled direct-RX RPCs, §20.2).
pub struct BulkHasher(Blake2s);

impl Default for BulkHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl BulkHasher {
    pub fn new() -> Self {
        Self(Blake2s::new(&[], 32))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize()
    }
}

impl Session {
    /// Session of a connection from `dialer` (nonce `na`) to `acceptor`
    /// (nonce `nb`), as seen by `me` (one of the two).
    pub fn derive(
        key: &Key,
        dialer: u32,
        acceptor: u32,
        na: &[u8; NONCE_LEN],
        nb: &[u8; NONCE_LEN],
        me: u32,
    ) -> Self {
        let (d, a) = (dialer.to_le_bytes(), acceptor.to_le_bytes());
        let base = kdf(key, &[b"tess-session-v1", &d, &a, na, nb]);
        let to_acceptor = kdf(&base, &[b"dialer->acceptor"]);
        let to_dialer = kdf(&base, &[b"acceptor->dialer"]);
        let (tx, rx) = if me == dialer {
            (to_acceptor, to_dialer)
        } else {
            (to_dialer, to_acceptor)
        };
        Self {
            tx,
            rx,
            tx_seq: 0,
            rx_seq: 0,
        }
    }

    /// MAC of the next frame sent, over `covered` (header and body).
    pub fn seal(&mut self, covered: &[u8]) -> [u8; MAC_LEN] {
        self.seal_digest(covered, None)
    }

    /// MAC of the next frame sent, over `covered` (header and body) AND
    /// optional BLAKE2s-256 digest of the bulk payload (§20.2).
    pub fn seal_digest(&mut self, covered: &[u8], bulk_digest: Option<&[u8; 32]>) -> [u8; MAC_LEN] {
        let m = match bulk_digest {
            None => mac(&self.tx, &[&self.tx_seq.to_le_bytes(), covered]),
            Some(d) => mac(&self.tx, &[&self.tx_seq.to_le_bytes(), covered, d]),
        };
        self.tx_seq += 1;
        m
    }

    /// MAC of the next frame sent, over `covered` (header and body) AND `bulk`
    /// payload (§20.2).
    pub fn seal_parts(&mut self, covered: &[u8], bulk: &[u8]) -> [u8; MAC_LEN] {
        if bulk.is_empty() {
            self.seal_digest(covered, None)
        } else {
            let d = hash_bulk(bulk);
            self.seal_digest(covered, Some(&d))
        }
    }

    /// Check the MAC of the next frame received.
    pub fn open(&mut self, covered: &[u8], tag: &[u8]) -> bool {
        self.open_digest(covered, None, tag)
    }

    /// Check the MAC of the next frame received over `covered` AND optional
    /// BLAKE2s-256 digest of the bulk payload (§20.2).
    pub fn open_digest(
        &mut self,
        covered: &[u8],
        bulk_digest: Option<&[u8; 32]>,
        tag: &[u8],
    ) -> bool {
        let m = match bulk_digest {
            None => mac(&self.rx, &[&self.rx_seq.to_le_bytes(), covered]),
            Some(d) => mac(&self.rx, &[&self.rx_seq.to_le_bytes(), covered, d]),
        };
        if !ct_eq(&m, tag) {
            return false;
        }
        self.rx_seq += 1;
        true
    }

    /// Check the MAC of the next frame received over `covered` AND `bulk` (§20.2).
    pub fn open_parts(&mut self, covered: &[u8], bulk: &[u8], tag: &[u8]) -> bool {
        if bulk.is_empty() {
            self.open_digest(covered, None, tag)
        } else {
            let d = hash_bulk(bulk);
            self.open_digest(covered, Some(&d), tag)
        }
    }
}

// ---- RFC 7748 X25519 (pure no_std, 5 x 51-bit limbs over F_{2^255 - 19}) ----

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load8 = |o: usize| -> u64 {
            let mut a = [0u8; 8];
            if let Some(s) = b.get(o..o + 8) {
                a.copy_from_slice(s);
            }
            u64::from_le_bytes(a)
        };
        let l0 = load8(0) & MASK51;
        let l1 = (load8(6) >> 3) & MASK51;
        let l2 = (load8(12) >> 6) & MASK51;
        let l3 = (load8(19) >> 1) & MASK51;
        let l4 = (load8(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        let mut c: u64;
        // Full carry reduction.
        for _ in 0..2 {
            c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }
        // Conditional subtraction of p = 2^255 - 19.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        for (dst, w) in [(0usize, w0), (8, w1), (16, w2), (24, w3)] {
            if let Some(s) = out.get_mut(dst..dst + 8) {
                s.copy_from_slice(&w.to_le_bytes());
            }
        }
        out
    }

    fn add(self, o: Self) -> Self {
        Self([
            self.0[0] + o.0[0],
            self.0[1] + o.0[1],
            self.0[2] + o.0[2],
            self.0[3] + o.0[3],
            self.0[4] + o.0[4],
        ])
    }

    fn sub(self, o: Self) -> Self {
        // Add 4p so subtraction never underflows even for unreduced limbs < 2^53.
        const P0: u64 = 0x001F_FFFF_FFFF_FFB4; // 4*(2^51 - 19)
        const P1: u64 = 0x001F_FFFF_FFFF_FFFC; // 4*(2^51 - 1)
        Self([
            (self.0[0] + P0) - o.0[0],
            (self.0[1] + P1) - o.0[1],
            (self.0[2] + P1) - o.0[2],
            (self.0[3] + P1) - o.0[3],
            (self.0[4] + P1) - o.0[4],
        ])
    }

    #[inline(never)]
    fn mul(self, o: Self) -> Self {
        let [a0, a1, a2, a3, a4] = [
            u128::from(self.0[0]),
            u128::from(self.0[1]),
            u128::from(self.0[2]),
            u128::from(self.0[3]),
            u128::from(self.0[4]),
        ];
        let [b0, b1, b2, b3, b4] = [
            u128::from(o.0[0]),
            u128::from(o.0[1]),
            u128::from(o.0[2]),
            u128::from(o.0[3]),
            u128::from(o.0[4]),
        ];
        let [b1_19, b2_19, b3_19, b4_19] = [b1 * 19, b2 * 19, b3 * 19, b4 * 19];
        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        t1 += t0 >> 51;
        t0 &= u128::from(MASK51);
        t2 += t1 >> 51;
        t1 &= u128::from(MASK51);
        t3 += t2 >> 51;
        t2 &= u128::from(MASK51);
        t4 += t3 >> 51;
        t3 &= u128::from(MASK51);
        t0 += (t4 >> 51) * 19;
        t4 &= u128::from(MASK51);
        t1 += t0 >> 51;
        t0 &= u128::from(MASK51);
        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let mut t0 = u128::from(self.0[0]) * A24;
        let mut t1 = u128::from(self.0[1]) * A24;
        let mut t2 = u128::from(self.0[2]) * A24;
        let mut t3 = u128::from(self.0[3]) * A24;
        let mut t4 = u128::from(self.0[4]) * A24;
        t1 += t0 >> 51;
        t0 &= u128::from(MASK51);
        t2 += t1 >> 51;
        t1 &= u128::from(MASK51);
        t3 += t2 >> 51;
        t2 &= u128::from(MASK51);
        t4 += t3 >> 51;
        t3 &= u128::from(MASK51);
        t0 += (t4 >> 51) * 19;
        t4 &= u128::from(MASK51);
        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn pow_2n(mut self, n: u32) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    #[inline(never)]
    fn invert(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.pow_2n(2).mul(self);
        let z11 = z9.mul(z2);
        let z2_5_0 = z11.sq().mul(z9);
        let z2_10_0 = z2_5_0.pow_2n(5).mul(z2_5_0);
        let z2_20_0 = z2_10_0.pow_2n(10).mul(z2_10_0);
        let z2_40_0 = z2_20_0.pow_2n(20).mul(z2_20_0);
        let z2_50_0 = z2_40_0.pow_2n(10).mul(z2_10_0);
        let z2_100_0 = z2_50_0.pow_2n(50).mul(z2_50_0);
        let z2_200_0 = z2_100_0.pow_2n(100).mul(z2_100_0);
        let z2_250_0 = z2_200_0.pow_2n(50).mul(z2_50_0);
        z2_250_0.pow_2n(5).mul(z11)
    }
}

fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap);
    for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
        let t = mask & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}

/// RFC 7748 X25519 scalar multiplication (`no_std`, constant-time Montgomery ladder).
#[inline(never)]
pub fn x25519(scalar: &Key, u_bytes: &Key) -> Key {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe::from_bytes(u_bytes);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255usize).rev() {
        let k_t = u64::from((k.get(t >> 3).copied().unwrap_or(0) >> (t & 7)) & 1);
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }
    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);
    x_2.mul(z_2.invert()).to_bytes()
}

/// Derive a node's 32-byte X25519 public identity key from its private key (§20.2).
pub fn x25519_public(secret: &Key) -> Key {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(secret, &base)
}

/// Derive the pairwise authentication key between this node (`local_priv`) and
/// a peer (`peer_pub`), mixed with `cluster_key` (§20.2). Returns `None` if
/// the X25519 shared secret is the all-zero low-order point.
pub fn pairwise_key(cluster_key: &Key, local_priv: &Key, peer_pub: &Key) -> Option<Key> {
    let shared = x25519(local_priv, peer_pub);
    if shared.iter().all(|&b| b == 0) {
        return None;
    }
    Some(kdf(&shared, &[b"tess-x25519-v1", cluster_key]))
}

/// Proof by the acceptor that it knows the cluster key, bound to both
/// nonces (`HelloReply`).
pub fn acceptor_proof(
    key: &Key,
    dialer: u32,
    acceptor: u32,
    na: &[u8; NONCE_LEN],
    nb: &[u8; NONCE_LEN],
) -> [u8; MAC_LEN] {
    mac(
        key,
        &[
            b"tess-hello-reply-v1",
            &dialer.to_le_bytes(),
            &acceptor.to_le_bytes(),
            na,
            nb,
        ],
    )
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for x in b {
            let _ = write!(s, "{x:02x}");
        }
        s
    }

    #[test]
    fn rfc7693_abc() {
        let mut h = Blake2s::new(&[], 32);
        h.update(b"abc");
        assert_eq!(
            hex(&h.finalize()),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn empty_and_multiblock() {
        assert_eq!(
            hex(&Blake2s::new(&[], 32).finalize()),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        // Split updates equal one update, across block boundaries.
        let data: alloc::vec::Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let one = kdf(b"k", &[&data]);
        let mut h = Blake2s::new(b"k", 32);
        for c in data.chunks(7) {
            h.update(c);
        }
        assert_eq!(one, h.finalize());
        assert_eq!(kdf(b"k", &[&data[..64], &data[64..]]), one);
        // Exact block-boundary lengths and streaming equivalence for hash_bulk.
        for len in [0usize, 1, 63, 64, 65, 127, 128, 129, 256, 4096] {
            let v: alloc::vec::Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8)
                .collect();
            let direct = hash_bulk(&v);
            let mut st = BulkHasher::new();
            for chunk in v.chunks(13) {
                st.update(chunk);
            }
            assert_eq!(direct, st.finish(), "len={len}");
        }
    }

    /// Keyed test vector from the BLAKE2 reference (blake2s-kat.txt):
    /// key = 00..1f, input = 00..fe (255 bytes).
    #[test]
    fn keyed_kat() {
        let key: alloc::vec::Vec<u8> = (0..32u8).collect();
        let input: alloc::vec::Vec<u8> = (0..255u8).collect();
        assert_eq!(
            hex(&kdf(&key, &[&input])),
            "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd"
        );
        // Input of exactly one block: 00..3f.
        assert_eq!(
            hex(&kdf(&key, &[&input[..64]])),
            "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4"
        );
    }

    #[test]
    fn session_round_trip_and_replay() {
        let k = [7u8; 32];
        let (na, nb) = ([1u8; 16], [2u8; 16]);
        let mut d = Session::derive(&k, 1, 2, &na, &nb, 1);
        let mut a = Session::derive(&k, 1, 2, &na, &nb, 2);
        let t0 = d.seal(b"frame0");
        let t1 = d.seal(b"frame1");
        assert!(!a.open(b"frame1", &t1), "out of order");
        assert!(a.open(b"frame0", &t0));
        assert!(!a.open(b"frame0", &t0), "replay");
        assert!(!a.open(b"frameX", &t1), "tampered");
        assert!(a.open(b"frame1", &t1));
        let r = a.seal(b"back");
        assert!(d.open(b"back", &r));
        // Another nonce: another session.
        let mut a2 = Session::derive(&k, 1, 2, &na, &[3u8; 16], 2);
        let mut d2 = d.clone();
        d2.tx_seq = 0;
        assert!(!a2.open(b"frame0", &t0));
        let _ = d2;
    }

    /// Official RFC 7748 §6.1 Alice/Bob X25519 Diffie-Hellman test vectors.
    #[test]
    fn rfc7748_x25519_vectors() {
        fn unhex32(s: &str) -> Key {
            let mut out = [0u8; 32];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        }
        let alice_priv =
            unhex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_want =
            unhex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv = unhex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_want =
            unhex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_want =
            unhex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = x25519_public(&alice_priv);
        let bob_pub = x25519_public(&bob_priv);
        assert_eq!(alice_pub, alice_pub_want);
        assert_eq!(bob_pub, bob_pub_want);
        assert_eq!(x25519(&alice_priv, &bob_pub), shared_want);
        assert_eq!(x25519(&bob_priv, &alice_pub), shared_want);

        let ck = [0xaa; 32];
        assert_eq!(
            pairwise_key(&ck, &alice_priv, &bob_pub),
            pairwise_key(&ck, &bob_priv, &alice_pub)
        );
        // Low-order all-zero public point is rejected.
        assert_eq!(pairwise_key(&ck, &alice_priv, &[0; 32]), None);
    }
}
