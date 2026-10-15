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

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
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
        while !data.is_empty() {
            // Keep the last block buffered: it is compressed as final.
            if self.len == 64 {
                self.t += 64;
                let b = self.buf;
                self.compress(&b, false);
                self.len = 0;
            }
            let n = (64 - self.len).min(data.len());
            if let (Some(dst), Some(src)) =
                (self.buf.get_mut(self.len..self.len + n), data.get(..n))
            {
                dst.copy_from_slice(src);
            }
            self.len += n;
            data = data.get(n..).unwrap_or(&[]);
        }
    }

    /// The digest; its first `out_len` bytes are meaningful.
    pub fn finalize(mut self) -> [u8; 32] {
        self.t += self.len as u64;
        let mut b = [0u8; 64];
        for (d, x) in b.iter_mut().zip(self.buf.iter().take(self.len)) {
            *d = *x;
        }
        self.compress(&b, true);
        let mut out = [0u8; 32];
        for (c, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h.iter()) {
            c.copy_from_slice(&w.to_le_bytes());
        }
        for x in out.iter_mut().skip(self.out_len) {
            *x = 0;
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let mut m = [0u32; 16];
        for (w, c) in m.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
            *w = u32::from_le_bytes(*c);
        }
        let mut v = [0u32; 16];
        for (d, x) in v.iter_mut().zip(self.h.iter().chain(IV.iter())) {
            *d = *x;
        }
        {
            let [
                v0,
                v1,
                v2,
                v3,
                v4,
                v5,
                v6,
                v7,
                v8,
                v9,
                v10,
                v11,
                v12,
                v13,
                v14,
                v15,
            ] = &mut v;
            *v12 ^= self.t as u32;
            *v13 ^= (self.t >> 32) as u32;
            if last {
                *v14 = !*v14;
            }
            for s in &SIGMA {
                let mut p = [0u32; 16];
                for (d, i) in p.iter_mut().zip(s.iter()) {
                    *d = m.get(*i).copied().unwrap_or(0);
                }
                let [
                    p0,
                    p1,
                    p2,
                    p3,
                    p4,
                    p5,
                    p6,
                    p7,
                    p8,
                    p9,
                    p10,
                    p11,
                    p12,
                    p13,
                    p14,
                    p15,
                ] = p;
                g(v0, v4, v8, v12, p0, p1);
                g(v1, v5, v9, v13, p2, p3);
                g(v2, v6, v10, v14, p4, p5);
                g(v3, v7, v11, v15, p6, p7);
                g(v0, v5, v10, v15, p8, p9);
                g(v1, v6, v11, v12, p10, p11);
                g(v2, v7, v8, v13, p12, p13);
                g(v3, v4, v9, v14, p14, p15);
            }
        }
        for ((h, a), b) in self.h.iter_mut().zip(v.iter()).zip(v.iter().skip(8)) {
            *h ^= a ^ b;
        }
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
        let m = mac(&self.tx, &[&self.tx_seq.to_le_bytes(), covered]);
        self.tx_seq += 1;
        m
    }

    /// Check the MAC of the next frame received.
    pub fn open(&mut self, covered: &[u8], tag: &[u8]) -> bool {
        let m = mac(&self.rx, &[&self.rx_seq.to_le_bytes(), covered]);
        if !ct_eq(&m, tag) {
            return false;
        }
        self.rx_seq += 1;
        true
    }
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
}
