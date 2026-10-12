//! Raw bytes as a TCP receive stream: parse every frame, decode its body.
//! Accepted bodies must re-encode to the bytes they were decoded from.
//!
//! The first input byte selects whether header CRCs are patched to match
//! before parsing; without patching random input almost never gets past the
//! CRC check, so body decoders would be unreachable.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tess_format::crc::{crc32c_skip, crc32c_update};
use tess_proto::catalog;
use tess_proto::frame::{self, HEADER_SIZE, Parsed};

const CRC_OFF: usize = 52;

fn patch_crcs(buf: &mut [u8]) {
    let mut pos = 0;
    while let Some(h) = buf.get(pos..pos + HEADER_SIZE) {
        let mut a = [0u8; 4];
        a.copy_from_slice(&h[56..60]);
        let body_len = (u32::from_le_bytes(a) as usize).min(1 << 20);
        let end = (pos + HEADER_SIZE + body_len).min(buf.len());
        let crc = crc32c_update(
            crc32c_skip(&buf[pos..pos + HEADER_SIZE], CRC_OFF),
            &buf[pos + HEADER_SIZE..end],
        );
        buf[pos + CRC_OFF..pos + CRC_OFF + 4].copy_from_slice(&crc.to_le_bytes());
        let mut b = [0u8; 4];
        b.copy_from_slice(&buf[pos + 60..pos + 64]);
        pos = end.saturating_add(u32::from_le_bytes(b) as usize);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut owned = rest.to_vec();
    if mode & 1 == 1 {
        patch_crcs(&mut owned);
    }
    let mut buf = &owned[..];
    while let Ok(Parsed::Frame { frame: f, used }) = frame::parse(buf) {
        if let Ok(m) = catalog::decode_frame(&f) {
            if let Some(b) = m.body {
                let enc = b.encode().expect("re-encode");
                assert!(f.body.starts_with(&enc), "non-canonical decode");
            }
        }
        buf = buf.get(used..).unwrap_or(&[]);
    }
});
