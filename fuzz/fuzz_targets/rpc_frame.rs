//! Raw bytes as a TCP receive stream: parse every frame, decode its body.
//! Accepted bodies must re-encode to the bytes they were decoded from.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tess_proto::catalog;
use tess_proto::frame::{self, Parsed};

fuzz_target!(|data: &[u8]| {
    let mut buf = data;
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
