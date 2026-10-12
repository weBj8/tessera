//! Journal page parser and record decoders (Appendix H).
#![no_main]
use libfuzzer_sys::fuzz_target;
use tess_format::jnl::{self, LogRecord};

fuzz_target!(|data: &[u8]| {
    let Some((&k, rest)) = data.split_first() else {
        return;
    };
    let _ = LogRecord::decode(k, rest);
    let slot = u16::from(k);
    if let Ok((_, it)) = jnl::parse_page(rest, slot) {
        for f in it.flatten() {
            let _ = LogRecord::decode(f.kind, f.body);
        }
    }
});
