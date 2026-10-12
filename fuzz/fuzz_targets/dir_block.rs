//! Directory block parser and in-place mutators on hostile blocks:
//! iterate, look up, remove, compact, insert and split must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tess_format::dir::{DirBlock, DirBlockRef, name_hash};

fuzz_target!(|in_: (Vec<u8>, Vec<u8>, u8)| {
    let (mut blk, name, depth) = in_;
    let h = name_hash(&[0; 16], &name);
    if let Ok(d) = DirBlockRef::new(&blk) {
        for e in d.iter().take(10_000) {
            let _ = e;
        }
        let _ = d.find(h, &name);
        let _ = d.lower_bound(h, 0);
    }
    let mut other = vec![0u8; blk.len()];
    if let Ok(mut d) = DirBlock::new(&mut blk) {
        let _ = d.remove(h, &name);
        let _ = d.insert(1024, 1, h, 8, &name);
        let _ = d.compact();
        if let Ok(mut dst) = DirBlock::init(&mut other) {
            let _ = d.split_into(&mut dst, depth % 64);
        }
    }
});
