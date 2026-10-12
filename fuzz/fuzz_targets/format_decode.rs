//! Every fixed-layout on-disk decoder on arbitrary bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tess_format::addr::BlockPtr;
use tess_format::block::BlockHeader;
use tess_format::desc::{DiskEntry, FsDescriptor};
use tess_format::label::NsdLabel;
use tess_format::region::SegmentRef;
use tess_format::systab::{JournalSlot, PoolEntry};
use tess_format::{Fixed, inode};

fuzz_target!(|data: &[u8]| {
    let _ = BlockPtr::from_bytes(data);
    let _ = BlockHeader::from_bytes(data);
    let _ = NsdLabel::from_bytes(data);
    let _ = FsDescriptor::decode_block(data);
    let _ = DiskEntry::from_bytes(data);
    let _ = PoolEntry::from_bytes(data);
    let _ = JournalSlot::from_bytes(data);
    let _ = SegmentRef::new(data);
    if let (Some(rec), Some(ino)) = (data.get(8..520), data.get(..8)) {
        let mut a = [0u8; 8];
        a.copy_from_slice(ino);
        let _ = inode::read_record(rec, u64::from_le_bytes(a));
    }
});
