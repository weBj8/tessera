#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use proptest::prelude::*;
use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::{self, BlockHeader, BlockTrailer, BlockType, Expect, Lsn};
use tess_format::desc::{
    self, DiskAvail, DiskEntry, DiskStatus, DiskUsage, FsDescriptor, FsState, ReplicaSlots,
};
use tess_format::dir::{self, DirBlock, DirBlockRef};
use tess_format::inode::{self, DiskInode, Ts};
use tess_format::jnl::{self, LogRecord, PageWriter};
use tess_format::label::{self, NsdLabel};
use tess_format::region::{Segment, SegmentInfo, SegmentRef};
use tess_format::systab::{self, JournalSlot, PoolEntry, SlotState};
use tess_format::{Fixed, FormatError};

#[test]
fn fixed_sizes() {
    assert_eq!(DiskAddr::SIZE, 12);
    assert_eq!(BlockPtr::SIZE, 48);
    assert_eq!(BlockHeader::SIZE, 56);
    assert_eq!(BlockTrailer::SIZE, 32);
    assert_eq!(NsdLabel::SIZE, 512);
    assert_eq!(DiskEntry::SIZE, 64);
    assert_eq!(PoolEntry::SIZE, 128);
    assert_eq!(JournalSlot::SIZE, 48);
    assert_eq!(inode::INODE_FIXED_SIZE, 256);
    // §7.5: 79 direct pointers in a 4 KiB inode.
    // §7.5 said 79; exact value is (4096 - 256) / 48 = 80.
    assert_eq!(inode::tail_ptr_count(4096, 0), 80);
    // 256 KiB indirect block: (256 KiB - 88) / 48.
    assert_eq!(inode::ptrs_per_ind(256 * 1024), 5459);
}

fn arb_addr() -> impl Strategy<Value = DiskAddr> {
    prop_oneof![
        Just(DiskAddr::NULL),
        (1u32.., any::<u64>()).prop_map(|(d, s)| DiskAddr::new(d, s))
    ]
}

fn arb_ptr() -> impl Strategy<Value = BlockPtr> {
    prop_oneof![
        Just(BlockPtr::NULL),
        (
            (1u32.., any::<u64>()),
            arb_addr(),
            arb_addr(),
            1u16..,
            0u16..32
        )
            .prop_map(|((d, s), b, c, nsub, flags)| BlockPtr {
                addr: [DiskAddr::new(d, s), b, c],
                nsub,
                flags,
                birth: 0,
            })
    ]
}

proptest! {
    #[test]
    fn ptr_roundtrip(p in arb_ptr()) {
        let mut b = [0u8; 48];
        p.to_bytes(&mut b).unwrap();
        prop_assert_eq!(BlockPtr::from_bytes(&b).unwrap(), p);
    }

    #[test]
    fn decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..5000), slot in any::<u16>(), ino in any::<u64>()) {
        let _ = BlockPtr::from_bytes(&data);
        let _ = BlockHeader::from_bytes(&data);
        let _ = NsdLabel::from_bytes(&data);
        let _ = FsDescriptor::decode_block(&data);
        let _ = DiskEntry::from_bytes(&data);
        let _ = PoolEntry::from_bytes(&data);
        let _ = JournalSlot::from_bytes(&data);
        let _ = DirBlockRef::new(&data).map(|d| d.iter().count());
        let _ = SegmentRef::new(&data);
        if data.len() >= 512 {
            let _ = inode::read_record(&data[..512], ino);
        }
        if let Ok((_, it)) = jnl::parse_page(&data, slot) {
            for f in it.flatten() {
                let _ = LogRecord::decode(f.kind, f.body);
            }
        }
        for k in 0..=255u8 {
            let _ = LogRecord::decode(k, &data);
        }
    }

    #[test]
    fn lsn_parts(slot in 0u16..=Lsn::MAX_SLOT, seq in 0u64..=Lsn::MAX_SEQ) {
        let l = Lsn::new(slot, seq).unwrap();
        prop_assert_eq!((l.slot(), l.seq()), (slot, seq));
    }
}

fn expect(t: BlockType) -> Expect {
    Expect {
        block_type: t,
        fs_id_lo: 7,
        owner_ino: 42,
        owner_gen: 3,
        logical: 9,
    }
}

#[test]
fn meta_block_seal_open_and_corruption() {
    let mut b = vec![0u8; 8192];
    b[100] = 0xAB;
    let mut h = BlockHeader::new(BlockType::Ind, 7, 42, 3, 9);
    h.level = 2;
    h.lsn = Lsn::new(5, 1000).unwrap();
    let mut t = BlockTrailer::default();
    t.record(h.lsn);
    block::seal(&mut b, &h, &t).unwrap();
    let (h2, t2) = block::open(&b, &expect(BlockType::Ind)).unwrap();
    assert_eq!(h2.level, 2);
    assert_eq!(h2.lsn, h.lsn);
    assert_eq!(t2.lsn_for(5), Some(h.lsn));
    assert_eq!(t2.lsn_for(6), None);
    // Any single bit flip is detected.
    for i in (0..b.len()).step_by(97) {
        let mut c = b.clone();
        c[i] ^= 1;
        assert!(
            block::open(&c, &expect(BlockType::Ind)).is_err(),
            "flip at {i}"
        );
    }
    // Owner mismatch.
    let mut e = expect(BlockType::Ind);
    e.owner_gen = 4;
    assert_eq!(block::open(&b, &e), Err(FormatError::WrongOwner));
    assert_eq!(
        block::open(&b, &expect(BlockType::Dir)),
        Err(FormatError::WrongOwner)
    );
}

#[test]
fn trailer_keeps_latest_per_slot() {
    let mut t = BlockTrailer::default();
    for s in 0..6u16 {
        t.record(Lsn::new(s, 10 + u64::from(s)).unwrap());
    }
    t.record(Lsn::new(5, 100).unwrap());
    t.record(Lsn::new(5, 50).unwrap()); // older: ignored
    assert_eq!(t.lsn_for(5).unwrap().seq(), 100);
    assert_eq!(t.writers.iter().filter(|l| l.0 != 0).count(), 4);
}

#[test]
fn label_copies() {
    let l = NsdLabel::new([1; 16], [2; 16], 8 << 30, 512, 123).unwrap();
    let a = l.encode_label().unwrap();
    let mut l2 = l;
    l2.label_gen = 2;
    l2.disk_index = 1;
    let b = l2.encode_label().unwrap();
    assert_eq!(NsdLabel::choose(&a, &b).unwrap(), (l2, true));
    let mut bad = b;
    bad[200] ^= 1;
    assert_eq!(NsdLabel::choose(&a, &bad).unwrap(), (l, true));
    assert_eq!(NsdLabel::choose(&a, &a).unwrap(), (l, false));
    assert!(NsdLabel::choose(&bad, &bad).is_err());
    assert_eq!(
        label::label_offsets(8 << 30).unwrap(),
        [4096, (8 << 30) - 65536]
    );
    assert_eq!(l.data_start, 1 << 20);
    assert_eq!(l.data_end, (8 << 30) - (1 << 20));
}

fn sample_desc(desc_gen: u64) -> FsDescriptor {
    let p = BlockPtr {
        addr: [DiskAddr::new(1, 64), DiskAddr::new(2, 64), DiskAddr::NULL],
        nsub: 32,
        flags: 0,
        birth: 0,
    };
    FsDescriptor {
        fs_id: [0x11; 16],
        cluster_id: [0x22; 16],
        name: {
            let mut n = [0; 64];
            n[..4].copy_from_slice(b"fs01");
            n
        },
        desc_gen,
        format_version: tess_format::FORMAT_VERSION,
        compat: 0,
        ro_compat: 0,
        incompat: 0,
        created_at_ns: 1,
        hash_salt: [0x33; 16],
        inode_size: 4096,
        max_repl_data: 3,
        max_repl_meta: 3,
        def_repl_data: 1,
        def_repl_meta: 2,
        n_pools: 1,
        n_disks: 3,
        sys_block_shift: 18,
        sys_sub_shift: 5,
        n_regions_meta: 64,
        n_ino_regions: 16,
        inode_file_root: p,
        root_fileset_ino: 2,
        journal_table: p,
        disk_table: p,
        pool_table: p,
        fileset_table: BlockPtr::NULL,
        snapshot_table: BlockPtr::NULL,
        quota_files: [9, 10, 11],
        policy_ino: 12,
        log_slots: 64,
        mount_gen: 1,
        desc_disks: [0; 5],
        log_copies: 0,
        data_block_shift: 0,
        state: FsState::Clean,
    }
}

#[test]
fn descriptor_roundtrip_and_quorum() {
    let d = sample_desc(5);
    let mut b = vec![0u8; 4096];
    d.encode_block(&mut b).unwrap();
    assert_eq!(FsDescriptor::decode_block(&b).unwrap(), d);
    let mut c = b;
    c[300] ^= 4;
    assert_eq!(FsDescriptor::decode_block(&c), Err(FormatError::BadCrc));

    let r = |a: Option<u64>, b: Option<u64>| ReplicaSlots {
        a: a.map(sample_desc),
        b: b.map(sample_desc),
    };
    // Gen 6 committed on 2 of 3, third still at 5.
    let got = desc::choose_descriptor(
        &[r(Some(5), Some(6)), r(Some(6), Some(5)), r(Some(5), None)],
        3,
    )
    .unwrap();
    assert_eq!(got.desc_gen, 6);
    // Gen 7 only on one replica (write in progress): not committed.
    let got = desc::choose_descriptor(
        &[r(Some(7), Some(6)), r(Some(5), Some(6)), r(None, Some(5))],
        3,
    )
    .unwrap();
    assert_eq!(got.desc_gen, 6);
    // Minority readable: no quorum.
    assert_eq!(
        desc::choose_descriptor(&[r(Some(6), None)], 3),
        Err(FormatError::NoQuorum)
    );
    assert_eq!(desc::inactive_slot(&r(Some(5), Some(6)), 6), 0);
    assert_eq!(desc::inactive_slot(&r(Some(6), Some(5)), 6), 1);
}

#[test]
fn disk_entry_roundtrip() {
    let e = DiskEntry {
        nsd_id: [9; 16],
        pool: 0,
        usage: DiskUsage::DataAndMetadata,
        avail: DiskAvail::Up,
        status: DiskStatus::Ready,
        fg: [2, 0, 0],
        size_sub: 1 << 20,
        repair_gen: 0,
        added_gen: 1,
    };
    let mut b = [0u8; 64];
    e.to_bytes(&mut b).unwrap();
    assert_eq!(DiskEntry::from_bytes(&b).unwrap(), e);
    b[18] = 9;
    assert_eq!(DiskEntry::from_bytes(&b), Err(FormatError::BadEnum));
}

#[test]
fn inode_record_roundtrip() {
    let mut rec = vec![0u8; 4096];
    assert_eq!(inode::read_record(&rec, 1234).unwrap(), None);
    let mut d = DiskInode {
        mode: inode::mode::S_IFREG | 0o644,
        nlink: 1,
        uid: 1000,
        gid: 1000,
        size: 12345,
        nsub: 2,
        mtime: Ts {
            sec: 1_700_000_000,
            nsec: 5,
        },
        generation: 7,
        fast_tier_blocks: 32,
        heat: 0x0002_8000,
        heat_period: 1234,
        repl_data: 1,
        repl_meta: 2,
        ..DiskInode::default()
    };
    let p = BlockPtr {
        addr: [DiskAddr::new(1, 100), DiskAddr::NULL, DiskAddr::NULL],
        nsub: 2,
        flags: 0,
        birth: 0,
    };
    inode::write_record(&mut rec, 1234, &d).unwrap();
    inode::set_tail_ptr(&mut rec, 0, 79, &p).unwrap();
    inode::reseal_record(&mut rec).unwrap();
    assert_eq!(inode::read_record(&rec, 1234).unwrap(), Some(d));
    assert_eq!(inode::tail_ptr(&rec, 0, 79).unwrap(), p);
    assert!(inode::tail_ptr(&rec, 0, 80).is_err());
    assert_eq!(inode::read_record(&rec, 1235), Err(FormatError::WrongOwner));
    rec[3000] ^= 1;
    assert_eq!(inode::read_record(&rec, 1234), Err(FormatError::BadCrc));
    d.levels = 9;
    assert!(inode::write_record(&mut rec, 1234, &d).is_err());
}

#[test]
fn ptr_path_levels() {
    // 79 direct.
    assert_eq!(inode::ptr_path(78, 0, 79, 100), Some(([78, 0, 0, 0, 0], 1)));
    assert_eq!(inode::ptr_path(79, 0, 79, 100), None);
    // 1 level, 100 per indirect: logical 250 -> top 2, idx 50.
    assert_eq!(
        inode::ptr_path(250, 1, 79, 100),
        Some(([2, 50, 0, 0, 0], 2))
    );
    // 2 levels.
    assert_eq!(
        inode::ptr_path(12_345, 2, 79, 100),
        Some(([1, 23, 45, 0, 0], 3))
    );
    assert_eq!(inode::ptr_path(79 * 100 * 100, 2, 79, 100), None);
    // 4 levels with real sizes never overflows.
    assert!(inode::ptr_path(u64::MAX, 4, 79, 5459).is_none());
}

proptest! {
    /// Our no_std SipHash-1-3 matches the `siphasher` crate.
    #[test]
    fn dir_hash_is_siphash13(salt in any::<[u8; 16]>(), name in proptest::collection::vec(any::<u8>(), 0..300)) {
        use std::hash::Hasher;
        let k0 = u64::from_le_bytes(salt[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(salt[8..].try_into().unwrap());
        let mut h = siphasher::sip::SipHasher13::new_with_keys(k0, k1);
        h.write(&name);
        prop_assert_eq!(dir::name_hash(&salt, &name), h.finish());
    }
}

proptest! {
    #[test]
    fn dir_block_model(ops in proptest::collection::vec((any::<bool>(), 0u16..400), 1..400)) {
        let salt = [5u8; 16];
        let mut buf = vec![0u8; 8192 - 88];
        let mut blk = DirBlock::init(&mut buf).unwrap();
        let mut model = std::collections::BTreeMap::new();
        for (ins, k) in ops {
            let name = format!("file-{k}");
            let h = dir::name_hash(&salt, name.as_bytes());
            if ins {
                match blk.insert(u64::from(k) + 1000, 1, h, dir::ftype::REG, name.as_bytes()) {
                    Ok(_) => { prop_assert!(model.insert(name, u64::from(k) + 1000).is_none()); }
                    Err(FormatError::Exists) => prop_assert!(model.contains_key(&name)),
                    Err(FormatError::NoSpace) => prop_assert!(!model.contains_key(&name)),
                    Err(e) => prop_assert!(false, "{e:?}"),
                }
            } else {
                match blk.remove(h, name.as_bytes()) {
                    Ok((ino, _)) => prop_assert_eq!(model.remove(&name), Some(ino)),
                    Err(FormatError::NotFound) => prop_assert!(!model.contains_key(&name)),
                    Err(e) => prop_assert!(false, "{e:?}"),
                }
            }
            let v = DirBlockRef::new(&buf_view(&blk)).unwrap().count();
            prop_assert_eq!(v, model.len());
        }
        let v = DirBlockRef::new(&buf).unwrap();
        for (name, ino) in &model {
            let h = dir::name_hash(&salt, name.as_bytes());
            let i = v.find(h, name.as_bytes()).unwrap().unwrap();
            prop_assert_eq!(v.entry(i).unwrap().ino, *ino);
        }
    }
}

proptest! {
    /// Compaction (sorting slots by offset, moving, sorting back) and the
    /// one-pass split keep every entry, its `coll` and the slot order:
    /// both blocks pass the full check against a model, and a block full
    /// of holes compacts to exactly its entries.
    #[test]
    fn dir_compact_and_split_model(
        ops in proptest::collection::vec((0u8..4, 0u16..2000), 1..1500),
        depth in 0u8..8,
    ) {
        let salt = [7u8; 16];
        let len = 65536 - 88;
        let mut buf = vec![0u8; len];
        let mut model = std::collections::BTreeMap::new();
        {
            let mut blk = DirBlock::init(&mut buf).unwrap();
            for (op, k) in ops {
                let name = format!("a-somewhat-longer-file-name-{k}");
                let h = dir::name_hash(&salt, name.as_bytes());
                match op {
                    0 | 1 => match blk.insert(u64::from(k) + 7, 3, h, dir::ftype::REG, name.as_bytes()) {
                        Ok(c) => { prop_assert!(model.insert(name, (u64::from(k) + 7, h, c)).is_none()); }
                        Err(FormatError::Exists) => prop_assert!(model.contains_key(&name)),
                        Err(FormatError::NoSpace) => prop_assert!(!model.contains_key(&name)),
                        Err(e) => prop_assert!(false, "{e:?}"),
                    },
                    2 => match blk.remove(h, name.as_bytes()) {
                        Ok((ino, _)) => prop_assert_eq!(model.remove(&name).map(|m| m.0), Some(ino)),
                        Err(FormatError::NotFound) => prop_assert!(!model.contains_key(&name)),
                        Err(e) => prop_assert!(false, "{e:?}"),
                    },
                    _ => {
                        blk.compact().unwrap();
                        let free = blk.as_ref().free_bytes();
                        let r = blk.as_ref();
                        prop_assert_eq!(r.used_bytes() + free, len);
                    }
                }
            }
        }
        DirBlockRef::check(&buf).unwrap();
        let mut other = vec![0u8; len];
        {
            let mut a = DirBlock::new(&mut buf).unwrap();
            let mut b = DirBlock::init(&mut other).unwrap();
            let moved = a.split_into(&mut b, depth).unwrap();
            prop_assert_eq!(moved, model.values().filter(|m| dir::split_bit(m.1, depth)).count());
            a.compact().unwrap();
        }
        DirBlockRef::check(&buf).unwrap();
        DirBlockRef::check(&other).unwrap();
        let (va, vb) = (DirBlockRef::new(&buf).unwrap(), DirBlockRef::new(&other).unwrap());
        prop_assert_eq!(va.count() + vb.count(), model.len());
        for (name, (ino, h, c)) in &model {
            let v = if dir::split_bit(*h, depth) { &vb } else { &va };
            let e = v.entry(v.find(*h, name.as_bytes()).unwrap().unwrap()).unwrap();
            prop_assert_eq!((e.ino, e.coll), (*ino, *c));
        }
    }
}

fn buf_view(b: &DirBlock<'_>) -> Vec<u8> {
    // Re-validate through a copy of the payload.
    let r = b.as_ref();
    let mut out = vec![0u8; 8192 - 88];
    let mut d = DirBlock::init(&mut out).unwrap();
    for e in r.iter() {
        let e = e.unwrap();
        d.insert_raw(e.ino, e.igen, e.hash, e.coll, e.ftype, e.name)
            .unwrap();
    }
    out
}

#[test]
fn dir_split_preserves_cookies() {
    let salt = [9u8; 16];
    let mut a = vec![0u8; 4096];
    let mut b = vec![0u8; 4096];
    let mut blk = DirBlock::init(&mut a).unwrap();
    let mut names = vec![];
    for i in 0.. {
        let n = format!("n{i}");
        let h = dir::name_hash(&salt, n.as_bytes());
        match blk.insert(i, 0, h, 8, n.as_bytes()) {
            Ok(c) => names.push((n, h, c)),
            Err(FormatError::NoSpace) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    // Force a hash collision with explicit coll to check preservation.
    let mut nb = DirBlock::init(&mut b).unwrap();
    let moved = blk.split_into(&mut nb, 0).unwrap();
    assert!(moved > 0 && moved < names.len());
    let (va, vb) = (DirBlockRef::new(&a).unwrap(), DirBlockRef::new(&b).unwrap());
    assert_eq!(va.count() + vb.count(), names.len());
    for (n, h, c) in &names {
        let v = if dir::split_bit(*h, 0) { &vb } else { &va };
        let e = v.entry(v.find(*h, n.as_bytes()).unwrap().unwrap()).unwrap();
        assert_eq!(e.coll, *c);
        assert_eq!(dir::bucket(*h, 1), u64::from(dir::split_bit(*h, 0)));
        // Split of block b at depth d creates b + 2^d.
        for d in 0..10u8 {
            let b = dir::bucket_block(*h, d);
            let nb = dir::bucket_block(*h, d + 1);
            assert!(nb == b || nb == b + (1 << d));
            assert_eq!(nb == b + (1 << d), dir::split_bit(*h, d));
        }
    }
}

#[test]
fn dir_collisions_get_distinct_coll() {
    let mut a = vec![0u8; 4096];
    let mut blk = DirBlock::init(&mut a).unwrap();
    // Different hashes sharing a key also get distinct coll.
    let h = 77u64 << 20;
    assert_eq!(blk.insert(1, 0, h, 8, b"a").unwrap(), 0);
    assert_eq!(blk.insert(2, 0, h + 1, 8, b"b").unwrap(), 1);
    assert_eq!(blk.insert(3, 0, h, 8, b"c").unwrap(), 2);
    blk.remove(h + 1, b"b").unwrap();
    assert_eq!(blk.insert(4, 0, h, 8, b"d").unwrap(), 1);
    assert_eq!(blk.insert(5, 0, h, 8, b"a"), Err(FormatError::Exists));
    assert_ne!(dir::cookie(h, 0), dir::cookie(h, 1));
    assert!(dir::cookie(u64::MAX, u16::MAX) < 1 << 63);
    assert_eq!(dir::cookie_pos(dir::cookie(h, 2)), Some((dir::key(h), 2)));
    assert!(dir::cookie(0, 0) >= 3);
}

#[test]
fn region_segment() {
    let info = SegmentInfo {
        region: 3,
        disk: 2,
        first_block: 1000,
        n_blocks: 100,
        sub_shift: 5,
    };
    let mut p = vec![0u8; 4096];
    let mut s = Segment::init(&mut p, info).unwrap();
    assert_eq!(s.as_ref().count_free(), (100, 3200));
    s.set_range(0, 0, 32, true, false).unwrap();
    s.set_range(1, 4, 3, true, false).unwrap();
    assert_eq!(s.set_range(1, 5, 1, true, false), Err(FormatError::Exists));
    s.set_range(1, 5, 1, true, true).unwrap(); // idempotent replay
    assert_eq!(s.as_ref().count_free(), (98, 3200 - 35));
    s.set_range(1, 4, 3, false, false).unwrap();
    assert_eq!(
        s.set_range(1, 4, 1, false, false),
        Err(FormatError::NotFound)
    );
    assert!(s.set_range(1, 30, 3, true, false).is_err());
    let r = SegmentRef::new(&p).unwrap();
    assert_eq!(r.count_free(), (99, 3200 - 32));
    assert!(r.is_used(0, 31) && !r.is_used(1, 4));
    // Corrupt counter detected.
    p[24] ^= 1;
    assert_eq!(SegmentRef::check(&p).err(), Some(FormatError::Inconsistent));
    assert_eq!(SegmentInfo::max_blocks(4096 - 88, 5), (4096 - 88 - 40) / 4);
}

fn sample_records() -> Vec<(u8, Vec<u8>)> {
    let image = vec![0x5a; 256];
    let values = vec![1u8; jnl::inode_set_mask::values_len(0b1_0001)];
    let ptr = BlockPtr {
        addr: [DiskAddr::new(1, 9), DiskAddr::NULL, DiskAddr::NULL],
        nsub: 1,
        flags: 0,
        birth: 0,
    };
    let mut ptrs = vec![0u8; 96];
    ptr.to_bytes(&mut ptrs[..48]).unwrap();
    ptr.to_bytes(&mut ptrs[48..]).unwrap();
    let big = vec![0xc3; 10_000];
    let recs = vec![
        LogRecord::TxBegin,
        LogRecord::InodeInit {
            ino: 1024,
            igen: 1,
            image: &image,
        },
        LogRecord::InodeSet {
            ino: 1024,
            igen: 1,
            mask: 0b1_0001,
            values: &values,
        },
        LogRecord::InodeFree { ino: 5, igen: 2 },
        LogRecord::InodeTail {
            ino: 5,
            igen: 2,
            off: 10,
            bytes: b"hello",
        },
        LogRecord::PtrSet {
            ino: 5,
            logical: 3,
            level: 0,
            slot: 3,
            ptr,
        },
        LogRecord::PtrSetRun {
            ino: 5,
            logical: 4,
            level: 0,
            count: 2,
            ptrs: &ptrs,
        },
        LogRecord::DirInsert {
            dir: 2,
            bucket: 0,
            ino: 1024,
            igen: 1,
            hash: 99,
            coll: 0,
            ftype: 8,
            name: b"x",
        },
        LogRecord::DirRemove {
            dir: 2,
            bucket: 0,
            hash: 99,
            name: b"x",
        },
        LogRecord::DirSplit {
            dir: 2,
            from: 0,
            to: 1,
            new_depth: 1,
        },
        LogRecord::DirSetDepth {
            dir: 2,
            max_depth: 1,
        },
        LogRecord::AllocSet {
            pool: 0,
            region: 1,
            disk: 2,
            sub: 64,
            n: 32,
        },
        LogRecord::AllocClear {
            pool: 0,
            region: 1,
            disk: 2,
            sub: 64,
            n: 32,
        },
        LogRecord::InoAllocSet {
            region: 0,
            ino: 1024,
        },
        LogRecord::InoAllocClear {
            region: 0,
            ino: 1024,
        },
        LogRecord::XattrSet {
            ino: 5,
            ns: 1,
            name: b"user.a",
            value: b"v",
        },
        LogRecord::XattrRemove {
            ino: 5,
            ns: 1,
            name: b"user.a",
        },
        LogRecord::QuotaDelta {
            kind: 0,
            id: 1000,
            bytes: -4096,
            inodes: 1,
        },
        LogRecord::BlockImage {
            addr: DiskAddr::new(1, 1),
            block_type: 4,
            image: &big,
        },
        LogRecord::OrphanAdd { fileset: 0, ino: 5 },
        LogRecord::DataImage {
            id: 9,
            addr: DiskAddr::new(2, 77),
            alt: [DiskAddr::new(3, 91), DiskAddr::NULL],
            ino: 4242,
            logical: 17,
            data: &[0x5a; 4096],
        },
        LogRecord::DataRetired { id: 9 },
        LogRecord::ImagesFrom { lsn: 77 },
        LogRecord::WriteIntent {
            ino: 90,
            first: 128,
            count: 64,
        },
        LogRecord::OrphanDel { fileset: 0, ino: 5 },
        LogRecord::Checkpoint {
            tail_lsn: 1,
            dirty_blocks: 2,
        },
        LogRecord::TxEnd { n_records: 23 },
    ];
    recs.iter()
        .map(|r| {
            let mut b = vec![0u8; r.body_len()];
            r.encode(&mut tess_format::Writer::new(&mut b)).unwrap();
            assert_eq!(&LogRecord::decode(r.kind(), &b).unwrap(), r);
            // Truncation and extension are rejected.
            if !b.is_empty() {
                assert!(LogRecord::decode(r.kind(), &b[..b.len() - 1]).is_err());
            }
            let mut ext = b.clone();
            ext.push(0);
            assert!(LogRecord::decode(r.kind(), &ext).is_err());
            (r.kind(), b)
        })
        .collect()
}

#[test]
fn journal_records_roundtrip() {
    assert_eq!(sample_records().len(), 27);
}

/// Write records into pages with fragmentation, parse back, reassemble.
#[test]
fn journal_pages_fragment_and_reassemble() {
    let recs = sample_records();
    let mut pages: Vec<Vec<u8>> = vec![];
    let mut cur = vec![0u8; 4096];
    let mut pw = PageWriter::new(&mut cur).unwrap();
    let mut first_seq = 1u64;
    for (seq, (k, body)) in (1u64..).zip(&recs) {
        let mut rest: &[u8] = body;
        loop {
            let room = pw.free().saturating_sub(jnl::REC_HDR) & !7;
            if room == 0 && !rest.is_empty() || (pw.free() < jnl::REC_HDR + 8 && rest.is_empty()) {
                pw.finish(3, first_seq, 0, 0, 0).unwrap();
                pages.push(cur.clone());
                pw = PageWriter::new(&mut cur).unwrap();
                first_seq = seq;
                continue;
            }
            let n = rest.len().min(room);
            let last = n == rest.len();
            let fl = if last {
                jnl::rec_flags::LAST
            } else {
                jnl::rec_flags::CONT
            };
            pw.push(*k, fl, 1, seq, &rest[..n]).unwrap();
            rest = &rest[n..];
            if last {
                break;
            }
        }
    }
    pw.finish(3, first_seq, 0, jnl::page_flags::COMMIT, 0)
        .unwrap();
    pages.push(cur);
    assert!(pages.len() >= 3, "BlockImage must span pages");

    let mut out: Vec<(u8, Vec<u8>)> = vec![];
    let mut cur: Option<(u8, u64, Vec<u8>)> = None;
    for p in &pages {
        let (_, it) = jnl::parse_page(p, 3).unwrap();
        for f in it {
            let f = f.unwrap();
            let e = cur.get_or_insert_with(|| (f.kind, f.lsn_seq, vec![]));
            assert_eq!((e.0, e.1), (f.kind, f.lsn_seq));
            e.2.extend_from_slice(f.body);
            if f.flags & jnl::rec_flags::LAST != 0 {
                let (k, _, b) = cur.take().unwrap();
                out.push((k, b));
            }
        }
    }
    assert_eq!(out, recs);
    assert_eq!(
        jnl::parse_page(&pages[0], 4).err(),
        Some(FormatError::WrongOwner)
    );
    let mut bad = pages[0].clone();
    bad[1000] ^= 1;
    assert_eq!(jnl::parse_page(&bad, 3).err(), Some(FormatError::BadCrc));
}

#[test]
fn system_tables() {
    let pools = [PoolEntry {
        id: 0,
        flags: systab::pool_flags::SYSTEM | systab::pool_flags::DATA,
        block_shift: 20,
        sub_shift: 7,
        stripe_method: 0,
        alloc_map_ino: 64,
        n_regions: 64,
        name: [0; 32],
        created_ns: 1,
    }];
    let mut payload = vec![0u8; 4096 - 88];
    systab::encode_table(&mut payload, pools.iter()).unwrap();
    let mut got = vec![];
    systab::decode_table::<PoolEntry>(&payload, &mut |_, p| {
        got.push(p);
        Ok(())
    })
    .unwrap();
    assert_eq!(got, pools);
    assert_eq!(pools[0].sub_size(), 8192);

    let s = JournalSlot {
        slot: 1,
        state: SlotState::Dirty,
        node_id: 2,
        journal_ino: 100,
        size: 64 << 20,
        last_mount_ns: 5,
        last_clean_lsn: 0,
    };
    let mut b = [0u8; 48];
    s.to_bytes(&mut b).unwrap();
    assert_eq!(JournalSlot::from_bytes(&b).unwrap(), s);
}

/// Golden vectors: byte-exact encodings checked into tests/vectors. Any
/// change to the on-disk format shows up as a diff here. Regenerate with
/// `TESS_BLESS=1 cargo test -p tess-format golden`.
#[test]
fn golden() {
    let mut out: Vec<(&str, Vec<u8>)> = vec![];
    out.push((
        "label.bin",
        NsdLabel::new([1; 16], [2; 16], 1 << 30, 4096, 42)
            .unwrap()
            .encode_label()
            .unwrap()
            .to_vec(),
    ));
    let mut desc = vec![0u8; 4096];
    sample_desc(3).encode_block(&mut desc).unwrap();
    out.push(("desc.bin", desc));
    let mut rec = vec![0u8; 512];
    let d = DiskInode {
        mode: inode::mode::S_IFDIR | 0o755,
        nlink: 2,
        generation: 1,
        ..DiskInode::default()
    };
    inode::write_record(&mut rec, 2, &d).unwrap();
    out.push(("inode.bin", rec));
    let mut page = vec![0u8; 4096];
    let mut pw = PageWriter::new(&mut page).unwrap();
    for (seq, (k, b)) in (1u64..).zip(sample_records().iter().take(5)) {
        pw.push(*k, jnl::rec_flags::LAST, 9, seq, b).unwrap();
    }
    pw.finish(1, 1, 0, jnl::page_flags::COMMIT, 0).unwrap();
    out.push(("logpage.bin", page));
    let mut blk = vec![0u8; 4096];
    {
        let r = block::payload_range(4096).unwrap();
        let mut db = DirBlock::init(&mut blk[r]).unwrap();
        db.insert(1024, 1, dir::name_hash(&[0x33; 16], b"hello"), 8, b"hello")
            .unwrap();
    }
    let mut h = BlockHeader::new(BlockType::Dir, 7, 2, 1, 0);
    h.lsn = Lsn::new(1, 2).unwrap();
    block::seal(&mut blk, &h, &BlockTrailer::default()).unwrap();
    out.push(("dirblock.bin", blk));

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    for (name, bytes) in out {
        let p = dir.join(name);
        if std::env::var_os("TESS_BLESS").is_some() {
            std::fs::write(&p, &bytes).unwrap();
        } else {
            let want = std::fs::read(&p)
                .unwrap_or_else(|_| panic!("missing {name}; run with TESS_BLESS=1"));
            assert!(want == bytes, "{name} differs from golden vector");
        }
    }
}

#[test]
fn unit_patch_encode_apply_and_record_roundtrip() {
    let base = vec![0x22u8; 65536];
    let mut cur = base.clone();
    // Simulate modifying 1 directory entry (64 bytes) and block header/trailer LSN+CRC.
    cur[16..24].copy_from_slice(&42u64.to_le_bytes());
    cur[4096..4160].fill(0x77);
    cur[65532..65536].copy_from_slice(&0xdead_beefu32.to_le_bytes());

    let mut span_buf = vec![0u8; 32768];
    let slen = jnl::encode_unit_patch_spans(&base, &cur, &mut span_buf).unwrap();
    assert!(
        slen < 256,
        "compact UnitPatch spans should be tiny (got {slen} bytes vs 65536)"
    );
    let spans = &span_buf[..slen];

    let rec = LogRecord::UnitPatch {
        addr: DiskAddr::new(1, 32),
        alt: [DiskAddr::new(2, 64), DiskAddr::NULL],
        block_type: BlockType::Dir as u16,
        unit_len: 65536,
        target_lsn: 42,
        spans,
    };
    let mut enc = vec![0u8; rec.body_len()];
    rec.encode(&mut tess_format::Writer::new(&mut enc)).unwrap();
    let dec = LogRecord::decode(rec.kind(), &enc).unwrap();
    assert_eq!(dec, rec);

    // Apply spans onto base and verify bit-for-bit equality and idempotency.
    let mut patched = base.clone();
    jnl::apply_unit_patch_spans(&mut patched, spans).unwrap();
    assert_eq!(patched, cur);
    jnl::apply_unit_patch_spans(&mut patched, spans).unwrap();
    assert_eq!(patched, cur);

    // Identical buffers produce None (no patch needed); out-of-range spans rejected.
    assert!(jnl::encode_unit_patch_spans(&base, &base, &mut span_buf).is_none());
    let mut bad_span = Vec::new();
    bad_span.extend_from_slice(&65530u32.to_le_bytes());
    bad_span.extend_from_slice(&16u32.to_le_bytes());
    bad_span.extend_from_slice(&[0u8; 16]);
    assert!(jnl::validate_unit_patch_spans(65536, &bad_span).is_err());
}
