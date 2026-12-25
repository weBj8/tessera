#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use arbitrary::{Arbitrary, Unstructured};
use proptest::prelude::*;
use tess_proto::catalog::{self, Body, EXT_CRITICAL, Op};
use tess_proto::frame::{self, HEADER_SIZE, Kind, Parsed, RpcHeader, Svc, flags};
use tess_proto::msg::*;
use tess_proto::types::*;
use tess_proto::wire::{Bytes, Wire, WireError};

fn header(kind: Kind, op: Op) -> RpcHeader {
    let (svc, code) = op.code();
    let mut h = RpcHeader::new(kind, svc, code, 0x1122_3344_5566_7788, 7, 9);
    h.mem_epoch = 5;
    h.role_epoch = 6;
    h
}

fn sample_acquire() -> Body {
    Body::TokAcquire(TokAcquire {
        req_id: 42,
        epochs: Epochs { mem: 5, role: 6 },
        flags: acq_flags::WITH_DATA,
        keys: vec![
            TokReq {
                key: TokenKey::Inode { ino: 1024 },
                mode: Mode::InoWs,
                required: Range64::FULL,
                desired: Range64::FULL,
            },
            TokReq {
                key: TokenKey::Range { ino: 1024 },
                mode: Mode::Xw,
                required: Range64 {
                    start: 0,
                    end: 4096,
                },
                desired: Range64 {
                    start: 0,
                    end: u64::MAX,
                },
            },
        ],
        revoke_replies: vec![],
    })
}

fn sample_write() -> Body {
    Body::NsdWrite(NsdWrite {
        nsd_id: [0xab; 16],
        sector: 2048,
        nsect: 8,
        flags: nsd_flags::FUA,
        class: IoClass::Journal,
        data: DataLoc::Tcp,
        data_crc: tess_format::crc::crc32c(&[0x5a; 4096]),
    })
}

fn frame_of(body: &Body, bulk: &[u8]) -> Vec<u8> {
    let h = catalog::header_for(body, 1, 7, 9).unwrap();
    catalog::encode_frame(h, body, bulk).unwrap()
}

#[test]
fn header_layout() {
    let mut h = header(Kind::Request, Op::Ping);
    h.flags |= flags::IDEMPOTENT;
    h.body_len = 8;
    let b = h.encode(&[0; 8]);
    assert_eq!(b.len(), HEADER_SIZE);
    assert_eq!(&b[0..2], b"ST"); // 0x5453 little-endian
    assert_eq!(b[2], tess_proto::PROTO_VERSION);
    assert_eq!(b[3], Kind::Request as u8);
    assert_eq!(u16::from_le_bytes([b[4], b[5]]), Svc::Ping as u16);
    assert_eq!(u16::from_le_bytes([b[6], b[7]]), 2);
    assert_eq!(&b[20..28], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&b[28..32], &7u32.to_le_bytes());
    assert_eq!(&b[32..36], &9u32.to_le_bytes());
    assert_eq!(&b[36..44], &5u64.to_le_bytes());
    assert_eq!(&b[44..52], &6u64.to_le_bytes());
    assert_eq!(&b[56..60], &8u32.to_le_bytes());
    assert_eq!(RpcHeader::decode(&b).unwrap(), h);
}

#[test]
fn header_rejects_bad_fields() {
    let h = header(Kind::Request, Op::Ping).encode(&[]);
    let bad = |off: usize, v: u8, e: WireError| {
        let mut b = h;
        b[off] = v;
        assert_eq!(RpcHeader::decode(&b), Err(e), "offset {off}");
    };
    bad(0, 0, WireError::BadMagic);
    bad(2, 2, WireError::BadVersion);
    bad(3, 9, WireError::BadEnum);
    bad(4, 99, WireError::UnknownOp);
    bad(11, 0x80, WireError::NonZeroReserved); // unknown flag
    bad(15, 1, WireError::NonZeroReserved); // reserved bytes
    bad(12, 1, WireError::Invalid); // status on a request
    bad(59, 0x10, WireError::TooLarge); // body_len > 1 MiB
    bad(60, 1, WireError::Invalid); // bulk without HAS_BULK
}

#[test]
fn stream_parse_incremental_and_crc() {
    let bulk = vec![0x5a; 4096];
    let mut h = catalog::header_for(&sample_write(), 77, 1, 2).unwrap();
    h.flags |= flags::BULK_CSUM;
    let wire = catalog::encode_frame(h, &sample_write(), &bulk).unwrap();
    let mut stream = wire.clone();
    stream.extend_from_slice(&frame_of(&sample_acquire(), &[]));

    // Feed byte by byte: every prefix shorter than the frame asks for more.
    for n in 0..wire.len() {
        match frame::parse(&stream[..n]).unwrap() {
            Parsed::Need(k) => assert!(k > 0 && n + k <= wire.len()),
            Parsed::Frame { .. } => panic!("frame from {n} bytes"),
        }
    }
    let Parsed::Frame { frame: f, used } = frame::parse(&stream).unwrap() else {
        panic!()
    };
    assert_eq!(used, wire.len());
    let m = catalog::decode_frame(&f).unwrap();
    assert_eq!(m.op, Op::NsdWrite);
    assert_eq!(m.body, Some(sample_write()));
    assert_eq!(m.bulk, &bulk[..]);
    let Parsed::Frame { frame: f2, .. } = frame::parse(&stream[used..]).unwrap() else {
        panic!()
    };
    assert_eq!(
        catalog::decode_frame(&f2).unwrap().body,
        Some(sample_acquire())
    );

    // Any single bit flip in header, body or bulk is detected.
    for i in 0..wire.len() {
        for bit in [0u8, 3, 7] {
            let mut c = wire.clone();
            c[i] ^= 1 << bit;
            match frame::parse(&c) {
                Ok(Parsed::Frame { frame, .. }) => panic!("flip {i}.{bit} accepted: {frame:?}"),
                Ok(Parsed::Need(_)) | Err(_) => {}
            }
        }
    }
}

#[test]
fn errors_and_cancel() {
    // Error reply: status in header, ErrInfo body.
    let mut h = header(Kind::Reply, Op::TokAcquire);
    h.status = TessErr::NotMetanode;
    let body = Body::Error(ErrInfo {
        hint_node: 3,
        hint_epochs: Epochs { mem: 5, role: 7 },
    });
    let w = catalog::encode_frame(h, &body, &[]).unwrap();
    let Parsed::Frame { frame: f, .. } = frame::parse(&w).unwrap() else {
        panic!()
    };
    let m = catalog::decode_frame(&f).unwrap();
    assert_eq!(m.header.status, TessErr::NotMetanode);
    assert_eq!(m.body, Some(body));

    // Error body with Ok status is refused at encode.
    let h = header(Kind::Reply, Op::TokAcquire);
    assert!(
        catalog::encode_frame(
            h,
            &Body::Error(ErrInfo {
                hint_node: 0,
                hint_epochs: Epochs::default()
            }),
            &[]
        )
        .is_err()
    );

    // Request body sent as oneway, or reply type under the wrong op.
    let h = header(Kind::Oneway, Op::TokAcquire);
    assert_eq!(
        catalog::encode_frame(h, &sample_acquire(), &[]),
        Err(WireError::UnknownOp)
    );
    let h = header(Kind::Reply, Op::TokRelinquish);
    let w = frame::build(h, &sample_acquire().encode().unwrap(), &[]).unwrap();
    let Parsed::Frame { frame: f, .. } = frame::parse(&w).unwrap() else {
        panic!()
    };
    assert!(catalog::decode_frame(&f).is_err());

    // Cancel carries no body.
    let h = header(Kind::Cancel, Op::TokAcquire);
    let w = frame::build(h, &[], &[]).unwrap();
    let Parsed::Frame { frame: f, .. } = frame::parse(&w).unwrap() else {
        panic!()
    };
    assert_eq!(catalog::decode_frame(&f).unwrap().body, None);
    assert_eq!(frame::build(h, &[1], &[]), Err(WireError::Invalid));
}

#[test]
fn extensions() {
    let b = sample_acquire();
    let mut body = b.encode().unwrap();
    catalog::push_ext(&mut body, 0x0001, b"ignored").unwrap();
    let h = header(Kind::Request, Op::TokAcquire);
    let w = frame::build(h, &body, &[]).unwrap();
    let Parsed::Frame { frame: f, .. } = frame::parse(&w).unwrap() else {
        panic!()
    };
    let m = catalog::decode_frame(&f).unwrap();
    assert_eq!(m.body, Some(b.clone()));
    assert!(m.exts.is_empty());

    catalog::push_ext(&mut body, EXT_CRITICAL | 2, b"").unwrap();
    let w = frame::build(h, &body, &[]).unwrap();
    let Parsed::Frame { frame: f, .. } = frame::parse(&w).unwrap() else {
        panic!()
    };
    assert_eq!(catalog::decode_frame(&f), Err(WireError::CriticalExt));

    let mut body = b.encode().unwrap();
    body.extend_from_slice(&[1, 0, 9]); // truncated TLV
    let w = frame::build(h, &body, &[]).unwrap();
    let Parsed::Frame { frame: f, .. } = frame::parse(&w).unwrap() else {
        panic!()
    };
    assert_eq!(catalog::decode_frame(&f), Err(WireError::BadExt));
}

#[test]
fn message_invariants() {
    let inv = |b: &Body| {
        let (op, kind) = b.op_kind().unwrap();
        let bytes = b.encode().unwrap();
        Body::decode_for(op, kind, TessErr::Ok, &bytes).map(|(b, _)| b)
    };
    let req = |key, mode, required, desired| {
        Body::TokAcquire(TokAcquire {
            req_id: 1,
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key,
                mode,
                required,
                desired,
            }],
            revoke_replies: vec![],
        })
    };
    let ino = TokenKey::Inode { ino: 5 };
    let rng = TokenKey::Range { ino: 5 };
    let r = |s, e| Range64 { start: s, end: e };
    assert!(inv(&req(ino, Mode::InoRx, Range64::FULL, Range64::FULL)).is_ok());
    // Generic mode on an inode key, inode mode on a generic key.
    assert_eq!(
        inv(&req(ino, Mode::Xw, Range64::FULL, Range64::FULL)),
        Err(WireError::Invalid)
    );
    assert_eq!(
        inv(&req(rng, Mode::InoWs, Range64::FULL, Range64::FULL)),
        Err(WireError::Invalid)
    );
    // SHIP only on Range keys; ranges only on Range keys.
    assert_eq!(
        inv(&req(ino, Mode::Ship, Range64::FULL, Range64::FULL)),
        Err(WireError::Invalid)
    );
    assert_eq!(
        inv(&req(ino, Mode::InoRs, r(0, 1), Range64::FULL)),
        Err(WireError::Invalid)
    );
    // desired must contain required.
    assert!(inv(&req(rng, Mode::Xw, r(10, 20), r(0, 30))).is_ok());
    assert_eq!(
        inv(&req(rng, Mode::Xw, r(10, 20), r(15, 30))),
        Err(WireError::Invalid)
    );
    // Inverted range is rejected by Range64 itself.
    let mut bytes = Range64 { start: 1, end: 2 }.to_vec().unwrap();
    bytes.swap(0, 8);
    assert_eq!(Range64::from_slice(&bytes), Err(WireError::Invalid));
    // Empty acquire and oversized batches.
    let Body::TokAcquire(mut a) = sample_acquire() else {
        panic!()
    };
    a.keys.clear();
    assert_eq!(inv(&Body::TokAcquire(a)), Err(WireError::Invalid));
    let Body::NsdWrite(w) = sample_write() else {
        panic!()
    };
    let mut w0 = w;
    w0.nsect = 0;
    assert_eq!(inv(&Body::NsdWrite(w0)), Err(WireError::Invalid));
    // A shipped namespace operation (§9.8): known op, flags, plain names.
    let dirop = |op: u8, flags: u32, name: &[u8]| {
        Body::DirOp(Box::new(DirOp {
            op,
            flags,
            dir: 7,
            name: Bytes(name.to_vec()),
            name2: Bytes(Vec::new()),
            target: Bytes(Vec::new()),
            ino: 0,
            mode: 0o100644,
            umask: 0o022,
            uid: 1,
            gid: 2,
            rdev: 0,
            now: tess_format::inode::Ts { sec: 3, nsec: 4 },
        }))
    };
    for ok in [
        dirop(dir_op::CREATE, dir_flags::OPEN, b"f"),
        dirop(dir_op::LOOKUP, dir_flags::NAME, b"f"),
        dirop(dir_op::REAP, 0, b""),
        dirop(dir_op::ATTR, 0, b""),
        dirop(dir_op::FSIZE, dir_flags::SYNC, b""),
    ] {
        assert_eq!(inv(&ok), Ok(ok.clone()));
    }
    // A file's metanode maps 1..=MAX_FILE_MAP blocks at once (§9.9).
    let fmap = |op: u8, n: u32| {
        let Body::DirOp(mut d) = dirop(op, 0, b"") else {
            panic!()
        };
        d.mode = n;
        Body::DirOp(d)
    };
    for op in [dir_op::FMAP, dir_op::FWRITTEN] {
        for n in [1, MAX_FILE_MAP] {
            let ok = fmap(op, n);
            assert_eq!(inv(&ok), Ok(ok.clone()));
        }
        for n in [0, MAX_FILE_MAP + 1] {
            assert_eq!(inv(&fmap(op, n)), Err(WireError::Invalid));
        }
    }
    let locs = vec![FileLoc {
        disk: 1,
        off: 4096,
        alt0_disk: 2,
        alt0_off: 8192,
        alt1_disk: 0,
        alt1_off: 0,
        unwritten: true,
    }];
    assert_eq!(
        Vec::<FileLoc>::from_slice(&locs.to_vec().unwrap()),
        Ok(locs)
    );
    for bad in [
        dirop(0, 0, b"f"),
        dirop(dir_op::MAX + 1, 0, b"f"),
        dirop(dir_op::CREATE, 1 << 3, b"f"),
        dirop(dir_op::CREATE, 0, b"a/b"),
        dirop(dir_op::CREATE, 0, b"a\0b"),
        dirop(dir_op::CREATE, 0, &[b'x'; 256]),
    ] {
        assert_eq!(inv(&bad), Err(WireError::Invalid), "{bad:?}");
    }
    let attr = |ino| DirAttr {
        ino,
        generation: 1,
        mode: 0o100644,
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: 0,
        size: 5,
        blocks: 8,
        atime: tess_format::inode::Ts::default(),
        mtime: tess_format::inode::Ts::default(),
        ctime: tess_format::inode::Ts::default(),
        btime: tess_format::inode::Ts::default(),
        flags: 0,
    };
    let rep = Body::DirOpReply(Box::new(DirOpReply {
        err: 0,
        flags: dir_reply_flags::CREATED | dir_reply_flags::IDLE,
        attr: attr(10),
        dir: attr(7),
        other: attr(0),
    }));
    assert_eq!(inv(&rep), Ok(rep.clone()));

    // DirOpBatch invariants (§9.8): non-empty, same dir, bounded by MAX_DIROP_BATCH.
    let item = |dir: u64, seq: u64| DirOpItem {
        op: DirOp {
            op: dir_op::CREATE,
            flags: 0,
            dir,
            name: Bytes(format!("f{seq}").into_bytes()),
            name2: Bytes::default(),
            target: Bytes::default(),
            ino: 0,
            mode: 0o100644,
            umask: 0,
            uid: 0,
            gid: 0,
            rdev: 0,
            now: tess_format::inode::Ts::default(),
        },
        req_node: 2,
        req_inc: 1,
        req_seq: seq,
        req_retry: 0,
    };
    let good_batch = Body::DirOpBatch(Box::new(DirOpBatch {
        dir: 7,
        items: vec![item(7, 1), item(7, 2)],
    }));
    assert_eq!(inv(&good_batch), Ok(good_batch));
    let good_batch_rep = Body::DirOpBatchReply(Box::new(DirOpBatchReply {
        replies: vec![
            DirOpReply {
                err: 0,
                flags: dir_reply_flags::CREATED,
                attr: attr(10),
                dir: attr(7),
                other: attr(0),
            },
            DirOpReply {
                err: 0,
                flags: dir_reply_flags::CREATED,
                attr: attr(11),
                dir: attr(7),
                other: attr(0),
            },
        ],
    }));
    assert_eq!(inv(&good_batch_rep), Ok(good_batch_rep));
    for bad_batch in [
        DirOpBatch {
            dir: 7,
            items: Vec::new(),
        },
        DirOpBatch {
            dir: 7,
            items: vec![item(7, 1), item(8, 2)],
        },
    ] {
        assert_eq!(
            inv(&Body::DirOpBatch(Box::new(bad_batch))),
            Err(WireError::Invalid)
        );
    }
}

#[test]
fn hostile_counts_do_not_allocate() {
    // Body claims 2^32-1 keys in 30 bytes: must fail before allocating.
    let mut b = vec![0u8; 8 + 16 + 4];
    b.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(TokAcquire::from_slice(&b), Err(WireError::Truncated));
    let mut b = Vec::from(u32::MAX.to_le_bytes());
    b.push(0);
    assert_eq!(Bytes::from_slice(&b), Err(WireError::Truncated));
}

#[test]
fn op_table_is_consistent() {
    let mut seen = std::collections::BTreeSet::new();
    for op in Op::ALL {
        let (svc, code) = op.code();
        assert!(seen.insert((svc, code)), "duplicate code for {op:?}");
        assert_eq!(Op::from_code(svc, code).unwrap(), *op);
    }
    assert_eq!(Op::ALL.len(), 21);
    assert!(!Op::Goodbye.has_reply() && Op::TokAcquire.has_reply());
    assert_eq!(Op::from_code(Svc::Tok, 2), Err(WireError::UnknownOp)); // TokGrant is the reply of 1
}

#[test]
fn token_partitions_hrw_and_part_mask() {
    let fs_id = [0x3c; 16];
    // Every file's inode record unit (2 inodes/unit) shares the exact partition
    // of its inode/dir/range/lock keys, and 32 consecutive inodes stay co-located.
    for stripe in [0u64, 1, 2, 7, 63, 1024, (1 << 20) + 13] {
        let base = stripe * 32;
        let p0 = ino_partition(base);
        assert!(p0 < N_TOKEN_PARTS);
        for off in 0..32u64 {
            let ino = base + off;
            assert_eq!(ino_partition(ino), p0);
            assert_eq!(key_partition(&TokenKey::Inode { ino }), Some(p0));
            assert_eq!(key_partition(&TokenKey::InodeObj { ino }), Some(p0));
            assert_eq!(key_partition(&TokenKey::Range { ino }), Some(p0));
            assert_eq!(key_partition(&TokenKey::Flock { ino }), Some(p0));
            assert_eq!(key_partition(&TokenKey::Open { ino }), Some(p0));
            assert_eq!(
                key_partition(&TokenKey::DirBlock {
                    dir: ino,
                    bucket: 3
                }),
                Some(p0)
            );
            assert_eq!(
                key_partition(&TokenKey::InodeRec { unit: ino / 2 }),
                Some(p0)
            );
        }
    }
    // File-system-wide keys belong to the FSM, not a partition.
    for k in [
        TokenKey::FsGlobal { what: 0 },
        TokenKey::AllocRegion { pool: 0, region: 5 },
        TokenKey::InoRegion { region: 2 },
        TokenKey::Quota { kind: 0, id: 1000 },
    ] {
        assert_eq!(key_partition(&k), None);
        assert_eq!(route_key(&fs_id, 2, &[1, 2, 3], &k), 2);
    }

    // Disjoint full cover across 3 managers, minimal movement when adding a 4th.
    let mgr3 = [1u32, 2, 3];
    let mut union = 0u64;
    for &n in &mgr3 {
        let m = node_part_mask(&fs_id, 2, &mgr3, n);
        assert_eq!(m.fsm, n == 2);
        assert_eq!(union & m.parts, 0, "overlapping partitions on node {n}");
        assert!(m.parts != 0, "node {n} got zero partitions");
        union |= m.parts;
    }
    assert_eq!(union, u64::MAX);

    let mgr4 = [1u32, 2, 3, 4];
    for part in 0..N_TOKEN_PARTS {
        let o3 = partition_owner(&fs_id, part, &mgr3);
        let o4 = partition_owner(&fs_id, part, &mgr4);
        if o4 != 4 {
            assert_eq!(o4, o3, "HRW moved partition {part} between old managers");
        }
    }

    // EXT_PART_MASK TLV round-trip.
    let want = PartMask {
        parts: 0xf00d_cafe_1234_5678,
        fsm: true,
    };
    let want_seq = 7u64 << 40;
    let mut body = TokReport {
        partition: 0,
        cursor: 7,
    }
    .to_vec()
    .unwrap();
    let val = catalog::part_mask_value(want, want_seq);
    catalog::push_ext(&mut body, catalog::EXT_PART_MASK, &val).unwrap();
    let (_, rest) = Body::decode_for(Op::TokReport, Kind::Request, TessErr::Ok, &body).unwrap();
    let exts = catalog::parse_exts(rest).unwrap();
    assert_eq!(catalog::ext_part_mask(&exts), Some((want, want_seq)));
}

fn arb_body(seed: &[u8]) -> Option<Body> {
    Body::arbitrary(&mut Unstructured::new(seed)).ok()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// Every structurally valid message survives a full frame round trip;
    /// values violating message invariants are refused by the decoder.
    #[test]
    fn body_frame_roundtrip(seed in proptest::collection::vec(any::<u8>(), 0..2048), xid: u64) {
        let Some(body) = arb_body(&seed) else { return Ok(()) };
        let Some((op, kind)) = body.op_kind() else { return Ok(()) };
        let (svc, code) = op.code();
        let h = RpcHeader::new(kind, svc, code, xid, 1, 2);
        let Ok(w) = catalog::encode_frame(h, &body, &[]) else { return Ok(()) };
        let Parsed::Frame { frame: f, used } = frame::parse(&w).unwrap() else { panic!() };
        prop_assert_eq!(used, w.len());
        match catalog::decode_frame(&f) {
            Ok(m) => prop_assert_eq!(m.body, Some(body)),
            Err(e) => prop_assert!(
                matches!(e, WireError::Invalid | WireError::TooMany | WireError::NonZeroReserved),
                "{e:?}"
            ),
        }
    }

    /// Decoders never panic, and anything they accept is canonical: it
    /// re-encodes to exactly the consumed bytes.
    #[test]
    fn decode_any_bytes_is_canonical(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        for op in Op::ALL {
            for kind in [Kind::Request, Kind::Oneway, Kind::Reply] {
                if let Ok((b, rest)) = Body::decode_for(*op, kind, TessErr::Ok, &data) {
                    let enc = b.encode().unwrap();
                    prop_assert_eq!(&enc[..], &data[..data.len() - rest.len()]);
                }
            }
        }
        let _ = frame::parse(&data);
    }
}

/// Golden frames: byte-exact encodings checked into tests/vectors.
/// Regenerate after an intentional wire change (bump PROTO_VERSION) with
/// `TESS_BLESS=1 cargo test -p tess-proto golden`.
#[test]
fn golden() {
    let ping = Body::Ping(Ping {
        t_send_ns: 123_456_789,
    });
    let out = [
        ("ping.bin", frame_of(&ping, &[])),
        ("tok_acquire.bin", frame_of(&sample_acquire(), &[])),
        ("nsd_write.bin", frame_of(&sample_write(), &[0x5a; 4096])),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    for (name, bytes) in out {
        let p = dir.join(name);
        if std::env::var_os("TESS_BLESS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&p, &bytes).unwrap();
        } else {
            let want = std::fs::read(&p)
                .unwrap_or_else(|_| panic!("missing {name}; run with TESS_BLESS=1"));
            assert!(want == bytes, "{name} differs from golden vector");
        }
    }
}

#[test]
fn split_frame_matches_contiguous_wire_bytes() {
    use tess_proto::auth::Session;
    let bulk = vec![0xa5u8; 8192];
    let crc = tess_format::crc::crc32c(&bulk);
    let body = NsdReadReply {
        len: bulk.len() as u32,
        crc32c: crc,
    }
    .to_vec()
    .unwrap();

    for with_csum in [false, true] {
        let mut h = header(Kind::Reply, Op::NsdRead);
        if with_csum {
            h.flags |= flags::BULK_CSUM;
        }
        let full = frame::build(h, &body, &bulk).unwrap();
        let sp = frame::build_split(h, &body, bulk.len() as u32, Some(crc), None).unwrap();
        let mut joined = Vec::new();
        joined.extend_from_slice(&sp.head[..sp.head_len]);
        joined.extend_from_slice(&bulk);
        joined.extend_from_slice(&sp.tail[..sp.tail_len]);
        assert_eq!(joined, full, "unsealed csum={with_csum}");

        let mut s1 = Session::derive(&[7; 32], 1, 2, &[3; 16], &[4; 16], 1);
        let mut s2 = Session::derive(&[7; 32], 1, 2, &[3; 16], &[4; 16], 1);
        let full_s = frame::build_sealed(h, &body, &bulk, &mut s1).unwrap();
        let sp_s = frame::build_split_with_bulk(
            h,
            &body,
            &bulk,
            bulk.len() as u32,
            Some(crc),
            Some(&mut s2),
        )
        .unwrap();
        let mut joined_s = Vec::new();
        joined_s.extend_from_slice(&sp_s.head[..sp_s.head_len]);
        joined_s.extend_from_slice(&bulk);
        joined_s.extend_from_slice(&sp_s.tail[..sp_s.tail_len]);
        assert_eq!(joined_s, full_s, "sealed csum={with_csum}");

        // Incremental parse_head checks header+body before bulk arrives.
        for cut in 0..sp_s.head_len {
            assert_eq!(frame::parse_head(&joined_s[..cut]).unwrap(), None);
        }
        let ph = frame::parse_head(&joined_s[..sp_s.head_len])
            .unwrap()
            .unwrap();
        assert_eq!(ph.head_len, sp_s.head_len);
        assert_eq!(ph.body, &body[..]);
        let mut bad = sp_s.head;
        bad[sp_s.head_len - 1] ^= 1;
        assert_eq!(
            frame::parse_head(&bad[..sp_s.head_len]),
            Err(WireError::BadCrc)
        );
    }
}

#[test]
fn nsd_discard_roundtrip_and_invariants() {
    let ok = Body::NsdDiscard(NsdDiscard {
        nsd_id: [0x5a; 16],
        sector: 2048,
        nsect: 32768,
    });
    let bytes = ok.encode().unwrap();
    let (dec, rest) = Body::decode_for(Op::NsdDiscard, Kind::Request, TessErr::Ok, &bytes).unwrap();
    assert!(rest.is_empty());
    assert_eq!(dec, ok);

    let rep = Body::NsdDiscardReply(Empty {});
    let rbytes = rep.encode().unwrap();
    let (rdec, rrest) =
        Body::decode_for(Op::NsdDiscard, Kind::Reply, TessErr::Ok, &rbytes).unwrap();
    assert!(rrest.is_empty());
    assert_eq!(rdec, rep);

    for bad in [
        NsdDiscard {
            nsd_id: [1; 16],
            sector: 0,
            nsect: 0,
        },
        NsdDiscard {
            nsd_id: [1; 16],
            sector: u64::MAX,
            nsect: 1,
        },
    ] {
        let raw = bad.to_vec().unwrap();
        assert_eq!(
            Body::decode_for(Op::NsdDiscard, Kind::Request, TessErr::Ok, &raw),
            Err(WireError::Invalid)
        );
    }
}
