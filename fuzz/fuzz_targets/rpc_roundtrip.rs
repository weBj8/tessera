//! Structured messages: encode → frame → parse → decode must return the
//! same message, or a validation error for values breaking invariants.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tess_proto::frame::{self, Parsed, RpcHeader};
use tess_proto::{Body, WireError, catalog};

fuzz_target!(|in_: (Body, u64, Vec<u8>)| {
    let (body, xid, bulk) = in_;
    let Some((op, kind)) = body.op_kind() else {
        return;
    };
    let (svc, code) = op.code();
    let h = RpcHeader::new(kind, svc, code, xid, 1, 2);
    let Ok(w) = catalog::encode_frame(h, &body, &bulk) else {
        return;
    };
    let Ok(Parsed::Frame { frame: f, used }) = frame::parse(&w) else {
        panic!("own frame rejected")
    };
    assert_eq!(used, w.len());
    assert_eq!(f.bulk, &bulk[..]);
    match catalog::decode_frame(&f) {
        Ok(m) => assert_eq!(m.body, Some(body)),
        Err(WireError::Invalid | WireError::TooMany | WireError::NonZeroReserved) => {}
        Err(e) => panic!("unexpected {e:?}"),
    }
});
