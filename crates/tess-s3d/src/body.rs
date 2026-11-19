//! Response bodies: whole, or streamed from a channel fed by a blocking
//! thread (object data, long operations).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use tokio::sync::mpsc;

pub type ResBody = BoxBody<Bytes, io::Error>;

pub fn full(b: impl Into<Bytes>) -> ResBody {
    http_body_util::Full::new(b.into())
        .map_err(|never| match never {})
        .boxed()
}

pub fn empty() -> ResBody {
    full(Bytes::new())
}

/// A body read from a channel; an error ends it (the connection is cut,
/// so the client sees a short body rather than a wrong one).
pub struct ChannelBody {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    left: Option<u64>,
}

impl ChannelBody {
    /// `len`: the length announced, if any.
    pub fn new(rx: mpsc::Receiver<io::Result<Bytes>>, len: Option<u64>) -> Self {
        Self { rx, left: len }
    }

    pub fn boxed(self) -> ResBody {
        BodyExt::boxed(self)
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(b))) => {
                if let Some(l) = self.left.as_mut() {
                    *l = l.saturating_sub(b.len() as u64);
                }
                Poll::Ready(Some(Ok(Frame::data(b))))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == Some(0)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self.left {
            Some(l) => http_body::SizeHint::with_exact(l),
            None => http_body::SizeHint::default(),
        }
    }
}
