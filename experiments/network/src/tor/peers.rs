//! Observe only TCP established by Arti. Drop removes the peer even if
//! bootstrap is cancelled. No wallet destinations or credentials are recorded.
use futures::{stream::Empty, AsyncRead, AsyncWrite};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tor_rtcompat::{
    CompoundRuntime, NetStreamListener, NetStreamProvider, PreferredRuntime as R, StreamOps,
};

pub(super) type Runtime = CompoundRuntime<R, R, R, Observer, R, R, R>;
#[derive(Clone, Default)]
pub(super) struct Peers(Arc<Mutex<Vec<Weak<SocketAddr>>>>);
impl Peers {
    pub fn snapshot(&self) -> Vec<SocketAddr> {
        let mut list = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut active = Vec::new();
        list.retain(|entry| match entry.upgrade() {
            Some(address) => {
                active.push(*address);
                true
            }
            None => false,
        });
        active.sort_unstable();
        active.dedup();
        active
    }
    fn track(&self, addr: SocketAddr) -> Arc<SocketAddr> {
        let addr = Arc::new(addr);
        let mut list = self.0.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|entry| entry.strong_count() > 0);
        list.push(Arc::downgrade(&addr));
        addr
    }
}

#[derive(Clone)]
pub(super) struct Observer(pub R, pub Peers);
pub(super) struct Tracked {
    stream: <R as NetStreamProvider>::Stream,
    _peer: Arc<SocketAddr>,
}
impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_close(cx)
    }
}
impl StreamOps for Tracked {
    fn set_tcp_notsent_lowat(&self, n: u32) -> io::Result<()> {
        self.stream.set_tcp_notsent_lowat(n)
    }
    fn new_handle(&self) -> Box<dyn StreamOps + Send + Unpin> {
        self.stream.new_handle()
    }
}
// This runtime is strictly client-side.
pub(super) enum NoListener {}
impl NetStreamListener for NoListener {
    type Stream = Tracked;
    type Incoming = Empty<io::Result<(Tracked, SocketAddr)>>;
    fn incoming(self) -> Self::Incoming {
        match self {}
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match *self {}
    }
}
#[async_trait::async_trait]
impl NetStreamProvider for Observer {
    type Stream = Tracked;
    type Listener = NoListener;
    type ConnectOptions = <R as NetStreamProvider>::ConnectOptions;
    type ListenOptions = <R as NetStreamProvider>::ListenOptions;
    async fn connect(&self, addr: &SocketAddr, opts: &Self::ConnectOptions) -> io::Result<Tracked> {
        let stream = self.0.connect(addr, opts).await?;
        Ok(Tracked {
            stream,
            _peer: self.1.track(*addr),
        })
    }
    async fn listen(&self, _: &SocketAddr, _: &Self::ListenOptions) -> io::Result<NoListener> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[test]
fn peers_follow_live_connections() {
    let peers = Peers::default();
    let addr = "127.0.0.1:42".parse().unwrap();
    let a = peers.track(addr);
    let b = peers.track(addr);
    assert_eq!(peers.snapshot(), vec![addr]);
    drop(a);
    assert_eq!(peers.snapshot(), vec![addr]);
    drop(b);
    assert!(peers.snapshot().is_empty());
}
