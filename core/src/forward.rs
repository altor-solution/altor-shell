//! SSH port forwarding: local (-L), remote (-R) and dynamic (-D, SOCKS5 CONNECT without authentication) forwards over
//! a pooled SSH connection.
//!
//! A running rule is a holder of its host's pooled connection (`HolderId::Forward`), so the connection stays up with
//! no terminal open, and stopping the rule gives it back. Every task a rule starts — its listener and each relayed
//! connection — belongs to the rule's task and ends with it.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::ssh::{ConnError, ConnKey, Connection, HolderId, Lease, Pool, RuleId};
use crate::vault::ForwardKind;

/// Status text of a rule whose connection died; the user restarts it.
pub const CONNECTION_LOST: &str = "connection lost";
/// Status text of an auto-start rule left stopped because it listens beyond this machine.
pub const NON_LOOPBACK_SKIPPED: &str = "non-loopback bind: start manually";
/// Listen address used when a rule leaves it empty.
pub const DEFAULT_BIND: &str = "127.0.0.1";
/// Pause after a failed accept, so a persistent error (out of descriptors) does not spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// One forwarding rule as the runtime runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    pub rule: RuleId,
    pub kind: ForwardKind,
    /// Where to listen: on this machine (local, dynamic) or on the server (remote).
    pub bind_addr: String,
    pub bind_port: u16,
    /// Where connections go: as seen from the server (local) or from this machine (remote). Unused for dynamic.
    pub dest_host: String,
    pub dest_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardStatus {
    Stopped,
    Starting,
    Running,
    Error(String),
}

/// A rule's status changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardUpdate {
    pub rule: RuleId,
    pub status: ForwardStatus,
}

/// True for addresses only this machine can reach: `127.0.0.0/8`, `::1` and `localhost`.
pub fn is_loopback(addr: &str) -> bool {
    let addr = addr.trim();
    let bare = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(addr);
    bare.eq_ignore_ascii_case("localhost") || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// What unlocking the vault does with a saved rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoStart {
    /// Not marked to auto-start, or already running or starting: left as it is.
    Leave,
    Start,
    /// Marked to auto-start but never started on its own; the reason is shown as its status.
    Refuse(&'static str),
}

/// A rule listening beyond loopback is never started without the user: rules sync between devices, and a device on a
/// public network must not open a port because another device saved the rule.
pub fn auto_start(marked: bool, bind_addr: &str, status: &ForwardStatus) -> AutoStart {
    if !marked || matches!(status, ForwardStatus::Running | ForwardStatus::Starting) {
        AutoStart::Leave
    } else if is_loopback(bind_addr) {
        AutoStart::Start
    } else {
        AutoStart::Refuse(NON_LOOPBACK_SKIPPED)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// SOCKS5 (RFC 1928), CONNECT without authentication

const SOCKS_VERSION: u8 = 5;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
pub const SOCKS_SUCCEEDED: u8 = 0x00;
pub const SOCKS_HOST_UNREACHABLE: u8 = 0x04;
pub const SOCKS_COMMAND_UNSUPPORTED: u8 = 0x07;
pub const SOCKS_ATYP_UNSUPPORTED: u8 = 0x08;

/// Reads a SOCKS5 greeting and request. `Some((host, port))` is a CONNECT to answer with `socks5_reply`; a domain
/// name is returned as sent, unresolved, so the server resolves it. `None` means the request was refused and already
/// answered: close the connection.
pub async fn socks5_request<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<Option<(String, u16)>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a SOCKS5 client"));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        stream.write_all(&[SOCKS_VERSION, METHOD_NONE_ACCEPTABLE]).await?;
        return Ok(None);
    }
    stream.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    let [version, command, _reserved, atyp] = request;
    if version != SOCKS_VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a SOCKS5 request"));
    }
    if command != CMD_CONNECT {
        socks5_reply(stream, SOCKS_COMMAND_UNSUPPORTED).await?;
        return Ok(None);
    }
    let host = match atyp {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut name).await?;
            match String::from_utf8(name) {
                Ok(name) if !name.is_empty() => name,
                // A name that is empty or not text can never be reached.
                _ => {
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut port).await?;
                    socks5_reply(stream, SOCKS_HOST_UNREACHABLE).await?;
                    return Ok(None);
                }
            }
        }
        _ => {
            socks5_reply(stream, SOCKS_ATYP_UNSUPPORTED).await?;
            return Ok(None);
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Some((host, u16::from_be_bytes(port))))
}

/// Answers a SOCKS5 request with `code`; the bound address is always reported as `0.0.0.0:0`.
pub async fn socks5_reply<S: AsyncWrite + Unpin>(stream: &mut S, code: u8) -> io::Result<()> {
    stream.write_all(&[SOCKS_VERSION, code, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await
}

// ---------------------------------------------------------------------------------------------------------------
// Listeners and relays

/// Opens the channel a forwarded connection travels in: SSH `direct-tcpip` in the app, an in-memory pipe in tests.
pub trait ChannelOpener: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// A channel to `host:port` as reached from the server, on behalf of the client at `origin`.
    fn open_direct_tcpip(&self, host: &str, port: u16, origin: SocketAddr) -> impl Future<Output = Result<Self::Stream, String>> + Send;
}

/// Listens on `addr:port`. A port another program holds is reported as "port N already in use".
pub async fn bind_listener(addr: &str, port: u16) -> Result<TcpListener, String> {
    let addr = addr.trim();
    let addr = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(addr);
    TcpListener::bind((addr, port)).await.map_err(|e| match e.kind() {
        io::ErrorKind::AddrInUse => format!("port {port} already in use"),
        _ => format!("cannot listen on {addr}:{port}: {e}"),
    })
}

/// Carries bytes both ways until either side closes.
async fn relay<A, B>(mut a: A, mut b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = copy_bidirectional(&mut a, &mut b).await;
}

/// Accepts connections on `listener` and hands each to `serve`, in a task owned by this future: dropping the future
/// closes the listener and ends every connection it accepted.
async fn accept_loop<F, Fut>(listener: TcpListener, serve: F)
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => {
                    connections.spawn(serve(tcp, peer));
                }
                Err(_) => tokio::time::sleep(ACCEPT_RETRY).await,
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// Local forward: each connection accepted on `listener` goes to `dest_host:dest_port` through the server.
pub async fn serve_local<O: ChannelOpener>(listener: TcpListener, opener: Arc<O>, dest_host: String, dest_port: u16) {
    accept_loop(listener, move |tcp, peer| {
        let (opener, host) = (opener.clone(), dest_host.clone());
        async move {
            if let Ok(channel) = opener.open_direct_tcpip(&host, dest_port, peer).await {
                relay(tcp, channel).await;
            }
        }
    })
    .await;
}

/// Dynamic forward: each connection accepted on `listener` is a SOCKS5 client; its CONNECT target is reached through
/// the server.
pub async fn serve_dynamic<O: ChannelOpener>(listener: TcpListener, opener: Arc<O>) {
    accept_loop(listener, move |mut tcp, peer| {
        let opener = opener.clone();
        async move {
            let Ok(Some((host, port))) = socks5_request(&mut tcp).await else { return };
            match opener.open_direct_tcpip(&host, port, peer).await {
                Ok(channel) => {
                    if socks5_reply(&mut tcp, SOCKS_SUCCEEDED).await.is_ok() {
                        relay(tcp, channel).await;
                    }
                }
                Err(_) => {
                    let _ = socks5_reply(&mut tcp, SOCKS_HOST_UNREACHABLE).await;
                }
            }
        }
    })
    .await;
}

// ---------------------------------------------------------------------------------------------------------------
// Remote forwards: connections the server opens back to us

struct Route {
    dest_host: String,
    dest_port: u16,
    /// The relays of this route; dropped (and so ended) with it.
    relays: JoinSet<()>,
}

/// The remote forwards of one connection, by the `(address, port)` the server listens on. A connection the server
/// forwards for any other address or port is refused.
#[derive(Default)]
pub struct RemoteRoutes {
    routes: Mutex<HashMap<(String, u32), Route>>,
}

impl RemoteRoutes {
    pub fn add(&self, address: &str, port: u32, dest_host: String, dest_port: u16) {
        let route = Route { dest_host, dest_port, relays: JoinSet::new() };
        self.lock().insert((address.to_owned(), port), route);
    }

    /// Forgets the route and ends every connection it is relaying.
    pub fn remove(&self, address: &str, port: u32) {
        let route = self.lock().remove(&(address.to_owned(), port));
        drop(route);
    }

    /// Takes a connection the server forwarded to `address:port`. `accept` accepts the channel and yields it as a
    /// stream; dropping it unrun refuses the channel. A known route connects to its destination, then runs `accept`
    /// and relays; when the destination cannot be reached `accept` is dropped. False for an unknown route, with
    /// `accept` dropped. Must run inside a tokio runtime.
    pub fn dispatch<S, A>(&self, address: &str, port: u32, accept: A) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        A: Future<Output = S> + Send + 'static,
    {
        let mut routes = self.lock();
        let Some(route) = routes.get_mut(&(address.to_owned(), port)) else { return false };
        while route.relays.try_join_next().is_some() {}
        let (host, dest_port) = (route.dest_host.clone(), route.dest_port);
        route.relays.spawn(async move {
            let Ok(tcp) = TcpStream::connect((host.as_str(), dest_port)).await else { return };
            let channel = accept.await;
            relay(tcp, channel).await;
        });
        true
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<(String, u32), Route>> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Manager

/// What a forward needs from the pooled connection it runs on.
pub trait ForwardTransport: ChannelOpener + Connection {
    /// The connection's remote-forward routes.
    fn routes(&self) -> &RemoteRoutes;
    /// Asks the server to listen on `address:port`; the port it listens on (the one it picked when `port` is 0).
    fn listen_remote(&self, address: &str, port: u16) -> impl Future<Output = Result<u32, String>> + Send;
    /// Asks the server to stop listening on `address:port`, without waiting for the answer.
    fn unlisten_remote(self: Arc<Self>, address: String, port: u32);
    /// Resolves once the connection has died.
    fn lost(&self) -> impl Future<Output = ()> + Send;
}

/// A remote forward's registration; dropping it (the rule stopped, or its task ended) withdraws it.
struct RemoteListen<C: ForwardTransport> {
    conn: Arc<C>,
    address: String,
    port: u32,
}

impl<C: ForwardTransport> Drop for RemoteListen<C> {
    fn drop(&mut self) {
        self.conn.routes().remove(&self.address, self.port);
        self.conn.clone().unlisten_remote(std::mem::take(&mut self.address), self.port);
    }
}

struct Running {
    key: ConnKey,
    task: JoinHandle<()>,
    updates: Sender<ForwardUpdate>,
}

/// The rules running in the SSH runtime, one task each.
pub struct ForwardManager<C> {
    pool: Pool<C>,
    running: HashMap<RuleId, Running>,
}

impl<C: ForwardTransport> ForwardManager<C> {
    pub fn new(pool: Pool<C>) -> ForwardManager<C> {
        ForwardManager { pool, running: HashMap::new() }
    }

    /// Runs `spec` on the connection `connected` resolves to. The caller has already registered the rule as a holder
    /// of `key` (`HolderId::Forward(spec.rule)`) and must `stop` any earlier run of the rule before registering it.
    /// Status changes go to `updates`. Must run inside a tokio runtime.
    pub fn start<W>(&mut self, key: ConnKey, spec: ForwardSpec, connected: W, updates: Sender<ForwardUpdate>)
    where
        W: Future<Output = Result<(Lease, Arc<C>), ConnError>> + Send + 'static,
    {
        let rule = spec.rule.clone();
        let task = tokio::spawn(run(self.pool.clone(), spec, connected, updates.clone()));
        self.running.insert(rule, Running { key, task, updates });
    }

    /// Stops the rule: its tasks have ended and its listener is closed when this returns, and its claim on the
    /// connection is given back (the connection closes when nothing else holds it). Reports `Stopped`.
    pub async fn stop(&mut self, rule: &RuleId) {
        let Some(Running { key, task, updates }) = self.running.remove(rule) else { return };
        task.abort();
        let _ = task.await;
        // Whatever generation the rule joined: a lease on a replaced connection names no holder, so this is a no-op.
        self.pool.release(&key, &HolderId::Forward(rule.clone()), None);
        let _ = updates.send(ForwardUpdate { rule: rule.clone(), status: ForwardStatus::Stopped });
    }
}

async fn run<C, W>(pool: Pool<C>, spec: ForwardSpec, connected: W, updates: Sender<ForwardUpdate>)
where
    C: ForwardTransport,
    W: Future<Output = Result<(Lease, Arc<C>), ConnError>> + Send,
{
    let report = |status| {
        let _ = updates.send(ForwardUpdate { rule: spec.rule.clone(), status });
    };
    report(ForwardStatus::Starting);
    let (lease, conn) = match connected.await {
        Ok(connected) => connected,
        Err(e) => return report(ForwardStatus::Error(e.to_string())),
    };
    let bind = if spec.bind_addr.trim().is_empty() { DEFAULT_BIND } else { spec.bind_addr.trim() };
    let failure = match spec.kind {
        ForwardKind::Local | ForwardKind::Dynamic => match bind_listener(bind, spec.bind_port).await {
            Ok(listener) => {
                report(ForwardStatus::Running);
                let serve = async {
                    if spec.kind == ForwardKind::Local {
                        serve_local(listener, conn.clone(), spec.dest_host.clone(), spec.dest_port).await;
                    } else {
                        serve_dynamic(listener, conn.clone()).await;
                    }
                };
                tokio::select! {
                    () = serve => None,
                    () = conn.lost() => Some(CONNECTION_LOST.to_owned()),
                }
            }
            Err(e) => Some(e),
        },
        ForwardKind::Remote => match conn.listen_remote(bind, spec.bind_port).await {
            Ok(port) => {
                // Registered before the first forwarded connection can be routed: the server only forwards after
                // answering the request, and the answer is handled on the connection's own task.
                conn.routes().add(bind, port, spec.dest_host.clone(), spec.dest_port);
                let _listen = RemoteListen { conn: conn.clone(), address: bind.to_owned(), port };
                report(ForwardStatus::Running);
                conn.lost().await;
                Some(CONNECTION_LOST.to_owned())
            }
            Err(e) => Some(e),
        },
    };
    if let Some(why) = failure {
        // A rule that cannot run gives its connection back; a dead connection's lease is stale and this is a no-op.
        pool.release(&lease.key, &HolderId::Forward(spec.rule.clone()), Some(lease.generation));
        report(ForwardStatus::Error(why));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{self as std_mpsc, Receiver};

    use tokio::io::{DuplexStream, duplex};
    use tokio::sync::watch;

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    /// Stands in for an SSH connection: every opened channel is an in-memory pipe whose far end echoes.
    #[derive(Default)]
    struct FakeTransport {
        opened: Mutex<Vec<(String, u16)>>,
        closed: AtomicUsize,
        routes: RemoteRoutes,
        refuse: bool,
        dead: Option<watch::Receiver<bool>>,
    }

    impl ChannelOpener for FakeTransport {
        type Stream = DuplexStream;

        fn open_direct_tcpip(&self, host: &str, port: u16, _origin: SocketAddr) -> impl Future<Output = Result<DuplexStream, String>> + Send {
            self.opened.lock().unwrap().push((host.to_owned(), port));
            let refuse = self.refuse;
            async move {
                if refuse {
                    return Err("administratively prohibited".into());
                }
                let (near, far) = duplex(4096);
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(far);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
                Ok(near)
            }
        }
    }

    impl Connection for FakeTransport {
        fn close(self: Arc<Self>) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl ForwardTransport for FakeTransport {
        fn routes(&self) -> &RemoteRoutes {
            &self.routes
        }

        async fn listen_remote(&self, _address: &str, port: u16) -> Result<u32, String> {
            Ok(u32::from(port))
        }

        fn unlisten_remote(self: Arc<Self>, _address: String, _port: u32) {}

        fn lost(&self) -> impl Future<Output = ()> + Send {
            let dead = self.dead.clone();
            async move {
                match dead {
                    Some(mut dead) => {
                        let _ = dead.wait_for(|d| *d).await;
                    }
                    None => std::future::pending().await,
                }
            }
        }
    }

    fn spec(rule: &str, kind: ForwardKind, bind_port: u16) -> ForwardSpec {
        ForwardSpec {
            rule: rule.into(),
            kind,
            bind_addr: "127.0.0.1".into(),
            bind_port,
            dest_host: "db.internal".into(),
            dest_port: 5432,
        }
    }

    fn key() -> ConnKey {
        ConnKey::Host("h".into())
    }

    /// Registers `rule` on the pool the way the runtime does, then starts it.
    fn start_rule(
        manager: &mut ForwardManager<FakeTransport>,
        pool: &Pool<FakeTransport>,
        spec: ForwardSpec,
        transport: FakeTransport,
        updates: Sender<ForwardUpdate>,
    ) {
        let pending = pool.begin(key(), HolderId::Forward(spec.rule.clone()), move || async move { Ok(transport) });
        manager.start(key(), spec, pending.wait(), updates);
    }

    /// The next status reported for `rule`, skipping `Starting`.
    fn settled(updates: &Receiver<ForwardUpdate>, rule: &str) -> ForwardStatus {
        loop {
            let update = updates.recv_timeout(WAIT).expect("no status update");
            if update.rule == rule && update.status != ForwardStatus::Starting {
                return update.status;
            }
        }
    }

    async fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
    }

    async fn read_exactly(stream: &mut (impl AsyncRead + Unpin), n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        tokio::time::timeout(WAIT, stream.read_exact(&mut buf)).await.expect("timed out").expect("read failed");
        buf
    }

    async fn dynamic_forward(opener: Arc<FakeTransport>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_dynamic(listener, opener));
        addr
    }

    const OK_REPLY: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    // ---- SOCKS5

    #[tokio::test]
    async fn forward_socks5_connect_reaches_exactly_the_requested_target_unresolved() {
        let opener = Arc::new(FakeTransport::default());
        let addr = dynamic_forward(opener.clone()).await;
        let requests: [(Vec<u8>, (&str, u16)); 3] = [
            (vec![1, 10, 0, 0, 7, 0x1F, 0x90], ("10.0.0.7", 8080)),
            (
                [&[4u8][..], &Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets()[..], &[0x01, 0xBB][..]].concat(),
                ("fd00::1", 443),
            ),
            ([&[3u8, 12][..], &b"internal.lan"[..], &[0x00, 0x50][..]].concat(), ("internal.lan", 80)),
        ];
        for (address, _) in &requests {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            assert_eq!(read_exactly(&mut client, 2).await, [5, 0]);
            client.write_all(&[&[5u8, 1, 0][..], address.as_slice()].concat()).await.unwrap();
            assert_eq!(read_exactly(&mut client, 10).await, OK_REPLY);
            client.write_all(b"ping").await.unwrap();
            assert_eq!(read_exactly(&mut client, 4).await, b"ping", "relayed through the opened channel");
        }
        let expected: Vec<(String, u16)> = requests.iter().map(|(_, (h, p))| ((*h).to_owned(), *p)).collect();
        assert_eq!(*opener.opened.lock().unwrap(), expected);
    }

    #[tokio::test]
    async fn forward_socks5_without_no_auth_method_is_refused_and_opens_nothing() {
        let opener = Arc::new(FakeTransport::default());
        let addr = dynamic_forward(opener.clone()).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        // Offers only username/password.
        client.write_all(&[5, 1, 2]).await.unwrap();

        assert_eq!(read_exactly(&mut client, 2).await, [5, 0xFF]);
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(WAIT, client.read_to_end(&mut rest)).await.expect("not closed");
        assert!(closed.is_ok() && rest.is_empty(), "connection closed after the refusal");
        assert!(opener.opened.lock().unwrap().is_empty(), "no channel opened");
    }

    #[tokio::test]
    async fn forward_socks5_rejects_other_commands_and_unknown_address_types() {
        for (request, code) in [
            (vec![5u8, 2, 0, 1, 127, 0, 0, 1, 0, 80], SOCKS_COMMAND_UNSUPPORTED), // BIND
            (vec![5u8, 3, 0, 1, 127, 0, 0, 1, 0, 80], SOCKS_COMMAND_UNSUPPORTED), // UDP ASSOCIATE
            (vec![5u8, 1, 0, 9, 1, 2, 3, 4, 0, 80], SOCKS_ATYP_UNSUPPORTED),
        ] {
            let (mut client, mut server) = duplex(256);
            let handshake = tokio::spawn(async move { socks5_request(&mut server).await.unwrap() });
            client.write_all(&[5, 1, 0]).await.unwrap();
            assert_eq!(read_exactly(&mut client, 2).await, [5, 0]);
            client.write_all(&request).await.unwrap();
            assert_eq!(read_exactly(&mut client, 10).await, [5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(handshake.await.unwrap(), None, "refused requests are never forwarded");
        }
    }

    #[tokio::test]
    async fn forward_socks5_unreachable_target_gets_host_unreachable() {
        let opener = Arc::new(FakeTransport { refuse: true, ..FakeTransport::default() });
        let addr = dynamic_forward(opener).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 7, 0, 80]).await.unwrap();

        assert_eq!(read_exactly(&mut client, 12).await, [5, 0, 5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    // ---- local forward

    #[tokio::test]
    async fn forward_local_relays_bytes_both_ways_to_the_destination() {
        let opener = Arc::new(FakeTransport::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_local(listener, opener.clone(), "db.internal".into(), 5432));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"SELECT 1").await.unwrap();
        assert_eq!(read_exactly(&mut client, 8).await, b"SELECT 1");
        client.write_all(b"again").await.unwrap();
        assert_eq!(read_exactly(&mut client, 5).await, b"again");
        assert_eq!(*opener.opened.lock().unwrap(), vec![("db.internal".to_owned(), 5432)]);
    }

    // ---- remote routes

    #[tokio::test]
    async fn forward_remote_routes_by_address_and_port_and_rejects_unknown() {
        let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = dest.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tcp.into_split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let routes = RemoteRoutes::default();
        routes.add("127.0.0.1", 8080, "127.0.0.1".into(), dest_port);
        let accepted = Arc::new(AtomicUsize::new(0));
        let accept = |n: &Arc<AtomicUsize>, channel: DuplexStream| {
            let n = n.clone();
            async move {
                n.fetch_add(1, Ordering::SeqCst);
                channel
            }
        };

        for (address, port) in [("127.0.0.1", 8081), ("0.0.0.0", 8080), ("localhost", 8080)] {
            let (_client, channel) = duplex(256);
            assert!(!routes.dispatch(address, port, accept(&accepted, channel)), "{address}:{port}");
        }
        let (mut client, channel) = duplex(256);
        assert!(routes.dispatch("127.0.0.1", 8080, accept(&accepted, channel)));
        client.write_all(b"hook").await.unwrap();
        assert_eq!(read_exactly(&mut client, 4).await, b"hook");
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "only the known route accepted its channel");

        routes.remove("127.0.0.1", 8080);
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(WAIT, client.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "removing the route ends its relays");
        let (_client, channel) = duplex(256);
        assert!(!routes.dispatch("127.0.0.1", 8080, accept(&accepted, channel)));
    }

    // ---- manager

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forward_port_in_use_errors_that_rule_only_and_gives_its_connection_back() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = taken.local_addr().unwrap().port();
        let pool: Pool<FakeTransport> = Pool::default();
        let mut manager = ForwardManager::new(pool.clone());
        let (tx, updates) = std_mpsc::channel();

        start_rule(&mut manager, &pool, spec("busy", ForwardKind::Local, port), FakeTransport::default(), tx.clone());
        assert_eq!(settled(&updates, "busy"), ForwardStatus::Error(format!("port {port} already in use")));
        let lease = Lease { key: key(), generation: 1 };
        assert!(pool.connection(&lease).is_none(), "a rule that cannot listen holds no connection");

        let free = free_port().await;
        start_rule(&mut manager, &pool, spec("ok", ForwardKind::Dynamic, free), FakeTransport::default(), tx.clone());
        assert_eq!(settled(&updates, "ok"), ForwardStatus::Running);
        assert!(TcpStream::connect(("127.0.0.1", free)).await.is_ok(), "the other rule listens");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forward_stop_ends_connections_frees_the_port_and_releases_the_lease() {
        let pool: Pool<FakeTransport> = Pool::default();
        let mut manager = ForwardManager::new(pool.clone());
        let (tx, updates) = std_mpsc::channel();
        let port = free_port().await;
        start_rule(&mut manager, &pool, spec("pg", ForwardKind::Local, port), FakeTransport::default(), tx);
        assert_eq!(settled(&updates, "pg"), ForwardStatus::Running);
        let lease = Lease { key: key(), generation: 1 };
        let conn = pool.connection(&lease).expect("the running rule holds the connection");

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"hi").await.unwrap();
        assert_eq!(read_exactly(&mut client, 2).await, b"hi");

        manager.stop(&"pg".to_owned()).await;

        assert_eq!(settled(&updates, "pg"), ForwardStatus::Stopped);
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(WAIT, client.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "the relayed connection ended with the rule");
        assert!(TcpListener::bind(("127.0.0.1", port)).await.is_ok(), "the port is free again");
        assert_eq!(conn.closed.load(Ordering::SeqCst), 1, "the last holder gave the connection back");
        assert!(pool.connection(&lease).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forward_connection_loss_errors_the_rule_and_closes_its_listener() {
        let pool: Pool<FakeTransport> = Pool::default();
        let mut manager = ForwardManager::new(pool.clone());
        let (tx, updates) = std_mpsc::channel();
        let (dead_tx, dead) = watch::channel(false);
        let port = free_port().await;
        let transport = FakeTransport { dead: Some(dead), ..FakeTransport::default() };
        start_rule(&mut manager, &pool, spec("pg", ForwardKind::Local, port), transport, tx);
        assert_eq!(settled(&updates, "pg"), ForwardStatus::Running);

        dead_tx.send_replace(true);

        assert_eq!(settled(&updates, "pg"), ForwardStatus::Error(CONNECTION_LOST.into()));
        assert!(TcpListener::bind(("127.0.0.1", port)).await.is_ok(), "the listener closed with the connection");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forward_remote_rule_routes_until_stopped() {
        let pool: Pool<FakeTransport> = Pool::default();
        let mut manager = ForwardManager::new(pool.clone());
        let (tx, updates) = std_mpsc::channel();
        // Nothing listens on the discard port, so a routed connection ends locally.
        let hook = ForwardSpec { dest_host: "127.0.0.1".into(), dest_port: 9, ..spec("hook", ForwardKind::Remote, 8080) };
        start_rule(&mut manager, &pool, hook, FakeTransport::default(), tx);
        assert_eq!(settled(&updates, "hook"), ForwardStatus::Running);
        let conn = pool.connection(&Lease { key: key(), generation: 1 }).unwrap();
        let (_client, channel) = duplex(64);
        assert!(conn.routes().dispatch("127.0.0.1", 8080, async move { channel }));

        manager.stop(&"hook".to_owned()).await;

        let (_client, channel) = duplex(64);
        assert!(!conn.routes().dispatch("127.0.0.1", 8080, async move { channel }), "a stopped rule routes nothing");
    }

    // ---- auto-start

    #[test]
    fn forward_auto_start_never_starts_a_non_loopback_rule() {
        for bind in ["0.0.0.0", "::", "192.168.1.20", "[::]", ""] {
            assert_eq!(auto_start(true, bind, &ForwardStatus::Stopped), AutoStart::Refuse(NON_LOOPBACK_SKIPPED), "{bind:?}");
        }
        for bind in ["127.0.0.1", "127.8.9.1", "::1", "[::1]", "localhost", "LOCALHOST"] {
            assert_eq!(auto_start(true, bind, &ForwardStatus::Stopped), AutoStart::Start, "{bind:?}");
        }
        assert_eq!(auto_start(true, "127.0.0.1", &ForwardStatus::Error(CONNECTION_LOST.into())), AutoStart::Start);
    }

    #[test]
    fn forward_auto_start_leaves_unmarked_and_already_running_rules() {
        assert_eq!(auto_start(false, "127.0.0.1", &ForwardStatus::Stopped), AutoStart::Leave);
        assert_eq!(auto_start(false, "0.0.0.0", &ForwardStatus::Stopped), AutoStart::Leave);
        // A re-unlock after Lock: running and starting rules were never stopped and are not started twice.
        assert_eq!(auto_start(true, "127.0.0.1", &ForwardStatus::Running), AutoStart::Leave);
        assert_eq!(auto_start(true, "127.0.0.1", &ForwardStatus::Starting), AutoStart::Leave);
    }
}
