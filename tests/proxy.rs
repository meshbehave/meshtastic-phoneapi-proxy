use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}

fn varint_field(num: u32, v: u64) -> Vec<u8> {
    [varint(u64::from(num << 3)), varint(v)].concat()
}

fn bytes_field(num: u32, inner: &[u8]) -> Vec<u8> {
    [
        varint(u64::from(num << 3 | 2)),
        varint(inner.len() as u64),
        inner.to_vec(),
    ]
    .concat()
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x94, 0xc3];
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(payload);
    out
}

fn take_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    assert_eq!(&buf[..2], &[0x94, 0xc3], "bad frame header from the proxy");
    let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    if buf.len() < 4 + len {
        return None;
    }
    let payload = buf[4..4 + len].to_vec();
    buf.drain(..4 + len);
    Some(payload)
}

enum Val {
    Varint(u64),
    Bytes(Vec<u8>),
}

fn fields(mut buf: &[u8]) -> Vec<(u32, Val)> {
    let mut out = Vec::new();
    let read_varint = |buf: &mut &[u8]| {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = buf[0];
            *buf = &buf[1..];
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return v;
            }
            shift += 7;
        }
    };
    while !buf.is_empty() {
        let key = read_varint(&mut buf);
        let num = (key >> 3) as u32;
        match key & 7 {
            0 => out.push((num, Val::Varint(read_varint(&mut buf)))),
            2 => {
                let len = read_varint(&mut buf) as usize;
                out.push((num, Val::Bytes(buf[..len].to_vec())));
                buf = &buf[len..];
            }
            wire => panic!("unexpected wire type {wire}"),
        }
    }
    out
}

fn inner_varint(inner: &[u8], num: u32) -> u64 {
    fields(inner)
        .into_iter()
        .find_map(|(n, v)| match v {
            Val::Varint(v) if n == num => Some(v),
            _ => None,
        })
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ToKind {
    Packet(u8),
    WantConfig(u32),
    Heartbeat(u32),
    Other,
}

fn classify_to(payload: &[u8]) -> ToKind {
    match fields(payload).into_iter().next() {
        Some((1, Val::Bytes(b))) => ToKind::Packet(b.first().copied().unwrap_or(0)),
        Some((3, Val::Varint(n))) => ToKind::WantConfig(n as u32),
        Some((7, Val::Bytes(b))) => ToKind::Heartbeat(inner_varint(&b, 1) as u32),
        _ => ToKind::Other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FromKind {
    MyInfo,
    NodeInfo,
    Config,
    Channel,
    Packet(u8),
    ConfigComplete(u32),
    QueueStatus(u32),
    Other,
}

fn classify_from(payload: &[u8]) -> FromKind {
    match fields(payload).into_iter().next() {
        Some((2, Val::Bytes(b))) => FromKind::Packet(b[0]),
        Some((3, _)) => FromKind::MyInfo,
        Some((4, _)) => FromKind::NodeInfo,
        Some((5, _)) => FromKind::Config,
        Some((10, _)) => FromKind::Channel,
        Some((7, Val::Varint(n))) => FromKind::ConfigComplete(n as u32),
        Some((11, Val::Bytes(b))) => FromKind::QueueStatus(inner_varint(&b, 4) as u32),
        _ => FromKind::Other,
    }
}

fn to_want_config(n: u32) -> Vec<u8> {
    varint_field(3, u64::from(n))
}

fn to_heartbeat(nonce: u32) -> Vec<u8> {
    let inner = if nonce == 0 {
        vec![]
    } else {
        varint_field(1, u64::from(nonce))
    };
    bytes_field(7, &inner)
}

fn to_packet(tag: u8) -> Vec<u8> {
    bytes_field(1, &[tag])
}

fn from_packet(tag: u8) -> Vec<u8> {
    bytes_field(2, &[tag])
}

struct Fake {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<ToKind>>>,
    live: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
    race: Arc<Mutex<Option<Vec<u8>>>>,
    silent: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Fake {
    async fn start(addr: &str) -> Fake {
        let listener = TcpListener::bind(addr).await.expect("fake upstream bind");
        let fake = Fake {
            addr: listener.local_addr().unwrap(),
            received: Arc::default(),
            live: Arc::default(),
            race: Arc::default(),
            silent: Arc::default(),
            connections: Arc::default(),
            tasks: Arc::default(),
        };
        let (received, live, race, silent, connections, tasks) = (
            fake.received.clone(),
            fake.live.clone(),
            fake.race.clone(),
            fake.silent.clone(),
            fake.connections.clone(),
            fake.tasks.clone(),
        );
        let accept = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = mpsc::unbounded_channel();
                *live.lock().unwrap() = Some(tx);
                let conn = tokio::spawn(fake_conn(
                    stream,
                    rx,
                    received.clone(),
                    race.clone(),
                    silent.clone(),
                ));
                tasks.lock().unwrap().push(conn);
            }
        });
        fake.tasks.lock().unwrap().push(accept);
        fake
    }

    fn inject(&self, payload: Vec<u8>) {
        let live = self.live.lock().unwrap();
        live.as_ref()
            .expect("proxy is not connected")
            .send(payload)
            .unwrap();
    }

    fn received(&self) -> Vec<ToKind> {
        self.received.lock().unwrap().clone()
    }

    async fn wait_for(&self, want: ToKind) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.received().contains(&want) {
            assert!(Instant::now() < deadline, "fake never received {want:?}");
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn kill(self) {
        let handles: Vec<_> = self.tasks.lock().unwrap().drain(..).collect();
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
    }
}

async fn fake_conn(
    stream: TcpStream,
    mut live: mpsc::UnboundedReceiver<Vec<u8>>,
    received: Arc<Mutex<Vec<ToKind>>>,
    race: Arc<Mutex<Option<Vec<u8>>>>,
    silent: Arc<AtomicBool>,
) {
    let (mut read, mut write) = stream.into_split();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        tokio::select! {
            n = read.read(&mut tmp) => {
                let n = n.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
                while let Some(payload) = take_frame(&mut buf) {
                    let kind = classify_to(&payload);
                    received.lock().unwrap().push(kind.clone());
                    let replies: Vec<Vec<u8>> = match kind {
                        ToKind::WantConfig(n) => {
                            // A live frame the firmware queued before it saw the want_config.
                            let mut out: Vec<Vec<u8>> = race.lock().unwrap().take().into_iter().collect();
                            if n == 69421 {
                                out.push(bytes_field(4, &[1]));
                            } else {
                                out.extend([
                                    bytes_field(3, &[1]),
                                    bytes_field(5, &[1]),
                                    bytes_field(10, &[1]),
                                ]);
                            }
                            out.push(varint_field(7, u64::from(n)));
                            out
                        }
                        ToKind::Heartbeat(nonce) if nonce != 1 => {
                            vec![bytes_field(11, &varint_field(2, 10))]
                        }
                        _ => vec![],
                    };
                    if silent.load(Ordering::SeqCst) {
                        continue;
                    }
                    let bytes: Vec<u8> = replies.iter().flat_map(|p| frame(p)).collect();
                    if write.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
            }
            Some(payload) = live.recv() => {
                if silent.load(Ordering::SeqCst) {
                    continue;
                }
                if write.write_all(&frame(&payload)).await.is_err() {
                    return;
                }
            }
        }
    }
}

struct Proxy {
    child: Child,
    rw: SocketAddr,
    ro: SocketAddr,
    log: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    async fn start(upstream: SocketAddr, extra: &[&str]) -> Proxy {
        let mut child = Command::new(env!("CARGO_BIN_EXE_phoneapi-proxy"))
            .args(["--upstream", &upstream.to_string()])
            .args(["--rw", "127.0.0.1:0", "--ro", "127.0.0.1:0"])
            .args(["--upstream-heartbeat-secs", "3600"])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn phoneapi-proxy");
        let stderr = child.stderr.take().unwrap();
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let (listening_tx, listening_rx) = oneshot::channel();
        let lines = log.clone();
        std::thread::spawn(move || {
            let mut listening_tx = Some(listening_tx);
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(rest) = line.strip_prefix("listening ") {
                    let addr = |key: &str| -> SocketAddr {
                        rest.split_whitespace()
                            .find_map(|kv| kv.strip_prefix(key))
                            .unwrap()
                            .parse()
                            .unwrap()
                    };
                    if let Some(tx) = listening_tx.take() {
                        let _ = tx.send((addr("rw="), addr("ro=")));
                    }
                }
                lines.lock().unwrap().push(line);
            }
        });
        let (rw, ro) = timeout(WAIT, listening_rx)
            .await
            .expect("proxy did not report its ports")
            .unwrap();
        Proxy { child, rw, ro, log }
    }

    async fn wait_log(&self, needle: &str) {
        let deadline = Instant::now() + WAIT;
        loop {
            if self.log.lock().unwrap().iter().any(|l| l.contains(needle)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "log never contained {needle:?}: {:?}",
                self.log.lock().unwrap()
            );
            sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum Read {
    Frame(Vec<u8>),
    Eof,
    Timeout,
}

struct Raw {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Raw {
    async fn connect(addr: SocketAddr) -> Raw {
        Raw {
            stream: TcpStream::connect(addr).await.expect("connect to proxy"),
            buf: Vec::new(),
        }
    }

    async fn send(&mut self, payload: &[u8]) {
        let mut bytes = vec![0xc3; 32];
        bytes.extend(frame(payload));
        self.stream.write_all(&bytes).await.expect("send to proxy");
    }

    async fn next(&mut self, within: Duration) -> Read {
        let deadline = Instant::now() + within;
        loop {
            if let Some(payload) = take_frame(&mut self.buf) {
                return Read::Frame(payload);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let mut tmp = [0u8; 4096];
            match timeout(left, self.stream.read(&mut tmp)).await {
                Err(_) => return Read::Timeout,
                Ok(Ok(0)) | Ok(Err(_)) => return Read::Eof,
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
            }
        }
    }

    async fn expect(&mut self, want: FromKind) {
        match self.next(WAIT).await {
            Read::Frame(p) => assert_eq!(classify_from(&p), want),
            Read::Eof => panic!("got EOF, wanted {want:?}"),
            Read::Timeout => panic!("timed out, wanted {want:?}"),
        }
    }

    async fn handshake(&mut self, nonce: u32) -> Vec<FromKind> {
        self.send(&to_want_config(nonce)).await;
        let mut kinds = Vec::new();
        loop {
            match self.next(WAIT).await {
                Read::Frame(p) => {
                    let kind = classify_from(&p);
                    kinds.push(kind.clone());
                    if kind == FromKind::ConfigComplete(nonce) {
                        return kinds;
                    }
                }
                Read::Eof => panic!("EOF during handshake {nonce}: {kinds:?}"),
                Read::Timeout => panic!("timed out in handshake {nonce}: {kinds:?}"),
            }
        }
    }

    async fn drain(&mut self) -> (Vec<FromKind>, bool) {
        let mut kinds = Vec::new();
        loop {
            match self.next(QUIET).await {
                Read::Frame(p) => kinds.push(classify_from(&p)),
                Read::Eof => return (kinds, true),
                Read::Timeout => return (kinds, false),
            }
        }
    }

    async fn expect_eof(&mut self, within: Duration) {
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.next(left).await {
                Read::Frame(_) => {}
                Read::Eof => return,
                Read::Timeout => panic!("connection was not closed within {within:?}"),
            }
        }
    }
}

async fn setup(extra: &[&str]) -> (Fake, Proxy) {
    let fake = Fake::start("127.0.0.1:0").await;
    let proxy = Proxy::start(fake.addr, extra).await;
    fake.wait_for(ToKind::WantConfig(69420)).await;
    (fake, proxy)
}

fn full_dump(nonce: u32) -> Vec<FromKind> {
    if nonce == 69421 {
        return vec![FromKind::NodeInfo, FromKind::ConfigComplete(nonce)];
    }
    vec![
        FromKind::MyInfo,
        FromKind::Config,
        FromKind::Channel,
        FromKind::ConfigComplete(nonce),
    ]
}

#[tokio::test]
async fn ro_handshake_does_not_disturb_a_streaming_rw_client() {
    let (fake, proxy) = setup(&[]).await;
    let mut rw = Raw::connect(proxy.rw).await;
    assert_eq!(rw.handshake(1).await, full_dump(1));

    for tag in 1..=5 {
        fake.inject(from_packet(tag));
    }
    for tag in 1..=5 {
        rw.expect(FromKind::Packet(tag)).await;
    }

    let mut ro = Raw::connect(proxy.ro).await;
    assert_eq!(ro.handshake(69421).await, full_dump(69421));
    let mut ro_again = Raw::connect(proxy.ro).await;
    assert_eq!(ro_again.handshake(31337).await, full_dump(31337));
    let mut lurker = Raw::connect(proxy.ro).await;

    let (leaked, eof) = rw.drain().await;
    assert_eq!(leaked, vec![], "RW saw frames from an RO dump");
    assert!(!eof, "RW was disconnected by an RO handshake");

    for tag in 6..=10 {
        fake.inject(from_packet(tag));
    }
    for tag in 6..=10 {
        rw.expect(FromKind::Packet(tag)).await;
        ro.expect(FromKind::Packet(tag)).await;
        ro_again.expect(FromKind::Packet(tag)).await;
    }
    let (heard, eof) = lurker.drain().await;
    assert_eq!(
        heard,
        vec![],
        "a client that never handshook got live frames"
    );
    assert!(!eof);
    assert_eq!(fake.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_live_frame_sent_before_my_info_reaches_ready_clients_and_not_the_requester() {
    let (fake, proxy) = setup(&[]).await;
    let mut rw = Raw::connect(proxy.rw).await;
    assert_eq!(rw.handshake(1).await, full_dump(1));
    let mut ro = Raw::connect(proxy.ro).await;

    *fake.race.lock().unwrap() = Some(from_packet(77));
    assert_eq!(ro.handshake(5).await, full_dump(5));

    rw.expect(FromKind::Packet(77)).await;
    let (rest, eof) = rw.drain().await;
    assert_eq!(rest, vec![], "RW saw the RO dump");
    assert!(!eof);
}

#[tokio::test]
async fn second_rw_connection_takes_the_seat_and_the_first_gets_eof() {
    let (fake, proxy) = setup(&[]).await;
    let mut first = Raw::connect(proxy.rw).await;
    assert_eq!(first.handshake(1).await, full_dump(1));

    let mut second = Raw::connect(proxy.rw).await;
    first.expect_eof(WAIT).await;
    proxy.wait_log("Force close previous TCP connection").await;

    assert_eq!(second.handshake(2).await, full_dump(2));
    fake.inject(from_packet(9));
    second.expect(FromKind::Packet(9)).await;
    assert_eq!(fake.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn downstream_heartbeats_never_reach_the_upstream() {
    let (fake, proxy) = setup(&[]).await;
    let mut rw = Raw::connect(proxy.rw).await;
    let mut ro = Raw::connect(proxy.ro).await;
    rw.handshake(1).await;
    ro.handshake(2).await;

    rw.send(&to_heartbeat(0)).await;
    rw.expect(FromKind::QueueStatus(0)).await;
    rw.send(&to_heartbeat(5)).await;
    rw.expect(FromKind::QueueStatus(0)).await;
    ro.send(&to_heartbeat(1)).await;
    ro.send(&to_heartbeat(0)).await;
    ro.expect(FromKind::QueueStatus(0)).await;
    ro.send(&to_heartbeat(300)).await;
    ro.expect(FromKind::QueueStatus(0)).await;

    rw.send(&to_heartbeat(1)).await;
    fake.wait_for(ToKind::Heartbeat(1)).await;
    sleep(QUIET).await;

    let heartbeats: Vec<_> = fake
        .received()
        .into_iter()
        .filter(|k| matches!(k, ToKind::Heartbeat(_)))
        .collect();
    assert_eq!(heartbeats, vec![ToKind::Heartbeat(1)]);
}

#[tokio::test]
async fn ro_packets_never_reach_the_upstream() {
    let (fake, proxy) = setup(&[]).await;
    let mut rw = Raw::connect(proxy.rw).await;
    let mut ro = Raw::connect(proxy.ro).await;
    rw.handshake(1).await;
    ro.handshake(2).await;

    ro.send(&to_packet(77)).await;
    ro.send(&bytes_field(5, &[1])).await;
    ro.send(&bytes_field(6, &[1])).await;
    ro.send(&[0xff]).await;
    ro.send(&to_heartbeat(0)).await;
    ro.expect(FromKind::QueueStatus(0)).await;

    rw.send(&to_packet(88)).await;
    fake.wait_for(ToKind::Packet(88)).await;
    sleep(QUIET).await;

    let received = fake.received();
    assert!(!received.contains(&ToKind::Packet(77)), "{received:?}");
    assert!(!received.contains(&ToKind::Other), "{received:?}");
    assert_eq!(
        received
            .iter()
            .filter(|k| matches!(k, ToKind::Packet(_)))
            .count(),
        1
    );
    let (_, eof) = ro.drain().await;
    assert!(!eof, "dropping RO writes must not close the client");
}

#[tokio::test]
async fn idle_timeout_closes_silent_clients_and_spares_heartbeating_ones() {
    let (_fake, proxy) = setup(&["--idle-timeout-secs", "2"]).await;
    let mut silent_ro = Raw::connect(proxy.ro).await;
    let mut silent_rw = Raw::connect(proxy.rw).await;
    let mut beating = Raw::connect(proxy.ro).await;
    beating.handshake(1).await;
    let started = Instant::now();

    let beat = async {
        while started.elapsed() < Duration::from_millis(4500) {
            beating.send(&to_heartbeat(0)).await;
            beating.expect(FromKind::QueueStatus(0)).await;
            sleep(Duration::from_millis(500)).await;
        }
    };
    let ro_closed = async {
        silent_ro.expect_eof(Duration::from_secs(4)).await;
        started.elapsed()
    };
    let rw_closed = async {
        silent_rw.expect_eof(Duration::from_secs(4)).await;
        started.elapsed()
    };
    let ((), ro_after, rw_after) = tokio::join!(beat, ro_closed, rw_closed);

    assert!(ro_after >= Duration::from_millis(1500), "{ro_after:?}");
    assert!(rw_after >= Duration::from_millis(1500), "{rw_after:?}");
    beating.send(&to_heartbeat(0)).await;
    beating.expect(FromKind::QueueStatus(0)).await;
}

#[tokio::test]
async fn killing_the_upstream_closes_every_client_and_the_proxy_reconnects() {
    let (fake, proxy) = setup(&[]).await;
    let addr = fake.addr;
    let mut rw = Raw::connect(proxy.rw).await;
    let mut ro = Raw::connect(proxy.ro).await;
    rw.handshake(1).await;
    ro.handshake(2).await;

    fake.kill().await;
    rw.expect_eof(WAIT).await;
    ro.expect_eof(WAIT).await;

    let mut refused = Raw::connect(proxy.ro).await;
    refused.expect_eof(WAIT).await;

    let revived = Fake::start(&addr.to_string()).await;
    revived.wait_for(ToKind::WantConfig(69420)).await;

    let mut rw = Raw::connect(proxy.rw).await;
    assert_eq!(rw.handshake(3).await, full_dump(3));
    revived.inject(from_packet(4));
    rw.expect(FromKind::Packet(4)).await;
}

#[tokio::test]
async fn a_silent_upstream_closes_every_client_and_the_proxy_reconnects() {
    // The upstream goes quiet after three heartbeat intervals (3 s here).
    let (fake, proxy) = setup(&[
        "--upstream-heartbeat-secs",
        "1",
        "--idle-timeout-secs",
        "60",
    ])
    .await;
    let mut rw = Raw::connect(proxy.rw).await;
    let mut ro = Raw::connect(proxy.ro).await;
    rw.handshake(1).await;
    ro.handshake(2).await;

    fake.silent.store(true, Ordering::SeqCst);
    let (rw_eof, ro_eof) = (
        rw.expect_eof(Duration::from_secs(15)),
        ro.expect_eof(Duration::from_secs(15)),
    );
    tokio::join!(rw_eof, ro_eof);
    proxy.wait_log("upstream silent").await;

    fake.silent.store(false, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(15);
    while fake.connections.load(Ordering::SeqCst) < 2 {
        assert!(Instant::now() < deadline, "proxy never reconnected");
        sleep(Duration::from_millis(50)).await;
    }
    sleep(QUIET).await;
    let mut rw = Raw::connect(proxy.rw).await;
    assert_eq!(rw.handshake(3).await, full_dump(3));
}

#[tokio::test]
async fn the_ro_client_limit_is_enforced() {
    let (_fake, proxy) = setup(&["--max-ro", "2"]).await;
    let mut a = Raw::connect(proxy.ro).await;
    let mut b = Raw::connect(proxy.ro).await;
    a.handshake(1).await;
    b.handshake(2).await;

    let mut third = Raw::connect(proxy.ro).await;
    third.expect_eof(WAIT).await;
    let (_, eof) = a.drain().await;
    assert!(!eof);

    drop(b);
    sleep(QUIET).await;
    let mut fourth = Raw::connect(proxy.ro).await;
    assert_eq!(fourth.handshake(4).await, full_dump(4));
}

#[tokio::test]
async fn proxy_exits_non_zero_when_a_port_is_taken() {
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_phoneapi-proxy"))
        .args(["--rw", &taken.local_addr().unwrap().to_string()])
        .args(["--ro", "127.0.0.1:0", "--upstream", "127.0.0.1:1"])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
}

#[test]
fn help_and_version_exit_zero_without_binding() {
    let version = format!("phoneapi-proxy {}", env!("CARGO_PKG_VERSION"));
    for (flag, needle) in [("--help", "usage:"), ("-V", version.as_str())] {
        let out = Command::new(env!("CARGO_BIN_EXE_phoneapi-proxy"))
            .arg(flag)
            .output()
            .expect("run phoneapi-proxy");
        assert!(out.status.success(), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(needle),
            "{flag}"
        );
    }
}
