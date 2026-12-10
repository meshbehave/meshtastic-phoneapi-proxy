mod frame;
mod replay;
mod route;
mod wire;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{interval_at, sleep, sleep_until, timeout, MissedTickBehavior};

use frame::{encode_frame, Deframer};
use route::{step, Action, ClientId, Config, Event, PortKind, State, Upstream};

const USAGE: &str = "usage: phoneapi-proxy [--upstream ADDR] [--rw ADDR] [--ro ADDR] \
[--idle-timeout-secs N] [--upstream-heartbeat-secs N] [--max-ro N]";
const QUEUE_FRAMES: usize = 512;
const INBOX_FRAMES: usize = 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SWEEP: Duration = Duration::from_secs(5);
const MIN_SWEEP: Duration = Duration::from_millis(50);

#[derive(Debug, PartialEq, Eq)]
struct Args {
    upstream: SocketAddr,
    rw: SocketAddr,
    ro: SocketAddr,
    idle_timeout: Duration,
    upstream_heartbeat: Duration,
    max_ro: usize,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut out = Args {
        upstream: "127.0.0.1:14403".parse().unwrap(),
        rw: "0.0.0.0:4403".parse().unwrap(),
        ro: "0.0.0.0:4404".parse().unwrap(),
        idle_timeout: Duration::from_secs(900),
        upstream_heartbeat: Duration::from_secs(30),
        max_ro: 16,
    };
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        let bad = |v: &str| format!("{flag}: bad value {v:?}");
        match flag.as_str() {
            "--upstream" => {
                let v = value()?;
                out.upstream = v.parse().map_err(|_| bad(&v))?;
            }
            "--rw" => {
                let v = value()?;
                out.rw = v.parse().map_err(|_| bad(&v))?;
            }
            "--ro" => {
                let v = value()?;
                out.ro = v.parse().map_err(|_| bad(&v))?;
            }
            "--idle-timeout-secs" => {
                let v = value()?;
                out.idle_timeout = Duration::from_secs(v.parse().map_err(|_| bad(&v))?);
            }
            "--upstream-heartbeat-secs" => {
                let v = value()?;
                let secs: u64 = v.parse().map_err(|_| bad(&v))?;
                if secs == 0 {
                    return Err(bad(&v));
                }
                out.upstream_heartbeat = Duration::from_secs(secs);
            }
            "--max-ro" => {
                let v = value()?;
                out.max_ro = v.parse().map_err(|_| bad(&v))?;
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(out)
}

enum Input {
    Accepted {
        port: PortKind,
        stream: TcpStream,
        peer: SocketAddr,
    },
    ClientFrame {
        id: ClientId,
        frame: Bytes,
    },
    ClientClosed {
        id: ClientId,
    },
    UpConnected(TcpStream),
    UpConnectFailed(String),
    UpFrame {
        gen: u64,
        frame: Bytes,
    },
    UpClosed {
        gen: u64,
    },
}

struct Link {
    tx: mpsc::Sender<Bytes>,
    reader: JoinHandle<()>,
}

impl Link {
    fn spawn(
        stream: TcpStream,
        inbox: mpsc::Sender<Input>,
        on_frame: impl Fn(Bytes) -> Input + Send + 'static,
        on_close: Input,
    ) -> Link {
        let _ = stream.set_nodelay(true);
        let (read, write) = stream.into_split();
        let (tx, rx) = mpsc::channel(QUEUE_FRAMES);
        tokio::spawn(write_loop(write, rx));
        let reader = tokio::spawn(read_loop(read, inbox, on_frame, on_close));
        Link { tx, reader }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn read_loop(
    mut read: OwnedReadHalf,
    inbox: mpsc::Sender<Input>,
    on_frame: impl Fn(Bytes) -> Input,
    on_close: Input,
) {
    let mut deframer = Deframer::new();
    let mut buf = [0u8; 4096];
    loop {
        match read.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                for frame in deframer.push(&buf[..n]) {
                    if inbox.send(on_frame(frame)).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
    let _ = inbox.send(on_close).await;
}

async fn write_loop(mut write: OwnedWriteHalf, mut rx: mpsc::Receiver<Bytes>) {
    while let Some(bytes) = rx.recv().await {
        match timeout(WRITE_TIMEOUT, write.write_all(&bytes)).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
    let _ = write.shutdown().await;
}

async fn accept_loop(listener: TcpListener, port: PortKind, inbox: mpsc::Sender<Input>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let input = Input::Accepted { port, stream, peer };
                if inbox.send(input).await.is_err() {
                    return;
                }
            }
            Err(e) => {
                eprintln!("accept {port:?} failed: {e}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct UpLink {
    gen: u64,
    link: Link,
}

struct Shell {
    state: State,
    inbox: mpsc::Sender<Input>,
    upstream_addr: SocketAddr,
    clients: HashMap<ClientId, Link>,
    upstream: Option<UpLink>,
    connecting: bool,
    next_id: ClientId,
    next_gen: u64,
}

impl Shell {
    fn dispatch(&mut self, event: Event) {
        let mut queue = VecDeque::from([event]);
        while let Some(event) = queue.pop_front() {
            for action in step(&mut self.state, event, Instant::now()) {
                self.exec(action, &mut queue);
            }
        }
    }

    fn exec(&mut self, action: Action, followups: &mut VecDeque<Event>) {
        match action {
            Action::SendDown(id, payload) => {
                let Some(link) = self.clients.get(&id) else {
                    return;
                };
                if link.tx.try_send(encode_frame(&payload)).is_err() {
                    self.clients.remove(&id);
                    followups.push_back(Event::ClientOverflow { id });
                }
            }
            Action::SendUp(payload) => {
                let Some(up) = &self.upstream else {
                    return;
                };
                if up.link.tx.try_send(encode_frame(&payload)).is_err() {
                    self.upstream = None;
                    followups.push_back(Event::UpstreamLost);
                }
            }
            Action::Close(id, reason) => {
                self.clients.remove(&id);
                eprintln!("closed client {id} ({reason:?})");
            }
            Action::CloseUpstream => self.upstream = None,
            Action::Log(line) => eprintln!("{line}"),
        }
    }

    fn handle(&mut self, input: Input) {
        match input {
            Input::Accepted { port, stream, peer } => {
                let id = self.next_id;
                self.next_id += 1;
                eprintln!("client {id} connected on {port:?} from {peer}");
                let link = Link::spawn(
                    stream,
                    self.inbox.clone(),
                    move |frame| Input::ClientFrame { id, frame },
                    Input::ClientClosed { id },
                );
                self.clients.insert(id, link);
                self.dispatch(Event::ClientConnected { id, port, peer });
            }
            Input::ClientFrame { id, frame } => self.dispatch(Event::ClientFrame { id, frame }),
            Input::ClientClosed { id } => {
                if self.clients.remove(&id).is_some() {
                    eprintln!("client {id} disconnected");
                    self.dispatch(Event::ClientGone { id });
                }
            }
            Input::UpConnected(stream) => {
                self.connecting = false;
                let gen = self.next_gen;
                self.next_gen += 1;
                let link = Link::spawn(
                    stream,
                    self.inbox.clone(),
                    move |frame| Input::UpFrame { gen, frame },
                    Input::UpClosed { gen },
                );
                self.upstream = Some(UpLink { gen, link });
                self.dispatch(Event::UpstreamUp);
            }
            Input::UpConnectFailed(why) => {
                self.connecting = false;
                eprintln!("upstream connect failed: {why}");
                self.dispatch(Event::UpstreamConnectFailed);
            }
            Input::UpFrame { gen, frame } => {
                if self.upstream.as_ref().is_some_and(|u| u.gen == gen) {
                    self.dispatch(Event::UpstreamFrame(frame));
                }
            }
            Input::UpClosed { gen } => {
                if self.upstream.as_ref().is_some_and(|u| u.gen == gen) {
                    self.upstream = None;
                    self.dispatch(Event::UpstreamLost);
                }
            }
        }
    }

    fn start_connect(&mut self) {
        self.connecting = true;
        let (addr, inbox) = (self.upstream_addr, self.inbox.clone());
        tokio::spawn(async move {
            let input = match timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => Input::UpConnected(stream),
                Ok(Err(e)) => Input::UpConnectFailed(e.to_string()),
                Err(_) => Input::UpConnectFailed("timed out".to_string()),
            };
            let _ = inbox.send(input).await;
        });
    }

    fn retry_at(&self) -> Option<Instant> {
        match self.state.upstream {
            Upstream::Down { retry_at, .. } if !self.connecting => Some(retry_at),
            _ => None,
        }
    }
}

async fn bind(addr: SocketAddr, what: &str) -> Result<TcpListener, ExitCode> {
    TcpListener::bind(addr).await.map_err(|e| {
        eprintln!("cannot bind {what} {addr}: {e}");
        ExitCode::FAILURE
    })
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("-h" | "--help") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("-V" | "--version") => {
            println!("phoneapi-proxy {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (rw, ro) = match (bind(args.rw, "rw").await, bind(args.ro, "ro").await) {
        (Ok(rw), Ok(ro)) => (rw, ro),
        (Err(code), _) | (_, Err(code)) => return code,
    };
    eprintln!(
        "listening rw={} ro={} upstream={}",
        rw.local_addr().expect("rw local addr"),
        ro.local_addr().expect("ro local addr"),
        args.upstream
    );

    let (inbox, mut rx) = mpsc::channel(INBOX_FRAMES);
    tokio::spawn(accept_loop(rw, PortKind::Rw, inbox.clone()));
    tokio::spawn(accept_loop(ro, PortKind::Ro, inbox.clone()));

    let now = Instant::now();
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
        ^ u64::from(std::process::id());
    let cfg = Config {
        idle_timeout: args.idle_timeout,
        upstream_silence: args.upstream_heartbeat * 3,
        max_ro: args.max_ro,
    };
    let mut shell = Shell {
        state: State::new(cfg, now, seed),
        inbox,
        upstream_addr: args.upstream,
        clients: HashMap::new(),
        upstream: None,
        connecting: false,
        next_id: 1,
        next_gen: 1,
    };

    let sweep_every = (args.idle_timeout / 4).clamp(MIN_SWEEP, MAX_SWEEP);
    let mut sweep = interval_at(tokio::time::Instant::now() + sweep_every, sweep_every);
    sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let beat_every = args.upstream_heartbeat;
    let mut beat = interval_at(tokio::time::Instant::now() + beat_every, beat_every);
    beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let retry_at = shell.retry_at();
        let connect_when = tokio::time::Instant::from_std(retry_at.unwrap_or_else(Instant::now));
        tokio::select! {
            Some(input) = rx.recv() => shell.handle(input),
            _ = sleep_until(connect_when), if retry_at.is_some() => shell.start_connect(),
            _ = sweep.tick() => shell.dispatch(Event::Tick),
            _ = beat.tick() => shell.dispatch(Event::UpstreamHeartbeat),
            () = &mut shutdown => {
                eprintln!("shutting down");
                return ExitCode::SUCCESS;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn defaults_match_the_documented_command_line() {
        let args = parse(&[]).unwrap();
        assert_eq!(args.upstream.to_string(), "127.0.0.1:14403");
        assert_eq!(args.rw.to_string(), "0.0.0.0:4403");
        assert_eq!(args.ro.to_string(), "0.0.0.0:4404");
        assert_eq!(args.idle_timeout, Duration::from_secs(900));
        assert_eq!(args.upstream_heartbeat, Duration::from_secs(30));
        assert_eq!(args.max_ro, 16);
    }

    #[test]
    fn every_flag_is_read() {
        let args = parse(&[
            "--upstream",
            "127.0.0.1:1",
            "--rw",
            "127.0.0.1:2",
            "--ro",
            "127.0.0.1:3",
            "--idle-timeout-secs",
            "5",
            "--upstream-heartbeat-secs",
            "7",
            "--max-ro",
            "3",
        ])
        .unwrap();
        assert_eq!(args.upstream.port(), 1);
        assert_eq!(args.rw.port(), 2);
        assert_eq!(args.ro.port(), 3);
        assert_eq!(args.idle_timeout, Duration::from_secs(5));
        assert_eq!(args.upstream_heartbeat, Duration::from_secs(7));
        assert_eq!(args.max_ro, 3);
    }

    #[test]
    fn bad_input_is_an_error() {
        for args in [
            &["--rw"][..],
            &["--rw", "nope"],
            &["--max-ro", "-1"],
            &["--upstream-heartbeat-secs", "0"],
            &["--bogus"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }
}
