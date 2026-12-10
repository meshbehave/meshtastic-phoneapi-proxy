use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::replay::{is_replay, REPLAY_WINDOW};
use crate::wire::{
    encode_empty_queue_status, encode_heartbeat, encode_want_config, parse_from_radio,
    parse_packet_head, parse_to_radio, FromRadioKind, ToRadioKind, NONCE_ONLY_CONFIG,
    NONCE_ONLY_NODES,
};

pub type ClientId = u64;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
pub const STABLE_UPTIME: Duration = Duration::from_secs(30);
const MAX_BACKOFF_SECS: u64 = 60;
const JITTER: f64 = 0.2;
const HEARTBEAT_NONCE_RF_BROADCAST: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Rw,
    Ro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Replaced,
    Disconnect,
    Idle,
    UpstreamDown,
    TooManyRo,
    SlowConsumer,
}

pub struct Client {
    pub port: PortKind,
    pub peer: SocketAddr,
    pub last_to_radio: Instant,
    pub ready: bool,
    drop_logged: bool,
}

pub enum Upstream {
    Down {
        retry_at: Instant,
        attempt: u32,
    },
    Up {
        since: Instant,
        last_frame: Instant,
        attempt: u32,
        last_queue_status: Option<Bytes>,
    },
}

/// Where a handshake stands. Until the firmware sends the first dump frame, live frames
/// that were already in flight still route as usual.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakePhase {
    Requested,
    Dumping,
}

pub struct Handshake {
    pub requester: Option<ClientId>,
    pub nonce: u32,
    pub started: Instant,
    pub phase: HandshakePhase,
}

impl Handshake {
    fn new(requester: Option<ClientId>, nonce: u32, started: Instant) -> Self {
        Handshake {
            requester,
            nonce,
            started,
            phase: HandshakePhase::Requested,
        }
    }

    fn starts_dump(&self, kind: FromRadioKind) -> bool {
        match kind {
            FromRadioKind::MyInfo => self.nonce != NONCE_ONLY_NODES,
            FromRadioKind::NodeInfo => self.nonce == NONCE_ONLY_NODES,
            // A dump that ends before it was seen to start still counts as a dump.
            FromRadioKind::ConfigComplete(n) => n == self.nonce,
            _ => false,
        }
    }
}

/// After a requester's config_complete the firmware replays its databases to that
/// connection only; the proxy keeps the replay from reaching the other clients.
struct ReplayWindow {
    requester: ClientId,
    until: Instant,
}

pub struct Config {
    pub idle_timeout: Duration,
    /// Close the upstream when no frame at all arrived for this long.
    pub upstream_silence: Duration,
    pub max_ro: usize,
}

pub struct State {
    pub cfg: Config,
    pub upstream: Upstream,
    pub clients: BTreeMap<ClientId, Client>,
    pub writer: Option<ClientId>,
    pub active: Option<Handshake>,
    pub pending: VecDeque<(ClientId, u32)>,
    replay_window: Option<ReplayWindow>,
    rng: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    ClientConnected {
        id: ClientId,
        port: PortKind,
        peer: SocketAddr,
    },
    ClientFrame {
        id: ClientId,
        frame: Bytes,
    },
    ClientGone {
        id: ClientId,
    },
    ClientOverflow {
        id: ClientId,
    },
    UpstreamUp,
    UpstreamFrame(Bytes),
    UpstreamLost,
    UpstreamConnectFailed,
    UpstreamHeartbeat,
    Tick,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SendDown(ClientId, Bytes),
    SendUp(Bytes),
    Close(ClientId, Reason),
    CloseUpstream,
    Log(String),
}

impl State {
    pub fn new(cfg: Config, now: Instant, seed: u64) -> Self {
        State {
            cfg,
            upstream: Upstream::Down {
                retry_at: now,
                attempt: 0,
            },
            clients: BTreeMap::new(),
            writer: None,
            active: None,
            pending: VecDeque::new(),
            replay_window: None,
            rng: seed | 1,
        }
    }

    fn is_up(&self) -> bool {
        matches!(self.upstream, Upstream::Up { .. })
    }

    fn next_unit(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 11) as f64 / (1u64 << 53) as f64
    }

    fn backoff(&mut self, attempt: u32) -> Duration {
        let base = (1u64 << (attempt.saturating_sub(1)).min(6)).min(MAX_BACKOFF_SECS);
        let factor = 1.0 + JITTER * (2.0 * self.next_unit() - 1.0);
        Duration::from_secs_f64(base as f64 * factor)
    }

    fn remove_client(&mut self, id: ClientId) {
        self.clients.remove(&id);
        if self.writer == Some(id) {
            self.writer = None;
        }
        self.pending.retain(|(c, _)| *c != id);
    }

    /// The client a replay packet belongs to, or None for live traffic and any frame that
    /// cannot be told apart from it.
    fn replay_requester(&self, frame: &[u8], now: Instant) -> Option<ClientId> {
        let window = self.replay_window.as_ref().filter(|w| now < w.until)?;
        let head = parse_packet_head(frame)?;
        is_replay(&head).then_some(window.requester)
    }

    fn start_next_handshake(&mut self, now: Instant, out: &mut Vec<Action>) {
        if self.active.is_some() || !self.is_up() {
            return;
        }
        while let Some((id, nonce)) = self.pending.pop_front() {
            if self.clients.contains_key(&id) {
                self.active = Some(Handshake::new(Some(id), nonce, now));
                out.push(Action::SendUp(encode_want_config(nonce)));
                return;
            }
        }
    }

    fn lose_upstream(&mut self, now: Instant, out: &mut Vec<Action>) {
        let (attempt, was_up) = match self.upstream {
            Upstream::Up { since, .. } if now.duration_since(since) >= STABLE_UPTIME => (1, true),
            Upstream::Up { attempt, .. } => (attempt + 1, true),
            Upstream::Down { attempt, .. } => (attempt + 1, false),
        };
        for id in std::mem::take(&mut self.clients).into_keys() {
            out.push(Action::Close(id, Reason::UpstreamDown));
        }
        self.writer = None;
        self.active = None;
        self.replay_window = None;
        self.pending.clear();
        let delay = self.backoff(attempt);
        self.upstream = Upstream::Down {
            retry_at: now + delay,
            attempt,
        };
        if was_up {
            out.push(Action::CloseUpstream);
        }
        out.push(Action::Log(format!(
            "upstream down, retry in {:.1}s (attempt {attempt})",
            delay.as_secs_f64()
        )));
    }
}

pub fn step(state: &mut State, event: Event, now: Instant) -> Vec<Action> {
    let mut out = Vec::new();
    match event {
        Event::ClientConnected { id, port, peer } => connect(state, id, port, peer, now, &mut out),
        Event::ClientFrame { id, frame } => from_client(state, id, frame, now, &mut out),
        Event::ClientGone { id } => state.remove_client(id),
        Event::ClientOverflow { id } => {
            if state.clients.contains_key(&id) {
                state.remove_client(id);
                out.push(Action::Close(id, Reason::SlowConsumer));
                out.push(Action::Log(format!("client {id} too slow, closed")));
            }
        }
        Event::UpstreamUp => upstream_up(state, now, &mut out),
        Event::UpstreamFrame(frame) => from_upstream(state, frame, now, &mut out),
        Event::UpstreamLost => {
            if state.is_up() {
                state.lose_upstream(now, &mut out);
            }
        }
        Event::UpstreamConnectFailed => {
            if !state.is_up() {
                state.lose_upstream(now, &mut out);
            }
        }
        Event::UpstreamHeartbeat => {
            if state.is_up() {
                out.push(Action::SendUp(encode_heartbeat(0)));
            }
        }
        Event::Tick => tick(state, now, &mut out),
    }
    out
}

fn connect(
    state: &mut State,
    id: ClientId,
    port: PortKind,
    peer: SocketAddr,
    now: Instant,
    out: &mut Vec<Action>,
) {
    if !state.is_up() {
        out.push(Action::Close(id, Reason::UpstreamDown));
        return;
    }
    match port {
        PortKind::Ro => {
            let ro = state
                .clients
                .values()
                .filter(|c| c.port == PortKind::Ro)
                .count();
            if ro >= state.cfg.max_ro {
                out.push(Action::Close(id, Reason::TooManyRo));
                out.push(Action::Log(format!(
                    "too many ro clients, closed {peer} (max {})",
                    state.cfg.max_ro
                )));
                return;
            }
        }
        PortKind::Rw => {
            if let Some(old) = state.writer {
                let old_peer = state.clients.get(&old).map(|c| c.peer);
                state.remove_client(old);
                out.push(Action::Close(old, Reason::Replaced));
                out.push(Action::Log(format!(
                    "Force close previous TCP connection old={} new={peer}",
                    old_peer.map_or_else(|| "?".to_string(), |p| p.to_string())
                )));
            }
            state.writer = Some(id);
        }
    }
    state.clients.insert(
        id,
        Client {
            port,
            peer,
            last_to_radio: now,
            ready: false,
            drop_logged: false,
        },
    );
}

fn from_client(state: &mut State, id: ClientId, frame: Bytes, now: Instant, out: &mut Vec<Action>) {
    let Some(client) = state.clients.get_mut(&id) else {
        return;
    };
    client.last_to_radio = now;
    let port = client.port;
    match parse_to_radio(&frame) {
        ToRadioKind::Disconnect => {
            state.remove_client(id);
            out.push(Action::Close(id, Reason::Disconnect));
        }
        ToRadioKind::Heartbeat { nonce } if nonce != HEARTBEAT_NONCE_RF_BROADCAST => {
            let reply = match &state.upstream {
                Upstream::Up {
                    last_queue_status: Some(q),
                    ..
                } => q.clone(),
                _ => encode_empty_queue_status(),
            };
            out.push(Action::SendDown(id, reply));
        }
        ToRadioKind::WantConfig(nonce) => {
            state.pending.retain(|(c, _)| *c != id);
            state.pending.push_back((id, nonce));
            state.start_next_handshake(now, out);
        }
        _ => match port {
            PortKind::Rw => out.push(Action::SendUp(frame)),
            PortKind::Ro => {
                if !client.drop_logged {
                    client.drop_logged = true;
                    out.push(Action::Log(format!(
                        "dropping write from read-only client {}",
                        client.peer
                    )));
                }
            }
        },
    }
}

fn upstream_up(state: &mut State, now: Instant, out: &mut Vec<Action>) {
    let Upstream::Down { attempt, .. } = state.upstream else {
        return;
    };
    state.upstream = Upstream::Up {
        since: now,
        last_frame: now,
        attempt,
        last_queue_status: None,
    };
    state.active = Some(Handshake::new(None, NONCE_ONLY_CONFIG, now));
    out.push(Action::SendUp(encode_want_config(NONCE_ONLY_CONFIG)));
    out.push(Action::Log("upstream up".to_string()));
}

fn from_upstream(state: &mut State, frame: Bytes, now: Instant, out: &mut Vec<Action>) {
    if let Upstream::Up { last_frame, .. } = &mut state.upstream {
        *last_frame = now;
    }
    let kind = parse_from_radio(&frame);
    if let FromRadioKind::QueueStatus { mesh_packet_id } = kind {
        if mesh_packet_id == 0 {
            if let Upstream::Up {
                last_queue_status, ..
            } = &mut state.upstream
            {
                *last_queue_status = Some(frame);
            }
        } else if let Some(w) = state.writer {
            out.push(Action::SendDown(w, frame));
        }
        return;
    }

    if let Some(hs) = &mut state.active {
        if hs.phase == HandshakePhase::Requested && hs.starts_dump(kind) {
            hs.phase = HandshakePhase::Dumping;
        }
    }

    let dumping = state
        .active
        .as_ref()
        .filter(|hs| hs.phase == HandshakePhase::Dumping);
    if let Some(hs) = dumping {
        let (requester, nonce) = (hs.requester, hs.nonce);
        let target = requester.filter(|r| state.clients.contains_key(r));
        if let Some(id) = target {
            out.push(Action::SendDown(id, frame));
        }
        if kind == FromRadioKind::ConfigComplete(nonce) {
            if let Some(client) = target.and_then(|id| state.clients.get_mut(&id)) {
                client.ready = true;
            }
            // The firmware replays even when the requester left mid-dump; the
            // window still claims that replay so it is dropped, not fanned out.
            if let (Some(id), true) = (requester, nonce != NONCE_ONLY_CONFIG) {
                state.replay_window = Some(ReplayWindow {
                    requester: id,
                    until: now + REPLAY_WINDOW,
                });
            }
            state.active = None;
            state.start_next_handshake(now, out);
        }
        return;
    }

    if kind == FromRadioKind::FanOut {
        if let Some(requester) = state.replay_requester(&frame, now) {
            if state.clients.contains_key(&requester) {
                out.push(Action::SendDown(requester, frame));
            }
            return;
        }
    }

    match kind {
        FromRadioKind::WriterOnly => {
            if let Some(w) = state.writer {
                out.push(Action::SendDown(w, frame));
            }
        }
        FromRadioKind::FanOut | FromRadioKind::MyInfo | FromRadioKind::NodeInfo => {
            for (&id, client) in &state.clients {
                if client.ready {
                    out.push(Action::SendDown(id, frame.clone()));
                }
            }
        }
        FromRadioKind::ConfigComplete(n) => {
            out.push(Action::Log(format!("dropped stray config_complete_id {n}")));
        }
        FromRadioKind::QueueStatus { .. } => {}
    }
}

fn tick(state: &mut State, now: Instant, out: &mut Vec<Action>) {
    let idle: Vec<ClientId> = state
        .clients
        .iter()
        .filter(|(_, c)| now.duration_since(c.last_to_radio) > state.cfg.idle_timeout)
        .map(|(&id, _)| id)
        .collect();
    for id in idle {
        let peer = state.clients.get(&id).map(|c| c.peer);
        state.remove_client(id);
        out.push(Action::Close(id, Reason::Idle));
        if let Some(peer) = peer {
            out.push(Action::Log(format!("idle, closed {peer}")));
        }
    }
    if let Upstream::Up { last_frame, .. } = state.upstream {
        if now.duration_since(last_frame) > state.cfg.upstream_silence {
            out.push(Action::Log(format!(
                "upstream silent for over {}s",
                state.cfg.upstream_silence.as_secs()
            )));
            state.lose_upstream(now, out);
            return;
        }
    }
    let timed_out = state
        .active
        .as_ref()
        .is_some_and(|hs| now.duration_since(hs.started) > HANDSHAKE_TIMEOUT);
    if timed_out {
        out.push(Action::Log("handshake timed out".to_string()));
        state.lose_upstream(now, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::fixtures::*;
    use crate::wire::{encode_heartbeat, encode_want_config};

    const RW: PortKind = PortKind::Rw;
    const RO: PortKind = PortKind::Ro;
    const IDLE: Duration = Duration::from_secs(900);
    const QUIET_FOREVER: Duration = Duration::from_secs(86_400);

    struct Sim {
        state: State,
        now: Instant,
    }

    fn peer(id: ClientId) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], 40000 + id as u16))
    }

    impl Sim {
        fn down() -> Sim {
            let now = Instant::now();
            let cfg = Config {
                idle_timeout: IDLE,
                upstream_silence: QUIET_FOREVER,
                max_ro: 16,
            };
            Sim {
                state: State::new(cfg, now, 0x9e37_79b9_7f4a_7c15),
                now,
            }
        }

        fn up() -> Sim {
            let mut sim = Sim::down();
            let actions = sim.ev(Event::UpstreamUp);
            assert_eq!(sent_up(&actions), vec![encode_want_config(69420)]);
            sim.ev(Event::UpstreamFrame(from_my_info()));
            sim.ev(Event::UpstreamFrame(from_config_complete(69420)));
            assert!(sim.state.active.is_none());
            sim
        }

        fn ev(&mut self, event: Event) -> Vec<Action> {
            step(&mut self.state, event, self.now)
        }

        fn advance(&mut self, secs: u64) {
            self.now += Duration::from_secs(secs);
        }

        fn connect(&mut self, id: ClientId, port: PortKind) -> Vec<Action> {
            self.ev(Event::ClientConnected {
                id,
                port,
                peer: peer(id),
            })
        }

        fn send(&mut self, id: ClientId, frame: Bytes) -> Vec<Action> {
            self.ev(Event::ClientFrame { id, frame })
        }

        fn upstream_sends(&mut self, frame: Bytes) -> Vec<Action> {
            self.ev(Event::UpstreamFrame(frame))
        }

        fn ready_client(&mut self, id: ClientId, port: PortKind) {
            self.connect(id, port);
            self.send(id, want(1));
            self.upstream_sends(from_config_complete(1));
            assert!(self.state.clients[&id].ready);
        }
    }

    fn want(n: u32) -> Bytes {
        encode_want_config(n)
    }

    fn hb(n: u32) -> Bytes {
        encode_heartbeat(n)
    }

    fn sent_up(actions: &[Action]) -> Vec<Bytes> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::SendUp(b) => Some(b.clone()),
                _ => None,
            })
            .collect()
    }

    fn sent_down(actions: &[Action]) -> Vec<(ClientId, Bytes)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::SendDown(id, b) => Some((*id, b.clone())),
                _ => None,
            })
            .collect()
    }

    fn closes(actions: &[Action]) -> Vec<(ClientId, Reason)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Close(id, r) => Some((*id, *r)),
                _ => None,
            })
            .collect()
    }

    fn recipients(actions: &[Action]) -> Vec<ClientId> {
        sent_down(actions).into_iter().map(|(id, _)| id).collect()
    }

    fn logs(actions: &[Action]) -> Vec<&str> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Log(s) => Some(s.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn ro_frames_never_change_writer() {
        let mut sim = Sim::up();
        sim.connect(1, RW);
        for id in 2..=4 {
            sim.connect(id, RO);
            assert_eq!(sim.state.writer, Some(1));
        }
        let frames = [
            to_packet(),
            want(7),
            hb(0),
            hb(1),
            to_xmodem(),
            Bytes::from_static(&[0xff]),
            Bytes::new(),
        ];
        for frame in frames {
            for id in 2..=4 {
                let actions = sim.send(id, frame.clone());
                assert_eq!(sim.state.writer, Some(1));
                assert!(closes(&actions).iter().all(|(c, _)| *c != 1));
            }
        }
        let actions = sim.send(2, to_disconnect());
        assert_eq!(closes(&actions), vec![(2, Reason::Disconnect)]);
        assert_eq!(sim.state.writer, Some(1));
        sim.ev(Event::ClientGone { id: 3 });
        assert_eq!(sim.state.writer, Some(1));
    }

    #[test]
    fn second_rw_connection_closes_the_first() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.connect(5, RO);
        sim.send(5, want(9));
        sim.send(1, want(2));
        assert!(sim.state.pending.iter().any(|(c, _)| *c == 1));

        let actions = sim.connect(2, RW);

        assert_eq!(closes(&actions), vec![(1, Reason::Replaced)]);
        let log = logs(&actions).join("\n");
        assert!(log.contains("Force close previous TCP connection"), "{log}");
        assert!(log.contains(&peer(1).to_string()) && log.contains(&peer(2).to_string()));
        assert_eq!(sim.state.writer, Some(2));
        assert!(!sim.state.clients.contains_key(&1));
        assert!(sim.state.pending.iter().all(|(c, _)| *c != 1));
    }

    #[test]
    fn ro_connection_never_takes_the_seat() {
        let mut sim = Sim::up();
        sim.connect(1, RW);
        let actions = sim.connect(2, RO);
        assert!(closes(&actions).is_empty());
        assert_eq!(sim.state.writer, Some(1));
    }

    #[test]
    fn dump_goes_only_to_its_requester() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.ready_client(2, RO);
        sim.connect(3, RO);

        let up = sent_up(&sim.send(3, want(69421)));
        assert_eq!(up, vec![want(69421)]);

        for frame in [
            from_node_info(),
            from_my_info(),
            from_config(),
            from_packet(1),
            from_xmodem(),
        ] {
            let actions = sim.upstream_sends(frame.clone());
            assert_eq!(sent_down(&actions), vec![(3, frame)]);
        }
        assert!(!sim.state.clients[&3].ready);

        let done = from_config_complete(69421);
        let actions = sim.upstream_sends(done.clone());
        assert_eq!(sent_down(&actions), vec![(3, done)]);
        assert!(sim.state.clients[&3].ready);
        assert!(sim.state.active.is_none());

        let live = from_packet(9);
        let actions = sim.upstream_sends(live.clone());
        assert_eq!(recipients(&actions), vec![1, 2, 3]);
    }

    const NODE: u32 = 0x1122_3344;
    const HEARD: u32 = 1_700_000_000;

    fn mesh_packet(portnum: u32, id: u32, rx_time: Option<u32>) -> Bytes {
        let mut fields = vec![
            fixed32(1, NODE),
            fixed32(2, 0xffff_ffff),
            ld(4, &vf(1, u64::from(portnum))),
            fixed32(6, id),
            vf(11, 10),
            vf(21, 1),
        ];
        fields.extend(rx_time.map(|t| fixed32(7, t)));
        from_mesh_packet(&fields.concat())
    }

    fn replay_packet() -> Bytes {
        mesh_packet(
            3,
            crate::replay::replay_packet_id(NODE, HEARD, 3),
            Some(HEARD),
        )
    }

    fn live_packet() -> Bytes {
        mesh_packet(3, 0x0bad_cafe, Some(HEARD))
    }

    /// Clients 1 (RW) and 2 (RO) are ready; client 3 has just finished a handshake with `nonce`.
    fn synced_requester(nonce: u32) -> Sim {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.ready_client(2, RO);
        sim.advance(crate::replay::REPLAY_WINDOW.as_secs());
        sim.connect(3, RO);
        sim.send(3, want(nonce));
        sim.upstream_sends(from_my_info());
        sim.upstream_sends(from_config_complete(nonce));
        assert!(sim.state.clients[&3].ready);
        sim
    }

    #[test]
    fn replay_after_config_complete_goes_only_to_the_requester() {
        let mut sim = synced_requester(42);
        let replay = replay_packet();
        let actions = sim.upstream_sends(replay.clone());
        assert_eq!(sent_down(&actions), vec![(3, replay)]);
    }

    #[test]
    fn replay_after_a_nodes_only_handshake_also_goes_to_the_requester_only() {
        let mut sim = synced_requester(69421);
        let actions = sim.upstream_sends(replay_packet());
        assert_eq!(recipients(&actions), vec![3]);
    }

    #[test]
    fn a_live_packet_inside_the_window_still_fans_out() {
        let mut sim = synced_requester(42);
        let live = live_packet();
        let actions = sim.upstream_sends(live.clone());
        assert_eq!(recipients(&actions), vec![1, 2, 3]);
        let undecodable = from_packet(9);
        let actions = sim.upstream_sends(undecodable);
        assert_eq!(recipients(&actions), vec![1, 2, 3]);
    }

    #[test]
    fn replay_shaped_packets_fan_out_once_the_window_has_expired() {
        let mut sim = synced_requester(42);
        sim.advance(29);
        assert_eq!(recipients(&sim.upstream_sends(replay_packet())), vec![3]);
        sim.advance(1);
        assert_eq!(
            recipients(&sim.upstream_sends(replay_packet())),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn the_config_only_nonce_opens_no_window() {
        let mut sim = synced_requester(69420);
        assert_eq!(
            recipients(&sim.upstream_sends(replay_packet())),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn replay_is_dropped_when_the_requester_has_disconnected() {
        let mut sim = synced_requester(42);
        sim.ev(Event::ClientGone { id: 3 });
        let actions = sim.upstream_sends(replay_packet());
        assert!(sent_down(&actions).is_empty());
    }

    #[test]
    fn replay_is_dropped_when_the_requester_left_during_the_dump() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.advance(crate::replay::REPLAY_WINDOW.as_secs());
        sim.connect(3, RO);
        sim.send(3, want(42));
        sim.upstream_sends(from_my_info());
        sim.ev(Event::ClientGone { id: 3 });
        sim.upstream_sends(from_config_complete(42));
        let actions = sim.upstream_sends(replay_packet());
        assert!(sent_down(&actions).is_empty());
    }

    #[test]
    fn a_new_sync_replaces_the_window() {
        let mut sim = synced_requester(42);
        sim.send(2, want(43));
        sim.upstream_sends(from_my_info());
        sim.upstream_sends(from_config_complete(43));
        assert_eq!(recipients(&sim.upstream_sends(replay_packet())), vec![2]);
    }

    #[test]
    fn replay_without_rx_time_is_recognised_by_its_shape() {
        let mut sim = synced_requester(42);
        let shaped = mesh_packet(67, 5, None);
        assert_eq!(recipients(&sim.upstream_sends(shaped)), vec![3]);
        let live = from_mesh_packet(&[fixed32(1, NODE), vf(12, (-90i32) as u32 as u64)].concat());
        assert_eq!(recipients(&sim.upstream_sends(live)), vec![1, 2, 3]);
    }

    #[test]
    fn a_live_frame_before_my_info_still_fans_out() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.ready_client(2, RO);
        sim.connect(3, RO);
        sim.send(3, want(42));
        assert_eq!(
            sim.state.active.as_ref().unwrap().phase,
            HandshakePhase::Requested
        );

        let live = from_packet(7);
        let actions = sim.upstream_sends(live.clone());
        assert_eq!(recipients(&actions), vec![1, 2]);
        assert_eq!(
            sim.state.active.as_ref().unwrap().phase,
            HandshakePhase::Requested
        );
    }

    #[test]
    fn after_my_info_the_dump_goes_to_the_requester_only() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.connect(3, RO);
        sim.send(3, want(42));

        let actions = sim.upstream_sends(from_my_info());
        assert_eq!(sent_down(&actions), vec![(3, from_my_info())]);
        assert_eq!(
            sim.state.active.as_ref().unwrap().phase,
            HandshakePhase::Dumping
        );

        let actions = sim.upstream_sends(from_packet(7));
        assert_eq!(recipients(&actions), vec![3]);
    }

    #[test]
    fn nonce_69421_switches_on_node_info_and_not_on_my_info() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.connect(3, RO);
        sim.send(3, want(69421));

        let actions = sim.upstream_sends(from_my_info());
        assert_eq!(recipients(&actions), vec![1]);
        assert_eq!(
            sim.state.active.as_ref().unwrap().phase,
            HandshakePhase::Requested
        );

        let actions = sim.upstream_sends(from_node_info());
        assert_eq!(recipients(&actions), vec![3]);
        assert_eq!(
            sim.state.active.as_ref().unwrap().phase,
            HandshakePhase::Dumping
        );
    }

    #[test]
    fn node_info_does_not_start_a_dump_for_other_nonces() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.connect(3, RO);
        sim.send(3, want(42));
        let actions = sim.upstream_sends(from_node_info());
        assert_eq!(recipients(&actions), vec![1]);
        assert_eq!(
            sim.state.active.as_ref().unwrap().phase,
            HandshakePhase::Requested
        );
    }

    #[test]
    fn config_complete_alone_still_ends_a_handshake() {
        let mut sim = Sim::up();
        sim.connect(3, RO);
        sim.send(3, want(42));
        let actions = sim.upstream_sends(from_config_complete(42));
        assert_eq!(recipients(&actions), vec![3]);
        assert!(sim.state.clients[&3].ready);
        assert!(sim.state.active.is_none());
    }

    #[test]
    fn dump_for_a_departed_requester_is_dropped_until_config_complete() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.connect(2, RO);
        sim.send(2, want(5));
        sim.send(1, want(6));
        sim.ev(Event::ClientGone { id: 2 });

        assert!(sent_down(&sim.upstream_sends(from_my_info())).is_empty());
        assert!(sim.state.active.is_some());

        let actions = sim.upstream_sends(from_config_complete(5));
        assert!(sent_down(&actions).is_empty());
        assert_eq!(sent_up(&actions), vec![want(6)]);
        assert_eq!(sim.state.active.as_ref().unwrap().requester, Some(1));
    }

    #[test]
    fn queued_handshakes_run_fifo_and_one_at_a_time() {
        let mut sim = Sim::up();
        for id in 1..=3 {
            sim.connect(id, RO);
        }
        assert_eq!(sent_up(&sim.send(1, want(10))), vec![want(10)]);
        assert!(sent_up(&sim.send(2, want(20))).is_empty());
        assert!(sent_up(&sim.send(3, want(30))).is_empty());

        assert!(sent_up(&sim.upstream_sends(from_config())).is_empty());
        assert_eq!(
            sent_up(&sim.upstream_sends(from_config_complete(10))),
            vec![want(20)]
        );
        assert_eq!(
            sent_up(&sim.upstream_sends(from_config_complete(20))),
            vec![want(30)]
        );
        let actions = sim.upstream_sends(from_config_complete(30));
        assert!(sent_up(&actions).is_empty());
        assert!(sim.state.active.is_none());
        assert!(sim.state.pending.is_empty());
    }

    #[test]
    fn a_wrong_nonce_does_not_end_the_handshake() {
        let mut sim = Sim::up();
        sim.connect(1, RO);
        sim.send(1, want(10));
        sim.upstream_sends(from_my_info());
        let actions = sim.upstream_sends(from_config_complete(11));
        assert_eq!(recipients(&actions), vec![1]);
        assert!(sim.state.active.is_some());
        assert!(!sim.state.clients[&1].ready);
    }

    #[test]
    fn a_waiting_client_asking_again_keeps_one_slot() {
        let mut sim = Sim::up();
        for id in 1..=3 {
            sim.connect(id, RO);
        }
        sim.send(1, want(10));
        sim.send(2, want(20));
        sim.send(3, want(30));
        sim.send(2, want(21));
        assert_eq!(
            sim.state.pending.iter().copied().collect::<Vec<_>>(),
            vec![(3, 30), (2, 21)]
        );
        assert_eq!(
            sent_up(&sim.upstream_sends(from_config_complete(10))),
            vec![want(30)]
        );
        assert_eq!(
            sent_up(&sim.upstream_sends(from_config_complete(30))),
            vec![want(21)]
        );
    }

    #[test]
    fn client_requests_wait_for_the_proxy_own_startup_handshake() {
        let mut sim = Sim::down();
        sim.ev(Event::UpstreamUp);
        sim.connect(1, RW);
        assert!(sent_up(&sim.send(1, want(7))).is_empty());
        assert_eq!(
            sent_up(&sim.upstream_sends(from_config_complete(69420))),
            vec![want(7)]
        );
        assert_eq!(sim.state.active.as_ref().unwrap().requester, Some(1));
    }

    #[test]
    fn heartbeat_table() {
        enum Want {
            Forwarded,
            Dropped,
            LocalReply,
        }
        let cases = [
            (RW, 1, Want::Forwarded),
            (RO, 1, Want::Dropped),
            (RW, 0, Want::LocalReply),
            (RO, 0, Want::LocalReply),
            (RW, 300, Want::LocalReply),
            (RO, 300, Want::LocalReply),
        ];
        for (port, nonce, want_outcome) in cases {
            let mut sim = Sim::up();
            sim.connect(1, port);
            let frame = hb(nonce);
            let actions = sim.send(1, frame.clone());
            let name = format!("{port:?} nonce {nonce}");
            match want_outcome {
                Want::Forwarded => {
                    assert_eq!(sent_up(&actions), vec![frame], "{name}");
                    assert!(sent_down(&actions).is_empty(), "{name}");
                }
                Want::Dropped => {
                    assert!(sent_up(&actions).is_empty(), "{name}");
                    assert!(sent_down(&actions).is_empty(), "{name}");
                }
                Want::LocalReply => {
                    assert!(sent_up(&actions).is_empty(), "{name}");
                    assert_eq!(
                        sent_down(&actions),
                        vec![(1, encode_empty_queue_status())],
                        "{name}"
                    );
                }
            }
        }
    }

    #[test]
    fn to_radio_routing_table() {
        enum Want {
            Up,
            Nothing,
        }
        let cases = [
            ("packet", to_packet(), RW, Want::Up),
            ("packet", to_packet(), RO, Want::Nothing),
            ("xmodem", to_xmodem(), RW, Want::Up),
            ("xmodem", to_xmodem(), RO, Want::Nothing),
            ("mqtt", Bytes::from(ld(6, &[1])), RW, Want::Up),
            ("mqtt", Bytes::from(ld(6, &[1])), RO, Want::Nothing),
            ("unparseable", Bytes::from_static(&[0xff]), RW, Want::Up),
            (
                "unparseable",
                Bytes::from_static(&[0xff]),
                RO,
                Want::Nothing,
            ),
            ("unknown field", Bytes::from(vf(9, 1)), RW, Want::Up),
            ("unknown field", Bytes::from(vf(9, 1)), RO, Want::Nothing),
        ];
        for (name, frame, port, want_outcome) in cases {
            let mut sim = Sim::up();
            sim.connect(1, port);
            let actions = sim.send(1, frame.clone());
            let label = format!("{name} from {port:?}");
            match want_outcome {
                Want::Up => assert_eq!(sent_up(&actions), vec![frame], "{label}"),
                Want::Nothing => assert!(sent_up(&actions).is_empty(), "{label}"),
            }
            assert!(sent_down(&actions).is_empty(), "{label}");
            assert!(closes(&actions).is_empty(), "{label}");
        }
    }

    #[test]
    fn want_config_from_either_port_queues_a_handshake() {
        for port in [RW, RO] {
            let mut sim = Sim::up();
            sim.connect(1, port);
            assert_eq!(sent_up(&sim.send(1, want(42))), vec![want(42)], "{port:?}");
        }
    }

    #[test]
    fn disconnect_closes_either_port() {
        for port in [RW, RO] {
            let mut sim = Sim::up();
            sim.connect(1, port);
            let actions = sim.send(1, to_disconnect());
            assert_eq!(closes(&actions), vec![(1, Reason::Disconnect)], "{port:?}");
            assert!(sim.state.clients.is_empty());
            assert_eq!(sim.state.writer, None);
        }
    }

    #[test]
    fn ro_write_is_logged_once_per_client() {
        let mut sim = Sim::up();
        sim.connect(1, RO);
        sim.connect(2, RO);
        assert_eq!(logs(&sim.send(1, to_packet())).len(), 1);
        assert!(logs(&sim.send(1, to_packet())).is_empty());
        assert_eq!(logs(&sim.send(2, to_packet())).len(), 1);
    }

    #[test]
    fn heartbeat_reply_is_the_stored_queue_status() {
        let mut sim = Sim::up();
        sim.connect(1, RO);
        let stored = Bytes::from(ld(11, &[0x10, 0x07, 0x18, 0x10]));
        let actions = sim.upstream_sends(stored.clone());
        assert!(actions.is_empty());
        let actions = sim.send(1, hb(0));
        assert_eq!(sent_down(&actions), vec![(1, stored)]);
    }

    #[test]
    fn queue_status_id_zero_is_absorbed_and_nonzero_goes_to_the_writer() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.ready_client(2, RO);

        assert!(sim.upstream_sends(from_queue_status(0)).is_empty());
        assert!(sim.upstream_sends(Bytes::from(ld(11, &[]))).is_empty());

        let frame = from_queue_status(77);
        assert_eq!(
            sent_down(&sim.upstream_sends(frame.clone())),
            vec![(1, frame)]
        );
    }

    #[test]
    fn queue_status_with_id_is_dropped_without_a_writer() {
        let mut sim = Sim::up();
        sim.ready_client(2, RO);
        assert!(sim.upstream_sends(from_queue_status(77)).is_empty());
    }

    #[test]
    fn queue_status_still_routes_normally_during_a_dump() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.connect(2, RO);
        sim.send(2, want(5));

        assert!(sim.upstream_sends(from_queue_status(0)).is_empty());
        let frame = from_queue_status(8);
        assert_eq!(
            sent_down(&sim.upstream_sends(frame.clone())),
            vec![(1, frame)]
        );
    }

    #[test]
    fn from_radio_routing_table() {
        enum Want {
            Writer,
            Ready,
            Nobody,
        }
        let cases = [
            ("packet", from_packet(1), Want::Ready),
            ("my_info", from_my_info(), Want::Ready),
            ("xmodem", from_xmodem(), Want::Writer),
            ("mqtt proxy", from_mqtt_proxy(), Want::Writer),
            (
                "client notification",
                from_client_notification(),
                Want::Writer,
            ),
            ("queue status with id", from_queue_status(3), Want::Writer),
            (
                "queue status without id",
                from_queue_status(0),
                Want::Nobody,
            ),
            (
                "stray config_complete",
                from_config_complete(5),
                Want::Nobody,
            ),
        ];
        for (name, frame, want_outcome) in cases {
            let mut sim = Sim::up();
            sim.ready_client(1, RW);
            sim.ready_client(2, RO);
            sim.connect(3, RO);
            let got = recipients(&sim.upstream_sends(frame));
            let expected = match want_outcome {
                Want::Writer => vec![1],
                Want::Ready => vec![1, 2],
                Want::Nobody => vec![],
            };
            assert_eq!(got, expected, "{name}");
        }
    }

    #[test]
    fn writer_only_frames_are_dropped_without_a_writer() {
        let mut sim = Sim::up();
        sim.ready_client(2, RO);
        for frame in [from_xmodem(), from_mqtt_proxy(), from_client_notification()] {
            assert!(sim.upstream_sends(frame).is_empty());
        }
    }

    #[test]
    fn idle_closes_only_silent_clients() {
        let mut sim = Sim::up();
        sim.connect(1, RW);
        sim.connect(2, RO);
        sim.connect(3, RO);

        sim.advance(600);
        sim.send(2, hb(0));
        sim.send(3, to_packet());
        sim.advance(400);
        sim.send(3, Bytes::from_static(&[0xff]));

        let actions = sim.ev(Event::Tick);

        assert_eq!(closes(&actions), vec![(1, Reason::Idle)]);
        assert_eq!(sim.state.writer, None);
        assert_eq!(
            sim.state.clients.keys().copied().collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    #[test]
    fn idle_is_strictly_greater_than_the_timeout() {
        let mut sim = Sim::up();
        sim.connect(1, RO);
        sim.advance(900);
        assert!(closes(&sim.ev(Event::Tick)).is_empty());
        sim.advance(1);
        assert_eq!(closes(&sim.ev(Event::Tick)), vec![(1, Reason::Idle)]);
    }

    #[test]
    fn upstream_loss_closes_everybody() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.ready_client(2, RO);
        sim.connect(3, RO);
        sim.send(3, want(4));
        sim.send(2, want(5));

        let actions = sim.ev(Event::UpstreamLost);

        let mut closed = closes(&actions);
        closed.sort_by_key(|(id, _)| *id);
        assert_eq!(
            closed,
            vec![
                (1, Reason::UpstreamDown),
                (2, Reason::UpstreamDown),
                (3, Reason::UpstreamDown)
            ]
        );
        assert!(actions.contains(&Action::CloseUpstream));
        assert!(sim.state.clients.is_empty());
        assert_eq!(sim.state.writer, None);
        assert!(sim.state.active.is_none() && sim.state.pending.is_empty());
        assert!(matches!(sim.state.upstream, Upstream::Down { .. }));
    }

    #[test]
    fn clients_are_refused_while_upstream_is_down_and_accepted_after_it_returns() {
        let mut sim = Sim::up();
        sim.ev(Event::UpstreamLost);
        let actions = sim.connect(1, RW);
        assert_eq!(closes(&actions), vec![(1, Reason::UpstreamDown)]);
        assert!(sim.state.clients.is_empty());
        assert_eq!(sim.state.writer, None);

        sim.ev(Event::UpstreamUp);
        sim.upstream_sends(from_config_complete(69420));
        assert!(closes(&sim.connect(2, RW)).is_empty());
        assert_eq!(sim.state.writer, Some(2));
    }

    #[test]
    fn a_second_loss_report_is_ignored() {
        let mut sim = Sim::up();
        sim.ev(Event::UpstreamLost);
        let Upstream::Down { attempt, .. } = sim.state.upstream else {
            panic!("expected down");
        };
        assert!(sim.ev(Event::UpstreamLost).is_empty());
        let Upstream::Down { attempt: again, .. } = sim.state.upstream else {
            panic!("expected down");
        };
        assert_eq!(attempt, again);
    }

    #[test]
    fn backoff_grows_to_the_cap_with_jitter_and_resets_after_a_stable_connection() {
        let mut sim = Sim::down();
        let expected = [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0];
        for want_secs in expected {
            let t = sim.now;
            sim.ev(Event::UpstreamConnectFailed);
            let Upstream::Down { retry_at, .. } = sim.state.upstream else {
                panic!("expected down");
            };
            let got = retry_at.duration_since(t).as_secs_f64();
            assert!(
                got >= want_secs * 0.8 - 1e-9 && got <= want_secs * 1.2 + 1e-9,
                "want about {want_secs}s, got {got}s"
            );
        }

        sim.ev(Event::UpstreamUp);
        sim.advance(29);
        sim.ev(Event::UpstreamLost);
        let Upstream::Down { attempt, .. } = sim.state.upstream else {
            panic!("expected down");
        };
        assert_eq!(attempt, 9);

        sim.ev(Event::UpstreamUp);
        sim.advance(30);
        sim.ev(Event::UpstreamLost);
        let Upstream::Down { attempt, retry_at } = sim.state.upstream else {
            panic!("expected down");
        };
        assert_eq!(attempt, 1);
        assert!(retry_at.duration_since(sim.now) <= Duration::from_millis(1200));
    }

    #[test]
    fn handshake_timeout_drops_the_upstream_and_everybody() {
        let mut sim = Sim::up();
        sim.connect(1, RW);
        sim.connect(2, RO);
        sim.send(2, want(5));
        sim.advance(60);
        sim.send(1, hb(0));
        let actions = sim.ev(Event::Tick);
        assert!(closes(&actions).is_empty());
        assert!(!actions.contains(&Action::CloseUpstream));

        sim.advance(1);
        sim.send(1, hb(0));
        sim.send(2, hb(0));
        let actions = sim.ev(Event::Tick);
        assert!(actions.contains(&Action::CloseUpstream));
        assert_eq!(closes(&actions).len(), 2);
        assert!(matches!(sim.state.upstream, Upstream::Down { .. }));
    }

    #[test]
    fn a_silent_upstream_is_closed_after_the_limit_and_any_frame_resets_the_clock() {
        let mut sim = Sim::up();
        sim.state.cfg.upstream_silence = Duration::from_secs(90);
        sim.connect(1, RW);
        sim.connect(2, RO);

        sim.advance(90);
        sim.send(1, hb(0));
        sim.send(2, hb(0));
        let actions = sim.ev(Event::Tick);
        assert!(!actions.contains(&Action::CloseUpstream));
        assert!(closes(&actions).is_empty());

        sim.upstream_sends(from_queue_status(0));
        sim.advance(90);
        sim.send(1, hb(0));
        sim.send(2, hb(0));
        assert!(!sim.ev(Event::Tick).contains(&Action::CloseUpstream));

        sim.advance(1);
        sim.send(1, hb(0));
        sim.send(2, hb(0));
        let actions = sim.ev(Event::Tick);
        assert!(actions.contains(&Action::CloseUpstream));
        let mut closed = closes(&actions);
        closed.sort_by_key(|(id, _)| *id);
        assert_eq!(
            closed,
            vec![(1, Reason::UpstreamDown), (2, Reason::UpstreamDown)]
        );
        assert!(matches!(sim.state.upstream, Upstream::Down { .. }));
        assert!(logs(&actions).iter().any(|l| l.contains("upstream silent")));
    }

    #[test]
    fn a_silent_upstream_that_is_already_down_is_not_closed_twice() {
        let mut sim = Sim::down();
        sim.state.cfg.upstream_silence = Duration::from_secs(1);
        sim.advance(10);
        assert!(!sim.ev(Event::Tick).contains(&Action::CloseUpstream));
    }

    #[test]
    fn the_seventeenth_ro_client_is_refused() {
        let mut sim = Sim::up();
        for id in 1..=16 {
            assert!(closes(&sim.connect(id, RO)).is_empty());
        }
        let actions = sim.connect(17, RO);
        assert_eq!(closes(&actions), vec![(17, Reason::TooManyRo)]);
        assert!(!sim.state.clients.contains_key(&17));
        assert!(closes(&sim.connect(18, RW)).is_empty());
        sim.ev(Event::ClientGone { id: 1 });
        assert!(closes(&sim.connect(19, RO)).is_empty());
    }

    #[test]
    fn a_slow_consumer_is_closed_and_forgotten() {
        let mut sim = Sim::up();
        sim.ready_client(1, RW);
        sim.ready_client(2, RO);
        let actions = sim.ev(Event::ClientOverflow { id: 2 });
        assert_eq!(closes(&actions), vec![(2, Reason::SlowConsumer)]);
        assert_eq!(recipients(&sim.upstream_sends(from_packet(1))), vec![1]);
        assert!(sim.ev(Event::ClientOverflow { id: 2 }).is_empty());
    }

    #[test]
    fn writer_seat_frees_when_the_writer_leaves() {
        let mut sim = Sim::up();
        sim.connect(1, RW);
        sim.ev(Event::ClientGone { id: 1 });
        assert_eq!(sim.state.writer, None);
        let actions = sim.connect(2, RW);
        assert!(actions.is_empty());
        assert_eq!(sim.state.writer, Some(2));
    }

    #[test]
    fn proxy_heartbeat_goes_upstream_only_while_up() {
        let mut sim = Sim::down();
        assert!(sim.ev(Event::UpstreamHeartbeat).is_empty());
        sim.ev(Event::UpstreamUp);
        assert_eq!(sent_up(&sim.ev(Event::UpstreamHeartbeat)), vec![hb(0)]);
    }

    #[test]
    fn frames_from_unknown_clients_are_ignored() {
        let mut sim = Sim::up();
        assert!(sim.send(99, to_packet()).is_empty());
        assert!(sim.send(99, want(1)).is_empty());
    }
}
