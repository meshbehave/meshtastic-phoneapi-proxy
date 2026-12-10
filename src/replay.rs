//! Recognises the packets meshtasticd replays from its satellite databases after a phone
//! connection's config_complete_id (position, telemetry, node status; one per node and kind).

use std::time::Duration;

use crate::wire::PacketHead;

/// How long after a requester's config_complete the replay is expected to keep arriving.
/// The firmware sends no end marker, so this bounds the routing exception.
pub const REPLAY_WINDOW: Duration = Duration::from_secs(30);

const BROADCAST: u32 = 0xffff_ffff;
const PRIORITY_BACKGROUND: u32 = 10;
const TRANSPORT_LORA: u32 = 1;

const PORT_POSITION: u32 = 3;
const PORT_NODE_STATUS: u32 = 36;
const PORT_TELEMETRY: u32 = 67;

// Kinds the firmware feeds into makeReplayPacketId: the portnum for position and node status,
// the Telemetry oneof tag (device_metrics 2, environment_metrics 3) for telemetry.
const KIND_POSITION: u32 = 3;
const KIND_NODE_STATUS: u32 = 36;
const KINDS_TELEMETRY: [u32; 2] = [2, 3];

/// Mirror of makeReplayPacketId in the firmware's PhoneAPI.cpp, in wrapping u32 arithmetic.
pub fn replay_packet_id(from: u32, last_heard: u32, kind: u32) -> u32 {
    const MIX: u32 = 2_654_435_761;
    let h = from.wrapping_mul(MIX).wrapping_add(last_heard);
    let h = h.wrapping_mul(MIX).wrapping_add(kind);
    if h == 0 {
        1
    } else {
        h
    }
}

fn kinds(portnum: u32) -> &'static [u32] {
    match portnum {
        PORT_POSITION => &[KIND_POSITION],
        PORT_NODE_STATUS => &[KIND_NODE_STATUS],
        PORT_TELEMETRY => &KINDS_TELEMETRY,
        _ => &[],
    }
}

/// True for a packet the firmware generated from its databases rather than heard on air.
/// With rx_time present the packet id is the proof; without it, only the replay's fixed shape.
pub fn is_replay(p: &PacketHead) -> bool {
    let kinds = kinds(p.portnum);
    if kinds.is_empty() {
        return false;
    }
    if p.rx_time != 0 {
        return kinds
            .iter()
            .any(|&k| p.id == replay_packet_id(p.from, p.rx_time, k));
    }
    p.rx_rssi == 0
        && p.priority == PRIORITY_BACKGROUND
        && p.transport_mechanism == TRANSPORT_LORA
        && p.to == BROADCAST
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: u32 = 0x1122_3344;
    const HEARD: u32 = 1_700_000_000;

    fn replay(portnum: u32, kind: u32) -> PacketHead {
        PacketHead {
            from: NODE,
            to: BROADCAST,
            id: replay_packet_id(NODE, HEARD, kind),
            rx_time: HEARD,
            rx_rssi: 0,
            priority: PRIORITY_BACKGROUND,
            transport_mechanism: TRANSPORT_LORA,
            portnum,
        }
    }

    #[test]
    fn packet_id_vectors() {
        assert_eq!(replay_packet_id(NODE, HEARD, 3), 215_629_255);
        assert_eq!(replay_packet_id(NODE, HEARD, 2), 215_629_254);
        assert_eq!(replay_packet_id(NODE, HEARD, 67), 215_629_319);
        assert_eq!(replay_packet_id(u32::MAX, u32::MAX, 36), 1_642_183_186);
        assert_eq!(replay_packet_id(1, 0, 0), 4_293_315_681);
    }

    #[test]
    fn a_zero_hash_becomes_one() {
        assert_eq!(replay_packet_id(0, 0, 0), 1);
        assert_eq!(replay_packet_id(0, 1, 1_640_531_535), 1);
    }

    #[test]
    fn every_replay_kind_is_recognised() {
        for (portnum, kind) in [
            (PORT_POSITION, 3),
            (PORT_TELEMETRY, 2),
            (PORT_TELEMETRY, 3),
            (PORT_NODE_STATUS, 36),
        ] {
            assert!(is_replay(&replay(portnum, kind)), "{portnum}/{kind}");
        }
    }

    #[test]
    fn a_wrong_id_or_kind_is_live() {
        let mut p = replay(PORT_POSITION, 3);
        p.id ^= 1;
        assert!(!is_replay(&p));
        assert!(!is_replay(&replay(PORT_POSITION, 2)));
        assert!(!is_replay(&replay(PORT_TELEMETRY, 36)));
        let mut other_port = replay(1, 3);
        other_port.id = replay_packet_id(NODE, HEARD, 1);
        assert!(!is_replay(&other_port));
    }

    #[test]
    fn without_rx_time_the_fixed_shape_decides() {
        let shaped = PacketHead {
            rx_time: 0,
            id: 5,
            ..replay(PORT_TELEMETRY, 2)
        };
        assert!(is_replay(&shaped));
        for live in [
            PacketHead {
                rx_rssi: -90,
                ..shaped
            },
            PacketHead {
                priority: 64,
                ..shaped
            },
            PacketHead {
                transport_mechanism: 0,
                ..shaped
            },
            PacketHead {
                to: 0x0a0b_0c0d,
                ..shaped
            },
            PacketHead {
                portnum: 1,
                ..shaped
            },
        ] {
            assert!(!is_replay(&live), "{live:?}");
        }
    }
}
