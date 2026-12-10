use bytes::{BufMut, Bytes, BytesMut};

pub const NONCE_ONLY_CONFIG: u32 = 69420;
pub const NONCE_ONLY_NODES: u32 = 69421;

const TO_PACKET: u32 = 1;
const TO_WANT_CONFIG_ID: u32 = 3;
const TO_DISCONNECT: u32 = 4;
const TO_XMODEM: u32 = 5;
const TO_MQTT_PROXY: u32 = 6;
const TO_HEARTBEAT: u32 = 7;

const FROM_MY_INFO: u32 = 3;
const FROM_NODE_INFO: u32 = 4;
const FROM_CONFIG_COMPLETE_ID: u32 = 7;
const FROM_QUEUE_STATUS: u32 = 11;
const FROM_XMODEM: u32 = 12;
const FROM_MQTT_PROXY: u32 = 14;
const FROM_CLIENT_NOTIFICATION: u32 = 16;

const FROM_PACKET: u32 = 2;

// MeshPacket field numbers, from mesh.proto (meshtastic_MeshPacket_*_tag in mesh.pb.h).
const PKT_FROM: u32 = 1;
const PKT_TO: u32 = 2;
const PKT_DECODED: u32 = 4;
const PKT_ID: u32 = 6;
const PKT_RX_TIME: u32 = 7;
const PKT_PRIORITY: u32 = 11;
const PKT_RX_RSSI: u32 = 12;
const PKT_TRANSPORT_MECHANISM: u32 = 21;
const DATA_PORTNUM: u32 = 1;

const HEARTBEAT_NONCE: u32 = 1;
const QUEUE_STATUS_MESH_PACKET_ID: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToRadioKind {
    Packet,
    WantConfig(u32),
    Disconnect,
    Xmodem,
    MqttProxy,
    Heartbeat { nonce: u32 },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromRadioKind {
    ConfigComplete(u32),
    QueueStatus {
        mesh_packet_id: u32,
    },
    WriterOnly,
    /// FromRadio.my_info: the firmware sends it only at the start of a normal handshake.
    MyInfo,
    /// FromRadio.node_info: also sent for live NodeDB updates, so it marks a dump start
    /// only for nonce 69421.
    NodeInfo,
    FanOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value<'a> {
    Varint(u64),
    Len(&'a [u8]),
    Fixed32(u32),
    Fixed64,
}

#[derive(Debug, Clone, Copy)]
struct Field<'a> {
    num: u32,
    value: Value<'a>,
}

struct Malformed;

struct Fields<'a> {
    buf: &'a [u8],
}

fn fields(buf: &[u8]) -> Fields<'_> {
    Fields { buf }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let item = self.read_field();
        if item.is_err() {
            self.buf = &[];
        }
        Some(item)
    }
}

impl<'a> Fields<'a> {
    fn read_field(&mut self) -> Result<Field<'a>, Malformed> {
        let key = self.read_varint()?;
        let num = u32::try_from(key >> 3).map_err(|_| Malformed)?;
        if num == 0 {
            return Err(Malformed);
        }
        let value = match key & 7 {
            0 => Value::Varint(self.read_varint()?),
            1 => {
                self.take(8)?;
                Value::Fixed64
            }
            2 => {
                let len = usize::try_from(self.read_varint()?).map_err(|_| Malformed)?;
                Value::Len(self.take(len)?)
            }
            5 => {
                let raw = self.take(4)?;
                Value::Fixed32(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
            }
            _ => return Err(Malformed),
        };
        Ok(Field { num, value })
    }

    fn read_varint(&mut self) -> Result<u64, Malformed> {
        let mut out = 0u64;
        for (i, byte) in self.buf.iter().enumerate().take(10) {
            out |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                self.buf = &self.buf[i + 1..];
                return Ok(out);
            }
        }
        Err(Malformed)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if self.buf.len() < n {
            return Err(Malformed);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }
}

fn varint_field(buf: &[u8], num: u32) -> u32 {
    fields(buf)
        .map_while(Result::ok)
        .find_map(|f| match f.value {
            Value::Varint(v) if f.num == num => Some(v as u32),
            _ => None,
        })
        .unwrap_or(0)
}

pub fn parse_to_radio(buf: &[u8]) -> ToRadioKind {
    for field in fields(buf) {
        let Ok(Field { num, value }) = field else {
            return ToRadioKind::Unknown;
        };
        match (num, value) {
            (TO_PACKET, Value::Len(_)) => return ToRadioKind::Packet,
            (TO_WANT_CONFIG_ID, Value::Varint(n)) => return ToRadioKind::WantConfig(n as u32),
            (TO_DISCONNECT, Value::Varint(_)) => return ToRadioKind::Disconnect,
            (TO_XMODEM, Value::Len(_)) => return ToRadioKind::Xmodem,
            (TO_MQTT_PROXY, Value::Len(_)) => return ToRadioKind::MqttProxy,
            (TO_HEARTBEAT, Value::Len(inner)) => {
                return ToRadioKind::Heartbeat {
                    nonce: varint_field(inner, HEARTBEAT_NONCE),
                }
            }
            _ => {}
        }
    }
    ToRadioKind::Unknown
}

pub fn parse_from_radio(buf: &[u8]) -> FromRadioKind {
    for field in fields(buf) {
        let Ok(Field { num, value }) = field else {
            return FromRadioKind::FanOut;
        };
        match (num, value) {
            (FROM_CONFIG_COMPLETE_ID, Value::Varint(n)) => {
                return FromRadioKind::ConfigComplete(n as u32)
            }
            (FROM_MY_INFO, Value::Len(_)) => return FromRadioKind::MyInfo,
            (FROM_NODE_INFO, Value::Len(_)) => return FromRadioKind::NodeInfo,
            (FROM_QUEUE_STATUS, Value::Len(inner)) => {
                return FromRadioKind::QueueStatus {
                    mesh_packet_id: varint_field(inner, QUEUE_STATUS_MESH_PACKET_ID),
                }
            }
            (FROM_XMODEM | FROM_MQTT_PROXY | FROM_CLIENT_NOTIFICATION, Value::Len(_)) => {
                return FromRadioKind::WriterOnly
            }
            _ => {}
        }
    }
    FromRadioKind::FanOut
}

/// The MeshPacket fields that tell a firmware replay from live traffic.
/// An absent field reads as 0, which is also what the firmware's replay leaves unset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketHead {
    pub from: u32,
    pub to: u32,
    pub id: u32,
    pub rx_time: u32,
    pub rx_rssi: i32,
    pub priority: u32,
    pub transport_mechanism: u32,
    pub portnum: u32,
}

/// Decodes FromRadio.packet. None when the frame is not a packet or any byte of it is malformed.
pub fn parse_packet_head(buf: &[u8]) -> Option<PacketHead> {
    let mut packet = None;
    for field in fields(buf) {
        let Field { num, value } = field.ok()?;
        if let (FROM_PACKET, Value::Len(inner)) = (num, value) {
            packet = Some(inner);
        }
    }
    let mut head = PacketHead::default();
    for field in fields(packet?) {
        let Field { num, value } = field.ok()?;
        match (num, value) {
            (PKT_FROM, Value::Fixed32(v)) => head.from = v,
            (PKT_TO, Value::Fixed32(v)) => head.to = v,
            (PKT_ID, Value::Fixed32(v)) => head.id = v,
            (PKT_RX_TIME, Value::Fixed32(v)) => head.rx_time = v,
            (PKT_PRIORITY, Value::Varint(v)) => head.priority = v as u32,
            (PKT_RX_RSSI, Value::Varint(v)) => head.rx_rssi = v as u32 as i32,
            (PKT_TRANSPORT_MECHANISM, Value::Varint(v)) => head.transport_mechanism = v as u32,
            (PKT_DECODED, Value::Len(data)) => head.portnum = data_portnum(data)?,
            _ => {}
        }
    }
    Some(head)
}

fn data_portnum(data: &[u8]) -> Option<u32> {
    let mut portnum = 0;
    for field in fields(data) {
        let Field { num, value } = field.ok()?;
        if let (DATA_PORTNUM, Value::Varint(v)) = (num, value) {
            portnum = v as u32;
        }
    }
    Some(portnum)
}

fn put_varint(out: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        out.put_u8((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.put_u8(v as u8);
}

pub fn encode_want_config(nonce: u32) -> Bytes {
    let mut out = BytesMut::new();
    put_varint(&mut out, u64::from(TO_WANT_CONFIG_ID << 3));
    put_varint(&mut out, u64::from(nonce));
    out.freeze()
}

pub fn encode_heartbeat(nonce: u32) -> Bytes {
    let mut inner = BytesMut::new();
    if nonce != 0 {
        put_varint(&mut inner, u64::from(HEARTBEAT_NONCE << 3));
        put_varint(&mut inner, u64::from(nonce));
    }
    let mut out = BytesMut::new();
    put_varint(&mut out, u64::from(TO_HEARTBEAT << 3 | 2));
    put_varint(&mut out, inner.len() as u64);
    out.extend_from_slice(&inner);
    out.freeze()
}

pub fn encode_empty_queue_status() -> Bytes {
    let mut out = BytesMut::new();
    put_varint(&mut out, u64::from(FROM_QUEUE_STATUS << 3 | 2));
    put_varint(&mut out, 0);
    out.freeze()
}

#[cfg(test)]
pub mod fixtures {
    use super::*;

    pub fn ld(num: u32, inner: &[u8]) -> Vec<u8> {
        let mut out = BytesMut::new();
        put_varint(&mut out, u64::from(num << 3 | 2));
        put_varint(&mut out, inner.len() as u64);
        out.extend_from_slice(inner);
        out.to_vec()
    }

    pub fn vf(num: u32, v: u64) -> Vec<u8> {
        let mut out = BytesMut::new();
        put_varint(&mut out, u64::from(num << 3));
        put_varint(&mut out, v);
        out.to_vec()
    }

    pub fn to_packet() -> Bytes {
        ld(1, &[0x08, 0x01]).into()
    }

    pub fn to_xmodem() -> Bytes {
        ld(5, &[1]).into()
    }

    pub fn to_disconnect() -> Bytes {
        vf(4, 1).into()
    }

    pub fn fixed32(num: u32, v: u32) -> Vec<u8> {
        let mut out = BytesMut::new();
        put_varint(&mut out, u64::from(num << 3 | 5));
        out.put_u32_le(v);
        out.to_vec()
    }

    pub fn from_mesh_packet(packet: &[u8]) -> Bytes {
        ld(2, packet).into()
    }

    pub fn from_packet(tag: u8) -> Bytes {
        ld(2, &[tag]).into()
    }

    pub fn from_my_info() -> Bytes {
        ld(3, &[1]).into()
    }

    pub fn from_node_info() -> Bytes {
        ld(4, &[1]).into()
    }

    pub fn from_config() -> Bytes {
        ld(5, &[1]).into()
    }

    pub fn from_config_complete(nonce: u32) -> Bytes {
        vf(7, u64::from(nonce)).into()
    }

    pub fn from_queue_status(mesh_packet_id: u32) -> Bytes {
        ld(11, &vf(4, u64::from(mesh_packet_id))).into()
    }

    pub fn from_xmodem() -> Bytes {
        ld(12, &[1]).into()
    }

    pub fn from_mqtt_proxy() -> Bytes {
        ld(14, &[1]).into()
    }

    pub fn from_client_notification() -> Bytes {
        ld(16, &[1]).into()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{fixed32, from_mesh_packet, ld, vf};
    use super::*;

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn to_radio_table() {
        let cases: Vec<(&str, Vec<u8>, ToRadioKind)> = vec![
            ("packet", ld(1, &[0x08, 0x01]), ToRadioKind::Packet),
            ("want_config", vf(3, 69421), ToRadioKind::WantConfig(69421)),
            (
                "want_config max u32",
                vf(3, 0xffff_ffff),
                ToRadioKind::WantConfig(u32::MAX),
            ),
            ("disconnect", vf(4, 1), ToRadioKind::Disconnect),
            ("xmodem", ld(5, &[1, 2]), ToRadioKind::Xmodem),
            ("mqtt", ld(6, &[1, 2]), ToRadioKind::MqttProxy),
            (
                "heartbeat nonce 1",
                ld(7, &vf(1, 1)),
                ToRadioKind::Heartbeat { nonce: 1 },
            ),
            (
                "heartbeat nonce 300",
                ld(7, &vf(1, 300)),
                ToRadioKind::Heartbeat { nonce: 300 },
            ),
            (
                "heartbeat empty body is nonce 0",
                ld(7, &[]),
                ToRadioKind::Heartbeat { nonce: 0 },
            ),
            ("empty message", vec![], ToRadioKind::Unknown),
            ("unknown field", vf(9, 1), ToRadioKind::Unknown),
            ("truncated varint", vec![0x18, 0x80], ToRadioKind::Unknown),
            (
                "truncated length",
                vec![0x0a, 0x05, 0x01],
                ToRadioKind::Unknown,
            ),
            ("field number zero", vec![0x00, 0x01], ToRadioKind::Unknown),
            ("group wire type", vec![0x0b], ToRadioKind::Unknown),
            (
                "want_config sent as bytes is not a want_config",
                ld(3, &[1]),
                ToRadioKind::Unknown,
            ),
            (
                "unknown fields are skipped",
                cat(&[vf(9, 7), vec![0x55, 1, 2, 3, 4], vf(3, 5)]),
                ToRadioKind::WantConfig(5),
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(parse_to_radio(&bytes), want, "{name}");
        }
    }

    #[test]
    fn from_radio_table() {
        let cases: Vec<(&str, Vec<u8>, FromRadioKind)> = vec![
            (
                "config_complete",
                cat(&[vf(1, 9), vf(7, 69420)]),
                FromRadioKind::ConfigComplete(69420),
            ),
            (
                "queue status with id",
                ld(11, &cat(&[vf(1, 0), vf(2, 10), vf(3, 16), vf(4, 77)])),
                FromRadioKind::QueueStatus { mesh_packet_id: 77 },
            ),
            (
                "queue status without id",
                ld(11, &cat(&[vf(2, 10), vf(3, 16)])),
                FromRadioKind::QueueStatus { mesh_packet_id: 0 },
            ),
            (
                "empty queue status",
                ld(11, &[]),
                FromRadioKind::QueueStatus { mesh_packet_id: 0 },
            ),
            ("xmodem", ld(12, &[1]), FromRadioKind::WriterOnly),
            ("mqtt proxy", ld(14, &[1]), FromRadioKind::WriterOnly),
            (
                "client notification",
                ld(16, &[1]),
                FromRadioKind::WriterOnly,
            ),
            ("packet", ld(2, &[1]), FromRadioKind::FanOut),
            ("my_info", ld(3, &[1]), FromRadioKind::MyInfo),
            ("node_info", ld(4, &[1]), FromRadioKind::NodeInfo),
            (
                "my_info as varint is fan out",
                vf(3, 1),
                FromRadioKind::FanOut,
            ),
            ("config", ld(5, &[1]), FromRadioKind::FanOut),
            ("empty", vec![], FromRadioKind::FanOut),
            ("malformed", vec![0xff], FromRadioKind::FanOut),
            (
                "config_complete as bytes is fan out",
                ld(7, &[1]),
                FromRadioKind::FanOut,
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(parse_from_radio(&bytes), want, "{name}");
        }
    }

    #[test]
    fn encoders_round_trip_through_the_parsers() {
        for nonce in [0, 1, 127, 128, 69420, u32::MAX] {
            assert_eq!(
                parse_to_radio(&encode_want_config(nonce)),
                ToRadioKind::WantConfig(nonce)
            );
            assert_eq!(
                parse_to_radio(&encode_heartbeat(nonce)),
                ToRadioKind::Heartbeat { nonce }
            );
        }
        assert_eq!(
            parse_from_radio(&encode_empty_queue_status()),
            FromRadioKind::QueueStatus { mesh_packet_id: 0 }
        );
    }

    #[test]
    fn encoders_match_known_bytes() {
        assert_eq!(&encode_want_config(69420)[..], &[0x18, 0xac, 0x9e, 0x04]);
        assert_eq!(&encode_heartbeat(0)[..], &[0x3a, 0x00]);
        assert_eq!(&encode_heartbeat(1)[..], &[0x3a, 0x02, 0x08, 0x01]);
        assert_eq!(&encode_empty_queue_status()[..], &[0x5a, 0x00]);
    }

    #[test]
    fn ten_byte_varint_reads_and_eleven_is_malformed() {
        let mut ten = vec![0x18];
        ten.extend([0xff; 9]);
        ten.push(0x01);
        assert_eq!(parse_to_radio(&ten), ToRadioKind::WantConfig(u32::MAX));
        let mut eleven = vec![0x18];
        eleven.extend([0xff; 10]);
        eleven.push(0x01);
        assert_eq!(parse_to_radio(&eleven), ToRadioKind::Unknown);
    }

    #[test]
    fn packet_head_decodes_the_replay_relevant_fields() {
        let packet = cat(&[
            fixed32(1, 0x1122_3344),
            fixed32(2, 0xffff_ffff),
            ld(4, &vf(1, 67)),
            fixed32(6, 7),
            fixed32(7, 1_700_000_000),
            vf(11, 10),
            vf(12, (-80i32) as u32 as u64),
            vf(21, 1),
        ]);
        assert_eq!(
            parse_packet_head(&from_mesh_packet(&packet)),
            Some(PacketHead {
                from: 0x1122_3344,
                to: 0xffff_ffff,
                id: 7,
                rx_time: 1_700_000_000,
                rx_rssi: -80,
                priority: 10,
                transport_mechanism: 1,
                portnum: 67,
            })
        );
    }

    #[test]
    fn packet_head_is_none_for_non_packets_and_malformed_bytes() {
        assert_eq!(parse_packet_head(&fixtures::from_config()), None);
        assert_eq!(parse_packet_head(&[]), None);
        assert_eq!(parse_packet_head(&ld(2, &[0xff])), None);
        assert_eq!(parse_packet_head(&ld(2, &ld(4, &[0xff]))), None);
        assert_eq!(parse_packet_head(&ld(2, &[0x0d, 1, 2])), None);
    }
}
