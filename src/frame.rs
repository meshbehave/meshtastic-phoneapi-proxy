use bytes::{Buf, BufMut, Bytes, BytesMut};

const START1: u8 = 0x94;
const START2: u8 = 0xc3;
const HEADER_LEN: usize = 4;
pub const MAX_PAYLOAD: usize = 512;

#[derive(Default)]
pub struct Deframer {
    buf: BytesMut,
}

impl Deframer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8]) -> Vec<Bytes> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();
        loop {
            match self.buf.windows(2).position(|w| w == [START1, START2]) {
                Some(skip) => self.buf.advance(skip),
                None => {
                    let keep = usize::from(self.buf.last() == Some(&START1));
                    self.buf.advance(self.buf.len() - keep);
                    break;
                }
            }
            if self.buf.len() < HEADER_LEN {
                break;
            }
            let len = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]));
            if len > MAX_PAYLOAD {
                self.buf.advance(2);
                continue;
            }
            if self.buf.len() < HEADER_LEN + len {
                break;
            }
            self.buf.advance(HEADER_LEN);
            frames.push(self.buf.split_to(len).freeze());
        }
        frames
    }
}

pub fn encode_frame(payload: &[u8]) -> Bytes {
    debug_assert!(payload.len() <= MAX_PAYLOAD);
    let mut out = BytesMut::with_capacity(HEADER_LEN + payload.len());
    out.put_u8(START1);
    out.put_u8(START2);
    out.put_u16(payload.len() as u16);
    out.extend_from_slice(payload);
    out.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(d: &mut Deframer, chunks: &[&[u8]]) -> Vec<Vec<u8>> {
        chunks
            .iter()
            .flat_map(|c| d.push(c))
            .map(|b| b.to_vec())
            .collect()
    }

    #[test]
    fn encode_then_deframe() {
        let mut d = Deframer::new();
        let frame = encode_frame(&[1, 2, 3]);
        assert_eq!(&frame[..], &[0x94, 0xc3, 0, 3, 1, 2, 3]);
        assert_eq!(collect(&mut d, &[&frame]), vec![vec![1, 2, 3]]);
    }

    #[test]
    fn back_to_back_frames_in_one_read() {
        let mut d = Deframer::new();
        let mut bytes = encode_frame(&[1]).to_vec();
        bytes.extend(encode_frame(&[2, 2]));
        bytes.extend(encode_frame(&[]));
        assert_eq!(
            collect(&mut d, &[&bytes]),
            vec![vec![1], vec![2, 2], vec![]]
        );
    }

    #[test]
    fn frame_split_at_every_byte_boundary() {
        let frame = encode_frame(&[9, 8, 7, 6]);
        for cut in 0..=frame.len() {
            let mut d = Deframer::new();
            let got = collect(&mut d, &[&frame[..cut], &frame[cut..]]);
            assert_eq!(got, vec![vec![9, 8, 7, 6]], "cut at {cut}");
        }
    }

    #[test]
    fn one_byte_at_a_time() {
        let frame = encode_frame(&[5; 100]);
        let mut d = Deframer::new();
        let chunks: Vec<&[u8]> = frame.chunks(1).collect();
        assert_eq!(collect(&mut d, &chunks), vec![vec![5; 100]]);
    }

    #[test]
    fn wake_bytes_and_junk_are_dropped() {
        let mut d = Deframer::new();
        let mut bytes = vec![0xc3; 32];
        bytes.extend([0x00, 0x94, 0x01, 0xc3, 0x94]);
        bytes.extend(encode_frame(&[4, 2]));
        assert_eq!(collect(&mut d, &[&bytes]), vec![vec![4, 2]]);
    }

    #[test]
    fn repeated_start_byte_still_finds_the_header() {
        let mut d = Deframer::new();
        let mut bytes = vec![0x94, 0x94, 0x94];
        bytes.extend(encode_frame(&[1]));
        assert_eq!(collect(&mut d, &[&bytes]), vec![vec![1]]);
    }

    #[test]
    fn oversize_header_is_discarded_and_the_stream_resyncs() {
        let mut d = Deframer::new();
        let mut bytes = vec![0x94, 0xc3, 0x02, 0x01];
        bytes.extend(encode_frame(&[7]));
        assert_eq!(collect(&mut d, &[&bytes]), vec![vec![7]]);
    }

    #[test]
    fn oversize_header_hiding_a_real_header_resyncs_on_it() {
        let mut d = Deframer::new();
        let mut bytes = vec![0x94, 0xc3];
        bytes.extend(encode_frame(&[3, 3]));
        assert_eq!(collect(&mut d, &[&bytes]), vec![vec![3, 3]]);
    }

    #[test]
    fn length_512_is_accepted_and_513_is_not() {
        let mut d = Deframer::new();
        let ok = encode_frame(&[0xab; 512]);
        assert_eq!(collect(&mut d, &[&ok]), vec![vec![0xab; 512]]);

        let mut bad = vec![0x94, 0xc3, 0x02, 0x01];
        bad.extend([0xab; 513]);
        bad.extend(encode_frame(&[1]));
        assert_eq!(collect(&mut d, &[&bad]), vec![vec![1]]);
    }

    #[test]
    fn buffer_stays_bounded_on_endless_junk() {
        let mut d = Deframer::new();
        for _ in 0..1000 {
            assert!(d.push(&[0xc3; 64]).is_empty());
        }
        assert!(d.buf.len() <= 1);
    }
}
