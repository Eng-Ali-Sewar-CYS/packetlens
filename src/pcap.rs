//! Minimal PCAP file reader (classic libpcap format, no external crates).

pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW_IP: u32 = 101;
pub const LINKTYPE_LINUX_SLL: u32 = 113;

#[derive(Debug, Clone)]
pub struct PacketRecord {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub struct Capture {
    pub linktype: u32,
    pub snaplen: u32,
    pub packets: Vec<PacketRecord>,
}

#[derive(Clone, Copy)]
enum Endian {
    Le,
    Be,
}

impl Endian {
    fn u32(self, b: &[u8]) -> u32 {
        let arr = [b[0], b[1], b[2], b[3]];
        match self {
            Endian::Le => u32::from_le_bytes(arr),
            Endian::Be => u32::from_be_bytes(arr),
        }
    }
}

/// Parse a classic pcap file (microsecond or nanosecond magic, LE or BE).
pub fn read_pcap(bytes: &[u8]) -> Result<Capture, String> {
    if bytes.len() < 24 {
        return Err("file too small to be a pcap (needs a 24-byte global header)".into());
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (endian, _nano) = match magic {
        0xa1b2_c3d4 => (Endian::Be, false),
        0xd4c3_b2a1 => (Endian::Le, false),
        0xa1b2_3c4d => (Endian::Be, true),
        0x4d3c_b2a1 => (Endian::Le, true),
        other => {
            return Err(format!(
                "unsupported file magic 0x{other:08x} (expected a classic .pcap file)"
            ))
        }
    };

    let snaplen = endian.u32(&bytes[16..20]);
    let linktype = endian.u32(&bytes[20..24]);

    let mut packets = Vec::new();
    let mut off = 24usize;
    while off + 16 <= bytes.len() {
        let ts_sec = endian.u32(&bytes[off..off + 4]);
        let ts_usec = endian.u32(&bytes[off + 4..off + 8]);
        let incl_len = endian.u32(&bytes[off + 8..off + 12]) as usize;
        let orig_len = endian.u32(&bytes[off + 12..off + 16]);
        off += 16;

        if incl_len > 262_144 {
            return Err(format!("packet length {incl_len} looks corrupt"));
        }
        if off + incl_len > bytes.len() {
            break; // truncated capture
        }
        packets.push(PacketRecord {
            ts_sec,
            ts_usec,
            orig_len,
            data: bytes[off..off + incl_len].to_vec(),
        });
        off += incl_len;
    }

    Ok(Capture {
        linktype,
        snaplen,
        packets,
    })
}

pub fn linktype_name(t: u32) -> &'static str {
    match t {
        LINKTYPE_ETHERNET => "Ethernet",
        LINKTYPE_RAW_IP => "Raw IP",
        LINKTYPE_LINUX_SLL => "Linux cooked (SLL)",
        _ => "Unknown",
    }
}

#[cfg(test)]
pub mod testutil {
    /// Build a synthetic pcap file in memory for tests.
    pub fn build_pcap(packets: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2_c3d4u32.to_be_bytes()); // BE, microsecond
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&65535u32.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes()); // Ethernet

        let mut ts = 1_700_000_000u32;
        for p in packets {
            out.extend_from_slice(&ts.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&(p.len() as u32).to_be_bytes());
            out.extend_from_slice(&(p.len() as u32).to_be_bytes());
            out.extend_from_slice(p);
            ts += 1;
        }
        out
    }

    /// Build an Ethernet + IPv4 + TCP/UDP frame.
    pub fn build_frame(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        sport: u16,
        dport: u16,
        payload: &[u8],
        tcp_flags: u8,
    ) -> Vec<u8> {
        let mut f = vec![0x00; 14];
        f[12] = 0x08;
        f[13] = 0x00;

        let transport_len = 20 + payload.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        let total = (20 + transport_len) as u16;
        ip[2] = (total >> 8) as u8;
        ip[3] = total as u8;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        f.extend_from_slice(&ip);

        if proto == 6 {
            let mut tcp = vec![0u8; 20];
            tcp[0..2].copy_from_slice(&sport.to_be_bytes());
            tcp[2..4].copy_from_slice(&dport.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = tcp_flags;
            f.extend_from_slice(&tcp);
            f.extend_from_slice(payload);
        } else if proto == 17 {
            let mut udp = vec![0u8; 8];
            udp[0..2].copy_from_slice(&sport.to_be_bytes());
            udp[2..4].copy_from_slice(&dport.to_be_bytes());
            let ulen = (8 + payload.len()) as u16;
            udp[4..6].copy_from_slice(&ulen.to_be_bytes());
            f.extend_from_slice(&udp);
            f.extend_from_slice(payload);
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn parses_global_header_and_packets() {
        let frame = build_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 80, b"hi", 0x02);
        let file = build_pcap(&[&frame, &frame]);
        let cap = read_pcap(&file).unwrap();
        assert_eq!(cap.linktype, 1);
        assert_eq!(cap.packets.len(), 2);
        assert_eq!(cap.packets[0].data.len(), frame.len());
    }

    #[test]
    fn rejects_non_pcap() {
        assert!(read_pcap(&[0u8; 30]).is_err());
        assert!(read_pcap(&[0u8; 10]).is_err());
    }

    #[test]
    fn stops_on_truncated_tail() {
        let frame = build_frame([10, 0, 0, 1], [10, 0, 0, 2], 17, 53, 53, b"x", 0);
        let mut file = build_pcap(&[&frame]);
        file.truncate(file.len() - 5);
        let cap = read_pcap(&file).unwrap();
        assert_eq!(cap.packets.len(), 0);
    }
}
