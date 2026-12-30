//! Protocol parsing: Ethernet, IPv4, IPv6, TCP, UDP, ICMP, DNS and HTTP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct PacketInfo<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: &'static str,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub payload: &'a [u8],
}

pub fn parse_frame(linktype: u32, data: &[u8]) -> Option<PacketInfo<'_>> {
    match linktype {
        1 => parse_ethernet(data),
        101 => parse_ipv4(data),
        113 => parse_sll(data),
        _ => None,
    }
}

fn parse_ethernet(data: &[u8]) -> Option<PacketInfo<'_>> {
    if data.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    if ethertype == 0x8100 && data.len() >= 18 {
        ethertype = u16::from_be_bytes([data[16], data[17]]);
        offset = 18;
    }
    match ethertype {
        0x0800 => parse_ipv4(&data[offset..]),
        0x86dd => parse_ipv6(&data[offset..]),
        _ => None,
    }
}

/// Linux cooked capture (SLL): 16-byte header, protocol in bytes 14-15.
fn parse_sll(data: &[u8]) -> Option<PacketInfo<'_>> {
    if data.len() < 16 {
        return None;
    }
    let proto = u16::from_be_bytes([data[14], data[15]]);
    match proto {
        0x0800 => parse_ipv4(&data[16..]),
        0x86dd => parse_ipv6(&data[16..]),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8]) -> Option<PacketInfo<'_>> {
    if data.len() < 20 || (data[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }
    let proto = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    parse_transport(proto, &data[ihl..], src, dst)
}

fn parse_ipv6(data: &[u8]) -> Option<PacketInfo<'_>> {
    if data.len() < 40 || (data[0] >> 4) != 6 {
        return None;
    }
    let next = data[6];
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&data[8..24]);
    d.copy_from_slice(&data[24..40]);
    parse_transport(next, &data[40..], IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
}

fn parse_transport(proto: u8, data: &[u8], src: IpAddr, dst: IpAddr) -> Option<PacketInfo<'_>> {
    match proto {
        6 => {
            if data.len() < 20 {
                return None;
            }
            let sport = u16::from_be_bytes([data[0], data[1]]);
            let dport = u16::from_be_bytes([data[2], data[3]]);
            let flags = data[13];
            let doff = ((data[12] >> 4) as usize) * 4;
            if doff < 20 || doff > data.len() {
                return None;
            }
            Some(PacketInfo {
                src_ip: src,
                dst_ip: dst,
                protocol: "TCP",
                src_port: Some(sport),
                dst_port: Some(dport),
                tcp_flags: Some(flags),
                payload: &data[doff..],
            })
        }
        17 => {
            if data.len() < 8 {
                return None;
            }
            Some(PacketInfo {
                src_ip: src,
                dst_ip: dst,
                protocol: "UDP",
                src_port: Some(u16::from_be_bytes([data[0], data[1]])),
                dst_port: Some(u16::from_be_bytes([data[2], data[3]])),
                tcp_flags: None,
                payload: &data[8..],
            })
        }
        1 => Some(PacketInfo {
            src_ip: src,
            dst_ip: dst,
            protocol: "ICMP",
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            payload: if data.len() > 4 { &data[4..] } else { &[] },
        }),
        _ => Some(PacketInfo {
            src_ip: src,
            dst_ip: dst,
            protocol: "OTHER",
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            payload: &[],
        }),
    }
}

/// Read a DNS name (with pointer compression) starting at `start`.
/// Returns the name and the offset right after it.
fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut off = start;
    let mut next_off = start;
    let mut jumped = false;
    let mut jumps = 0;

    loop {
        if off >= msg.len() {
            return None;
        }
        let len = msg[off];
        if len == 0 {
            if !jumped {
                next_off = off + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | msg[off + 1] as usize;
            if !jumped {
                next_off = off + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 20 || ptr >= msg.len() {
                return None;
            }
            off = ptr;
            continue;
        }
        let len = len as usize;
        if off + 1 + len > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[off + 1..off + 1 + len]).to_string());
        off += 1 + len;
    }

    Some((labels.join("."), next_off))
}

/// Extract DNS questions from a DNS payload (UDP or TCP starting at the header).
pub fn dns_queries(payload: &[u8]) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    if payload.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let mut off = 12usize;
    for _ in 0..qdcount.min(16) {
        let Some((name, next)) = read_name(payload, off) else {
            break;
        };
        if next + 4 > payload.len() {
            break;
        }
        let qtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        out.push((name, qtype));
        off = next + 4;
    }
    out
}

pub fn dns_type_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequestInfo {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
}

/// Parse an HTTP request from a TCP payload. Returns `None` if it does not
/// look like an HTTP request.
pub fn http_request(payload: &[u8]) -> Option<HttpRequestInfo> {
    if payload.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(payload);
    let mut lines = text.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    if !matches!(
        method.as_str(),
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    ) {
        return None;
    }
    let path = parts.next()?.to_string();
    if !path.starts_with('/') {
        return None;
    }

    let mut host = None;
    for line in lines.take(40) {
        if line.is_empty() {
            break;
        }
        if let Some(v) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
            host = Some(v.trim().to_string());
            break;
        }
    }
    Some(HttpRequestInfo { method, path, host })
}

/// TCP flag helpers.
pub fn is_syn_only(flags: u8) -> bool {
    (flags & 0x02) != 0 && (flags & 0x10) == 0
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ethernet_ipv4_tcp() {
        let mut frame = vec![0u8; 14];
        frame[12] = 0x08;
        frame[13] = 0x00;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        frame.extend_from_slice(&ip);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        frame.extend_from_slice(&tcp);
        frame.extend_from_slice(b"GET / HTTP/1.1\r\nHost: test.local\r\n\r\n");

        let info = parse_frame(1, &frame).unwrap();
        assert_eq!(info.protocol, "TCP");
        assert_eq!(info.src_port, Some(1234));
        assert_eq!(info.dst_port, Some(80));
        assert!(is_syn_only(info.tcp_flags.unwrap()));
        let req = http_request(info.payload).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.host.as_deref(), Some("test.local"));
    }

    #[test]
    fn dns_query_parsing() {
        // header: id=0x1234, flags=0x0100, qdcount=1
        let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        let q = dns_queries(&msg);
        assert_eq!(q, vec![("example.com".to_string(), 1)]);
    }

    #[test]
    fn dns_pointer_compression() {
        // question 1 at offset 12 "example.com", question 2 uses pointer to offset 12
        let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.push(0xc0);
        msg.push(12);
        msg.extend_from_slice(&28u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());

        let q = dns_queries(&msg);
        assert_eq!(q.len(), 2);
        assert_eq!(q[1].0, "example.com");
        assert_eq!(q[1].1, 28);
    }

    #[test]
    fn ignores_non_http_payload() {
        assert!(http_request(b"SSH-2.0-OpenSSH").is_none());
        assert!(http_request(&[0, 1, 2, 3]).is_none());
    }
}
