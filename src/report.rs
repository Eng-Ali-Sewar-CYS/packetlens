//! Traffic statistics and simple heuristics.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use crate::pcap::{Capture, PacketRecord};
use crate::proto::{dns_queries, dns_type_name, http_request, is_syn_only, parse_frame};

#[derive(Debug, Serialize)]
pub struct Finding {
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub packets: u64,
    pub bytes: u64,
    pub first_ts: u32,
    pub last_ts: u32,
    pub protocols: BTreeMap<String, u64>,
    pub top_talkers: Vec<Talker>,
    pub top_ports: Vec<PortCount>,
    pub dns_queries: Vec<DnsCount>,
    pub http_hosts: Vec<HostCount>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize)]
pub struct Talker {
    pub src: String,
    pub dst: String,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Serialize)]
pub struct PortCount {
    pub port: u16,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct DnsCount {
    pub name: String,
    pub qtype: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct HostCount {
    pub host: String,
    pub count: u64,
}

pub fn analyze(cap: &Capture, top_n: usize) -> Report {
    let mut protocols: BTreeMap<String, u64> = BTreeMap::new();
    let mut talkers: HashMap<(String, String), (u64, u64)> = HashMap::new();
    let mut dst_ports: HashMap<u16, u64> = HashMap::new();
    let mut dns: HashMap<(String, u16), u64> = HashMap::new();
    let mut hosts: HashMap<String, u64> = HashMap::new();
    let mut syn_targets: HashMap<String, HashSet<u16>> = HashMap::new();
    let mut cleartext_logins = 0u64;
    let mut suspicious_paths: HashMap<String, u64> = HashMap::new();
    let mut total_bytes = 0u64;

    let first_ts = cap.packets.first().map(|p| p.ts_sec).unwrap_or(0);
    let last_ts = cap.packets.last().map(|p| p.ts_sec).unwrap_or(0);

    for pkt in &cap.packets {
        let wire = if pkt.orig_len > 0 { pkt.orig_len as u64 } else { pkt.data.len() as u64 };
        total_bytes += wire;

        let Some(info) = parse_frame(cap.linktype, &pkt.data) else {
            *protocols.entry("UNPARSED".to_string()).or_insert(0) += 1;
            continue;
        };

        *protocols.entry(info.protocol.to_string()).or_insert(0) += 1;

        let src = info.src_ip.to_string();
        let dst = info.dst_ip.to_string();
        let entry = talkers.entry((src.clone(), dst.clone())).or_insert((0, 0));
        entry.0 += wire;
        entry.1 += 1;

        if let Some(dp) = info.dst_port {
            *dst_ports.entry(dp).or_insert(0) += 1;
        }

        // SYN-only packets → potential port sweep
        if let (Some(flags), Some(dp)) = (info.tcp_flags, info.dst_port) {
            if is_syn_only(flags) {
                syn_targets.entry(src.clone()).or_default().insert(dp);
            }
        }

        // DNS over UDP/53
        if let Some(dp) = info.dst_port {
            if dp == 53 && info.protocol == "UDP" {
                for (name, qtype) in dns_queries(info.payload) {
                    *dns.entry((name, qtype)).or_insert(0) += 1;
                }
            }
        }

        // HTTP
        if info.protocol == "TCP"
            && (matches!(info.dst_port, Some(80) | Some(8080)) || info.src_port == Some(80))
        {
            if let Some(req) = http_request(info.payload) {
                if let Some(h) = req.host {
                    *hosts.entry(h).or_insert(0) += 1;
                }
                if req.method == "POST" && looks_like_cleartext_login(info.payload) {
                    cleartext_logins += 1;
                }
                if req.path.contains("/.env")
                    || req.path.contains("/.git")
                    || req.path.contains("/wp-login")
                    || req.path.contains("/phpmyadmin")
                {
                    *suspicious_paths.entry(req.path.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    let mut top_talkers: Vec<Talker> = talkers
        .iter()
        .map(|((src, dst), (bytes, packets))| Talker {
            src: src.clone(),
            dst: dst.clone(),
            bytes: *bytes,
            packets: *packets,
        })
        .collect();
    top_talkers.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    top_talkers.truncate(top_n);

    let mut top_ports: Vec<PortCount> = dst_ports
        .iter()
        .map(|(port, count)| PortCount { port: *port, count: *count })
        .collect();
    top_ports.sort_by(|a, b| b.count.cmp(&a.count));
    top_ports.truncate(top_n);

    let mut dns_queries: Vec<DnsCount> = dns
        .iter()
        .map(|((name, qtype), count)| DnsCount {
            name: name.clone(),
            qtype: dns_type_name(*qtype).to_string(),
            count: *count,
        })
        .collect();
    dns_queries.sort_by(|a, b| b.count.cmp(&a.count));
    dns_queries.truncate(top_n * 3);

    let mut http_hosts: Vec<HostCount> = hosts
        .iter()
        .map(|(host, count)| HostCount { host: host.clone(), count: *count })
        .collect();
    http_hosts.sort_by(|a, b| b.count.cmp(&a.count));
    http_hosts.truncate(top_n);

    // ---- findings ----
    let mut findings = Vec::new();

    let mut sweeps: Vec<(String, usize)> = syn_targets
        .iter()
        .filter(|(_, ports)| ports.len() >= 15)
        .map(|(ip, ports)| (ip.clone(), ports.len()))
        .collect();
    sweeps.sort_by(|a, b| b.1.cmp(&a.1));
    for (ip, count) in sweeps {
        findings.push(Finding {
            severity: "HIGH".into(),
            title: "Possible SYN port scan".into(),
            detail: format!("{ip} sent SYN packets to {count} distinct destination ports"),
        });
    }

    if cleartext_logins > 0 {
        findings.push(Finding {
            severity: "HIGH".into(),
            title: "Credentials sent over plain HTTP".into(),
            detail: format!("{cleartext_logins} POST request(s) over port 80 appear to carry a password field"),
        });
    }

    for (path, count) in &suspicious_paths {
        findings.push(Finding {
            severity: "MEDIUM".into(),
            title: "Sensitive path requested".into(),
            detail: format!("{path} requested {count} time(s) over HTTP (possible recon)"),
        });
    }

    if let Some(p) = top_ports.iter().find(|p| p.port == 23) {
        findings.push(Finding {
            severity: "MEDIUM".into(),
            title: "Telnet traffic".into(),
            detail: format!("{} packet(s) to port 23 - telnet is plaintext", p.count),
        });
    }
    if let Some(p) = top_ports.iter().find(|p| p.port == 21) {
        findings.push(Finding {
            severity: "MEDIUM".into(),
            title: "FTP traffic".into(),
            detail: format!("{} packet(s) to port 21 - FTP is plaintext", p.count),
        });
    }

    Report {
        packets: cap.packets.len() as u64,
        bytes: total_bytes,
        first_ts,
        last_ts,
        protocols,
        top_talkers,
        top_ports,
        dns_queries,
        http_hosts,
        findings,
    }
}

fn looks_like_cleartext_login(payload: &[u8]) -> bool {
    let text = String::from_utf8_lossy(payload).to_lowercase();
    text.contains("password=") || text.contains("passwd=") || text.contains("pwd=")
}

/// Format a Unix timestamp (UTC) as YYYY-MM-DD HH:MM:SS without external deps.
pub fn fmt_ts(sec: u32) -> String {
    let days = (sec / 86_400) as i64;
    let rem = sec % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

pub fn human_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    }
}

#[allow(dead_code)]
pub fn packet_summary(p: &PacketRecord) -> String {
    format!("{} bytes at {}.{:06}", p.data.len(), p.ts_sec, p.ts_usec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::testutil::*;
    use crate::pcap::read_pcap;

    fn dns_query_payload(name: &str) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg
    }

    #[test]
    fn analyzes_mixed_capture() {
        let http = build_frame(
            [10, 0, 0, 5],
            [93, 184, 216, 34],
            6,
            50000,
            80,
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
            0x18,
        );
        let dns = build_frame(
            [10, 0, 0, 5],
            [8, 8, 8, 8],
            17,
            53000,
            53,
            &dns_query_payload("example.com"),
            0,
        );
        let file = build_pcap(&[&http, &dns]);
        let cap = read_pcap(&file).unwrap();
        let rep = analyze(&cap, 10);

        assert_eq!(rep.packets, 2);
        assert_eq!(rep.protocols.get("TCP"), Some(&1));
        assert_eq!(rep.protocols.get("UDP"), Some(&1));
        assert_eq!(rep.http_hosts.len(), 1);
        assert_eq!(rep.http_hosts[0].host, "example.com");
        assert_eq!(rep.dns_queries[0].name, "example.com");
        assert_eq!(rep.dns_queries[0].qtype, "A");
    }

    #[test]
    fn detects_syn_sweep() {
        let mut frames = Vec::new();
        for port in 1..=20u16 {
            frames.push(build_frame([10, 0, 0, 9], [10, 0, 0, 1], 6, 40000, port, &[], 0x02));
        }
        let refs: Vec<&[u8]> = frames.iter().map(|f| f.as_slice()).collect();
        let file = build_pcap(&refs);
        let cap = read_pcap(&file).unwrap();
        let rep = analyze(&cap, 5);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.title == "Possible SYN port scan" && f.detail.contains("20 distinct")));
    }

    #[test]
    fn formats_timestamps() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_ts(1_700_000_000), "2023-11-14 22:13:20");
    }
}
