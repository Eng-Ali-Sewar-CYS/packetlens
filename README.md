# packetlens

[![CI](https://github.com/Eng-Ali-Sewar-CYS/packetlens/actions/workflows/ci.yml/badge.svg)](https://github.com/Eng-Ali-Sewar-CYS/packetlens/actions)
![Rust](https://img.shields.io/badge/rust-stable-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

A `.pcap` analyzer written from scratch in Rust — no `libpcap`, no parsing crates, just a single binary that turns a capture file into a readable traffic report with DNS queries, HTTP hosts and port-scan detection.

```
$ packetlens sample/sample.pcap

packetlens 0.1.0
File       : sample/sample.pcap
Snapshot   : 65535 bytes
Link type  : Ethernet (1)
Packets    : 26  (1.5 KB)
Time range : 2023-11-14 22:13:20 -> 2023-11-14 22:13:34 (14s)
Protocols  : TCP 24  UDP 2

Top talkers
  10.0.0.9 -> 10.0.0.5             1.1 KB  (20 pkts)
  10.0.0.5 -> 93.184.216.34         177 B  (2 pkts)
  10.0.0.5 -> 8.8.8.8               146 B  (2 pkts)

Top destination ports
  53     2 pkt(s)   dns
  22     2 pkt(s)   ssh
  80     1 pkt(s)   http

DNS queries
  example.com                              A      x1
  api.example.com                          A      x1

HTTP hosts
  example.com                              x1

Findings
  [HIGH] Possible SYN port scan - 10.0.0.9 sent SYN packets to 20 distinct destination ports
  [MEDIUM] Telnet traffic - 1 packet(s) to port 23 - telnet is plaintext
```

## What it parses

| Layer | Supported |
|---|---|
| Capture format | Classic libpcap — microsecond & nanosecond magic, little & big endian |
| Link types | Ethernet (1), Raw IP (101), Linux SLL (113) |
| Network | IPv4, IPv6 |
| Transport | TCP (with flags), UDP, ICMP |
| Application | DNS (with name compression pointers), HTTP requests (method, path, Host) |

## Detection heuristics

- **SYN port sweep** — one source sending SYN-only packets (SYN set, ACK clear) to **15+ distinct ports** → `HIGH` finding.
- **Cleartext credentials** — HTTP `POST` over port 80 whose body contains `password=` / `pwd=` → `HIGH` finding.
- **Sensitive paths** — requests for `/.env`, `/.git`, `/wp-login`, `/phpmyadmin` → `MEDIUM` finding (recon).
- **Legacy plaintext protocols** — traffic on port 23 (telnet) or 21 (FTP) → `MEDIUM` finding.

## Install

```bash
git clone https://github.com/Eng-Ali-Sewar-CYS/packetlens.git
cd packetlens
cargo build --release
./target/release/packetlens --help
```

Or:

```bash
cargo install --git https://github.com/Eng-Ali-Sewar-CYS/packetlens
```

## Usage

```
packetlens <FILE> [OPTIONS]

Arguments:
  <FILE>  Path to a classic .pcap file (from tcpdump, Wireshark, ...)

Options:
  -t, --top <N>   Entries to show in each top-N list [default: 10]
      --json      JSON output
  -h, --help
  -V, --version
```

### Capture a file and analyze it

```bash
sudo tcpdump -i eth0 -w capture.pcap -c 5000
packetlens capture.pcap

# JSON report
packetlens capture.pcap --json > report.json
```

### JSON output

```json
{
  "file": "sample/sample.pcap",
  "link_type": "Ethernet",
  "report": {
    "packets": 26,
    "bytes": 1520,
    "protocols": {"TCP": 24, "UDP": 2},
    "dns_queries": [{"name": "example.com", "qtype": "A", "count": 1}],
    "http_hosts": [{"host": "example.com", "count": 1}],
    "findings": [
      {
        "severity": "HIGH",
        "title": "Possible SYN port scan",
        "detail": "10.0.0.9 sent SYN packets to 20 distinct destination ports"
      }
    ]
  }
}
```

## How it works

1. **`pcap.rs`** — reads the 24-byte global header (detecting endianness and timestamp precision from the magic number), then walks packet records `(ts_sec, ts_usec, incl_len, orig_len, data)`.
2. **`proto.rs`** — slices the frame layer by layer: Ethernet (with 802.1Q VLAN), IPv4/IPv6, TCP/UDP/ICMP. DNS names are decoded with pointer decompression (`0xC0` offsets) and loop protection. HTTP requests are recognized by method + path.
3. **`report.rs`** — aggregates bytes/packets per flow, destination ports, DNS questions and HTTP hosts, then applies the heuristics above. Timestamps are formatted to UTC without pulling in a date library.

## Tests

Use the current stable Rust toolchain and Python 3 (the smoke tests use local fixtures only).

```bash
cargo test --locked
cargo build --locked --release
python3 tests/smoke.py target/release/packetlens
```

10 unit tests build synthetic pcap files and frames in memory: header parsing, truncation handling, TCP/HTTP parsing, DNS with and without compression pointers, SYN sweep detection and timestamp formatting.

## Sample capture

`sample/sample.pcap` is a tiny synthetic capture (26 packets) that exercises every feature — HTTP request/response, DNS lookups and a 20-port SYN sweep.

## Legal notice

For **authorized network analysis and education only**.

## License

MIT
