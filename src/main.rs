//! packetlens - PCAP analyzer written from scratch.

mod pcap;
mod proto;
mod report;

use clap::Parser;
use std::fs;
use std::path::PathBuf;

use pcap::{linktype_name, read_pcap};
use report::{analyze, fmt_ts, human_bytes};

#[derive(Parser, Debug)]
#[command(
    name = "packetlens",
    version,
    about = "Analyze a .pcap capture: protocols, top talkers, DNS queries, HTTP hosts and scan detection"
)]
struct Cli {
    /// Path to a classic .pcap file (from tcpdump, Wireshark, ...)
    file: PathBuf,

    /// How many entries to show in each top-N list
    #[arg(short, long, default_value_t = 10)]
    top: usize,

    /// Output JSON
    #[arg(long)]
    json: bool,
}

fn main() {
    let cli = Cli::parse();

    let bytes = match fs::read(&cli.file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", cli.file.display());
            std::process::exit(2);
        }
    };

    let cap = match read_pcap(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let rep = analyze(&cap, cli.top);

    if cli.json {
        let v = serde_json::json!({
            "file": cli.file.display().to_string(),
            "link_type": linktype_name(cap.linktype),
            "report": rep,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }

    print_report(&cli.file, &cap, &rep);
}

fn print_report(file: &PathBuf, cap: &pcap::Capture, rep: &report::Report) {
    println!("packetlens {}", env!("CARGO_PKG_VERSION"));
    println!("File       : {}", file.display());
    println!("Snapshot   : {} bytes", cap.snaplen);
    println!(
        "Link type  : {} ({})",
        linktype_name(cap.linktype),
        cap.linktype
    );
    println!("Packets    : {}  ({})", rep.packets, human_bytes(rep.bytes));
    println!(
        "Time range : {} -> {} ({}s)",
        fmt_ts(rep.first_ts),
        fmt_ts(rep.last_ts),
        rep.last_ts.saturating_sub(rep.first_ts)
    );
    println!(
        "Protocols  : {}",
        rep.protocols
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join("  ")
    );

    println!();
    println!("Top talkers");
    for t in &rep.top_talkers {
        println!(
            "  {} -> {:<16} {:>10}  ({} pkts)",
            t.src,
            t.dst,
            human_bytes(t.bytes),
            t.packets
        );
    }

    println!();
    println!("Top destination ports");
    for p in &rep.top_ports {
        let svc = service_hint(p.port);
        if svc.is_empty() {
            println!("  {:<6} {} pkt(s)", p.port, p.count);
        } else {
            println!("  {:<6} {} pkt(s)   {}", p.port, p.count, svc);
        }
    }

    if !rep.dns_queries.is_empty() {
        println!();
        println!("DNS queries");
        for q in &rep.dns_queries {
            println!("  {:<40} {:<6} x{}", q.name, q.qtype, q.count);
        }
    }

    if !rep.http_hosts.is_empty() {
        println!();
        println!("HTTP hosts");
        for h in &rep.http_hosts {
            println!("  {:<40} x{}", h.host, h.count);
        }
    }

    println!();
    if rep.findings.is_empty() {
        println!("Findings   : no suspicious patterns detected");
    } else {
        println!("Findings");
        for f in &rep.findings {
            println!("  [{}] {} - {}", f.severity, f.title, f.detail);
        }
    }
}

fn service_hint(port: u16) -> &'static str {
    match port {
        53 => "dns",
        80 => "http",
        443 => "https",
        22 => "ssh",
        25 => "smtp",
        123 => "ntp",
        3306 => "mysql",
        21 => "ftp",
        23 => "telnet",
        8080 => "http-alt",
        _ => "",
    }
}
