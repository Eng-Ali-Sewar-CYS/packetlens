"""Analyze the checked-in synthetic capture and reject an invalid file."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
sample = Path(__file__).resolve().parents[1] / "sample" / "sample.pcap"
result = subprocess.run(
    [str(binary), str(sample), "--json"], capture_output=True, text=True, timeout=10, check=True,
)
report = json.loads(result.stdout)["report"]
assert report["packets"] == 26
assert report["protocols"] == {"TCP": 24, "UDP": 2}
assert any(q["name"] == "example.com" for q in report["dns_queries"])
assert any(h["host"] == "example.com" for h in report["http_hosts"])
assert any("SYN" in f["title"] for f in report["findings"])

with tempfile.TemporaryDirectory() as tmp:
    bad = Path(tmp) / "invalid.pcap"
    bad.write_bytes(b"invalid capture")
    result = subprocess.run([str(binary), str(bad)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 1 and "pcap" in result.stderr
print("PASS: synthetic PCAP, TCP/UDP, DNS/HTTP, SYN finding, invalid capture rejection")
