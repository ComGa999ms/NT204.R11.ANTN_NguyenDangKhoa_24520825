"""Tạo PCAP, rule và cấu hình mẫu cho demo Bài tập 4."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap


ROOT = Path(__file__).resolve().parents[1]
BT4 = ROOT / "TEST" / "BT4"


def http_packet(source: str, source_port: int, payload: bytes):
    return IP(src=source, dst="192.0.2.20") / TCP(
        sport=source_port, dport=80, flags="PA"
    ) / Raw(payload)


def dns_packet(source: str, source_port: int, query_id: int):
    return (
        IP(src=source, dst="8.8.8.8")
        / UDP(sport=source_port, dport=53)
        / DNS(id=query_id, rd=1, qd=DNSQR(qname="example.com"))
    )


def main() -> None:
    BT4.mkdir(parents=True, exist_ok=True)
    (BT4 / "alerts.jsonl").unlink(missing_ok=True)
    (BT4 / "alerts.jsonl.tmp").unlink(missing_ok=True)
    base = datetime(2026, 11, 15, 10, 0, tzinfo=timezone.utc).timestamp()
    packets = []
    for index, (offset, source, source_port, target) in enumerate(
        [
            (0, "10.0.0.5", 40001, "/admin"),
            (15, "10.0.0.5", 40002, "/admin"),
            (20, "10.0.0.6", 40003, "/index"),
            (75, "10.0.0.5", 40004, "/admin"),
        ]
    ):
        packets.append(
            http_packet(
                source,
                source_port,
                f"GET {target} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode("ascii"),
            )
        )
        packets[-1].time = base + offset

    for index, offset in enumerate((25, 30)):
        packets.append(dns_packet("10.0.0.7", 53000, 100 + index))
        packets[-1].time = base + offset

    wrpcap(str(BT4 / "demo.pcap"), packets)
    (BT4 / "demo.rules").write_text(
        'alert tcp any any -> any 80 (msg:"HTTP GET request"; sid:400001; rev:1; '
        'priority:2; classtype:web-activity; content:"GET";)\n'
        'alert tcp any any -> any 80 (msg:"Admin path access"; sid:400002; rev:1; '
        'priority:1; classtype:web-attack; content:"admin";)\n'
        'alert udp any any -> any 53 (msg:"DNS query for example.com"; sid:400003; '
        'rev:1; priority:3; classtype:network-activity; content:"example";)\n',
        encoding="utf-8",
    )
    (BT4 / "alert-config.json").write_text(
        json.dumps(
            {
                "severity_mapping": {
                    "1": "CRITICAL",
                    "2": "HIGH",
                    "3": "MEDIUM",
                    "4": "LOW",
                },
                "default_severity": "LOW",
                "min_severity": "LOW",
                "aggregation": {"enabled": True, "window_seconds": 60},
                "storage": {"type": "jsonl", "path": "TEST/BT4/alerts.jsonl"},
                "report": {"top_n": 5, "timeline_unit": "minute"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {len(packets)} packets and demo config to {BT4}")


if __name__ == "__main__":
    main()
