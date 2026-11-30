from __future__ import annotations

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from ids_parser.models import CaptureContext
from ids_parser.pipeline import PacketPipeline


def test_t10_flow_tracks_directional_packet_and_byte_counts() -> None:
    pipeline = PacketPipeline()
    context = CaptureContext(mode="pcap", source="flow-stats.pcap")
    request = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=50000, dport=8080, seq=1, flags="PA")
        / Raw(b"hello")
    )
    response = (
        IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=8080, dport=50000, seq=1, ack=6, flags="PA")
        / Raw(b"world!!")
    )
    request.time = 1_700_000_000
    response.time = 1_700_000_002

    first = pipeline.process_packet(request, context)
    second = pipeline.process_packet(response, context)

    assert second["flow"]["packet_count"] == 2
    assert second["flow"]["byte_count"] == len(bytes(request)) + len(bytes(response))
    assert first["flow"]["a_to_b"]["bytes"] == len(bytes(request))
    assert second["flow"]["a_to_b"]["bytes"] == len(bytes(request))
    assert second["flow"]["b_to_a"]["bytes"] == len(bytes(response))
    assert second["flow"]["duration_seconds"] == 2.0
    assert second["flow"]["forward"]["packet_count"] == 1
    assert second["flow"]["backward"]["packet_count"] == 1
    assert second["flow"]["start_time"] == first["flow"]["started_at"]
    assert second["flow"]["last_seen"] == second["flow"]["last_seen_at"]


def test_flow_exposes_application_protocol_and_tcp_flag_counts() -> None:
    pipeline = PacketPipeline()
    context = CaptureContext(mode="pcap", source="flow-app.pcap")
    request = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=50000, dport=8080, seq=1, flags="PA")
        / Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    response = (
        IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=8080, dport=50000, seq=1, ack=6, flags="PA")
        / Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
    )
    request.time = 1_700_000_000
    response.time = 1_700_000_001

    first = pipeline.process_packet(request, context)
    second = pipeline.process_packet(response, context)

    assert first["flow"]["application_protocol"] == "HTTP"
    assert second["flow"]["application_protocol"] == "HTTP"
    assert second["flow"]["tcp_flag_counts"] == {
        "syn": 0,
        "ack": 2,
        "fin": 0,
        "rst": 0,
        "psh": 2,
        "urg": 0,
    }
    assert second["flow"]["tcp_counts"] == {
        "syn": 0,
        "ack": 2,
        "fin": 0,
        "rst": 0,
    }
