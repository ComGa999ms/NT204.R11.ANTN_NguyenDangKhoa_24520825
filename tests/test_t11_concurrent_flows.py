from __future__ import annotations

from ids_parser.flow import FlowTracker, FlowTrackerConfig


def _event(
    *,
    packet_id: int,
    timestamp: str,
    source_ip: str,
    source_port: int,
    destination_ip: str,
    destination_port: int,
) -> dict:
    return {
        "packet_id": packet_id,
        "timestamp": timestamp,
        "packet_length": 40,
        "network": {
            "protocol": "IPv4",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
        },
        "transport": {
            "protocol": "TCP",
            "source_port": source_port,
            "destination_port": destination_port,
            "payload_length": 0,
            "flags": {"syn": False, "ack": True},
        },
        "application": {"protocol": "HTTP", "fields": {}},
        "payload": {"length": 0, "encoding": None, "data": None},
        "processing_action": "process",
    }


def test_t11_concurrent_flows_are_not_merged() -> None:
    tracker = FlowTracker(FlowTrackerConfig(idle_timeout_seconds=60))
    flows = [
        ("10.0.0.1", 50001, "10.0.0.10", 80),
        ("10.0.0.2", 50002, "10.0.0.10", 80),
        ("10.0.0.1", 50001, "10.0.0.11", 443),
    ]
    snapshots = []
    for index, (source_ip, source_port, destination_ip, destination_port) in enumerate(
        flows
    ):
        for step in range(2):
            result = tracker.process(
                _event(
                    packet_id=index * 2 + step + 1,
                    timestamp=f"2026-11-15T10:00:0{step}Z",
                    source_ip=source_ip,
                    source_port=source_port,
                    destination_ip=destination_ip,
                    destination_port=destination_port,
                )
            )
            snapshots.append(result["flow"])

    flow_ids = {snapshot["flow_id"] for snapshot in snapshots}
    assert len(flow_ids) == 3
    assert tracker.active_count == 3
    for flow_id in flow_ids:
        current = [item for item in snapshots if item["flow_id"] == flow_id]
        assert current[-1]["packet_count"] == 2
        assert current[-1]["application_protocol"] == "HTTP"
