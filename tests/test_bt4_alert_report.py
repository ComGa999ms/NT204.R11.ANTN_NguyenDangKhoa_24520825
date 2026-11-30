from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.utils import wrpcap

from ids_parser import cli
from ids_parser.alerts import (
    Alert,
    AlertConfig,
    AlertManager,
    AlertStorageConfig,
    create_repository,
    normalize_timestamp,
)
from ids_parser.reports import (
    ReportConfig,
    generate_report,
    render_text_report,
    write_report_files,
)


def detection(**overrides):
    data = {
        "timestamp": "2026-11-15T10:00:00Z",
        "packet_id": 1,
        "sid": 10001,
        "rev": 1,
        "msg": "Test detection",
        "priority": 2,
        "classtype": "web-activity",
        "source_ip": "10.0.0.5",
        "source_port": 40000,
        "destination_ip": "192.0.2.20",
        "destination_port": 80,
        "protocol": "TCP",
        "application_protocol": "HTTP",
        "flow_id": "F123",
    }
    data.update(overrides)
    return data


def make_manager(tmp_path: Path, storage_type: str = "sqlite", **config):
    suffix = "jsonl" if storage_type == "jsonl" else "db"
    storage = AlertStorageConfig(
        type=storage_type,
        path=tmp_path / f"alerts.{suffix}",
    )
    alert_config = AlertConfig(storage=storage, **config)
    repository = create_repository(storage)
    return AlertManager(alert_config, repository), repository, storage


def test_tc01_valid_detection_creates_alert_object(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path)
    try:
        first = manager.process(detection())
        second = manager.process(detection(source_ip="10.0.0.6"))

        assert first.status == "created"
        assert first.alert is not None
        alert = first.alert
        assert alert.alert_id.startswith("A")
        assert alert.alert_id != second.alert.alert_id
        assert alert.sid == 10001
        assert alert.msg == "Test detection"
        assert alert.severity == "HIGH"
        assert alert.src_ip == "10.0.0.5"
        assert alert.dst_ip == "192.0.2.20"
        assert alert.protocol == "TCP"
        assert alert.application_protocol == "HTTP"
        assert alert.flow_id == "F123"
        assert alert.timestamp.endswith("Z")
        assert alert.count == 1
        assert alert.first_seen == alert.last_seen == alert.timestamp
        assert repository.get(alert.alert_id).to_dict() == alert.to_dict()
    finally:
        manager.close()


@pytest.mark.parametrize(
    ("priority", "expected"),
    [(1, "CRITICAL"), (2, "HIGH"), (3, "MEDIUM"), (4, "LOW"), (None, "LOW")],
)
def test_tc02_priority_maps_to_configured_severity(
    tmp_path: Path, priority, expected
):
    manager, _, _ = make_manager(tmp_path)
    try:
        outcome = manager.process(detection(priority=priority))
        assert outcome.alert is not None
        assert outcome.alert.severity == expected
    finally:
        manager.close()


def test_tc02_severity_mapping_is_configurable(tmp_path: Path):
    manager, _, _ = make_manager(
        tmp_path,
        severity_mapping={1: "LOW", 2: "CRITICAL", 3: "LOW", 4: "LOW"},
        default_severity="MEDIUM",
    )
    try:
        outcome = manager.process(detection(priority=2))
        assert outcome.alert is not None
        assert outcome.alert.severity == "CRITICAL"
        missing = manager.process(detection(priority=None, source_ip="10.0.0.6"))
        assert missing.alert is not None
        assert missing.alert.severity == "MEDIUM"
    finally:
        manager.close()


def test_tc03_missing_or_invalid_fields_do_not_crash(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path)
    try:
        invalid = manager.process(
            {"timestamp": "2026-11-15T10:00:00Z", "sid": 10, "msg": "x"}
        )
        assert invalid.status == "rejected"
        assert invalid.alert is None
        assert invalid.reasons
        assert manager.process(None).status == "rejected"
        assert manager.process({"timestamp": "not-a-time"}).status == "rejected"

        partial = manager.process(detection(msg=None, source_port="bad"))
        assert partial.alert is not None
        assert partial.alert.status == "partial"
        assert partial.alert.msg == "(unnamed detection)"
        assert partial.reasons
        assert repository.query() != []
    finally:
        manager.close()


def test_tc04_filter_by_minimum_severity(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, min_severity="HIGH")
    try:
        accepted = [
            manager.process(detection(priority=1, source_ip="10.0.0.1")),
            manager.process(detection(priority=2, source_ip="10.0.0.2")),
        ]
        filtered = [
            manager.process(detection(priority=3, source_ip="10.0.0.3")),
            manager.process(detection(priority=4, source_ip="10.0.0.4")),
        ]
        assert [item.status for item in accepted] == ["created", "created"]
        assert [item.status for item in filtered] == ["filtered", "filtered"]
        assert manager.filtered_count == 2
        assert len(repository.query()) == 2
    finally:
        manager.close()


def test_tc05_filter_by_sid(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, suppressed_sids=(10005,))
    try:
        suppressed = manager.process(detection(sid=10005))
        kept = manager.process(detection(sid=10006))
        assert suppressed.status == "filtered"
        assert suppressed.alert is None
        assert kept.status == "created"
        assert [alert.sid for alert in repository.query()] == [10006]
    finally:
        manager.close()


def test_extra_filter_by_source_destination_and_protocol(tmp_path: Path):
    manager, repository, _ = make_manager(
        tmp_path,
        allowed_src_ips=("10.0.0.5",),
        allowed_dst_ips=("192.0.2.20",),
        allowed_protocols=("TCP",),
    )
    try:
        accepted = manager.process(detection())
        wrong_source = manager.process(detection(source_ip="10.0.0.9"))
        wrong_destination = manager.process(
            detection(destination_ip="192.0.2.99")
        )
        wrong_protocol = manager.process(
            detection(protocol="UDP", application_protocol="DNS")
        )
        assert accepted.status == "created"
        assert [wrong_source.status, wrong_destination.status, wrong_protocol.status] == [
            "filtered",
            "filtered",
            "filtered",
        ]
        assert len(repository.query()) == 1
    finally:
        manager.close()


def test_tc06_two_different_events_create_two_alerts(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path)
    try:
        first = manager.process(detection(sid=10001))
        second = manager.process(detection(sid=10002))
        assert first.alert is not None and second.alert is not None
        assert first.alert.alert_id != second.alert.alert_id
        assert len(repository.query()) == 2
    finally:
        manager.close()


def test_tc07_repeated_event_inside_window_is_aggregated(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_window_seconds=60)
    try:
        first = manager.process(
            detection(timestamp="2026-11-15T10:00:00Z", packet_id=1)
        )
        second = manager.process(
            detection(timestamp="2026-11-15T10:00:30Z", packet_id=2)
        )
        third = manager.process(
            detection(timestamp="2026-11-15T10:00:59Z", packet_id=3)
        )
        assert first.alert is not None and second.alert is not None
        assert third.alert is not None
        assert [first.status, second.status, third.status] == [
            "created",
            "aggregated",
            "aggregated",
        ]
        assert second.alert.alert_id == first.alert.alert_id
        assert third.alert.alert_id == first.alert.alert_id
        assert third.alert.count == 3
        assert first.alert.count == 1
        assert second.alert.count == 2
        assert third.alert.first_seen == normalize_timestamp("2026-11-15T10:00:00Z")
        assert third.alert.last_seen == normalize_timestamp("2026-11-15T10:00:59Z")
        assert third.alert.packet_ids == [1, 2, 3]
        assert len(repository.query()) == 1
        assert repository.get(third.alert.alert_id).count == 3
    finally:
        manager.close()


def test_tc08_event_outside_window_starts_new_group(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_window_seconds=60)
    try:
        first = manager.process(detection(timestamp="2026-11-15T10:00:00Z"))
        aggregate = manager.process(detection(timestamp="2026-11-15T10:00:30Z"))
        outside = manager.process(detection(timestamp="2026-11-15T10:01:01Z"))
        assert first.alert is not None and aggregate.alert is not None
        assert outside.alert is not None
        assert outside.status == "created"
        assert outside.alert.alert_id != first.alert.alert_id
        assert outside.alert.count == 1
        assert len(repository.query()) == 2
    finally:
        manager.close()


def test_tc08_aggregation_can_be_disabled(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_enabled=False)
    try:
        for index in range(3):
            outcome = manager.process(
                detection(timestamp=f"2026-11-15T10:00:0{index}Z")
            )
            assert outcome.status == "created"
        assert len(repository.query()) == 3
    finally:
        manager.close()


@pytest.mark.parametrize("storage_type", ["sqlite", "jsonl"])
def test_tc09_repository_persists_and_reloads_all_fields(
    tmp_path: Path, storage_type: str
):
    manager, _, storage = make_manager(tmp_path, storage_type)
    try:
        outcome = manager.process(detection())
        assert outcome.alert is not None
        expected = outcome.alert.to_dict()
    finally:
        manager.close()

    reopened = create_repository(storage)
    try:
        loaded = reopened.get(expected["alert_id"])
        assert loaded is not None
        assert loaded.to_dict() == expected
    finally:
        reopened.close()


@pytest.mark.parametrize("storage_type", ["sqlite", "jsonl"])
def test_tc10_query_by_time_and_other_criteria(tmp_path: Path, storage_type: str):
    manager, repository, _ = make_manager(
        tmp_path, storage_type, aggregation_enabled=False
    )
    try:
        manager.process(
            detection(
                timestamp="2026-11-15T10:00:00Z",
                sid=10001,
                priority=1,
                source_ip="10.0.0.5",
                destination_ip="192.0.2.20",
            )
        )
        manager.process(
            detection(
                timestamp="2026-11-15T10:05:00Z",
                sid=10002,
                priority=2,
                source_ip="10.0.0.6",
                destination_ip="192.0.2.20",
            )
        )
        manager.process(
            detection(
                timestamp="2026-11-15T11:00:00Z",
                sid=10001,
                priority=1,
                source_ip="10.0.0.7",
                destination_ip="192.0.2.21",
            )
        )

        by_time = repository.query(
            from_time="2026-11-15T10:00:00Z",
            to_time="2026-11-15T10:05:00Z",
        )
        assert [alert.sid for alert in by_time] == [10001, 10002]
        assert [alert.sid for alert in repository.query(
            from_time="2026-11-15T10:00:00Z",
            to_time="2026-11-15T10:05:00Z",
            severity="CRITICAL",
        )] == [10001]
        assert [alert.sid for alert in repository.query(sid=10002)] == [10002]
        assert [alert.src_ip for alert in repository.query(src_ip="10.0.0.6")] == [
            "10.0.0.6"
        ]
        assert [alert.dst_ip for alert in repository.query(dst_ip="192.0.2.21")] == [
            "192.0.2.21"
        ]
        assert repository.query(
            from_time="2026-11-16T00:00:00Z", to_time="2026-11-16T01:00:00Z"
        ) == []
    finally:
        manager.close()


def test_tc11_severity_statistics(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_enabled=False)
    try:
        samples = [
            (1, 2), (2, 1), (4, 1),
        ]
        for index, (priority, count) in enumerate(samples):
            for _ in range(count):
                manager.process(
                    detection(
                        timestamp=f"2026-11-15T10:0{index}:00Z",
                        priority=priority,
                        sid=10000 + index,
                    )
                )
        report = generate_report(repository)
        assert report["total_alerts"] == 4
        assert report["total_detections"] == 4
        assert report["severity_distribution"] == {
            "CRITICAL": 2,
            "HIGH": 1,
            "MEDIUM": 0,
            "LOW": 1,
        }
        assert report["severity_detections"] == {
            "CRITICAL": 2,
            "HIGH": 1,
            "MEDIUM": 0,
            "LOW": 1,
        }
    finally:
        manager.close()


def test_tc12_top_sid_and_ip_ranking(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_enabled=False)
    try:
        for index in range(3):
            manager.process(
                detection(
                    timestamp=f"2026-11-15T10:00:0{index}Z",
                    sid=10001,
                    source_ip="10.0.0.5",
                    destination_ip="192.0.2.20",
                )
            )
        for index in range(2):
            manager.process(
                detection(
                    timestamp=f"2026-11-15T10:01:0{index}Z",
                    sid=10002,
                    source_ip="10.0.0.6",
                    destination_ip="192.0.2.20",
                )
            )
        manager.process(
            detection(
                timestamp="2026-11-15T10:02:00Z",
                sid=10003,
                source_ip="10.0.0.5",
                destination_ip="192.0.2.21",
            )
        )
        report = generate_report(repository, config=ReportConfig(top_n=2))
        assert [item["sid"] for item in report["top_sids"]] == [10001, 10002]
        assert [item["count"] for item in report["top_sids"]] == [3, 2]
        assert [item["ip"] for item in report["top_sources"]] == [
            "10.0.0.5",
            "10.0.0.6",
        ]
        assert [item["count"] for item in report["top_sources"]] == [4, 2]
        assert [item["ip"] for item in report["top_destinations"]] == [
            "192.0.2.20",
            "192.0.2.21",
        ]
        assert [item["count"] for item in report["top_destinations"]] == [5, 1]
    finally:
        manager.close()


def test_tc13_protocol_and_time_statistics(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_window_seconds=60)
    try:
        manager.process(
            detection(
                timestamp="2026-11-15T10:00:00Z",
                sid=10001,
                application_protocol="HTTP",
            )
        )
        manager.process(
            detection(
                timestamp="2026-11-15T10:00:30Z",
                sid=10001,
                application_protocol="HTTP",
            )
        )
        manager.process(
            detection(
                timestamp="2026-11-15T11:10:00Z",
                sid=10001,
                application_protocol="HTTP",
            )
        )
        manager.process(
            detection(
                timestamp="2026-11-15T10:20:00Z",
                sid=10002,
                protocol="UDP",
                application_protocol="DNS",
            )
        )
        report = generate_report(repository)
        assert report["total_alerts"] == 3
        assert report["total_detections"] == 4
        assert report["transport_protocols"]["TCP"] == {"alerts": 2, "count": 3}
        assert report["transport_protocols"]["UDP"] == {"alerts": 1, "count": 1}
        assert report["application_protocols"]["HTTP"] == {"alerts": 2, "count": 3}
        assert report["application_protocols"]["DNS"] == {"alerts": 1, "count": 1}
        assert report["timeline"] == [
            {"time": "2026-11-15T10:00:00Z", "alerts": 2, "count": 3},
            {"time": "2026-11-15T11:00:00Z", "alerts": 1, "count": 1},
        ]
    finally:
        manager.close()


def test_tc14_report_outputs_are_consistent(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path, aggregation_enabled=False)
    try:
        manager.process(detection(timestamp="2026-11-15T10:00:00Z", priority=1))
        manager.process(
            detection(timestamp="2026-11-15T10:01:00Z", priority=2, sid=10002)
        )
        report = generate_report(
            repository,
            from_time="2026-11-15T00:00:00Z",
            to_time="2026-11-15T23:59:59Z",
            config=ReportConfig(top_n=1),
        )
        json_path = tmp_path / "report.json"
        text_path = tmp_path / "report.txt"
        write_report_files(report, json_path=json_path, text_path=text_path)

        loaded = json.loads(json_path.read_text(encoding="utf-8"))
        text = text_path.read_text(encoding="utf-8")
        assert loaded == report
        assert "IDS SECURITY REPORT" in text
        assert "Total alerts: 2 | Total detections: 2" in text
        assert report["period"]["from"] == normalize_timestamp(
            "2026-11-15T00:00:00Z"
        )
        assert report["period"]["to"] == normalize_timestamp("2026-11-15T23:59:59Z")
    finally:
        manager.close()


def test_tc14_empty_report_is_valid(tmp_path: Path):
    manager, repository, _ = make_manager(tmp_path)
    try:
        report = generate_report(
            repository,
            from_time="2026-11-15T00:00:00Z",
            to_time="2026-11-15T23:59:59Z",
        )
        assert report["total_alerts"] == 0
        assert report["total_detections"] == 0
        assert report["top_sids"] == []
        assert report["timeline"] == []
        assert "Total alerts: 0" in render_text_report(report)
    finally:
        manager.close()


def test_cli_integrates_alerts_and_report(tmp_path: Path):
    pcap = tmp_path / "demo.pcap"
    rules = tmp_path / "demo.rules"
    output = tmp_path / "packets.jsonl"
    detections = tmp_path / "detections.jsonl"
    store = tmp_path / "alerts.jsonl"
    report_json = tmp_path / "report.json"
    report_text = tmp_path / "report.txt"
    config_path = tmp_path / "alert-config.json"

    packets = []
    base_time = datetime(2026, 11, 15, 10, 0, tzinfo=timezone.utc).timestamp()
    for index, offset in enumerate((0, 10, 50)):
        packet = (
            IP(src="10.0.0.5", dst="192.0.2.20")
            / TCP(sport=40000 + index, dport=80, flags="PA")
            / Raw(b"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n")
        )
        packet.time = base_time + offset
        packets.append(packet)
    wrpcap(str(pcap), packets)
    rules.write_text(
        'alert tcp any any -> any 80 (msg:"Admin path"; sid:400001; rev:1; '
        'priority:1; classtype:web-attack; content:"admin";)\n',
        encoding="utf-8",
    )
    config_path.write_text(
        json.dumps(
            {
                "severity_mapping": {"1": "CRITICAL", "2": "HIGH", "3": "MEDIUM", "4": "LOW"},
                "min_severity": "LOW",
                "aggregation": {"enabled": True, "window_seconds": 60},
                "storage": {"type": "jsonl", "path": str(store)},
                "report": {"top_n": 3, "timeline_unit": "hour"},
            }
        ),
        encoding="utf-8",
    )

    assert cli.main(
        [
            "--pcap", str(pcap),
            "--rules", str(rules),
            "--alert-config", str(config_path),
            "--output", str(output),
            "--alerts-output", str(detections),
            "--report-json", str(report_json),
            "--report-text", str(report_text),
            "--report-from", "2026-11-15T00:00:00Z",
            "--report-to", "2026-11-16T00:00:00Z",
        ]
    ) == 0

    stored = [
        json.loads(line)
        for line in store.read_text(encoding="utf-8").splitlines()
    ]
    assert len(stored) == 1
    assert stored[0]["count"] == 3
    assert stored[0]["sid"] == 400001
    report = json.loads(report_json.read_text(encoding="utf-8"))
    assert report["total_alerts"] == 1
    assert report["total_detections"] == 3
    assert "Total alerts: 1 | Total detections: 3" in report_text.read_text(
        encoding="utf-8"
    )
    assert len(detections.read_text(encoding="utf-8").splitlines()) == 3
    assert len(output.read_text(encoding="utf-8").splitlines()) == 3

    report_only = tmp_path / "report-only.json"
    assert cli.main(
        [
            "--report-only",
            "--alert-config", str(config_path),
            "--report-json", str(report_only),
            "--report-from", "2026-11-15T00:00:00Z",
            "--report-to", "2026-11-16T00:00:00Z",
        ]
    ) == 0
    assert json.loads(report_only.read_text(encoding="utf-8")) == report


def test_alert_object_roundtrip():
    alert = Alert(
        alert_id="A1",
        timestamp="2026-11-15T10:00:00.000000Z",
        first_seen="2026-11-15T10:00:00.000000Z",
        last_seen="2026-11-15T10:00:00.000000Z",
        count=1,
        sid=1,
        rev=1,
        msg="x",
        priority=1,
        severity="CRITICAL",
        classtype=None,
        src_ip="10.0.0.1",
        src_port=None,
        dst_ip="10.0.0.2",
        dst_port=80,
        protocol="TCP",
        application_protocol=None,
        flow_id=None,
    )
    assert Alert.from_dict(alert.to_dict()).to_dict() == alert.to_dict()
