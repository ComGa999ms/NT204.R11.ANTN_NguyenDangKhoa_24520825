"""Sinh báo cáo từ Alert Repository cho Bài tập 4.

Report Module chỉ đọc dữ liệu alert đã lưu, không đọc lại packet và không
tính lại rule. Đầu ra gồm một object JSON machine-readable và một bản text
human-readable có cùng số liệu.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from .alerts import SEVERITIES, Alert, AlertRepository, normalize_timestamp


@dataclass(frozen=True, slots=True)
class ReportConfig:
    """Cấu hình kích thước Top-N và đơn vị thời gian của report."""

    top_n: int = 5
    timeline_unit: str = "hour"

    def __post_init__(self) -> None:
        if isinstance(self.top_n, bool) or int(self.top_n) < 1:
            raise ValueError("report top_n must be greater than zero")
        unit = str(self.timeline_unit).strip().casefold()
        if unit not in {"hour", "minute"}:
            raise ValueError("report timeline_unit must be 'hour' or 'minute'")
        object.__setattr__(self, "top_n", int(self.top_n))
        object.__setattr__(self, "timeline_unit", unit)

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any] | None,
        *,
        top_n: int | None = None,
        timeline_unit: str | None = None,
    ) -> "ReportConfig":
        if data is None:
            values: Mapping[str, Any] = {}
        elif isinstance(data, Mapping):
            values = data
        else:
            raise ValueError("report config must be a JSON object")
        resolved_top_n = top_n if top_n is not None else values.get("top_n", 5)
        resolved_unit = (
            timeline_unit
            if timeline_unit is not None
            else values.get("timeline_unit", "hour")
        )
        return cls(top_n=int(resolved_top_n), timeline_unit=str(resolved_unit))


def generate_report(
    repository: AlertRepository,
    *,
    from_time: Any = None,
    to_time: Any = None,
    config: ReportConfig | None = None,
) -> dict[str, Any]:
    """Truy vấn repository và tổng hợp báo cáo trong khoảng thời gian."""

    report_config = config or ReportConfig()
    normalized_from = normalize_timestamp(from_time) if from_time is not None else None
    normalized_to = normalize_timestamp(to_time) if to_time is not None else None
    if normalized_from is not None and normalized_to is not None:
        if normalized_from > normalized_to:
            raise ValueError("report from_time must not be after to_time")

    alerts = repository.query(from_time=normalized_from, to_time=normalized_to)
    period_from = normalized_from
    period_to = normalized_to
    if period_from is None and alerts:
        period_from = min(alert.first_seen for alert in alerts)
    if period_to is None and alerts:
        period_to = max(alert.last_seen for alert in alerts)

    total_alerts = len(alerts)
    total_detections = sum(alert.count for alert in alerts)

    severity_distribution = {name: 0 for name in SEVERITIES}
    severity_detections = {name: 0 for name in SEVERITIES}
    for alert in alerts:
        if alert.severity in severity_distribution:
            severity_distribution[alert.severity] += 1
            severity_detections[alert.severity] += alert.count

    sid_statistics = _sid_statistics(alerts)
    classtype_statistics = _classtype_statistics(alerts)
    top_sources = _ip_statistics(alerts, "src_ip", report_config.top_n)
    top_destinations = _ip_statistics(alerts, "dst_ip", report_config.top_n)
    transport_statistics = _protocol_statistics(alerts, "protocol")
    application_statistics = _protocol_statistics(alerts, "application_protocol")
    timeline = _timeline(alerts, report_config.timeline_unit)

    return {
        "period": {"from": period_from, "to": period_to},
        "total_alerts": total_alerts,
        "total_detections": total_detections,
        "total_count": total_detections,
        "severity_distribution": severity_distribution,
        "severity_detections": severity_detections,
        "sid_statistics": sid_statistics,
        "top_sids": sid_statistics[: report_config.top_n],
        "classtype_statistics": classtype_statistics,
        "top_classtypes": classtype_statistics[: report_config.top_n],
        "top_sources": top_sources,
        "top_destinations": top_destinations,
        "protocols": {
            "transport": transport_statistics,
            "application": application_statistics,
        },
        "transport_protocols": transport_statistics,
        "application_protocols": application_statistics,
        "timeline": timeline,
        "options": {
            "top_n": report_config.top_n,
            "timeline_unit": report_config.timeline_unit,
        },
    }


def _sid_statistics(alerts: Iterable[Alert]) -> list[dict[str, Any]]:
    grouped: dict[int, dict[str, Any]] = {}
    for alert in alerts:
        item = grouped.setdefault(
            alert.sid,
            {
                "sid": alert.sid,
                "msg": alert.msg,
                "alerts": 0,
                "count": 0,
            },
        )
        item["alerts"] += 1
        item["count"] += alert.count
        if not item["msg"] and alert.msg:
            item["msg"] = alert.msg
    return sorted(grouped.values(), key=lambda item: (-item["count"], item["sid"]))


def _classtype_statistics(alerts: Iterable[Alert]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        name = alert.classtype or "unclassified"
        item = grouped.setdefault(
            name,
            {"classtype": name, "alerts": 0, "count": 0},
        )
        item["alerts"] += 1
        item["count"] += alert.count
    return sorted(
        grouped.values(),
        key=lambda item: (-item["count"], item["classtype"]),
    )


def _ip_statistics(alerts: Iterable[Alert], field: str, top_n: int) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        address = getattr(alert, field)
        item = grouped.setdefault(address, {"ip": address, "alerts": 0, "count": 0})
        item["alerts"] += 1
        item["count"] += alert.count
    return sorted(grouped.values(), key=lambda item: (-item["count"], item["ip"]))[:top_n]


def _protocol_statistics(alerts: Iterable[Alert], field: str) -> dict[str, dict[str, int]]:
    grouped: dict[str, dict[str, int]] = {}
    for alert in alerts:
        name = getattr(alert, field) or "UNKNOWN"
        item = grouped.setdefault(name, {"alerts": 0, "count": 0})
        item["alerts"] += 1
        item["count"] += alert.count
    return dict(sorted(grouped.items(), key=lambda item: (-item[1]["count"], item[0])))


def _timeline(alerts: Iterable[Alert], unit: str) -> list[dict[str, Any]]:
    buckets: Counter[str] = Counter()
    detections: Counter[str] = Counter()
    for alert in alerts:
        bucket = _floor_timestamp(alert.first_seen, unit)
        buckets[bucket] += 1
        detections[bucket] += alert.count
    return [
        {"time": bucket, "alerts": buckets[bucket], "count": detections[bucket]}
        for bucket in sorted(buckets)
    ]


def _floor_timestamp(value: str, unit: str) -> str:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    if unit == "minute":
        parsed = parsed.replace(second=0, microsecond=0)
    else:
        parsed = parsed.replace(minute=0, second=0, microsecond=0)
    return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")


def render_text_report(report: Mapping[str, Any]) -> str:
    """Render báo cáo human-readable từ object JSON của report."""

    period = report.get("period") if isinstance(report.get("period"), Mapping) else {}
    period_from = period.get("from") or "beginning"
    period_to = period.get("to") or "end"
    total_alerts = report.get("total_alerts", 0)
    total_detections = report.get("total_detections", 0)
    severity = report.get("severity_distribution") or {}
    options = report.get("options") if isinstance(report.get("options"), Mapping) else {}
    top_n = options.get("top_n", 5)
    timeline_unit = options.get("timeline_unit", "hour")

    lines = [
        "IDS SECURITY REPORT",
        f"Period: {period_from} -> {period_to}",
        f"Total alerts: {total_alerts} | Total detections: {total_detections}",
        "Severity: " + " | ".join(
            f"{name}: {severity.get(name, 0)}" for name in SEVERITIES
        ),
    ]

    lines.append("Top SIDs:")
    top_sids = report.get("top_sids") or []
    if not top_sids:
        lines.append("  (none)")
    else:
        for item in top_sids:
            lines.append(
                f"  {item.get('sid')}: {item.get('count', 0)} detections / "
                f"{item.get('alerts', 0)} alerts - {item.get('msg') or ''}".rstrip()
            )

    lines.append("Top classtypes:")
    top_classtypes = report.get("top_classtypes") or []
    if not top_classtypes:
        lines.append("  (none)")
    else:
        for item in top_classtypes:
            lines.append(
                f"  {item.get('classtype')}: {item.get('count', 0)} detections / "
                f"{item.get('alerts', 0)} alerts"
            )

    lines.append("Top source IPs:")
    lines.extend(_format_ip_rows(report.get("top_sources") or [], "src"))
    lines.append("Top destination IPs:")
    lines.extend(_format_ip_rows(report.get("top_destinations") or [], "dst"))

    lines.append(
        "Transport protocols: "
        + _format_protocol_rows(report.get("transport_protocols") or {})
    )
    lines.append(
        "Application protocols: "
        + _format_protocol_rows(report.get("application_protocols") or {})
    )

    lines.append(f"Timeline (per {timeline_unit}):")
    timeline = report.get("timeline") or []
    if not timeline:
        lines.append("  (none)")
    else:
        for item in timeline:
            lines.append(
                f"  {item.get('time')}: {item.get('alerts', 0)} alerts / "
                f"{item.get('count', 0)} detections"
            )
    lines.append(f"(Top-N = {top_n})")
    return "\n".join(lines) + "\n"


def _format_ip_rows(rows: Iterable[Mapping[str, Any]], _kind: str) -> list[str]:
    rendered = [
        f"  {row.get('ip')}: {row.get('count', 0)} detections / "
        f"{row.get('alerts', 0)} alerts"
        for row in rows
    ]
    return rendered or ["  (none)"]


def _format_protocol_rows(rows: Mapping[str, Any]) -> str:
    if not rows:
        return "(none)"
    return " | ".join(
        f"{name}: {values.get('count', 0)} detections / {values.get('alerts', 0)} alerts"
        for name, values in rows.items()
        if isinstance(values, Mapping)
    )


def write_report_files(
    report: Mapping[str, Any],
    *,
    json_path: str | Path | None = None,
    text_path: str | Path | None = None,
) -> None:
    """Ghi JSON và/hoặc text report ra file UTF-8."""

    if json_path is not None:
        path = Path(json_path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    if text_path is not None:
        path = Path(text_path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_text_report(report), encoding="utf-8", newline="\n")


__all__ = [
    "ReportConfig",
    "generate_report",
    "render_text_report",
    "write_report_files",
]
