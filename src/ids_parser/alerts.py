"""Quản lý cảnh báo cho Bài tập 4.

Module này độc lập với Core Engine: đầu vào là Detection Event do Bài tập 3
sinh ra, đầu ra là Alert Object thống nhất. Các phần chính:

- ``AlertConfig``: cấu hình severity mapping, filter, aggregation và storage.
- ``AlertManager``: validate, chuẩn hóa, lọc, gom nhóm và lưu alert.
- ``SQLiteAlertRepository`` / ``JSONLinesAlertRepository``: lưu bền vững và
  truy vấn alert mà không cần đọc lại packet.

Không có dữ liệu test, SID, IP hay kết quả báo cáo nào bị hard-code trong
logic xử lý.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping, Protocol


SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
DEFAULT_SEVERITY_MAPPING = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
AlertStatus = Literal["created", "aggregated", "filtered", "rejected"]
StorageType = Literal["sqlite", "jsonl"]


def normalize_timestamp(value: Any) -> str:
    """Chuẩn hóa timestamp về UTC dạng ``YYYY-MM-DDTHH:MM:SS.ffffffZ``."""

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        parse_text = f"{text[:-1]}+00:00" if text.endswith("Z") else text
        try:
            parsed = datetime.fromisoformat(parse_text)
        except ValueError as error:
            raise ValueError(f"timestamp is not valid ISO 8601: {value!r}") from error
    else:
        raise ValueError("timestamp is missing or not a string")

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (
        parsed.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _timestamp_epoch(value: str) -> float:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(text).timestamp()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _positive_int(value: Any, field_name: str, *, required: bool = True) -> int | None:
    if value is None:
        if required:
            raise ValueError(f"{field_name} is missing")
        return None
    if _is_int(value):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        raise ValueError(f"{field_name} is not an integer")
    if parsed < 1:
        raise ValueError(f"{field_name} must be greater than zero")
    return parsed


def _port(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if _is_int(value):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        raise ValueError(f"{field_name} is not an integer")
    if not 0 <= parsed <= 65535:
        raise ValueError(f"{field_name} must be between 0 and 65535")
    return parsed


def _ip(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} is missing or not a string")
    try:
        return str(ip_address(value.strip()))
    except ValueError as error:
        raise ValueError(f"{field_name} is not a valid IP address") from error


def _protocol(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} is missing or not a string")
    return value.strip().upper()


def _text_list(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        values: Iterable[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        values = value
    else:
        raise ValueError(f"{field_name} must be a list of strings")
    return tuple(str(item).strip() for item in values if str(item).strip())


def _int_list(value: Any, field_name: str) -> tuple[int, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        values: Iterable[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        values = value
    else:
        raise ValueError(f"{field_name} must be a list of integers")
    parsed: list[int] = []
    for item in values:
        result = _positive_int(item, field_name)
        assert result is not None
        parsed.append(result)
    return tuple(sorted(set(parsed)))


def _severity(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a severity name")
    normalized = value.strip().upper()
    if normalized not in SEVERITIES:
        raise ValueError(
            f"{field_name} must be one of {', '.join(SEVERITIES)}"
        )
    return normalized


def _bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().casefold()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    if _is_int(value) and value in {0, 1}:
        return bool(value)
    raise ValueError(f"{field_name} must be a boolean")


@dataclass(frozen=True, slots=True)
class AlertStorageConfig:
    """Cấu hình nơi lưu alert.

    ``jsonl`` dễ đọc và nộp kèm bài; ``sqlite`` phù hợp khi cần truy vấn lâu
    dài. Cả hai đều lưu đủ trường để Report Module không cần đọc packet.
    """

    type: StorageType = "sqlite"
    path: Path = Path("alerts.db")

    def __post_init__(self) -> None:
        storage_type = str(self.type).strip().casefold()
        if storage_type not in {"sqlite", "jsonl"}:
            raise ValueError("storage.type must be 'sqlite' or 'jsonl'")
        path = Path(self.path).expanduser()
        if not str(path).strip():
            raise ValueError("storage.path must not be empty")
        object.__setattr__(self, "type", storage_type)
        object.__setattr__(self, "path", path)


@dataclass(frozen=True, slots=True)
class AlertConfig:
    """Cấu hình tập trung cho Alert Module.

    Severity mapping nằm ở đây để không có bảng ánh xạ nào bị rải rác trong
    Alert Manager hay Core Engine.
    """

    severity_mapping: Mapping[int, str] = field(
        default_factory=lambda: dict(DEFAULT_SEVERITY_MAPPING)
    )
    default_severity: str = "LOW"
    min_severity: str = "LOW"
    suppressed_sids: tuple[int, ...] = ()
    allowed_src_ips: tuple[str, ...] = ()
    allowed_dst_ips: tuple[str, ...] = ()
    allowed_protocols: tuple[str, ...] = ()
    aggregation_enabled: bool = True
    aggregation_window_seconds: float = 60.0
    storage: AlertStorageConfig = field(default_factory=AlertStorageConfig)

    def __post_init__(self) -> None:
        mapping: dict[int, str] = {}
        for priority, severity in dict(self.severity_mapping).items():
            parsed_priority = _positive_int(priority, "severity_mapping priority")
            assert parsed_priority is not None
            mapping[parsed_priority] = _severity(
                severity, f"severity_mapping[{parsed_priority}]"
            )

        default_severity = _severity(self.default_severity, "default_severity")
        min_severity = _severity(self.min_severity, "min_severity")
        window = float(self.aggregation_window_seconds)
        if window <= 0:
            raise ValueError("aggregation_window_seconds must be greater than zero")
        aggregation_enabled = _bool(self.aggregation_enabled, "aggregation_enabled")

        allowed_src_ips = tuple(
            _ip(item, "allowed_src_ips") for item in _text_list(self.allowed_src_ips, "allowed_src_ips")
        )
        allowed_dst_ips = tuple(
            _ip(item, "allowed_dst_ips") for item in _text_list(self.allowed_dst_ips, "allowed_dst_ips")
        )
        allowed_protocols = tuple(
            item.strip().upper()
            for item in _text_list(self.allowed_protocols, "allowed_protocols")
        )
        suppressed_sids = _int_list(self.suppressed_sids, "suppressed_sids")

        object.__setattr__(self, "severity_mapping", mapping)
        object.__setattr__(self, "default_severity", default_severity)
        object.__setattr__(self, "min_severity", min_severity)
        object.__setattr__(self, "aggregation_enabled", aggregation_enabled)
        object.__setattr__(self, "aggregation_window_seconds", window)
        object.__setattr__(self, "allowed_src_ips", allowed_src_ips)
        object.__setattr__(self, "allowed_dst_ips", allowed_dst_ips)
        object.__setattr__(self, "allowed_protocols", allowed_protocols)
        object.__setattr__(self, "suppressed_sids", suppressed_sids)

    def severity_for(self, priority: Any) -> str:
        """Ánh xạ priority của rule sang severity theo cấu hình."""

        if priority is None:
            return self.default_severity
        try:
            parsed = int(priority)
        except (TypeError, ValueError):
            return self.default_severity
        return self.severity_mapping.get(parsed, self.default_severity)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "AlertConfig":
        if data is None:
            return cls()
        if not isinstance(data, Mapping):
            raise ValueError("alert config must be a JSON object")

        mapping_value = data.get("severity_mapping", DEFAULT_SEVERITY_MAPPING)
        if not isinstance(mapping_value, Mapping):
            raise ValueError("severity_mapping must be an object")

        aggregation_value = data.get("aggregation")
        if aggregation_value is not None:
            if not isinstance(aggregation_value, Mapping):
                raise ValueError("aggregation must be an object")
            aggregation_enabled = aggregation_value.get("enabled", True)
            window = aggregation_value.get("window_seconds", 60.0)
        else:
            aggregation_enabled = data.get("aggregation_enabled", True)
            window = data.get("aggregation_window_seconds", 60.0)

        storage_value = data.get("storage")
        if storage_value is None:
            storage = AlertStorageConfig(
                type=str(data.get("storage_type", "sqlite")),  # type: ignore[arg-type]
                path=Path(data.get("storage_path", "alerts.db")),
            )
        elif isinstance(storage_value, str):
            path = Path(storage_value)
            storage = AlertStorageConfig(
                type="jsonl" if path.suffix.casefold() == ".jsonl" else "sqlite",
                path=path,
            )
        elif isinstance(storage_value, Mapping):
            path = Path(storage_value.get("path", "alerts.db"))
            storage_type = storage_value.get("type")
            if storage_type is None:
                storage_type = "jsonl" if path.suffix.casefold() == ".jsonl" else "sqlite"
            storage = AlertStorageConfig(type=str(storage_type), path=path)  # type: ignore[arg-type]
        else:
            raise ValueError("storage must be a path or an object")

        return cls(
            severity_mapping=mapping_value,  # type: ignore[arg-type]
            default_severity=str(data.get("default_severity", "LOW")),
            min_severity=str(data.get("min_severity", "LOW")),
            suppressed_sids=_int_list(
                data.get("suppressed_sids", data.get("filter_sids")),
                "suppressed_sids",
            ),
            allowed_src_ips=_text_list(
                data.get("allowed_src_ips", data.get("filter_src_ips")),
                "allowed_src_ips",
            ),
            allowed_dst_ips=_text_list(
                data.get("allowed_dst_ips", data.get("filter_dst_ips")),
                "allowed_dst_ips",
            ),
            allowed_protocols=_text_list(
                data.get("allowed_protocols", data.get("filter_protocols")),
                "allowed_protocols",
            ),
            aggregation_enabled=_bool(aggregation_enabled, "aggregation.enabled"),
            aggregation_window_seconds=float(window),
            storage=storage,
        )


@dataclass(slots=True)
class Alert:
    """Alert Object thống nhất cho người vận hành và Report Module."""

    alert_id: str
    timestamp: str
    first_seen: str
    last_seen: str
    count: int
    sid: int
    rev: int | None
    msg: str
    priority: int | None
    severity: str
    classtype: str | None
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    application_protocol: str | None
    flow_id: str | None
    packet_ids: list[int] = field(default_factory=list)
    status: str = "valid"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Alert":
        if not isinstance(data, Mapping):
            raise ValueError("alert record must be a JSON object")
        packet_ids = data.get("packet_ids")
        if not isinstance(packet_ids, list):
            packet_ids = []
        reasons = data.get("reasons")
        if not isinstance(reasons, list):
            reasons = []
        return cls(
            alert_id=str(data["alert_id"]),
            timestamp=str(data["timestamp"]),
            first_seen=str(data["first_seen"]),
            last_seen=str(data["last_seen"]),
            count=int(data["count"]),
            sid=int(data["sid"]),
            rev=None if data.get("rev") is None else int(data["rev"]),
            msg=str(data.get("msg", "")),
            priority=None if data.get("priority") is None else int(data["priority"]),
            severity=str(data["severity"]),
            classtype=None if data.get("classtype") is None else str(data["classtype"]),
            src_ip=str(data["src_ip"]),
            src_port=None if data.get("src_port") is None else int(data["src_port"]),
            dst_ip=str(data["dst_ip"]),
            dst_port=None if data.get("dst_port") is None else int(data["dst_port"]),
            protocol=str(data["protocol"]),
            application_protocol=(
                None
                if data.get("application_protocol") is None
                else str(data["application_protocol"])
            ),
            flow_id=None if data.get("flow_id") is None else str(data["flow_id"]),
            packet_ids=[int(item) for item in packet_ids if _is_int(item)],
            status=str(data.get("status", "valid")),
            reasons=[str(item) for item in reasons],
        )


@dataclass(frozen=True, slots=True)
class AlertOutcome:
    """Kết quả xử lý một Detection Event."""

    status: AlertStatus
    alert: Alert | None = None
    reasons: tuple[str, ...] = ()

    @property
    def accepted(self) -> bool:
        return self.alert is not None


class AlertRepository(Protocol):
    """Giao diện tối thiểu mà Alert Manager và Report Module cùng dùng."""

    def save(self, alert: Alert) -> None: ...

    def get(self, alert_id: str) -> Alert | None: ...

    def query(
        self,
        *,
        from_time: Any = None,
        to_time: Any = None,
        severity: str | None = None,
        sid: int | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        application_protocol: str | None = None,
        limit: int | None = None,
    ) -> list[Alert]: ...

    def close(self) -> None: ...


def read_config_file(path: str | Path) -> dict[str, Any]:
    """Đọc file JSON cấu hình và trả về object; lỗi có thông báo rõ ràng."""

    config_path = Path(path).expanduser()
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as error:
        raise ValueError(f"Could not read config file {config_path}: {error}") from error
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Config file {config_path} is not valid JSON: {error}"
        ) from error
    if not isinstance(data, Mapping):
        raise ValueError(f"Config file {config_path} must contain a JSON object")
    return dict(data)


class _BaseRepository:
    def __enter__(self) -> "_BaseRepository":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        raise NotImplementedError


class SQLiteAlertRepository(_BaseRepository):
    """Lưu alert trong SQLite với upsert theo ``alert_id``."""

    _COLUMNS = (
        "alert_id",
        "timestamp",
        "first_seen",
        "last_seen",
        "count",
        "sid",
        "rev",
        "msg",
        "priority",
        "severity",
        "classtype",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "application_protocol",
        "flow_id",
        "packet_ids",
        "status",
        "reasons",
    )

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection: sqlite3.Connection | None = None
        try:
            self._connection = sqlite3.connect(str(self.path))
        except sqlite3.Error as error:
            raise ValueError(f"Could not open alert store {self.path}: {error}") from error
        self._connection.row_factory = sqlite3.Row
        try:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    sid INTEGER NOT NULL,
                    rev INTEGER,
                    msg TEXT NOT NULL,
                    priority INTEGER,
                    severity TEXT NOT NULL,
                    classtype TEXT,
                    src_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    application_protocol TEXT,
                    flow_id TEXT,
                    packet_ids TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reasons TEXT NOT NULL
                )
                """
            )
            for column in ("first_seen", "severity", "sid", "src_ip", "dst_ip"):
                self._connection.execute(
                    f"CREATE INDEX IF NOT EXISTS idx_alerts_{column} ON alerts ({column})"
                )
            self._connection.commit()
        except sqlite3.Error as error:
            self._connection.close()
            self._connection = None
            raise ValueError(f"Could not initialize alert store {self.path}: {error}") from error

    def save(self, alert: Alert) -> None:
        if self._connection is None:
            raise RuntimeError("Alert repository is closed")
        values = (
            alert.alert_id,
            alert.timestamp,
            alert.first_seen,
            alert.last_seen,
            alert.count,
            alert.sid,
            alert.rev,
            alert.msg,
            alert.priority,
            alert.severity,
            alert.classtype,
            alert.src_ip,
            alert.src_port,
            alert.dst_ip,
            alert.dst_port,
            alert.protocol,
            alert.application_protocol,
            alert.flow_id,
            json.dumps(alert.packet_ids),
            alert.status,
            json.dumps(alert.reasons),
        )
        placeholders = ", ".join("?" for _ in self._COLUMNS)
        columns = ", ".join(self._COLUMNS)
        assignments = ", ".join(
            f"{column}=excluded.{column}"
            for column in self._COLUMNS
            if column != "alert_id"
        )
        self._connection.execute(
            f"INSERT INTO alerts ({columns}) VALUES ({placeholders}) "
            f"ON CONFLICT(alert_id) DO UPDATE SET {assignments}",
            values,
        )
        self._connection.commit()

    def get(self, alert_id: str) -> Alert | None:
        if self._connection is None:
            raise RuntimeError("Alert repository is closed")
        row = self._connection.execute(
            "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        return _row_to_alert(row) if row is not None else None

    def query(
        self,
        *,
        from_time: Any = None,
        to_time: Any = None,
        severity: str | None = None,
        sid: int | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        application_protocol: str | None = None,
        limit: int | None = None,
    ) -> list[Alert]:
        if self._connection is None:
            raise RuntimeError("Alert repository is closed")
        clauses: list[str] = []
        parameters: list[Any] = []
        if from_time is not None:
            clauses.append("first_seen >= ?")
            parameters.append(normalize_timestamp(from_time))
        if to_time is not None:
            clauses.append("first_seen <= ?")
            parameters.append(normalize_timestamp(to_time))
        if severity is not None:
            clauses.append("severity = ?")
            parameters.append(str(severity).strip().upper())
        if sid is not None:
            clauses.append("sid = ?")
            parameters.append(int(sid))
        if src_ip is not None:
            clauses.append("src_ip = ?")
            parameters.append(str(ip_address(str(src_ip))))
        if dst_ip is not None:
            clauses.append("dst_ip = ?")
            parameters.append(str(ip_address(str(dst_ip))))
        if protocol is not None:
            clauses.append("protocol = ?")
            parameters.append(str(protocol).strip().upper())
        if application_protocol is not None:
            clauses.append("application_protocol = ?")
            parameters.append(str(application_protocol).strip().upper())

        statement = "SELECT * FROM alerts"
        if clauses:
            statement += " WHERE " + " AND ".join(clauses)
        statement += " ORDER BY first_seen ASC, alert_id ASC"
        if limit is not None:
            if int(limit) < 1:
                raise ValueError("limit must be greater than zero")
            statement += " LIMIT ?"
            parameters.append(int(limit))
        rows = self._connection.execute(statement, parameters).fetchall()
        return [_row_to_alert(row) for row in rows]

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None


def _row_to_alert(row: sqlite3.Row) -> Alert:
    data = dict(row)
    try:
        data["packet_ids"] = json.loads(data.get("packet_ids") or "[]")
    except json.JSONDecodeError:
        data["packet_ids"] = []
    try:
        data["reasons"] = json.loads(data.get("reasons") or "[]")
    except json.JSONDecodeError:
        data["reasons"] = []
    return Alert.from_dict(data)


class JSONLinesAlertRepository(_BaseRepository):
    """Lưu alert dạng JSON Lines, ghi đè atomically khi aggregate cập nhật."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self._alerts: dict[str, Alert] = {}
        self.warnings: list[str] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as error:
            raise ValueError(f"Could not read alert store {self.path}: {error}") from error
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                alert = Alert.from_dict(data)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                self.warnings.append(
                    f"{self.path}:{line_number}: skipped invalid alert: {error}"
                )
                continue
            self._alerts[alert.alert_id] = alert

    def _flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        alerts = sorted(
            self._alerts.values(), key=lambda item: (item.first_seen, item.alert_id)
        )
        temporary = self.path.with_name(self.path.name + ".tmp")
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            for alert in alerts:
                json.dump(
                    alert.to_dict(),
                    stream,
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                stream.write("\n")
        temporary.replace(self.path)

    def save(self, alert: Alert) -> None:
        self._alerts[alert.alert_id] = alert
        self._flush()

    def get(self, alert_id: str) -> Alert | None:
        return self._alerts.get(alert_id)

    def query(
        self,
        *,
        from_time: Any = None,
        to_time: Any = None,
        severity: str | None = None,
        sid: int | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        application_protocol: str | None = None,
        limit: int | None = None,
    ) -> list[Alert]:
        normalized_from = normalize_timestamp(from_time) if from_time is not None else None
        normalized_to = normalize_timestamp(to_time) if to_time is not None else None
        normalized_src = str(ip_address(str(src_ip))) if src_ip is not None else None
        normalized_dst = str(ip_address(str(dst_ip))) if dst_ip is not None else None
        normalized_severity = severity.strip().upper() if severity is not None else None
        normalized_protocol = protocol.strip().upper() if protocol is not None else None
        normalized_application = (
            application_protocol.strip().upper()
            if application_protocol is not None
            else None
        )
        result: list[Alert] = []
        for alert in sorted(
            self._alerts.values(), key=lambda item: (item.first_seen, item.alert_id)
        ):
            if normalized_from is not None and alert.first_seen < normalized_from:
                continue
            if normalized_to is not None and alert.first_seen > normalized_to:
                continue
            if normalized_severity is not None and alert.severity != normalized_severity:
                continue
            if sid is not None and alert.sid != int(sid):
                continue
            if normalized_src is not None and alert.src_ip != normalized_src:
                continue
            if normalized_dst is not None and alert.dst_ip != normalized_dst:
                continue
            if normalized_protocol is not None and alert.protocol != normalized_protocol:
                continue
            if (
                normalized_application is not None
                and alert.application_protocol != normalized_application
            ):
                continue
            result.append(alert)
        if limit is not None:
            if int(limit) < 1:
                raise ValueError("limit must be greater than zero")
            result = result[: int(limit)]
        return result

    def close(self) -> None:
        return


def create_repository(config: AlertStorageConfig) -> AlertRepository:
    """Tạo repository theo ``storage.type``."""

    if config.type == "jsonl":
        return JSONLinesAlertRepository(config.path)
    return SQLiteAlertRepository(config.path)


def reset_repository_storage(config: AlertStorageConfig) -> None:
    """Xóa dữ liệu alert cũ khi người dùng yêu cầu chạy lại từ đầu.

    Đây là thao tác tường minh qua ``--reset-alert-store``, không tự động xóa
    để tránh mất dữ liệu ngoài ý muốn.
    """

    path = config.path
    if str(path) == ":memory:":
        return
    suffixes = ("", "-wal", "-shm") if config.type == "sqlite" else ("", ".tmp")
    for suffix in suffixes:
        candidate = Path(str(path) + suffix)
        try:
            candidate.unlink()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise ValueError(
                f"Could not reset alert store {candidate}: {error}"
            ) from error


def with_storage_path(config: AlertConfig, path: str | Path) -> AlertConfig:
    """Ghi đè storage path; đuôi ``.jsonl`` tự chọn JSON Lines."""

    store_path = Path(path).expanduser()
    storage_type: StorageType = (
        "jsonl" if store_path.suffix.casefold() == ".jsonl" else "sqlite"
    )
    return replace(
        config,
        storage=AlertStorageConfig(type=storage_type, path=store_path),
    )


class AlertManager:
    """Chuyển Detection Event thành Alert, lọc, gom nhóm và lưu."""

    def __init__(
        self,
        config: AlertConfig | None = None,
        repository: AlertRepository | None = None,
        *,
        id_factory: Any = None,
    ) -> None:
        self._config = config or AlertConfig()
        self._repository = repository or create_repository(self._config.storage)
        self._owns_repository = repository is None
        self._id_factory = id_factory or _new_alert_id
        self._groups: dict[tuple[int, str, str], Alert] = {}
        self.created_count = 0
        self.aggregated_count = 0
        self.filtered_count = 0
        self.rejected_count = 0

    @property
    def config(self) -> AlertConfig:
        return self._config

    @property
    def repository(self) -> AlertRepository:
        return self._repository

    @property
    def active_group_count(self) -> int:
        return len(self._groups)

    def process(self, detection: Mapping[str, Any] | Any) -> AlertOutcome:
        """Xử lý một Detection Event; event lỗi chỉ bị reject, không crash."""

        alert, reasons = self._build_alert(detection)
        if alert is None:
            self.rejected_count += 1
            return AlertOutcome("rejected", None, tuple(reasons))

        filtered_reason = self._filter_reason(alert)
        if filtered_reason is not None:
            self.filtered_count += 1
            return AlertOutcome("filtered", None, (filtered_reason,))

        aggregated, status = self._aggregate(alert)
        snapshot = Alert.from_dict(aggregated.to_dict())
        try:
            self._repository.save(snapshot)
        except Exception as error:  # Storage failure must not kill the IDS run.
            self.rejected_count += 1
            return AlertOutcome(
                "rejected", None, (f"Alert storage failed: {error}",)
            )

        if status == "aggregated":
            self.aggregated_count += 1
        else:
            self.created_count += 1
        return AlertOutcome(status, snapshot, tuple(snapshot.reasons))

    def close(self) -> None:
        self._repository.close()

    def __enter__(self) -> "AlertManager":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self._owns_repository:
            self.close()

    def _build_alert(
        self, detection: Mapping[str, Any] | Any
    ) -> tuple[Alert | None, list[str]]:
        if not isinstance(detection, Mapping):
            return None, ["Detection Event must be a JSON object"]

        required_errors: list[str] = []
        reasons: list[str] = []

        try:
            timestamp = normalize_timestamp(detection.get("timestamp"))
        except ValueError as error:
            required_errors.append(str(error))
            timestamp = None

        try:
            sid = _positive_int(detection.get("sid"), "sid")
        except ValueError as error:
            required_errors.append(str(error))
            sid = None

        try:
            src_ip = _ip(detection.get("source_ip"), "source_ip")
        except ValueError as error:
            required_errors.append(str(error))
            src_ip = None

        try:
            dst_ip = _ip(detection.get("destination_ip"), "destination_ip")
        except ValueError as error:
            required_errors.append(str(error))
            dst_ip = None

        try:
            protocol = _protocol(detection.get("protocol"), "protocol")
        except ValueError as error:
            required_errors.append(str(error))
            protocol = None

        if required_errors or timestamp is None or sid is None or src_ip is None or dst_ip is None or protocol is None:
            return None, required_errors

        try:
            src_port = _port(detection.get("source_port"), "source_port")
        except ValueError as error:
            reasons.append(str(error))
            src_port = None

        try:
            dst_port = _port(detection.get("destination_port"), "destination_port")
        except ValueError as error:
            reasons.append(str(error))
            dst_port = None

        try:
            rev = _positive_int(detection.get("rev"), "rev", required=False)
        except ValueError as error:
            reasons.append(str(error))
            rev = None

        try:
            priority = _positive_int(
                detection.get("priority"), "priority", required=False
            )
        except ValueError as error:
            reasons.append(str(error))
            priority = None

        msg_value = detection.get("msg")
        if isinstance(msg_value, str) and msg_value.strip():
            msg = msg_value.strip()
        else:
            msg = "(unnamed detection)"
            reasons.append("msg is missing or not a string; default message used")

        application_value = detection.get("application_protocol")
        application_protocol = (
            application_value.strip().upper()
            if isinstance(application_value, str) and application_value.strip()
            else None
        )

        flow_value = detection.get("flow_id")
        flow_id = (
            flow_value.strip()
            if isinstance(flow_value, str) and flow_value.strip()
            else None
        )

        classtype_value = detection.get("classtype")
        classtype = (
            classtype_value.strip()
            if isinstance(classtype_value, str) and classtype_value.strip()
            else None
        )

        packet_ids: list[int] = []
        packet_id = detection.get("packet_id")
        if _is_int(packet_id) and packet_id > 0:
            packet_ids.append(packet_id)

        alert = Alert(
            alert_id=self._id_factory(),
            timestamp=timestamp,
            first_seen=timestamp,
            last_seen=timestamp,
            count=1,
            sid=sid,
            rev=rev,
            msg=msg,
            priority=priority,
            severity=self._config.severity_for(priority),
            classtype=classtype,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            application_protocol=application_protocol,
            flow_id=flow_id,
            packet_ids=packet_ids,
            status="partial" if reasons else "valid",
            reasons=reasons,
        )
        return alert, reasons

    def _filter_reason(self, alert: Alert) -> str | None:
        if SEVERITY_RANK[alert.severity] > SEVERITY_RANK[self._config.min_severity]:
            return (
                f"severity {alert.severity} is below minimum "
                f"{self._config.min_severity}"
            )
        if alert.sid in self._config.suppressed_sids:
            return f"SID {alert.sid} is suppressed by configuration"
        if (
            self._config.allowed_src_ips
            and alert.src_ip not in self._config.allowed_src_ips
        ):
            return f"source IP {alert.src_ip} is filtered by configuration"
        if (
            self._config.allowed_dst_ips
            and alert.dst_ip not in self._config.allowed_dst_ips
        ):
            return f"destination IP {alert.dst_ip} is filtered by configuration"
        if (
            self._config.allowed_protocols
            and alert.protocol not in self._config.allowed_protocols
        ):
            return f"protocol {alert.protocol} is filtered by configuration"
        return None

    def _aggregate(self, alert: Alert) -> tuple[Alert, Literal["created", "aggregated"]]:
        if not self._config.aggregation_enabled:
            return alert, "created"

        key = (alert.sid, alert.src_ip, alert.dst_ip)
        group = self._groups.get(key)
        if group is not None:
            first_epoch = _timestamp_epoch(group.first_seen)
            current_epoch = _timestamp_epoch(alert.first_seen)
            if first_epoch <= current_epoch <= first_epoch + self._config.aggregation_window_seconds:
                group.count += 1
                if alert.last_seen > group.last_seen:
                    group.last_seen = alert.last_seen
                for packet_id in alert.packet_ids:
                    if packet_id not in group.packet_ids:
                        group.packet_ids.append(packet_id)
                if alert.reasons:
                    group.status = "partial"
                    for reason in alert.reasons:
                        if reason not in group.reasons:
                            group.reasons.append(reason)
                if group.application_protocol is None:
                    group.application_protocol = alert.application_protocol
                if group.flow_id is None:
                    group.flow_id = alert.flow_id
                return group, "aggregated"

        self._groups[key] = alert
        return alert, "created"


def _new_alert_id() -> str:
    return f"A{uuid.uuid4().hex[:12].upper()}"


def format_alert_line(alert: Alert) -> str:
    """Một dòng ngắn gọn để in ra console hoặc file."""

    source_port = "-" if alert.src_port is None else str(alert.src_port)
    destination_port = "-" if alert.dst_port is None else str(alert.dst_port)
    return (
        f"[{alert.severity}] {alert.alert_id} sid={alert.sid} "
        f"{alert.src_ip}:{source_port} -> {alert.dst_ip}:{destination_port} "
        f"{alert.protocol} count={alert.count} {alert.msg}"
    )


__all__ = [
    "Alert",
    "AlertConfig",
    "AlertManager",
    "AlertOutcome",
    "AlertRepository",
    "AlertStorageConfig",
    "DEFAULT_SEVERITY_MAPPING",
    "JSONLinesAlertRepository",
    "SEVERITIES",
    "SEVERITY_RANK",
    "SQLiteAlertRepository",
    "create_repository",
    "format_alert_line",
    "normalize_timestamp",
    "read_config_file",
    "reset_repository_storage",
    "with_storage_path",
]
