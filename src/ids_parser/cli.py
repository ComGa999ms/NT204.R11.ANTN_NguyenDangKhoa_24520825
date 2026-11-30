"""CLI nhận lệnh bắt gói tin hoặc đọc file PCAP."""

from __future__ import annotations

import argparse
import sys
from contextlib import ExitStack
from collections.abc import Sequence
from pathlib import Path

from .alerts import (
    AlertConfig,
    AlertManager,
    create_repository,
    format_alert_line,
    normalize_timestamp,
    read_config_file,
    reset_repository_storage,
    with_storage_path,
)
from .capture import CaptureError, capture_live, list_interfaces, read_pcap
from .core_engine import RuleEvaluationEngine, RuleRepository
from .flow import FlowTrackerConfig
from .pipeline import PacketPipeline
from .preprocessor import PreprocessConfig
from .reports import (
    ReportConfig,
    generate_report,
    render_text_report,
    write_report_files,
)
from .rules import RuleLoader
from .writer import JSONLinesWriter


def positive_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be an integer") from error
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a number") from error
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def report_timestamp(value: str) -> str:
    try:
        return normalize_timestamp(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture packets or import a PCAP into the IDS pipeline."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--interface", help="network interface for live capture")
    source.add_argument("--pcap", type=Path, help="PCAP file to import")
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="list available network interfaces and exit",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("events.jsonl"),
        help="JSON Lines output path (default: events.jsonl)",
    )
    parser.add_argument(
        "--count",
        type=positive_integer,
        help="stop after this many packets (live capture is unlimited by default)",
    )
    parser.add_argument(
        "--filter",
        dest="capture_filter",
        help="optional BPF filter for live capture, for example 'tcp port 80'",
    )
    parser.add_argument(
        "--invalid-policy",
        choices=("mark", "skip"),
        default="mark",
        help="mark or skip structurally invalid events (default: mark)",
    )
    parser.add_argument(
        "--unsupported-policy",
        choices=("mark", "skip"),
        default="mark",
        help="mark or skip unsupported protocol events (default: mark)",
    )
    parser.add_argument(
        "--max-packet-length",
        type=positive_integer,
        default=16 * 1024 * 1024,
        help="maximum accepted packet_length before preprocessing marks invalid",
    )
    parser.add_argument(
        "--flow-timeout",
        type=positive_float,
        default=60.0,
        help="idle seconds before a flow is exported and removed (default: 60)",
    )
    parser.add_argument("--rules", type=Path, action="append", help="Snort .rules file; may be repeated")
    parser.add_argument(
        "--disable-rule-file",
        type=Path,
        action="append",
        default=[],
        help="disable a .rules file while keeping other files loaded",
    )
    parser.add_argument("--alerts-output", type=Path, help="Detection JSONL path (default: alerts.jsonl)")
    parser.add_argument("--disable-sid", type=positive_integer, action="append", default=[], help="Disable a rule SID")
    parser.add_argument(
        "--alert-config",
        type=Path,
        help="JSON config for BT4 alert severity, filters, aggregation and storage",
    )
    parser.add_argument(
        "--alert-store",
        type=Path,
        help="override alert repository path; .jsonl selects JSON Lines, otherwise SQLite",
    )
    parser.add_argument(
        "--reset-alert-store",
        action="store_true",
        help="delete stored alerts before this capture run",
    )
    parser.add_argument(
        "--print-alerts",
        action="store_true",
        help="print a concise line for each created or aggregated alert",
    )
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="read the stored alerts and generate a report without capturing packets",
    )
    parser.add_argument("--report-json", type=Path, help="write machine-readable report JSON")
    parser.add_argument("--report-text", type=Path, help="write human-readable report text")
    parser.add_argument(
        "--report-from",
        type=report_timestamp,
        help="report start time (ISO 8601, inclusive)",
    )
    parser.add_argument(
        "--report-to",
        type=report_timestamp,
        help="report end time (ISO 8601, inclusive)",
    )
    parser.add_argument(
        "--report-top-n",
        type=positive_integer,
        help="override report Top-N size",
    )
    parser.add_argument(
        "--report-timeline-unit",
        choices=("hour", "minute"),
        help="override report timeline bucket size",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        if args.interface is not None or args.pcap is not None:
            parser.error("--list-interfaces cannot be combined with a capture source")
        try:
            interfaces = list_interfaces()
        except CaptureError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        if not interfaces:
            print("No network interfaces were found.")
        else:
            for index, interface in enumerate(interfaces, start=1):
                print(f"{index}. {interface}")
        return 0

    report_outputs_requested = args.report_json is not None or args.report_text is not None
    report_options_used = report_outputs_requested or any(
        value is not None
        for value in (
            args.report_from,
            args.report_to,
            args.report_top_n,
            args.report_timeline_unit,
        )
    )
    alert_features_enabled = args.alert_config is not None or args.alert_store is not None

    if args.report_only:
        if args.interface is not None or args.pcap is not None:
            parser.error("--report-only cannot be combined with a capture source")
        if not alert_features_enabled:
            parser.error("--report-only requires --alert-config or --alert-store")
    elif args.interface is None and args.pcap is None:
        parser.error("one of --interface or --pcap is required")

    if args.pcap is not None and args.capture_filter is not None:
        parser.error("--filter is only supported with --interface")
    if args.alerts_output is not None and not args.rules:
        parser.error("--alerts-output requires --rules")
    if args.disable_rule_file and not args.rules:
        parser.error("--disable-rule-file requires --rules")
    if alert_features_enabled and not args.rules and not args.report_only:
        parser.error("--alert-config/--alert-store requires --rules")
    if args.print_alerts and not alert_features_enabled:
        parser.error("--print-alerts requires --alert-config or --alert-store")
    if args.reset_alert_store and not alert_features_enabled:
        parser.error("--reset-alert-store requires --alert-config or --alert-store")
    if args.reset_alert_store and args.report_only:
        parser.error("--reset-alert-store cannot be combined with --report-only")
    if report_outputs_requested and not alert_features_enabled:
        parser.error("report output requires --alert-config or --alert-store")
    if report_options_used and not report_outputs_requested and not args.report_only:
        parser.error("report options require --report-json, --report-text, or --report-only")
    if (
        args.report_json is not None
        and args.report_text is not None
        and args.report_json.resolve() == args.report_text.resolve()
    ):
        parser.error("--report-json and --report-text must differ")

    try:
        config_data = (
            read_config_file(args.alert_config)
            if args.alert_config is not None
            else {}
        )
        alert_config = AlertConfig.from_dict(config_data)
        if args.alert_store is not None:
            alert_config = with_storage_path(alert_config, args.alert_store)
        report_config = ReportConfig.from_dict(
            config_data.get("report"),
            top_n=args.report_top_n,
            timeline_unit=args.report_timeline_unit,
        )
    except (OSError, TypeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    alerts_path = args.alerts_output or Path("alerts.jsonl")
    output_paths: list[Path] = [args.output]
    if args.rules:
        output_paths.append(alerts_path)
    if alert_features_enabled:
        output_paths.append(alert_config.storage.path)
    if args.report_json is not None:
        output_paths.append(args.report_json)
    if args.report_text is not None:
        output_paths.append(args.report_text)
    if not args.report_only:
        resolved_outputs = [path.resolve() for path in output_paths]
        if len(resolved_outputs) != len(set(resolved_outputs)):
            parser.error("packet, detection, alert store and report paths must all differ")
        if args.rules:
            rule_paths = {path.resolve() for path in args.rules}
            if any(path.resolve() in rule_paths for path in output_paths):
                parser.error("output paths must differ from input .rules files")
        if args.pcap is not None:
            if any(path.resolve() == args.pcap.resolve() for path in output_paths):
                parser.error("output paths must differ from the input PCAP")
    else:
        store_path = alert_config.storage.path.resolve()
        if (
            (args.report_json is not None and args.report_json.resolve() == store_path)
            or (args.report_text is not None and args.report_text.resolve() == store_path)
        ):
            parser.error("report output must differ from the alert store path")

    if args.report_only:
        repository = None
        try:
            repository = create_repository(alert_config.storage)
            report = generate_report(
                repository,
                from_time=args.report_from,
                to_time=args.report_to,
                config=report_config,
            )
            if args.report_json is None and args.report_text is None:
                print(render_text_report(report), end="")
            else:
                write_report_files(
                    report,
                    json_path=args.report_json,
                    text_path=args.report_text,
                )
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        finally:
            if repository is not None:
                repository.close()
        return 0

    try:
        preprocess_config = PreprocessConfig(
            invalid_policy=args.invalid_policy,
            unsupported_policy=args.unsupported_policy,
            max_packet_length=args.max_packet_length,
        )
        flow_config = FlowTrackerConfig(idle_timeout_seconds=args.flow_timeout)
        disabled_rule_files: dict[str, bool] = {}
        for path in args.disable_rule_file:
            disabled_rule_files[str(path)] = False
            disabled_rule_files[str(path.resolve())] = False
        loaded = RuleLoader().load(
            args.rules or [],
            enabled_files=disabled_rule_files,
            disabled_sids=args.disable_sid,
        )
        for warning in loaded.warnings:
            print(f"rule {warning.status}: {warning.source}:{warning.line_number}: {warning.message}", file=sys.stderr)
        if args.rules and not loaded.rules:
            print("warning: no valid enabled rules loaded", file=sys.stderr)
        if args.rules and args.output.resolve() == alerts_path.resolve():
            parser.error("--output and --alerts-output must differ")
        if args.reset_alert_store:
            reset_repository_storage(alert_config.storage)
        with ExitStack() as stack:
            writer = stack.enter_context(JSONLinesWriter(args.output))
            alert_writer = stack.enter_context(JSONLinesWriter(alerts_path)) if args.rules else None
            alert_repository = (
                stack.enter_context(create_repository(alert_config.storage))
                if alert_features_enabled
                else None
            )
            alert_manager = (
                AlertManager(alert_config, alert_repository)
                if alert_repository is not None
                else None
            )

            def send_detection(detection: dict[str, object]) -> None:
                if alert_writer is not None:
                    alert_writer.write(detection)
                if alert_manager is not None:
                    outcome = alert_manager.process(detection)
                    if (
                        args.print_alerts
                        and outcome.alert is not None
                        and outcome.status in {"created", "aggregated"}
                    ):
                        print(format_alert_line(outcome.alert))

            pipeline = PacketPipeline(
                sink=writer.write,
                preprocess_config=preprocess_config,
                flow_config=flow_config,
                rule_engine=RuleEvaluationEngine(RuleRepository(loaded.rules)) if args.rules else None,
                detection_sink=(
                    send_detection
                    if alert_writer is not None or alert_manager is not None
                    else None
                ),
            )
            if args.pcap is not None:
                processed = read_pcap(args.pcap, pipeline, count=args.count)
            else:
                processed = capture_live(
                    args.interface,
                    pipeline,
                    count=args.count,
                    capture_filter=args.capture_filter,
                )

            if alert_manager is not None and report_outputs_requested:
                report = generate_report(
                    alert_repository,
                    from_time=args.report_from,
                    to_time=args.report_to,
                    config=report_config,
                )
                write_report_files(
                    report,
                    json_path=args.report_json,
                    text_path=args.report_text,
                )
            if alert_manager is not None:
                print(
                    "Alerts: "
                    f"{alert_manager.created_count} created, "
                    f"{alert_manager.aggregated_count} aggregated, "
                    f"{alert_manager.filtered_count} filtered, "
                    f"{alert_manager.rejected_count} rejected"
                )
    except CaptureError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nCapture stopped by user.", file=sys.stderr)
        return 130

    print(f"Processed {processed} packet(s). Output: {args.output}")
    return 0


def entrypoint() -> None:
    raise SystemExit(main())

