"""Packet capture and parsing components for the IDS project."""

from .alerts import Alert, AlertConfig, AlertManager, AlertStorageConfig
from .models import CaptureContext, NormalizedIDSEvent
from .pipeline import PacketPipeline
from .reports import ReportConfig, generate_report, render_text_report
from .rules import InternalRule, RuleLoader, RuleParser

__all__ = [
    "Alert",
    "AlertConfig",
    "AlertManager",
    "AlertStorageConfig",
    "CaptureContext",
    "InternalRule",
    "NormalizedIDSEvent",
    "PacketPipeline",
    "ReportConfig",
    "RuleLoader",
    "RuleParser",
    "generate_report",
    "render_text_report",
]
__version__ = "0.1.0"

