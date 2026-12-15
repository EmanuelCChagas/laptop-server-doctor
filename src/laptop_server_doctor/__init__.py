"""laptop-server-doctor: Read-only survival auditor for unattended Linux laptop servers."""

from laptop_server_doctor.checks import CheckResult, CheckStatus, run_all_checks
from laptop_server_doctor.probe import (
    CommandResult,
    CommandRunner,
    StatVfsSnapshot,
    SystemProbe,
)
from laptop_server_doctor.report import (
    AuditReport,
    CHECK_WEIGHTS,
    Verdict,
    build_report,
    render_comparison_table,
    render_json,
    render_markdown,
    render_table,
)

__all__ = [
    "AuditReport",
    "CHECK_WEIGHTS",
    "CheckResult",
    "CheckStatus",
    "CommandResult",
    "CommandRunner",
    "StatVfsSnapshot",
    "SystemProbe",
    "Verdict",
    "build_report",
    "render_comparison_table",
    "render_json",
    "render_markdown",
    "render_table",
    "run_all_checks",
]

__version__ = "0.1.0"
