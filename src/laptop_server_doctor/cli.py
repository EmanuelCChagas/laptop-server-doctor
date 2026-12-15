"""Command-line interface for laptop-server-doctor."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Sequence

from laptop_server_doctor import __version__
from laptop_server_doctor.checks import CheckStatus, run_all_checks
from laptop_server_doctor.demo import run_demo_profile
from laptop_server_doctor.probe import SystemProbe
from laptop_server_doctor.report import (
    AuditReport,
    Verdict,
    build_report,
    render_comparison_table,
    render_json,
    render_markdown,
    render_table,
)


def _should_use_color(no_color_flag: bool) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _render_single(report: AuditReport, fmt: str, use_color: bool) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    return render_table(report, use_color=use_color)


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="laptop-server-doctor",
        description=(
            "Read-only survival auditor for Linux laptops repurposed as unattended 24/7 headless servers."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_p = subparsers.add_parser(
        "audit",
        help="Run all 15 read-only survival checks against / or a custom --sysroot.",
    )
    audit_p.add_argument(
        "--sysroot",
        type=Path,
        default=Path("/"),
        help="Root directory to inspect (default: /). Use a synthetic tree for offline testing.",
    )
    audit_p.add_argument(
        "--format",
        choices=("table", "markdown", "json"),
        default="table",
        help="Output format (default: table).",
    )
    audit_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any check is FAIL or verdict is not PRODUCTION_READY.",
    )
    audit_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color sequences in table output.",
    )

    demo_p = subparsers.add_parser(
        "demo",
        help="Run built-in synthetic profiles (no root or Linux hardware required).",
    )
    demo_p.add_argument(
        "--profile",
        choices=("unhardened", "hardened", "compare"),
        default="compare",
        help="Synthetic profile to evaluate (default: compare).",
    )
    demo_p.add_argument(
        "--format",
        choices=("table", "markdown", "json"),
        default="table",
        help="Output format (default: table).",
    )
    demo_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color sequences in table output.",
    )

    return parser


def _cmd_audit(args: argparse.Namespace) -> int:
    sysroot = Path(args.sysroot)
    if not sysroot.exists() or not sysroot.is_dir():
        print(
            f"Error: sysroot '{sysroot}' does not exist or is not a directory.",
            file=sys.stderr,
        )
        return 2

    probe = SystemProbe(sysroot=sysroot)
    results = run_all_checks(probe)
    report = build_report(
        hostname=probe.get_hostname(),
        sysroot=str(probe.sysroot),
        results=results,
    )
    use_color = _should_use_color(args.no_color)
    print(_render_single(report, args.format, use_color))

    if args.strict:
        has_fail = any(r.status == CheckStatus.FAIL for r in report.results)
        if has_fail or report.verdict != Verdict.PRODUCTION_READY:
            return 1
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    use_color = _should_use_color(args.no_color)
    if args.profile in ("unhardened", "hardened"):
        report = run_demo_profile(args.profile)
        print(_render_single(report, args.format, use_color))
        return 0

    unhardened = run_demo_profile("unhardened")
    hardened = run_demo_profile("hardened")
    if args.format == "json":
        payload = {
            "unhardened": json.loads(render_json(unhardened)),
            "hardened": json.loads(render_json(hardened)),
        }
        print(json.dumps(payload, indent=2))
    elif args.format == "markdown":
        print(render_markdown(unhardened))
        print("---\n")
        print(render_markdown(hardened))
    else:
        print(render_comparison_table(unhardened, hardened, use_color=use_color))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "demo":
        return _cmd_demo(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
