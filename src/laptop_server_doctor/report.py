"""Scoring, verdict logic, and table/Markdown/JSON report rendering."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import textwrap

from laptop_server_doctor.checks import CheckResult, CheckStatus


class Verdict(str, Enum):
    """Overall readiness classification for unattended 24/7 operation."""

    PRODUCTION_READY = "PRODUCTION_READY"
    AT_RISK = "AT_RISK"
    NOT_SAFE_UNATTENDED = "NOT_SAFE_UNATTENDED"


CHECK_WEIGHTS: dict[str, int] = {
    "LID_SUSPEND_GUARD": 9,
    "UNATTENDED_LUKS_BOOT": 9,
    "SSH_HARDENING": 9,
    "DOCKER_LAN_BYPASS_FIREWALL": 9,
    "SYSTEMD_SLEEP_DISABLED": 7,
    "OVERLAY_NETWORK_RESILIENCE": 7,
    "OOM_CRITICAL_DAEMON_PROTECTION": 7,
    "FILESYSTEM_AND_INODE_HEADROOM": 7,
    "BATTERY_UPS_HEALTH_AND_SHUTDOWN": 6,
    "DOCKER_LOG_ROTATION_AND_LIVE_RESTORE": 6,
    "JOURNALD_DISK_CAP": 6,
    "SYSTEMD_FAILED_UNITS_AND_WATCHDOG": 6,
    "POWER_RETURN_WAKE_ON_AC": 4,
    "THERMAL_HEADROOM": 4,
    "SSD_NVME_WEAR_INDICATORS": 4,
}


@dataclass(frozen=True)
class AuditReport:
    """Complete scored diagnostic report for a Linux laptop server."""

    hostname: str
    sysroot: str
    score: int
    verdict: Verdict
    counts: dict[str, int]
    results: list[CheckResult]
    weights: dict[str, int]


def compute_score_and_verdict(
    results: list[CheckResult],
    weights: dict[str, int] | None = None,
) -> tuple[int, Verdict]:
    """Compute weighted 0..100 Survival Readiness Score and readiness verdict."""
    weight_map = weights or CHECK_WEIGHTS
    applicable_weight = 0
    earned_weight = 0.0

    for res in results:
        if res.status == CheckStatus.SKIP:
            continue
        w = weight_map.get(res.id, 5)
        applicable_weight += w
        if res.status == CheckStatus.PASS:
            earned_weight += w
        elif res.status == CheckStatus.WARN:
            earned_weight += 0.5 * w

    if applicable_weight == 0:
        return 0, Verdict.NOT_SAFE_UNATTENDED

    score = int(round((earned_weight / applicable_weight) * 100.0))
    critical_fail = any(
        r.status == CheckStatus.FAIL and weight_map.get(r.id, 5) >= 9 for r in results
    )
    any_fail = any(r.status == CheckStatus.FAIL for r in results)
    warn_count = sum(1 for r in results if r.status == CheckStatus.WARN)

    if score < 60 or critical_fail:
        verdict = Verdict.NOT_SAFE_UNATTENDED
    elif score < 85 or any_fail or warn_count >= 3:
        verdict = Verdict.AT_RISK
    else:
        verdict = Verdict.PRODUCTION_READY

    return score, verdict


def build_report(
    hostname: str,
    sysroot: str,
    results: list[CheckResult],
    weights: dict[str, int] | None = None,
) -> AuditReport:
    """Aggregate CheckResult items into a scored AuditReport."""
    weight_map = dict(weights or CHECK_WEIGHTS)
    score, verdict = compute_score_and_verdict(results, weight_map)
    counts = {
        "PASS": sum(1 for r in results if r.status == CheckStatus.PASS),
        "WARN": sum(1 for r in results if r.status == CheckStatus.WARN),
        "FAIL": sum(1 for r in results if r.status == CheckStatus.FAIL),
        "SKIP": sum(1 for r in results if r.status == CheckStatus.SKIP),
    }
    return AuditReport(
        hostname=hostname,
        sysroot=sysroot,
        score=score,
        verdict=verdict,
        counts=counts,
        results=list(results),
        weights=weight_map,
    )


def _ansi(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def _status_badge(status: CheckStatus, use_color: bool) -> str:
    colors = {
        CheckStatus.PASS: "1;32",
        CheckStatus.WARN: "1;33",
        CheckStatus.FAIL: "1;31",
        CheckStatus.SKIP: "2;37",
    }
    label = f"{status.value:<4}"
    return _ansi(label, colors[status], use_color)


def _verdict_badge(verdict: Verdict, use_color: bool) -> str:
    colors = {
        Verdict.PRODUCTION_READY: "1;32",
        Verdict.AT_RISK: "1;33",
        Verdict.NOT_SAFE_UNATTENDED: "1;31",
    }
    return _ansi(verdict.value, colors[verdict], use_color)


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(1, width - 3)] + "..."


def _prioritized_findings(report: AuditReport) -> list[CheckResult]:
    order = {CheckStatus.FAIL: 0, CheckStatus.WARN: 1}
    actionable = [r for r in report.results if r.status in order]
    actionable.sort(
        key=lambda r: (
            order[r.status],
            -report.weights.get(r.id, 5),
            r.id,
        )
    )
    return actionable


def render_table(report: AuditReport, use_color: bool = True) -> str:
    """Render a crisp ANSI/ASCII audit table and prioritized remediation runbook."""
    lines: list[str] = []
    title = _ansi("laptop-server-doctor", "1;36", use_color)
    score_color = (
        "1;32" if report.score >= 85 else ("1;33" if report.score >= 60 else "1;31")
    )
    score_str = _ansi(f"{report.score}/100", score_color, use_color)
    verdict_str = _verdict_badge(report.verdict, use_color)

    lines.append("=" * 98)
    lines.append(
        f"{title} | Host: {report.hostname} | Sysroot: {report.sysroot}"
    )
    lines.append(
        f"Survival Readiness Score: {score_str} | Verdict: {verdict_str} | "
        f"PASS={report.counts['PASS']} WARN={report.counts['WARN']} "
        f"FAIL={report.counts['FAIL']} SKIP={report.counts['SKIP']}"
    )
    lines.append("=" * 98)

    id_w, st_w, wt_w, title_w, ev_w = 35, 6, 3, 30, 46
    header = (
        f"{'CHECK ID':<{id_w}} | {'STAT':<{st_w}} | {'WT':>{wt_w}} | "
        f"{'TITLE':<{title_w}} | {'EVIDENCE':<{ev_w}}"
    )
    sep = "-" * len(header)
    lines.append(header)
    lines.append(sep)

    for res in report.results:
        wt = report.weights.get(res.id, 5)
        badge = _status_badge(res.status, use_color)
        # Pad around ANSI escape codes using fixed 4-char status width
        status_padded = badge + " " * (st_w - 4)
        lines.append(
            f"{_truncate(res.id, id_w):<{id_w}} | {status_padded} | {wt:>{wt_w}} | "
            f"{_truncate(res.title, title_w):<{title_w}} | {_truncate(res.evidence, ev_w)}"
        )

    findings = _prioritized_findings(report)
    lines.append("")
    if not findings:
        lines.append(_ansi("All applicable survival checks passed. No remediation required.", "1;32", use_color))
        return "\n".join(lines)

    lines.append(_ansi("PRIORITIZED REMEDIATION RUNBOOK", "1;37", use_color))
    lines.append("-" * 98)
    for idx, res in enumerate(findings, start=1):
        wt = report.weights.get(res.id, 5)
        badge = _status_badge(res.status, use_color)
        lines.append(f"{idx}. [{badge}] {res.id} — {res.title} (weight={wt})")
        lines.append(
            textwrap.fill(
                f"Evidence: {res.evidence}",
                width=96,
                initial_indent="   ",
                subsequent_indent="   ",
            )
        )
        lines.append(
            textwrap.fill(
                f"Risk:     {res.risk}",
                width=96,
                initial_indent="   ",
                subsequent_indent="   ",
            )
        )
        for cmd_line_idx, cmd_line in enumerate(res.remediation_cmd.splitlines()):
            prefix = "   Fix:      " if cmd_line_idx == 0 else "             "
            lines.append(f"{prefix}{cmd_line}")
        lines.append("")

    return "\n".join(lines).rstrip()


def render_comparison_table(
    unhardened: AuditReport,
    hardened: AuditReport,
    use_color: bool = True,
) -> str:
    """Render side-by-side comparison of unhardened vs hardened synthetic profiles."""
    lines: list[str] = []
    lines.append("=" * 98)
    lines.append(_ansi("laptop-server-doctor — Profile Comparison Demo", "1;36", use_color))
    lines.append(
        f"Unhardened ({unhardened.hostname}): "
        f"{_ansi(f'{unhardened.score}/100', '1;31', use_color)} [{_verdict_badge(unhardened.verdict, use_color)}]  vs  "
        f"Hardened ({hardened.hostname}): "
        f"{_ansi(f'{hardened.score}/100', '1;32', use_color)} [{_verdict_badge(hardened.verdict, use_color)}]"
    )
    lines.append("=" * 98)

    id_w, st_w = 36, 6
    header = f"{'CHECK ID':<{id_w}} | {'BEFORE':<{st_w}} | {'AFTER':<{st_w}} | {'HARDENED EVIDENCE'}"
    lines.append(header)
    lines.append("-" * 98)

    hard_by_id = {r.id: r for r in hardened.results}
    for before in unhardened.results:
        after = hard_by_id.get(before.id)
        before_pad = _status_badge(before.status, use_color) + " " * (st_w - 4)
        if after is None:
            after_pad = "N/A".ljust(st_w)
            ev = ""
        else:
            after_pad = _status_badge(after.status, use_color) + " " * (st_w - 4)
            ev = _truncate(after.evidence, 44)
        lines.append(
            f"{_truncate(before.id, id_w):<{id_w}} | {before_pad} | {after_pad} | {ev}"
        )

    lines.append("")
    lines.append(render_table(unhardened, use_color=use_color))
    return "\n".join(lines)


def render_markdown(report: AuditReport) -> str:
    """Render audit report as GitHub-flavored Markdown."""
    lines: list[str] = [
        f"# laptop-server-doctor Audit: `{report.hostname}`",
        "",
        f"- **Sysroot:** `{report.sysroot}`",
        f"- **Survival Readiness Score:** **{report.score}/100**",
        f"- **Verdict:** `{report.verdict.value}`",
        (
            f"- **Summary:** `PASS={report.counts['PASS']}` | "
            f"`WARN={report.counts['WARN']}` | `FAIL={report.counts['FAIL']}` | "
            f"`SKIP={report.counts['SKIP']}`"
        ),
        "",
        "## Check Results",
        "",
        "| Check ID | Status | Weight | Category | Title | Evidence |",
        "| --- | --- | ---: | --- | --- | --- |",
    ]
    for res in report.results:
        wt = report.weights.get(res.id, 5)
        ev = res.evidence.replace("|", "\\|")
        lines.append(
            f"| `{res.id}` | **{res.status.value}** | {wt} | {res.category} | {res.title} | {ev} |"
        )

    findings = _prioritized_findings(report)
    lines.extend(["", "## Prioritized Remediation Runbook", ""])
    if not findings:
        lines.append("All applicable checks passed. No remediation required.")
        return "\n".join(lines)

    for idx, res in enumerate(findings, start=1):
        wt = report.weights.get(res.id, 5)
        lines.append(f"### {idx}. [{res.status.value}] `{res.id}` — {res.title} (weight {wt})")
        lines.append("")
        lines.append(f"- **Evidence:** {res.evidence}")
        lines.append(f"- **Risk:** {res.risk}")
        lines.append("- **Remediation:**")
        lines.append("")
        lines.append("```bash")
        lines.append(res.remediation_cmd)
        lines.append("```")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json(report: AuditReport) -> str:
    """Render audit report as deterministic formatted JSON."""
    payload = {
        "hostname": report.hostname,
        "sysroot": report.sysroot,
        "score": report.score,
        "verdict": report.verdict.value,
        "summary": report.counts,
        "checks": [
            {
                "id": res.id,
                "category": res.category,
                "title": res.title,
                "status": res.status.value,
                "weight": report.weights.get(res.id, 5),
                "evidence": res.evidence,
                "risk": res.risk,
                "remediation_cmd": res.remediation_cmd,
            }
            for res in report.results
        ],
    }
    return json.dumps(payload, indent=2)
