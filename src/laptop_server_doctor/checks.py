"""15 deterministic survival checks for unattended Linux laptop servers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import Callable

from laptop_server_doctor.probe import SystemProbe


class CheckStatus(str, Enum):
    """Outcome severity for a single survival check."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIP = "SKIP"


@dataclass(frozen=True)
class CheckResult:
    """Structured diagnostic result for one survival check."""

    id: str
    category: str
    title: str
    status: CheckStatus
    evidence: str
    risk: str
    remediation_cmd: str


def _is_systemd_false(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"no", "false", "0", "off"}


def _is_systemd_true(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"yes", "true", "1", "on"}


def _parse_size_bytes(raw: str | None) -> int | None:
    """Parse systemd size suffixes (K, M, G, T, B) into bytes."""
    if not raw:
        return None
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGTPB]?)(?:i?B)?\s*", raw, re.IGNORECASE)
    if not match:
        return None
    num = float(match.group(1))
    unit = match.group(2).upper()
    multipliers = {
        "": 1,
        "B": 1,
        "K": 1024,
        "M": 1024**2,
        "G": 1024**3,
        "T": 1024**4,
        "P": 1024**5,
    }
    return int(num * multipliers[unit])


def _parse_duration_seconds(raw: str | None) -> float | None:
    """Parse systemd time spans (e.g. '30', '30s', '2min', '1h') into seconds."""
    if not raw:
        return None
    text = raw.strip().lower()
    if text in {"off", "no", "false", "infinity"}:
        return 0.0 if text in {"off", "no", "false"} else float("inf")
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(us|ms|s|sec|m|min|h|hr)?", text)
    if not match:
        return None
    val = float(match.group(1))
    unit = match.group(2) or "s"
    factors = {
        "us": 1e-6,
        "ms": 1e-3,
        "s": 1.0,
        "sec": 1.0,
        "m": 60.0,
        "min": 60.0,
        "h": 3600.0,
        "hr": 3600.0,
    }
    return val * factors[unit]


def check_lid_suspend_guard(probe: SystemProbe) -> CheckResult:
    """Check 1: Verify closing the laptop lid will not suspend the server."""
    ini = probe.read_systemd_ini_merged(
        "/etc/systemd/logind.conf",
        "/etc/systemd/logind.conf.d",
    )
    if not ini.sources and not probe.is_dir("/etc/systemd"):
        return CheckResult(
            id="LID_SUSPEND_GUARD",
            category="Power & Sleep",
            title="Lid-Close Suspend Guard",
            status=CheckStatus.SKIP,
            evidence="/etc/systemd not present in sysroot.",
            risk="Cannot verify systemd-logind lid switch behavior.",
            remediation_cmd="Verify init system lid-switch handling manually.",
        )

    lid = (ini.get("Login", "HandleLidSwitch") or "").lower()
    lid_ext = (ini.get("Login", "HandleLidSwitchExternalPower") or "").lower()
    lid_docked = (ini.get("Login", "HandleLidSwitchDocked") or "").lower()

    lid_src = ini.origin("Login", "HandleLidSwitch") or "default(suspend)"
    ext_src = ini.origin("Login", "HandleLidSwitchExternalPower") or "default(suspend)"

    remediation = (
        "sudo install -d /etc/systemd/logind.conf.d && "
        "printf '[Login]\\nHandleLidSwitch=ignore\\n"
        "HandleLidSwitchExternalPower=ignore\\n"
        "HandleLidSwitchDocked=ignore\\n' | "
        "sudo tee /etc/systemd/logind.conf.d/99-headless-lid.conf >/dev/null && "
        "sudo systemctl reload-or-restart systemd-logind"
    )
    risk = (
        "Closing the laptop lid or an accidental hinge bump triggers immediate "
        "system suspend, dropping SSH, Tailscale, and running containers."
    )

    evidence = (
        f"HandleLidSwitch={lid or 'unset'} ({lid_src}), "
        f"HandleLidSwitchExternalPower={lid_ext or 'unset'} ({ext_src})"
    )
    if lid_docked:
        evidence += f", HandleLidSwitchDocked={lid_docked}"

    if lid == "ignore" and lid_ext == "ignore":
        if lid_docked and lid_docked != "ignore":
            return CheckResult(
                id="LID_SUSPEND_GUARD",
                category="Power & Sleep",
                title="Lid-Close Suspend Guard",
                status=CheckStatus.WARN,
                evidence=evidence,
                risk="Docked lid action is not 'ignore'; attaching a dock/display may trigger suspend on lid close.",
                remediation_cmd=remediation,
            )
        return CheckResult(
            id="LID_SUSPEND_GUARD",
            category="Power & Sleep",
            title="Lid-Close Suspend Guard",
            status=CheckStatus.PASS,
            evidence=evidence,
            risk=risk,
            remediation_cmd="No action needed.",
        )

    if lid == "ignore" or lid_ext == "ignore":
        return CheckResult(
            id="LID_SUSPEND_GUARD",
            category="Power & Sleep",
            title="Lid-Close Suspend Guard",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="LID_SUSPEND_GUARD",
        category="Power & Sleep",
        title="Lid-Close Suspend Guard",
        status=CheckStatus.FAIL,
        evidence=evidence,
        risk=risk,
        remediation_cmd=remediation,
    )


def check_systemd_sleep_disabled(probe: SystemProbe) -> CheckResult:
    """Check 2: Verify suspend and hibernation are disabled in sleep.conf."""
    ini = probe.read_systemd_ini_merged(
        "/etc/systemd/sleep.conf",
        "/etc/systemd/sleep.conf.d",
    )
    if not ini.sources and not probe.is_dir("/etc/systemd"):
        return CheckResult(
            id="SYSTEMD_SLEEP_DISABLED",
            category="Power & Sleep",
            title="Systemd Sleep & Hibernation Guard",
            status=CheckStatus.SKIP,
            evidence="/etc/systemd not present in sysroot.",
            risk="Cannot verify systemd sleep policy.",
            remediation_cmd="Verify sleep/suspend targets are disabled.",
        )

    allow_suspend = ini.get("Sleep", "AllowSuspend")
    allow_hibernate = ini.get("Sleep", "AllowHibernation")
    allow_hybrid = ini.get("Sleep", "AllowHybridSleep")
    allow_sth = ini.get("Sleep", "AllowSuspendThenHibernate")

    susp_off = _is_systemd_false(allow_suspend)
    hib_off = _is_systemd_false(allow_hibernate)
    extra_on = _is_systemd_true(allow_hybrid) or _is_systemd_true(allow_sth)

    evidence = (
        f"AllowSuspend={allow_suspend or 'unset'}, "
        f"AllowHibernation={allow_hibernate or 'unset'}"
    )
    if allow_hybrid is not None:
        evidence += f", AllowHybridSleep={allow_hybrid}"
    if allow_sth is not None:
        evidence += f", AllowSuspendThenHibernate={allow_sth}"

    remediation = (
        "sudo install -d /etc/systemd/sleep.conf.d && "
        "printf '[Sleep]\\nAllowSuspend=no\\nAllowHibernation=no\\n"
        "AllowHybridSleep=no\\nAllowSuspendThenHibernate=no\\n' | "
        "sudo tee /etc/systemd/sleep.conf.d/99-disable-sleep.conf >/dev/null && "
        "sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target"
    )
    risk = (
        "Idle desktop sessions, UPower, or DBus power calls can suspend or "
        "hibernate the headless host, making it unreachable over the network."
    )

    if susp_off and hib_off and not extra_on:
        return CheckResult(
            id="SYSTEMD_SLEEP_DISABLED",
            category="Power & Sleep",
            title="Systemd Sleep & Hibernation Guard",
            status=CheckStatus.PASS,
            evidence=evidence,
            risk=risk,
            remediation_cmd="No action needed.",
        )

    if susp_off or hib_off:
        return CheckResult(
            id="SYSTEMD_SLEEP_DISABLED",
            category="Power & Sleep",
            title="Systemd Sleep & Hibernation Guard",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="SYSTEMD_SLEEP_DISABLED",
        category="Power & Sleep",
        title="Systemd Sleep & Hibernation Guard",
        status=CheckStatus.FAIL,
        evidence=evidence,
        risk=risk,
        remediation_cmd=remediation,
    )


def check_unattended_luks_boot(probe: SystemProbe) -> CheckResult:
    """Check 3: Audit /etc/crypttab & /proc/cmdline for passphrase hangs or Plymouth race."""
    crypttab_raw = probe.read_text("/etc/crypttab")
    cmdline_raw = probe.read_text("/proc/cmdline")

    if crypttab_raw is None and cmdline_raw is None:
        return CheckResult(
            id="UNATTENDED_LUKS_BOOT",
            category="Boot & Encryption",
            title="Unattended LUKS Boot & Plymouth Race",
            status=CheckStatus.SKIP,
            evidence="Neither /etc/crypttab nor /proc/cmdline found in sysroot.",
            risk="Cannot inspect early-boot LUKS unlock configuration.",
            remediation_cmd="Inspect /etc/crypttab and /proc/cmdline on target host.",
        )

    cmdline_tokens = set((cmdline_raw or "").split())
    has_splash = "splash" in cmdline_tokens
    plymouth_disabled = any(
        tok in cmdline_tokens
        for tok in ("plymouth.enable=0", "rd.plymouth=0", "noplymouth")
    )

    entries: list[tuple[str, str, str, list[str]]] = []
    if crypttab_raw:
        for line in crypttab_raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            cols = stripped.split()
            if len(cols) >= 3:
                target, source, keyfile = cols[0], cols[1], cols[2]
                opts = [o.strip() for o in cols[3].split(",") if o.strip()] if len(cols) > 3 else []
                entries.append((target, source, keyfile, opts))

    # Detect dracut / kernel-cmdline LUKS even if /etc/crypttab is empty
    cmdline_luks = [
        t for t in cmdline_tokens if t.startswith(("rd.luks.uuid=", "cryptdevice="))
    ]

    if not entries and not cmdline_luks:
        return CheckResult(
            id="UNATTENDED_LUKS_BOOT",
            category="Boot & Encryption",
            title="Unattended LUKS Boot & Plymouth Race",
            status=CheckStatus.PASS,
            evidence="No LUKS entries in /etc/crypttab or kernel cmdline.",
            risk="Manual LUKS prompt at boot would strand a headless server.",
            remediation_cmd="No action needed.",
        )

    clevis_present = (
        probe.is_dir("/etc/clevis")
        or probe.exists("/etc/initramfs-tools/hooks/clevis")
        or probe.exists("/usr/share/initramfs-tools/hooks/clevis")
    )
    clevis_cmd = probe.run_command(["clevis", "luks", "list"])
    clevis_cmd_has_bindings = clevis_cmd.returncode == 0 and bool(clevis_cmd.stdout.strip())

    manual_targets: list[str] = []
    unattended_mechanisms: list[str] = []
    uses_clevis = False

    for target, _source, keyfile, opts in entries:
        opts_lower = [o.lower() for o in opts]
        if "nofail" in opts_lower or "noauto" in opts_lower:
            continue
        has_keyfile = keyfile not in {"none", "-", ""}
        has_tpm_or_token = any(
            o.startswith(("tpm2-device=", "fido2-device=", "pkcs11-uri="))
            for o in opts_lower
        )
        has_keyscript = any(o.startswith("keyscript=") for o in opts_lower)
        has_clevis_opt = any("clevis" in o for o in opts_lower) or clevis_present or clevis_cmd_has_bindings

        if has_clevis_opt:
            uses_clevis = True
            unattended_mechanisms.append(f"{target}:clevis")
        elif has_tpm_or_token:
            unattended_mechanisms.append(f"{target}:tpm2/token")
        elif has_keyscript:
            unattended_mechanisms.append(f"{target}:keyscript")
        elif has_keyfile:
            unattended_mechanisms.append(f"{target}:keyfile({keyfile})")
        else:
            manual_targets.append(target)

    if not entries and cmdline_luks:
        if clevis_present or clevis_cmd_has_bindings:
            uses_clevis = True
            unattended_mechanisms.append("cmdline-luks:clevis")
        elif any(t.startswith("rd.luks.key=") for t in cmdline_tokens):
            unattended_mechanisms.append("cmdline-luks:keyfile")
        else:
            manual_targets.extend(cmdline_luks)

    remediation_manual = (
        "Enroll TPM2 or Clevis auto-unlock (e.g. `sudo systemd-cryptenroll --tpm2-device=auto /dev/nvme0n1p3` "
        "or `sudo clevis luks bind -d /dev/nvme0n1p3 tpm2 '{}'`), add `tpm2-device=auto` to /etc/crypttab, "
        "set `GRUB_CMDLINE_LINUX_DEFAULT=\"quiet plymouth.enable=0\"` in /etc/default/grub, and run `sudo update-grub && sudo update-initramfs -u`."
    )
    remediation_plymouth = (
        "Remove `splash` and add `plymouth.enable=0` to `GRUB_CMDLINE_LINUX_DEFAULT` in /etc/default/grub, "
        "then run `sudo update-grub && sudo update-initramfs -u`."
    )

    if manual_targets:
        return CheckResult(
            id="UNATTENDED_LUKS_BOOT",
            category="Boot & Encryption",
            title="Unattended LUKS Boot & Plymouth Race",
            status=CheckStatus.FAIL,
            evidence=(
                f"Blocking LUKS volumes require interactive passphrase: {', '.join(manual_targets)} "
                f"(cmdline splash={has_splash})."
            ),
            risk=(
                "Every reboot or power recovery will halt permanently at the initramfs "
                "LUKS passphrase prompt before networking or SSH starts."
            ),
            remediation_cmd=remediation_manual,
        )

    if has_splash and not plymouth_disabled and (uses_clevis or unattended_mechanisms):
        return CheckResult(
            id="UNATTENDED_LUKS_BOOT",
            category="Boot & Encryption",
            title="Unattended LUKS Boot & Plymouth Race",
            status=CheckStatus.WARN,
            evidence=(
                f"Unattended LUKS unlock ({', '.join(unattended_mechanisms)}) combined with "
                f"'splash' in /proc/cmdline without 'plymouth.enable=0'."
            ),
            risk=(
                "Plymouth splash races with Clevis/cryptsetup askpass sockets during "
                "headless boot and can silently hang disk unlock before SSH comes up."
            ),
            remediation_cmd=remediation_plymouth,
        )

    return CheckResult(
        id="UNATTENDED_LUKS_BOOT",
        category="Boot & Encryption",
        title="Unattended LUKS Boot & Plymouth Race",
        status=CheckStatus.PASS,
        evidence=(
            f"Unattended LUKS configured ({', '.join(unattended_mechanisms)}); "
            f"splash={has_splash}, plymouth_disabled={plymouth_disabled}."
        ),
        risk="Manual LUKS prompt or Plymouth boot race can strand headless reboots.",
        remediation_cmd="No action needed.",
    )


def check_power_return_wake_on_ac(probe: SystemProbe) -> CheckResult:
    """Check 4: Inspect sysfs firmware attributes for Wake-on-AC auto-power-on."""
    attr_dirs = probe.glob("/sys/class/firmware-attributes/*/attributes/*")
    wake_names = {"wakeonac", "acrecovery", "poweronac", "autopoweron"}
    matched_path: str | None = None
    for d in attr_dirs:
        name = d.rsplit("/", 1)[-1].lower()
        if name in wake_names:
            matched_path = d
            break

    bios_checklist = (
        "In BIOS/UEFI: set `AC Recovery` / `Wake on AC` = `Power On`, "
        "disable `Prompt on Warnings` / `Wait for F1 on Error`, and disable keyboard/fan boot halts."
    )
    risk = (
        "After a prolonged outage that drains the laptop battery, the server will "
        "stay powered off when grid power returns unless BIOS Wake-on-AC is enabled "
        "and pre-boot warning prompts are disabled."
    )

    if matched_path is None:
        return CheckResult(
            id="POWER_RETURN_WAKE_ON_AC",
            category="Firmware & Power",
            title="BIOS Wake-on-AC & Boot Prompts",
            status=CheckStatus.SKIP,
            evidence="No WakeOnAc attribute exposed under /sys/class/firmware-attributes/*/attributes/.",
            risk=risk,
            remediation_cmd=bios_checklist,
        )

    current_val = (probe.read_text(f"{matched_path}/current_value") or "").strip()
    val_lower = current_val.lower()

    if val_lower in {"poweron", "enable", "enabled", "1", "on", "acpoweron", "always"}:
        return CheckResult(
            id="POWER_RETURN_WAKE_ON_AC",
            category="Firmware & Power",
            title="BIOS Wake-on-AC & Boot Prompts",
            status=CheckStatus.PASS,
            evidence=f"{matched_path}/current_value = {current_val!r}",
            risk=risk,
            remediation_cmd="Verify BIOS 'Prompt on Warnings' is also disabled.",
        )

    if val_lower in {"laststate", "previous", "last"}:
        return CheckResult(
            id="POWER_RETURN_WAKE_ON_AC",
            category="Firmware & Power",
            title="BIOS Wake-on-AC & Boot Prompts",
            status=CheckStatus.WARN,
            evidence=f"{matched_path}/current_value = {current_val!r}",
            risk="LastState may stay powered off if the OS performed a critical-battery shutdown before AC returned.",
            remediation_cmd=f"Change {matched_path.rsplit('/', 1)[-1]} to PowerOn in BIOS or via sysfs firmware-attributes. {bios_checklist}",
        )

    return CheckResult(
        id="POWER_RETURN_WAKE_ON_AC",
        category="Firmware & Power",
        title="BIOS Wake-on-AC & Boot Prompts",
        status=CheckStatus.FAIL,
        evidence=f"{matched_path}/current_value = {current_val or 'unset'!r}",
        risk=risk,
        remediation_cmd=f"Set WakeOnAc to PowerOn in BIOS/UEFI. {bios_checklist}",
    )


def check_battery_ups_health_and_shutdown(probe: SystemProbe) -> CheckResult:
    """Check 5: Inspect built-in battery wear, AC state, and UPower shutdown action."""
    bats = probe.glob("/sys/class/power_supply/BAT*")
    upower_raw = probe.read_text("/etc/UPower/UPower.conf")

    if not bats and upower_raw is None:
        return CheckResult(
            id="BATTERY_UPS_HEALTH_AND_SHUTDOWN",
            category="Power & Battery",
            title="Built-in Battery UPS & Critical Shutdown",
            status=CheckStatus.SKIP,
            evidence="No /sys/class/power_supply/BAT* and no /etc/UPower/UPower.conf found.",
            risk="Without a healthy battery and UPower PowerOff policy, blackouts cause sudden filesystem corruption.",
            remediation_cmd="Verify external UPS or UPower configuration.",
        )

    # Check AC adapter online state
    ac_online: int | None = None
    for supply in probe.glob("/sys/class/power_supply/*"):
        supply_type = (probe.read_text(f"{supply}/type") or "").strip().lower()
        supply_name = supply.rsplit("/", 1)[-1].upper()
        if supply_type == "mains" or supply_name.startswith(("AC", "ADP")):
            val = probe.read_int(f"{supply}/online")
            if val is not None:
                ac_online = val
                if val == 1:
                    break

    wear_notes: list[str] = []
    min_health_pct: float | None = None
    discharging_low = False
    discharging_any = False

    for bat in bats:
        bat_name = bat.rsplit("/", 1)[-1]
        full = probe.read_int(f"{bat}/energy_full")
        design = probe.read_int(f"{bat}/energy_full_design")
        if full is None or design is None:
            full = probe.read_int(f"{bat}/charge_full")
            design = probe.read_int(f"{bat}/charge_full_design")
        status = (probe.read_text(f"{bat}/status") or "Unknown").strip()
        capacity = probe.read_int(f"{bat}/capacity")

        if status.lower() == "discharging":
            discharging_any = True
            if capacity is not None and capacity <= 20:
                discharging_low = True

        if full is not None and design is not None and design > 0:
            health = min(100.0, max(0.0, (full / design) * 100.0))
            wear = max(0.0, 100.0 - health)
            min_health_pct = health if min_health_pct is None else min(min_health_pct, health)
            cap_str = f", charge={capacity}%" if capacity is not None else ""
            wear_notes.append(f"{bat_name}: health={health:.1f}% (wear={wear:.1f}%, status={status}{cap_str})")
        else:
            cap_str = f", charge={capacity}%" if capacity is not None else ""
            wear_notes.append(f"{bat_name}: status={status}{cap_str} (no design capacity)")

    upower_ini = probe.read_systemd_ini_merged("/etc/UPower/UPower.conf")
    crit_action = upower_ini.get("UPower", "CriticalPowerAction")
    pct_action = upower_ini.get("UPower", "PercentageAction")

    evidence_parts = list(wear_notes)
    if ac_online is not None:
        evidence_parts.append(f"AC_online={ac_online}")
    if upower_raw is not None:
        evidence_parts.append(
            f"UPower CriticalPowerAction={crit_action or 'unset'}, PercentageAction={pct_action or 'unset'}"
        )
    else:
        evidence_parts.append("/etc/UPower/UPower.conf missing")

    evidence = "; ".join(evidence_parts)
    remediation = (
        "Configure /etc/UPower/UPower.conf under [UPower] with "
        "`UsePercentageForPolicy=true`, `PercentageAction=10`, and "
        "`CriticalPowerAction=PowerOff`, then run `sudo systemctl restart upower`."
    )
    risk = (
        "Default UPower CriticalPowerAction=HybridSleep fails or hangs when sleep "
        "is disabled, and degraded batteries cut power mid-write causing journal/DB corruption."
    )

    if discharging_low or (ac_online == 0 and min_health_pct is not None and min_health_pct < 35.0):
        return CheckResult(
            id="BATTERY_UPS_HEALTH_AND_SHUTDOWN",
            category="Power & Battery",
            title="Built-in Battery UPS & Critical Shutdown",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk="Server is running on low/degraded battery without AC power.",
            remediation_cmd="Restore AC mains power immediately and verify charger.",
        )

    if min_health_pct is not None and min_health_pct < 35.0:
        return CheckResult(
            id="BATTERY_UPS_HEALTH_AND_SHUTDOWN",
            category="Power & Battery",
            title="Built-in Battery UPS & Critical Shutdown",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk="Battery health below 35% cannot safely buffer brief outages or clean shutdowns.",
            remediation_cmd="Replace degraded battery or attach an external USB-HID UPS with NUT.",
        )

    if upower_raw is not None and (crit_action or "").strip().lower() != "poweroff":
        return CheckResult(
            id="BATTERY_UPS_HEALTH_AND_SHUTDOWN",
            category="Power & Battery",
            title="Built-in Battery UPS & Critical Shutdown",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    warn_reasons: list[str] = []
    if ac_online == 0 or discharging_any:
        warn_reasons.append("running on battery (AC offline)")
    if min_health_pct is not None and min_health_pct < 60.0:
        warn_reasons.append("battery wear exceeds 40%")
    if upower_raw is None and bats:
        warn_reasons.append("/etc/UPower/UPower.conf not found")
    elif upower_raw is not None:
        try:
            pct_val = float(pct_action) if pct_action is not None else None
        except ValueError:
            pct_val = None
        if pct_val is None or pct_val < 5.0 or pct_val > 40.0:
            warn_reasons.append("PercentageAction should be 5..25% for graceful shutdown margin")

    if warn_reasons:
        return CheckResult(
            id="BATTERY_UPS_HEALTH_AND_SHUTDOWN",
            category="Power & Battery",
            title="Built-in Battery UPS & Critical Shutdown",
            status=CheckStatus.WARN,
            evidence=f"{evidence} ({', '.join(warn_reasons)})",
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="BATTERY_UPS_HEALTH_AND_SHUTDOWN",
        category="Power & Battery",
        title="Built-in Battery UPS & Critical Shutdown",
        status=CheckStatus.PASS,
        evidence=evidence,
        risk=risk,
        remediation_cmd="No action needed.",
    )


def check_thermal_headroom(probe: SystemProbe) -> CheckResult:
    """Check 6: Read thermal_zone temps and critical trip points."""
    zones = probe.glob("/sys/class/thermal/thermal_zone*")
    readings: list[tuple[str, float, float | None]] = []

    for zone in zones:
        raw_temp = probe.read_int(f"{zone}/temp")
        if raw_temp is None:
            continue
        temp_c = raw_temp / 1000.0 if abs(raw_temp) >= 1000 else float(raw_temp)
        ztype = (probe.read_text(f"{zone}/type") or zone.rsplit("/", 1)[-1]).strip()

        crit_c: float | None = None
        for tp in probe.glob(f"{zone}/trip_point_*_type"):
            tp_kind = (probe.read_text(tp) or "").strip().lower()
            if tp_kind == "critical":
                temp_path = tp[:-5] + "_temp"
                raw_crit = probe.read_int(temp_path)
                if raw_crit is not None:
                    crit_c = raw_crit / 1000.0 if abs(raw_crit) >= 1000 else float(raw_crit)
                    break
        readings.append((ztype, temp_c, crit_c))

    if not readings:
        return CheckResult(
            id="THERMAL_HEADROOM",
            category="Thermals & Hardware",
            title="CPU & Chassis Thermal Headroom",
            status=CheckStatus.SKIP,
            evidence="No readable /sys/class/thermal/thermal_zone*/temp sensors found.",
            risk="Sustained laptop loads with a closed lid can thermal-throttle or trip emergency shutdown.",
            remediation_cmd="Install lm-sensors and verify chassis airflow.",
        )

    worst_temp = max(t for _z, t, _c in readings)
    min_margin: float | None = None
    summary_items: list[str] = []
    for ztype, temp_c, crit_c in readings:
        if crit_c is not None:
            margin = crit_c - temp_c
            min_margin = margin if min_margin is None else min(min_margin, margin)
            summary_items.append(f"{ztype}={temp_c:.1f}C (crit {crit_c:.0f}C, margin {margin:.1f}C)")
        else:
            summary_items.append(f"{ztype}={temp_c:.1f}C")

    evidence = "; ".join(summary_items[:5])
    if len(summary_items) > 5:
        evidence += f" (+{len(summary_items) - 5} more zones)"

    remediation = (
        "Elevate the chassis for intake airflow, clean fan dust/replace thermal paste, "
        "keep the lid slightly vented if keyboard-intake cooled, or cap boost via power-profiles-daemon / TLP."
    )
    risk = (
        "Closed-lid 24/7 workloads trap heat in thin laptop chassis, leading to severe "
        "thermal throttling or sudden hardware PROCHOT/critical thermal shutdown."
    )

    if worst_temp >= 95.0 or (min_margin is not None and min_margin <= 5.0):
        return CheckResult(
            id="THERMAL_HEADROOM",
            category="Thermals & Hardware",
            title="CPU & Chassis Thermal Headroom",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    if worst_temp > 85.0 or (min_margin is not None and min_margin <= 15.0):
        return CheckResult(
            id="THERMAL_HEADROOM",
            category="Thermals & Hardware",
            title="CPU & Chassis Thermal Headroom",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="THERMAL_HEADROOM",
        category="Thermals & Hardware",
        title="CPU & Chassis Thermal Headroom",
        status=CheckStatus.PASS,
        evidence=evidence,
        risk=risk,
        remediation_cmd="No action needed.",
    )


def check_ssh_hardening(probe: SystemProbe) -> CheckResult:
    """Check 7: Verify effective sshd_config + drop-ins enforce key-only SSH."""
    ssh = probe.read_sshd_effective_config()
    if not ssh.sources:
        return CheckResult(
            id="SSH_HARDENING",
            category="Remote Access & Security",
            title="OpenSSH Key-Only Hardening",
            status=CheckStatus.SKIP,
            evidence="/etc/ssh/sshd_config not found in sysroot.",
            risk="Cannot audit SSH authentication hardening.",
            remediation_cmd="Install openssh-server and enforce key-only authentication.",
        )

    pw_auth = (ssh.get("PasswordAuthentication") or "").lower()
    root_login = (ssh.get("PermitRootLogin") or "").lower()
    kbd_auth = (ssh.get("KbdInteractiveAuthentication") or "").lower()

    pw_src = ssh.origin("PasswordAuthentication") or "unset"
    root_src = ssh.origin("PermitRootLogin") or "unset"
    kbd_src = ssh.origin("KbdInteractiveAuthentication") or "unset"

    evidence = (
        f"PasswordAuthentication={pw_auth or 'unset'} ({pw_src}), "
        f"PermitRootLogin={root_login or 'unset'} ({root_src}), "
        f"KbdInteractiveAuthentication={kbd_auth or 'unset'} ({kbd_src})"
    )
    if ssh.unincluded_dropins:
        evidence += f"; un-included drop-ins: {', '.join(ssh.unincluded_dropins)}"

    remediation = (
        "Ensure `Include /etc/ssh/sshd_config.d/*.conf` appears near the top of /etc/ssh/sshd_config "
        "(first-match-wins) and create /etc/ssh/sshd_config.d/01-hardening.conf with:\n"
        "PasswordAuthentication no\nPermitRootLogin no\nKbdInteractiveAuthentication no\n"
        "Then run `sudo sshd -t && sudo systemctl reload ssh`."
    )
    risk = (
        "Enabling password or root SSH login exposes an unattended node to brute-force "
        "compromise; cloud-init drop-ins in sshd_config.d/50-*.conf silently override later directives."
    )

    hard_fail = (
        pw_auth != "no"
        or root_login in {"", "yes"}
        or kbd_auth == "yes"
    )
    if hard_fail:
        return CheckResult(
            id="SSH_HARDENING",
            category="Remote Access & Security",
            title="OpenSSH Key-Only Hardening",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    if root_login != "no" or kbd_auth != "no" or ssh.unincluded_dropins:
        return CheckResult(
            id="SSH_HARDENING",
            category="Remote Access & Security",
            title="OpenSSH Key-Only Hardening",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="SSH_HARDENING",
        category="Remote Access & Security",
        title="OpenSSH Key-Only Hardening",
        status=CheckStatus.PASS,
        evidence=evidence,
        risk=risk,
        remediation_cmd="No action needed.",
    )


def check_overlay_network_resilience(probe: SystemProbe) -> CheckResult:
    """Check 8: Verify Tailscale/WireGuard overlay presence and Tailscale KeyExpiry."""
    net_ifaces = probe.glob("/sys/class/net/*")
    overlay_states: dict[str, str] = {}
    for iface_path in net_ifaces:
        name = iface_path.rsplit("/", 1)[-1]
        if name.startswith(("tailscale", "wg")):
            state = (probe.read_text(f"{iface_path}/operstate") or "unknown").strip().lower()
            overlay_states[name] = state

    ts_status = (
        probe.read_json("/var/lib/laptop-server-doctor/tailscale-status.json")
        or probe.read_json("/run/tailscale/status.json")
    )
    if ts_status is None:
        res = probe.run_command(["tailscale", "status", "--json"])
        if res.returncode == 0 and res.stdout.strip():
            try:
                ts_status = json.loads(res.stdout)
            except json.JSONDecodeError:
                ts_status = None

    remediation = (
        "Ensure Tailscale (`tailscale up`) or WireGuard (`wg-quick@wg0`) is active, "
        "and disable Tailscale Node Key Expiry in the Tailscale Admin Console "
        "(Machines -> ... -> Disable key expiry) so unattended access never silently expires."
    )
    risk = (
        "Without a resilient overlay VPN—or when a Tailscale node key expires after 180 days—"
        "dynamic ISP IPs and CGNAT lock you out permanently until physical intervention."
    )

    if not overlay_states and not isinstance(ts_status, dict):
        return CheckResult(
            id="OVERLAY_NETWORK_RESILIENCE",
            category="Networking & Access",
            title="Overlay VPN & Key Expiry Resilience",
            status=CheckStatus.FAIL,
            evidence="No tailscale*/wg* interface in /sys/class/net and no Tailscale status available.",
            risk=risk,
            remediation_cmd=remediation,
        )

    evidence_parts = [f"{k}(operstate={v})" for k, v in sorted(overlay_states.items())]

    if isinstance(ts_status, dict):
        backend_state = str(ts_status.get("BackendState", "Unknown"))
        self_info = ts_status.get("Self") if isinstance(ts_status.get("Self"), dict) else {}
        key_expiry = self_info.get("KeyExpiry") or ts_status.get("KeyExpiry")
        key_expiry_disabled = self_info.get("KeyExpiryDisabled")
        if key_expiry_disabled is None:
            key_expiry_disabled = ts_status.get("KeyExpiryDisabled")

        evidence_parts.append(f"Tailscale BackendState={backend_state}")
        if key_expiry_disabled is True or (
            isinstance(key_expiry, str) and key_expiry.startswith("0001-01-01")
        ) or key_expiry in (None, ""):
            expiry_enabled = False
        else:
            expiry_enabled = True
            evidence_parts.append(f"KeyExpiry={key_expiry}")

        if backend_state != "Running":
            return CheckResult(
                id="OVERLAY_NETWORK_RESILIENCE",
                category="Networking & Access",
                title="Overlay VPN & Key Expiry Resilience",
                status=CheckStatus.FAIL,
                evidence="; ".join(evidence_parts),
                risk=risk,
                remediation_cmd=remediation,
            )

        if expiry_enabled:
            return CheckResult(
                id="OVERLAY_NETWORK_RESILIENCE",
                category="Networking & Access",
                title="Overlay VPN & Key Expiry Resilience",
                status=CheckStatus.WARN,
                evidence="; ".join(evidence_parts),
                risk="Tailscale node key expiration is enabled; remote access will drop when the key expires.",
                remediation_cmd="Disable key expiry for this node in the Tailscale Admin Console.",
            )

    down_ifaces = [k for k, v in overlay_states.items() if v == "down"]
    if down_ifaces:
        return CheckResult(
            id="OVERLAY_NETWORK_RESILIENCE",
            category="Networking & Access",
            title="Overlay VPN & Key Expiry Resilience",
            status=CheckStatus.FAIL,
            evidence="; ".join(evidence_parts),
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="OVERLAY_NETWORK_RESILIENCE",
        category="Networking & Access",
        title="Overlay VPN & Key Expiry Resilience",
        status=CheckStatus.PASS,
        evidence="; ".join(evidence_parts) + ("; KeyExpiry=disabled" if isinstance(ts_status, dict) else ""),
        risk=risk,
        remediation_cmd="No action needed.",
    )


def check_docker_lan_bypass_firewall(probe: SystemProbe) -> CheckResult:
    """Check 9: Detect Docker publishing ports while bypassing UFW/LAN firewall."""
    daemon_json = probe.read_json("/etc/docker/daemon.json")
    docker_ps_cmd = probe.run_command(["docker", "ps", "--format", "{{.Names}} {{.Ports}}"])
    docker_ps_text = (
        docker_ps_cmd.stdout
        if docker_ps_cmd.returncode == 0
        else (probe.read_text("/var/lib/laptop-server-doctor/docker-ps.txt") or "")
    )
    docker_present = (
        probe.is_dir("/etc/docker")
        or probe.is_dir("/var/lib/docker")
        or probe.exists("/run/docker.sock")
        or probe.exists("/var/run/docker.sock")
        or docker_ps_cmd.returncode == 0
        or bool(docker_ps_text.strip())
    )

    if not docker_present:
        return CheckResult(
            id="DOCKER_LAN_BYPASS_FIREWALL",
            category="Firewall & Containers",
            title="Docker UFW / LAN Bypass Guard",
            status=CheckStatus.SKIP,
            evidence="Docker not detected on host.",
            risk="Docker's iptables DNAT chains bypass UFW INPUT rules by default.",
            remediation_cmd="No action needed unless Docker is installed.",
        )

    if isinstance(daemon_json, dict) and daemon_json.get("iptables") is False:
        return CheckResult(
            id="DOCKER_LAN_BYPASS_FIREWALL",
            category="Firewall & Containers",
            title="Docker UFW / LAN Bypass Guard",
            status=CheckStatus.PASS,
            evidence="Docker iptables management disabled in /etc/docker/daemon.json (iptables: false).",
            risk="Docker bypasses UFW INPUT rules unless DOCKER-USER or iptables=false is configured.",
            remediation_cmd="No action needed.",
        )

    published_lines = [
        line.strip()
        for line in docker_ps_text.splitlines()
        if line.strip() and ("0.0.0.0:" in line or ":::" in line or "->" in line)
    ]

    ufw_conf = probe.read_text("/etc/ufw/ufw.conf") or ""
    ufw_enabled = bool(re.search(r"^\s*ENABLED\s*=\s*yes\b", ufw_conf, re.IGNORECASE | re.MULTILINE))
    after_rules = probe.read_text("/etc/ufw/after.rules") or ""
    has_ufw_docker_user = (
        ":DOCKER-USER" in after_rules
        and "DOCKER-USER" in after_rules
        and any(tok in after_rules for tok in ("-j DROP", "-j REJECT"))
    )

    ipt_cmd = probe.run_command(["iptables", "-S", "DOCKER-USER"])
    has_ipt_docker_user = (
        ipt_cmd.returncode == 0
        and "-A DOCKER-USER" in ipt_cmd.stdout
        and any(tok in ipt_cmd.stdout for tok in ("-j DROP", "-j REJECT"))
    )

    nft_conf = probe.read_text("/etc/nftables.conf") or ""
    has_nft_guard = "DOCKER-USER" in nft_conf and any(tok in nft_conf.lower() for tok in ("drop", "reject"))

    remediation = (
        "Bind container ports to 127.0.0.1 or Tailscale IP (`-p 127.0.0.1:8080:80`) AND add "
        "`DOCKER-USER` filtering in /etc/ufw/after.rules (blocking non-established ingress on "
        "physical eth*/en*/wl* interfaces with `-j DROP` before `COMMIT`), then run `sudo ufw reload`."
    )
    risk = (
        "Docker inserts DNAT/FORWARD rules directly into iptables, silently exposing "
        "`-p 8080:80` ports to the entire LAN/Wi-Fi even when `ufw status` says incoming is denied."
    )

    if has_ufw_docker_user or has_ipt_docker_user or has_nft_guard:
        sources_ok = []
        if has_ufw_docker_user:
            sources_ok.append("/etc/ufw/after.rules")
        if has_ipt_docker_user:
            sources_ok.append("iptables DOCKER-USER")
        if has_nft_guard:
            sources_ok.append("/etc/nftables.conf")
        return CheckResult(
            id="DOCKER_LAN_BYPASS_FIREWALL",
            category="Firewall & Containers",
            title="Docker UFW / LAN Bypass Guard",
            status=CheckStatus.PASS,
            evidence=f"DOCKER-USER egress/ingress guard configured ({', '.join(sources_ok)}).",
            risk=risk,
            remediation_cmd="No action needed.",
        )

    evidence = (
        f"ufw_enabled={ufw_enabled}, DOCKER-USER guard missing in /etc/ufw/after.rules; "
        f"published_containers={len(published_lines)}"
    )
    if published_lines:
        evidence += f" ({published_lines[0][:90]})"

    if ufw_enabled or published_lines:
        return CheckResult(
            id="DOCKER_LAN_BYPASS_FIREWALL",
            category="Firewall & Containers",
            title="Docker UFW / LAN Bypass Guard",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="DOCKER_LAN_BYPASS_FIREWALL",
        category="Firewall & Containers",
        title="Docker UFW / LAN Bypass Guard",
        status=CheckStatus.WARN,
        evidence=evidence,
        risk=risk,
        remediation_cmd=remediation,
    )


def check_docker_log_rotation_and_live_restore(probe: SystemProbe) -> CheckResult:
    """Check 10: Verify /etc/docker/daemon.json bounds logs and sets live-restore."""
    docker_present = (
        probe.is_dir("/etc/docker")
        or probe.is_dir("/var/lib/docker")
        or probe.exists("/run/docker.sock")
        or probe.exists("/var/run/docker.sock")
    )
    if not docker_present:
        return CheckResult(
            id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
            category="Firewall & Containers",
            title="Docker Log Rotation & Live Restore",
            status=CheckStatus.SKIP,
            evidence="Docker not detected on host.",
            risk="Unbounded Docker json-file logs can exhaust root SSD; missing live-restore kills containers on daemon upgrades.",
            remediation_cmd="No action needed unless Docker is installed.",
        )

    raw = probe.read_text("/etc/docker/daemon.json")
    remediation = (
        "Configure /etc/docker/daemon.json with:\n"
        '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "20m", "max-file": "5"},\n'
        '  "live-restore": true\n}\n'
        "Then run `sudo systemctl reload-or-restart docker`."
    )
    risk = (
        "Default Docker leaves container logs unbounded (filling root disk silently) and "
        "terminates all running containers during unattended dockerd package upgrades."
    )

    if raw is None:
        return CheckResult(
            id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
            category="Firewall & Containers",
            title="Docker Log Rotation & Live Restore",
            status=CheckStatus.FAIL,
            evidence="/etc/docker/daemon.json is missing.",
            risk=risk,
            remediation_cmd=remediation,
        )

    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError as exc:
        return CheckResult(
            id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
            category="Firewall & Containers",
            title="Docker Log Rotation & Live Restore",
            status=CheckStatus.FAIL,
            evidence=f"/etc/docker/daemon.json is invalid JSON: {exc}",
            risk=risk,
            remediation_cmd=remediation,
        )

    if not isinstance(cfg, dict):
        return CheckResult(
            id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
            category="Firewall & Containers",
            title="Docker Log Rotation & Live Restore",
            status=CheckStatus.FAIL,
            evidence="/etc/docker/daemon.json root value must be a JSON object.",
            risk=risk,
            remediation_cmd=remediation,
        )

    log_driver = cfg.get("log-driver", "json-file")
    log_opts = cfg.get("log-opts") if isinstance(cfg.get("log-opts"), dict) else {}
    max_size = log_opts.get("max-size")
    max_file = log_opts.get("max-file")
    live_restore = cfg.get("live-restore") is True

    if log_driver == "journald":
        logs_bounded = True
    else:
        logs_bounded = bool(max_size) and bool(max_file)

    evidence = (
        f"log-driver={log_driver}, max-size={max_size or 'unset'}, "
        f"max-file={max_file or 'unset'}, live-restore={cfg.get('live-restore', False)}"
    )

    if logs_bounded and live_restore:
        return CheckResult(
            id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
            category="Firewall & Containers",
            title="Docker Log Rotation & Live Restore",
            status=CheckStatus.PASS,
            evidence=evidence,
            risk=risk,
            remediation_cmd="No action needed.",
        )

    if logs_bounded or live_restore:
        return CheckResult(
            id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
            category="Firewall & Containers",
            title="Docker Log Rotation & Live Restore",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="DOCKER_LOG_ROTATION_AND_LIVE_RESTORE",
        category="Firewall & Containers",
        title="Docker Log Rotation & Live Restore",
        status=CheckStatus.FAIL,
        evidence=evidence,
        risk=risk,
        remediation_cmd=remediation,
    )


def check_journald_disk_cap(probe: SystemProbe) -> CheckResult:
    """Check 11: Verify systemd-journald SystemMaxUse is explicitly bounded."""
    ini = probe.read_systemd_ini_merged(
        "/etc/systemd/journald.conf",
        "/etc/systemd/journald.conf.d",
    )
    if not ini.sources and not probe.is_dir("/etc/systemd"):
        return CheckResult(
            id="JOURNALD_DISK_CAP",
            category="Storage & Logs",
            title="Journald Persistent Disk Cap",
            status=CheckStatus.SKIP,
            evidence="/etc/systemd not present in sysroot.",
            risk="Cannot inspect journald disk limits.",
            remediation_cmd="Verify syslog/journal rotation limits.",
        )

    max_use = ini.get("Journal", "SystemMaxUse")
    src = ini.origin("Journal", "SystemMaxUse") or "unset"
    parsed = _parse_size_bytes(max_use)

    remediation = (
        "sudo install -d /etc/systemd/journald.conf.d && "
        "printf '[Journal]\\nSystemMaxUse=500M\\nRuntimeMaxUse=100M\\n' | "
        "sudo tee /etc/systemd/journald.conf.d/99-disk-cap.conf >/dev/null && "
        "sudo systemctl restart systemd-journald"
    )
    risk = (
        "Uncapped journald logs can consume up to 4 GiB+ (or fill constrained laptop SSDs "
        "during chatty hardware/Wi-Fi error loops)."
    )

    if parsed is None or parsed <= 0:
        return CheckResult(
            id="JOURNALD_DISK_CAP",
            category="Storage & Logs",
            title="Journald Persistent Disk Cap",
            status=CheckStatus.FAIL,
            evidence=f"SystemMaxUse={max_use or 'unset'} ({src})",
            risk=risk,
            remediation_cmd=remediation,
        )

    if parsed > 4 * 1024**3:
        return CheckResult(
            id="JOURNALD_DISK_CAP",
            category="Storage & Logs",
            title="Journald Persistent Disk Cap",
            status=CheckStatus.WARN,
            evidence=f"SystemMaxUse={max_use} ({src}) exceeds 4 GiB.",
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="JOURNALD_DISK_CAP",
        category="Storage & Logs",
        title="Journald Persistent Disk Cap",
        status=CheckStatus.PASS,
        evidence=f"SystemMaxUse={max_use} ({src})",
        risk=risk,
        remediation_cmd="No action needed.",
    )


def check_oom_critical_daemon_protection(probe: SystemProbe) -> CheckResult:
    """Check 12: Verify proactive OOM handling and ssh/tailscaled OOM protection."""
    has_systemd = probe.is_dir("/etc/systemd")
    earlyoom_cfg = probe.read_text("/etc/default/earlyoom")
    if not has_systemd and earlyoom_cfg is None:
        return CheckResult(
            id="OOM_CRITICAL_DAEMON_PROTECTION",
            category="Memory & Stability",
            title="OOM & Critical Daemon Protection",
            status=CheckStatus.SKIP,
            evidence="Neither /etc/systemd nor /etc/default/earlyoom found in sysroot.",
            risk="Cannot inspect OOM protection policies.",
            remediation_cmd="Configure earlyoom/systemd-oomd and protect sshd from OOM killer.",
        )

    earlyoom_active = (
        probe.run_command(["systemctl", "is-active", "earlyoom"]).stdout.strip() == "active"
    )
    oomd_active = (
        probe.run_command(["systemctl", "is-active", "systemd-oomd"]).stdout.strip() == "active"
    )
    oomd_ini = probe.read_systemd_ini_merged(
        "/etc/systemd/oomd.conf",
        "/etc/systemd/oomd.conf.d",
    )
    has_proactive_oom = bool(
        earlyoom_cfg is not None
        or earlyoom_active
        or oomd_active
        or oomd_ini.sections.get("oom")
    )

    earlyoom_avoids_ssh = bool(
        earlyoom_cfg and re.search(r"--avoid\b[^\n]*ssh", earlyoom_cfg)
    )

    ssh_oom_adjust: int | None = None
    ssh_oom_src: str | None = None
    for pattern in (
        "/etc/systemd/system/ssh.service.d/*.conf",
        "/etc/systemd/system/sshd.service.d/*.conf",
    ):
        for vpath in probe.glob(pattern):
            ini = probe.read_systemd_ini_merged(vpath)
            raw_adj = ini.get("Service", "OOMScoreAdjust")
            if raw_adj is not None:
                try:
                    ssh_oom_adjust = int(raw_adj.strip())
                    ssh_oom_src = vpath
                except ValueError:
                    pass

    tailscale_oom_adjust: int | None = None
    for vpath in probe.glob("/etc/systemd/system/tailscaled.service.d/*.conf"):
        ini = probe.read_systemd_ini_merged(vpath)
        raw_adj = ini.get("Service", "OOMScoreAdjust")
        if raw_adj is not None:
            try:
                tailscale_oom_adjust = int(raw_adj.strip())
            except ValueError:
                pass

    slice_bounded = False
    for pattern in (
        "/etc/systemd/system/docker.service.d/*.conf",
        "/etc/systemd/system/user.slice.d/*.conf",
    ):
        for vpath in probe.glob(pattern):
            ini = probe.read_systemd_ini_merged(vpath)
            for sec in ("service", "slice"):
                if ini.get(sec, "MemoryHigh") or ini.get(sec, "MemoryMax"):
                    slice_bounded = True

    ssh_protected = (ssh_oom_adjust is not None and ssh_oom_adjust <= -500) or earlyoom_avoids_ssh

    evidence_parts = [
        f"earlyoom_cfg={'yes' if earlyoom_cfg is not None else 'no'}",
        f"oomd={'yes' if (oomd_active or oomd_ini.sections.get('oom')) else 'no'}",
        f"ssh_OOMScoreAdjust={ssh_oom_adjust if ssh_oom_adjust is not None else 'unset'}"
        + (f" ({ssh_oom_src})" if ssh_oom_src else ""),
        f"tailscaled_OOMScoreAdjust={tailscale_oom_adjust if tailscale_oom_adjust is not None else 'unset'}",
        f"slice_memory_bounds={'yes' if slice_bounded else 'no'}",
    ]
    evidence = ", ".join(evidence_parts)

    remediation = (
        "Install earlyoom (`sudo apt install -y earlyoom`), protect sshd/tailscaled in "
        "/etc/default/earlyoom (`EARLYOOM_ARGS=\"-r 60 --avoid '(^|/)(sshd|tailscaled)$'\"`), "
        "and add `OOMScoreAdjust=-900` via `sudo systemctl edit ssh` / `tailscaled`."
    )
    risk = (
        "Runaway Docker builds or local AI/agent processes can exhaust RAM and trigger the "
        "kernel OOM-killer against sshd or tailscaled, permanently stranding the host."
    )

    if has_proactive_oom and ssh_protected:
        return CheckResult(
            id="OOM_CRITICAL_DAEMON_PROTECTION",
            category="Memory & Stability",
            title="OOM & Critical Daemon Protection",
            status=CheckStatus.PASS,
            evidence=evidence,
            risk=risk,
            remediation_cmd="No action needed.",
        )

    if has_proactive_oom or ssh_protected or slice_bounded:
        return CheckResult(
            id="OOM_CRITICAL_DAEMON_PROTECTION",
            category="Memory & Stability",
            title="OOM & Critical Daemon Protection",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="OOM_CRITICAL_DAEMON_PROTECTION",
        category="Memory & Stability",
        title="OOM & Critical Daemon Protection",
        status=CheckStatus.FAIL,
        evidence=evidence,
        risk=risk,
        remediation_cmd=remediation,
    )


def check_filesystem_and_inode_headroom(probe: SystemProbe) -> CheckResult:
    """Check 13: Verify root filesystem disk and inode headroom (<85% warn, <92% fail)."""
    snap = probe.get_statvfs("/")
    if snap is None:
        return CheckResult(
            id="FILESYSTEM_AND_INODE_HEADROOM",
            category="Storage & Logs",
            title="Root Disk & Inode Headroom",
            status=CheckStatus.SKIP,
            evidence="statvfs unavailable for '/' in non-root sysroot.",
            risk="Full disk or inode exhaustion breaks apt, Docker, systemd, and SSH sessions.",
            remediation_cmd="Check `df -h /` and `df -i /` on target host.",
        )

    disk_pct = snap.disk_used_percent
    inode_pct = snap.inode_used_percent
    max_pct = max(disk_pct, inode_pct)

    gib = 1024**3
    evidence = (
        f"/ disk used={disk_pct:.1f}% "
        f"({(snap.total_bytes - snap.free_bytes) / gib:.1f}/{snap.total_bytes / gib:.1f} GiB), "
        f"inodes used={inode_pct:.1f}% "
        f"({snap.total_inodes - snap.free_inodes}/{snap.total_inodes})"
    )
    remediation = (
        "Prune unused Docker layers/volumes (`docker system df && docker system prune`), "
        "vacuum journald (`sudo journalctl --vacuum-size=200M`), and remove old kernels (`sudo apt autoremove`)."
    )
    risk = (
        "Once root disk or inodes hit 95-100%, services fail to write PID/temp files, "
        "databases corrupt, and package repairs become difficult."
    )

    if max_pct >= 92.0:
        return CheckResult(
            id="FILESYSTEM_AND_INODE_HEADROOM",
            category="Storage & Logs",
            title="Root Disk & Inode Headroom",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    if max_pct >= 85.0:
        return CheckResult(
            id="FILESYSTEM_AND_INODE_HEADROOM",
            category="Storage & Logs",
            title="Root Disk & Inode Headroom",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="FILESYSTEM_AND_INODE_HEADROOM",
        category="Storage & Logs",
        title="Root Disk & Inode Headroom",
        status=CheckStatus.PASS,
        evidence=evidence,
        risk=risk,
        remediation_cmd="No action needed.",
    )


def check_ssd_nvme_wear_indicators(probe: SystemProbe) -> CheckResult:
    """Check 14: Inspect NVMe controller state and optional least-privilege SMART cache."""
    nvmes = probe.glob("/sys/class/nvme/nvme*")
    if not nvmes:
        return CheckResult(
            id="SSD_NVME_WEAR_INDICATORS",
            category="Thermals & Hardware",
            title="NVMe SSD State & Wear Telemetry",
            status=CheckStatus.SKIP,
            evidence="No /sys/class/nvme/nvme* controllers present.",
            risk="Unmonitored SSD wear can cause sudden read-only remounts on 24/7 logging servers.",
            remediation_cmd="If using SATA SSDs, run a periodic smartd/smartctl health timer.",
        )

    states: list[str] = []
    unhealthy_ctrl = False
    for dev in nvmes:
        name = dev.rsplit("/", 1)[-1]
        state = (probe.read_text(f"{dev}/state") or "unknown").strip().lower()
        model = (probe.read_text(f"{dev}/model") or "").strip()
        label = f"{name}({model}): state={state}" if model else f"{name}: state={state}"
        states.append(label)
        if state != "live":
            unhealthy_ctrl = True

    smart_cache = (
        probe.read_json("/var/lib/laptop-server-doctor/nvme-smart.json")
        or probe.read_json("/var/cache/smartd/nvme-smart.json")
    )

    collector_hint = (
        "Deploy a least-privilege systemd timer (`CapabilityBoundingSet=CAP_SYS_ADMIN`, "
        "`NoNewPrivileges=yes`, `ProtectSystem=strict`) running `nvme smart-log /dev/nvme0 -o json` "
        "into /var/lib/laptop-server-doctor/nvme-smart.json so unprivileged audits can track wear."
    )
    risk = (
        "Consumer laptop NVMe drives under 24/7 container/swap/log writes degrade silently; "
        "raw NVMe SMART ioctls require CAP_SYS_ADMIN, so unmonitored wear leads to sudden disk failure."
    )

    if unhealthy_ctrl:
        return CheckResult(
            id="SSD_NVME_WEAR_INDICATORS",
            category="Thermals & Hardware",
            title="NVMe SSD State & Wear Telemetry",
            status=CheckStatus.FAIL,
            evidence="; ".join(states),
            risk="NVMe controller is not in 'live' state—hardware/PCIe link fault detected.",
            remediation_cmd="Inspect `dmesg | grep -i nvme` and back up critical data immediately.",
        )

    if isinstance(smart_cache, dict):
        crit_warn = int(smart_cache.get("critical_warning", 0) or 0)
        media_errs = int(smart_cache.get("media_errors", 0) or 0)
        pct_used = int(smart_cache.get("percentage_used", 0) or 0)
        avail_spare = int(smart_cache.get("available_spare", 100) or 100)
        evidence = (
            f"{'; '.join(states)}; cached SMART: percentage_used={pct_used}%, "
            f"available_spare={avail_spare}%, media_errors={media_errs}, critical_warning={crit_warn}"
        )
        if crit_warn > 0 or media_errs > 0 or pct_used >= 95:
            return CheckResult(
                id="SSD_NVME_WEAR_INDICATORS",
                category="Thermals & Hardware",
                title="NVMe SSD State & Wear Telemetry",
                status=CheckStatus.FAIL,
                evidence=evidence,
                risk=risk,
                remediation_cmd="Schedule immediate NVMe replacement and verify off-host backups.",
            )
        if pct_used >= 80 or avail_spare <= 20:
            return CheckResult(
                id="SSD_NVME_WEAR_INDICATORS",
                category="Thermals & Hardware",
                title="NVMe SSD State & Wear Telemetry",
                status=CheckStatus.WARN,
                evidence=evidence,
                risk=risk,
                remediation_cmd="Plan NVMe replacement and reduce swap/log write amplification.",
            )
        return CheckResult(
            id="SSD_NVME_WEAR_INDICATORS",
            category="Thermals & Hardware",
            title="NVMe SSD State & Wear Telemetry",
            status=CheckStatus.PASS,
            evidence=evidence,
            risk=risk,
            remediation_cmd="No action needed.",
        )

    return CheckResult(
        id="SSD_NVME_WEAR_INDICATORS",
        category="Thermals & Hardware",
        title="NVMe SSD State & Wear Telemetry",
        status=CheckStatus.WARN,
        evidence=f"{'; '.join(states)}; no cached SMART telemetry (raw NVMe SMART requires CAP_SYS_ADMIN)",
        risk=risk,
        remediation_cmd=collector_hint,
    )


def check_systemd_failed_units_and_watchdog(probe: SystemProbe) -> CheckResult:
    """Check 15: Verify RuntimeWatchdogSec and zero failed systemd units."""
    ini = probe.read_systemd_ini_merged(
        "/etc/systemd/system.conf",
        "/etc/systemd/system.conf.d",
    )
    if not ini.sources and not probe.is_dir("/etc/systemd"):
        return CheckResult(
            id="SYSTEMD_FAILED_UNITS_AND_WATCHDOG",
            category="Memory & Stability",
            title="Systemd Failed Units & Hardware Watchdog",
            status=CheckStatus.SKIP,
            evidence="/etc/systemd not present in sysroot.",
            risk="Cannot inspect systemd watchdog or failed unit state.",
            remediation_cmd="Check service manager health manually.",
        )

    raw_wd = ini.get("Manager", "RuntimeWatchdogSec")
    wd_src = ini.origin("Manager", "RuntimeWatchdogSec") or "unset"
    wd_sec = _parse_duration_seconds(raw_wd)

    failed_cmd = probe.run_command(
        ["systemctl", "list-units", "--state=failed", "--no-legend", "--plain"]
    )
    failed_text: str | None = None
    if failed_cmd.returncode == 0:
        failed_text = failed_cmd.stdout
    else:
        failed_text = probe.read_text("/var/lib/laptop-server-doctor/failed-units.txt")

    failed_units: list[str] = []
    if failed_text is not None:
        for line in failed_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            failed_units.append(stripped.split()[0])

    wd_ok = wd_sec is not None and wd_sec > 0
    failed_desc = (
        f"{len(failed_units)} ({', '.join(failed_units[:5])})"
        if failed_units
        else ("0" if failed_text is not None else "unknown (systemctl unavailable)")
    )
    evidence = f"RuntimeWatchdogSec={raw_wd or 'unset'} ({wd_src}), failed_units={failed_desc}"

    remediation = (
        "Inspect failed units with `systemctl --failed` and `journalctl -xe`, and enable "
        "hardware watchdog recovery in /etc/systemd/system.conf.d/99-watchdog.conf with "
        "`[Manager]\\nRuntimeWatchdogSec=30s\\nRebootWatchdogSec=2min\\n`, then `sudo systemctl daemon-reexec`."
    )
    risk = (
        "Failed units indicate degraded services, and without RuntimeWatchdogSec a "
        "kernel deadlock or soft-lockup hangs indefinitely instead of auto-rebooting."
    )

    if failed_units:
        return CheckResult(
            id="SYSTEMD_FAILED_UNITS_AND_WATCHDOG",
            category="Memory & Stability",
            title="Systemd Failed Units & Hardware Watchdog",
            status=CheckStatus.FAIL,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    if not wd_ok:
        return CheckResult(
            id="SYSTEMD_FAILED_UNITS_AND_WATCHDOG",
            category="Memory & Stability",
            title="Systemd Failed Units & Hardware Watchdog",
            status=CheckStatus.WARN,
            evidence=evidence,
            risk=risk,
            remediation_cmd=remediation,
        )

    return CheckResult(
        id="SYSTEMD_FAILED_UNITS_AND_WATCHDOG",
        category="Memory & Stability",
        title="Systemd Failed Units & Hardware Watchdog",
        status=CheckStatus.PASS,
        evidence=evidence,
        risk=risk,
        remediation_cmd="No action needed.",
    )


ALL_CHECKS: tuple[Callable[[SystemProbe], CheckResult], ...] = (
    check_lid_suspend_guard,
    check_systemd_sleep_disabled,
    check_unattended_luks_boot,
    check_power_return_wake_on_ac,
    check_battery_ups_health_and_shutdown,
    check_thermal_headroom,
    check_ssh_hardening,
    check_overlay_network_resilience,
    check_docker_lan_bypass_firewall,
    check_docker_log_rotation_and_live_restore,
    check_journald_disk_cap,
    check_oom_critical_daemon_protection,
    check_filesystem_and_inode_headroom,
    check_ssd_nvme_wear_indicators,
    check_systemd_failed_units_and_watchdog,
)


def run_all_checks(probe: SystemProbe) -> list[CheckResult]:
    """Execute all 15 read-only survival checks deterministically."""
    return [check_fn(probe) for check_fn in ALL_CHECKS]
