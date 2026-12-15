"""Built-in synthetic laptop server profiles for instant cross-platform demos."""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
from typing import Iterator

from laptop_server_doctor.checks import run_all_checks
from laptop_server_doctor.probe import CommandResult, StatVfsSnapshot, SystemProbe
from laptop_server_doctor.report import AuditReport, build_report


def _write(root: Path, rel_path: str, content: str) -> None:
    target = root / rel_path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _build_unhardened_tree(root: Path) -> SystemProbe:
    """Materialize a synthetic unhardened gaming laptop repurposed as a server (32/100)."""
    _write(root, "/etc/hostname", "homelab-node-01\n")
    _write(
        root,
        "/etc/systemd/logind.conf",
        "[Login]\n#HandleLidSwitch=suspend\n#HandleLidSwitchExternalPower=suspend\n",
    )
    _write(
        root,
        "/etc/systemd/sleep.conf",
        "[Sleep]\nAllowSuspend=no\n#AllowHibernation=yes\n",
    )
    _write(
        root,
        "/etc/crypttab",
        "nvme0n1p3_crypt UUID=11111111-2222-3333-4444-555555555555 none luks,discard\n",
    )
    _write(
        root,
        "/proc/cmdline",
        "BOOT_IMAGE=/vmlinuz-6.8.0-generic root=/dev/mapper/vgubuntu-root ro quiet splash\n",
    )
    _write(
        root,
        "/sys/class/firmware-attributes/dell-wmi-sysman/attributes/WakeOnAc/current_value",
        "Disabled\n",
    )
    _write(root, "/sys/class/power_supply/AC/type", "Mains\n")
    _write(root, "/sys/class/power_supply/AC/online", "1\n")
    _write(root, "/sys/class/power_supply/BAT0/type", "Battery\n")
    _write(root, "/sys/class/power_supply/BAT0/status", "Full\n")
    _write(root, "/sys/class/power_supply/BAT0/capacity", "100\n")
    _write(root, "/sys/class/power_supply/BAT0/energy_full", "32400000\n")
    _write(root, "/sys/class/power_supply/BAT0/energy_full_design", "60000000\n")
    _write(
        root,
        "/etc/UPower/UPower.conf",
        "[UPower]\nUsePercentageForPolicy=true\nCriticalPowerAction=PowerOff\n",
    )

    _write(root, "/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
    _write(root, "/sys/class/thermal/thermal_zone0/temp", "69000\n")
    _write(root, "/sys/class/thermal/thermal_zone0/trip_point_0_type", "critical\n")
    _write(root, "/sys/class/thermal/thermal_zone0/trip_point_0_temp", "100000\n")

    _write(
        root,
        "/etc/ssh/sshd_config",
        "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\n",
    )
    _write(
        root,
        "/etc/ssh/sshd_config.d/50-cloud-init.conf",
        "PasswordAuthentication yes\n",
    )

    _write(root, "/sys/class/net/tailscale0/operstate", "unknown\n")
    _write(
        root,
        "/var/lib/laptop-server-doctor/tailscale-status.json",
        json.dumps(
            {
                "BackendState": "Running",
                "Self": {
                    "HostName": "homelab-node-01",
                    "KeyExpiry": "2026-09-15T12:00:00Z",
                },
            }
        ),
    )

    _write(root, "/etc/ufw/ufw.conf", "ENABLED=yes\n")
    _write(
        root,
        "/etc/ufw/after.rules",
        "*filter\n:ufw-after-input - [0:0]\nCOMMIT\n",
    )
    _write(
        root,
        "/etc/docker/daemon.json",
        json.dumps(
            {
                "log-driver": "json-file",
                "log-opts": {"max-size": "50m", "max-file": "3"},
            }
        ),
    )
    _write(root, "/etc/systemd/journald.conf", "[Journal]\n#SystemMaxUse=\n")
    _write(root, "/etc/systemd/system.conf", "[Manager]\nRuntimeWatchdogSec=30s\n")
    _write(root, "/sys/class/nvme/nvme0/state", "live\n")
    _write(root, "/sys/class/nvme/nvme0/model", "NVMe Consumer SSD 1TB\n")

    def _runner(argv: list[str] | tuple[str, ...]) -> CommandResult:
        cmd = list(argv)
        if cmd[:2] == ["docker", "ps"]:
            return CommandResult(0, "agent-web 0.0.0.0:3000->3000/tcp\n", "")
        if cmd[:2] == ["iptables", "-S"]:
            return CommandResult(0, "-P DOCKER-USER ACCEPT\n-A DOCKER-USER -j RETURN\n", "")
        if cmd[:3] == ["systemctl", "list-units", "--state=failed"]:
            return CommandResult(0, "", "")
        if cmd[:2] == ["systemctl", "is-active"]:
            return CommandResult(3, "inactive\n", "")
        return CommandResult(127, "", "not available in demo")

    statvfs = {
        "/": StatVfsSnapshot(
            total_bytes=950 * 1024**3,
            free_bytes=500 * 1024**3,
            available_bytes=455 * 1024**3,
            total_inodes=62_000_000,
            free_inodes=59_000_000,
            available_inodes=59_000_000,
        )
    }

    return SystemProbe(
        sysroot=root,
        command_runner=_runner,
        statvfs_override=statvfs,
        hostname_override="unhardened-gaming-laptop",
    )


def _build_hardened_tree(root: Path) -> SystemProbe:
    """Materialize a synthetic hardened headless laptop server profile (98/100)."""
    _write(root, "/etc/hostname", "homelab-node-01\n")
    _write(root, "/etc/systemd/logind.conf", "[Login]\n#HandleLidSwitch=suspend\n")
    _write(
        root,
        "/etc/systemd/logind.conf.d/99-headless-lid.conf",
        "[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\nHandleLidSwitchDocked=ignore\n",
    )
    _write(root, "/etc/systemd/sleep.conf", "[Sleep]\n")
    _write(
        root,
        "/etc/systemd/sleep.conf.d/99-disable-sleep.conf",
        "[Sleep]\nAllowSuspend=no\nAllowHibernation=no\nAllowHybridSleep=no\nAllowSuspendThenHibernate=no\n",
    )
    _write(
        root,
        "/etc/crypttab",
        "nvme0n1p3_crypt UUID=11111111-2222-3333-4444-555555555555 none luks,discard,clevis\n",
    )
    _write(
        root,
        "/proc/cmdline",
        "BOOT_IMAGE=/vmlinuz-6.8.0-generic root=/dev/mapper/vgubuntu-root ro quiet plymouth.enable=0\n",
    )
    _write(
        root,
        "/sys/class/firmware-attributes/dell-wmi-sysman/attributes/WakeOnAc/current_value",
        "LastState\n",
    )
    _write(root, "/sys/class/power_supply/AC/type", "Mains\n")
    _write(root, "/sys/class/power_supply/AC/online", "1\n")
    _write(root, "/sys/class/power_supply/BAT0/type", "Battery\n")
    _write(root, "/sys/class/power_supply/BAT0/status", "Not charging\n")
    _write(root, "/sys/class/power_supply/BAT0/capacity", "80\n")
    _write(root, "/sys/class/power_supply/BAT0/energy_full", "51000000\n")
    _write(root, "/sys/class/power_supply/BAT0/energy_full_design", "60000000\n")
    _write(
        root,
        "/etc/UPower/UPower.conf",
        "[UPower]\nUsePercentageForPolicy=true\nPercentageAction=10\nCriticalPowerAction=PowerOff\n",
    )

    _write(root, "/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
    _write(root, "/sys/class/thermal/thermal_zone0/temp", "58000\n")
    _write(root, "/sys/class/thermal/thermal_zone0/trip_point_0_type", "critical\n")
    _write(root, "/sys/class/thermal/thermal_zone0/trip_point_0_temp", "100000\n")

    _write(
        root,
        "/etc/ssh/sshd_config",
        "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
    )
    _write(
        root,
        "/etc/ssh/sshd_config.d/01-hardening.conf",
        "PasswordAuthentication no\nPermitRootLogin no\nKbdInteractiveAuthentication no\n",
    )
    _write(
        root,
        "/etc/ssh/sshd_config.d/50-cloud-init.conf",
        "PasswordAuthentication yes\n",
    )

    _write(root, "/sys/class/net/tailscale0/operstate", "unknown\n")
    _write(
        root,
        "/var/lib/laptop-server-doctor/tailscale-status.json",
        json.dumps(
            {
                "BackendState": "Running",
                "Self": {
                    "HostName": "homelab-node-01",
                    "KeyExpiry": "0001-01-01T00:00:00Z",
                    "KeyExpiryDisabled": True,
                },
            }
        ),
    )

    _write(root, "/etc/ufw/ufw.conf", "ENABLED=yes\n")
    _write(
        root,
        "/etc/ufw/after.rules",
        "*filter\n:ufw-after-input - [0:0]\n:DOCKER-USER - [0:0]\n"
        "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n"
        "-A DOCKER-USER -i enp2s0 -j DROP\n"
        "-A DOCKER-USER -i wlp3s0 -j DROP\n"
        "-A DOCKER-USER -j RETURN\nCOMMIT\n",
    )
    _write(
        root,
        "/etc/docker/daemon.json",
        json.dumps(
            {
                "log-driver": "json-file",
                "log-opts": {"max-size": "20m", "max-file": "5"},
                "live-restore": True,
            }
        ),
    )
    _write(root, "/etc/systemd/journald.conf", "[Journal]\n")
    _write(
        root,
        "/etc/systemd/journald.conf.d/99-disk-cap.conf",
        "[Journal]\nSystemMaxUse=500M\nRuntimeMaxUse=100M\n",
    )
    _write(
        root,
        "/etc/default/earlyoom",
        'EARLYOOM_ARGS="-r 60 --avoid \'(^|/)(sshd|tailscaled)$\'"\n',
    )
    _write(
        root,
        "/etc/systemd/system/ssh.service.d/99-oom.conf",
        "[Service]\nOOMScoreAdjust=-900\n",
    )
    _write(
        root,
        "/etc/systemd/system/tailscaled.service.d/99-oom.conf",
        "[Service]\nOOMScoreAdjust=-800\n",
    )
    _write(
        root,
        "/etc/systemd/system/docker.service.d/99-mem.conf",
        "[Service]\nMemoryHigh=12G\n",
    )
    _write(root, "/etc/systemd/system.conf", "[Manager]\n")
    _write(
        root,
        "/etc/systemd/system.conf.d/99-watchdog.conf",
        "[Manager]\nRuntimeWatchdogSec=30s\n",
    )
    _write(root, "/sys/class/nvme/nvme0/state", "live\n")
    _write(root, "/sys/class/nvme/nvme0/model", "NVMe Server-Grade SSD 1TB\n")
    _write(
        root,
        "/var/lib/laptop-server-doctor/nvme-smart.json",
        json.dumps(
            {
                "critical_warning": 0,
                "percentage_used": 6,
                "available_spare": 100,
                "media_errors": 0,
            }
        ),
    )

    def _runner(argv: list[str] | tuple[str, ...]) -> CommandResult:
        cmd = list(argv)
        if cmd[:2] == ["docker", "ps"]:
            return CommandResult(0, "agent-web 127.0.0.1:3000->3000/tcp\n", "")
        if cmd[:2] == ["iptables", "-S"]:
            return CommandResult(
                0,
                "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n"
                "-A DOCKER-USER -i enp2s0 -j DROP\n",
                "",
            )
        if cmd[:3] == ["systemctl", "list-units", "--state=failed"]:
            return CommandResult(0, "", "")
        if cmd[:2] == ["systemctl", "is-active"]:
            return CommandResult(0, "active\n", "")
        return CommandResult(127, "", "not available in demo")

    statvfs = {
        "/": StatVfsSnapshot(
            total_bytes=950 * 1024**3,
            free_bytes=620 * 1024**3,
            available_bytes=575 * 1024**3,
            total_inodes=62_000_000,
            free_inodes=60_200_000,
            available_inodes=60_200_000,
        )
    }

    return SystemProbe(
        sysroot=root,
        command_runner=_runner,
        statvfs_override=statvfs,
        hostname_override="hardened-headless-node",
    )


@contextmanager
def demo_probe(profile: str) -> Iterator[SystemProbe]:
    """Create a temporary synthetic sysroot for 'unhardened' or 'hardened'."""
    with tempfile.TemporaryDirectory(prefix="laptop-server-doctor-demo-") as tmpdir:
        root = Path(tmpdir)
        if profile == "unhardened":
            yield _build_unhardened_tree(root)
        elif profile == "hardened":
            yield _build_hardened_tree(root)
        else:
            raise ValueError(f"Unknown demo profile: {profile!r}")


def run_demo_profile(profile: str) -> AuditReport:
    """Run all 15 survival checks against a built-in synthetic profile."""
    with demo_probe(profile) as probe:
        results = run_all_checks(probe)
        return build_report(
            hostname=probe.get_hostname(),
            sysroot=f"demo://{profile}",
            results=results,
        )
