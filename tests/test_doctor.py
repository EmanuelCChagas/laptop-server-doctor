"""Comprehensive unit tests for laptop-server-doctor (pure stdlib unittest)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from laptop_server_doctor.checks import (
    CheckStatus,
    check_battery_ups_health_and_shutdown,
    check_docker_lan_bypass_firewall,
    check_docker_log_rotation_and_live_restore,
    check_filesystem_and_inode_headroom,
    check_journald_disk_cap,
    check_lid_suspend_guard,
    check_oom_critical_daemon_protection,
    check_overlay_network_resilience,
    check_power_return_wake_on_ac,
    check_ssd_nvme_wear_indicators,
    check_ssh_hardening,
    check_systemd_failed_units_and_watchdog,
    check_systemd_sleep_disabled,
    check_thermal_headroom,
    check_unattended_luks_boot,
    run_all_checks,
)
from laptop_server_doctor.cli import main as cli_main
from laptop_server_doctor.demo import run_demo_profile
from laptop_server_doctor.probe import CommandResult, StatVfsSnapshot, SystemProbe
from laptop_server_doctor.report import Verdict, build_report


class BaseSysrootTestCase(unittest.TestCase):
    """Helper base class managing an isolated temporary synthetic sysroot."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="lsd-test-")
        self.root = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def write(self, rel_path: str, content: str) -> None:
        target = self.root / rel_path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def mkdir(self, rel_path: str) -> None:
        (self.root / rel_path.lstrip("/")).mkdir(parents=True, exist_ok=True)


class TestSurvivalChecks(BaseSysrootTestCase):
    """Tests for all 15 modular survival checks and probe parsing semantics."""

    def test_01_lid_suspend_guard_dropin_precedence(self) -> None:
        self.write(
            "/etc/systemd/logind.conf",
            "[Login]\nHandleLidSwitch=suspend\nHandleLidSwitchExternalPower=suspend\n",
        )
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(check_lid_suspend_guard(probe).status, CheckStatus.FAIL)

        self.write(
            "/etc/systemd/logind.conf.d/50-partial.conf",
            "[Login]\nHandleLidSwitch=ignore\n",
        )
        self.assertEqual(check_lid_suspend_guard(probe).status, CheckStatus.WARN)

        self.write(
            "/etc/systemd/logind.conf.d/99-headless.conf",
            "[Login]\nHandleLidSwitchExternalPower=ignore\nHandleLidSwitchDocked=ignore\n",
        )
        res = check_lid_suspend_guard(probe)
        self.assertEqual(res.status, CheckStatus.PASS)
        self.assertIn("99-headless.conf", res.evidence)

    def test_02_systemd_sleep_disabled(self) -> None:
        self.write("/etc/systemd/sleep.conf", "[Sleep]\n#AllowSuspend=yes\n")
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(check_systemd_sleep_disabled(probe).status, CheckStatus.FAIL)

        self.write("/etc/systemd/sleep.conf.d/10-nosusp.conf", "[Sleep]\nAllowSuspend=no\n")
        self.assertEqual(check_systemd_sleep_disabled(probe).status, CheckStatus.WARN)

        self.write(
            "/etc/systemd/sleep.conf.d/99-nosleep.conf",
            "[Sleep]\nAllowHibernation=no\nAllowHybridSleep=no\n",
        )
        self.assertEqual(check_systemd_sleep_disabled(probe).status, CheckStatus.PASS)

    def test_03_luks_manual_passphrase_fails(self) -> None:
        self.write(
            "/etc/crypttab",
            "nvme0n1p3_crypt UUID=abcd-1234 none luks,discard\n",
        )
        self.write("/proc/cmdline", "root=/dev/mapper/root ro quiet\n")
        res = check_unattended_luks_boot(SystemProbe(sysroot=self.root))
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertIn("nvme0n1p3_crypt", res.evidence)

    def test_04_luks_clevis_plymouth_race_warns_and_passes_when_disabled(self) -> None:
        self.write(
            "/etc/crypttab",
            "nvme0n1p3_crypt UUID=abcd-1234 none luks,discard,clevis\n",
        )
        self.write("/proc/cmdline", "root=/dev/mapper/root ro quiet splash\n")
        warn_res = check_unattended_luks_boot(SystemProbe(sysroot=self.root))
        self.assertEqual(warn_res.status, CheckStatus.WARN)
        self.assertIn("Plymouth", warn_res.risk)

        self.write(
            "/proc/cmdline",
            "root=/dev/mapper/root ro quiet splash plymouth.enable=0\n",
        )
        pass_res = check_unattended_luks_boot(SystemProbe(sysroot=self.root))
        self.assertEqual(pass_res.status, CheckStatus.PASS)

    def test_05_luks_tpm2_and_empty_crypttab(self) -> None:
        self.write("/etc/crypttab", "# no encrypted volumes\n")
        self.write("/proc/cmdline", "root=/dev/nvme0n1p2 ro quiet\n")
        self.assertEqual(
            check_unattended_luks_boot(SystemProbe(sysroot=self.root)).status,
            CheckStatus.PASS,
        )

        self.write(
            "/etc/crypttab",
            "root_crypt UUID=abcd-1234 none luks,tpm2-device=auto\n",
        )
        self.assertEqual(
            check_unattended_luks_boot(SystemProbe(sysroot=self.root)).status,
            CheckStatus.PASS,
        )

    def test_06_power_return_wake_on_ac_variants(self) -> None:
        probe = SystemProbe(sysroot=self.root)
        skip_res = check_power_return_wake_on_ac(probe)
        self.assertEqual(skip_res.status, CheckStatus.SKIP)
        self.assertIn("Wake on AC", skip_res.remediation_cmd)

        attr = "/sys/class/firmware-attributes/dell-wmi-sysman/attributes/WakeOnAc/current_value"
        self.write(attr, "Disabled\n")
        self.assertEqual(check_power_return_wake_on_ac(probe).status, CheckStatus.FAIL)

        self.write(attr, "LastState\n")
        self.assertEqual(check_power_return_wake_on_ac(probe).status, CheckStatus.WARN)

        self.write(attr, "PowerOn\n")
        self.assertEqual(check_power_return_wake_on_ac(probe).status, CheckStatus.PASS)

    def test_07_battery_wear_calculation_and_upower_policy(self) -> None:
        self.write("/sys/class/power_supply/AC/type", "Mains\n")
        self.write("/sys/class/power_supply/AC/online", "1\n")
        self.write("/sys/class/power_supply/BAT0/status", "Full\n")
        self.write("/sys/class/power_supply/BAT0/capacity", "100\n")
        self.write("/sys/class/power_supply/BAT0/energy_full", "25000000\n")
        self.write("/sys/class/power_supply/BAT0/energy_full_design", "50000000\n")
        self.write(
            "/etc/UPower/UPower.conf",
            "[UPower]\nPercentageAction=10\nCriticalPowerAction=PowerOff\n",
        )
        probe = SystemProbe(sysroot=self.root)
        warn_res = check_battery_ups_health_and_shutdown(probe)
        self.assertEqual(warn_res.status, CheckStatus.WARN)
        self.assertIn("health=50.0%", warn_res.evidence)
        self.assertIn("wear=50.0%", warn_res.evidence)

        # Severely degraded battery -> FAIL
        self.write("/sys/class/power_supply/BAT0/energy_full", "14000000\n")
        self.assertEqual(
            check_battery_ups_health_and_shutdown(probe).status,
            CheckStatus.FAIL,
        )

        # Healthy battery but CriticalPowerAction=HybridSleep -> FAIL
        self.write("/sys/class/power_supply/BAT0/energy_full", "45000000\n")
        self.write(
            "/etc/UPower/UPower.conf",
            "[UPower]\nPercentageAction=10\nCriticalPowerAction=HybridSleep\n",
        )
        self.assertEqual(
            check_battery_ups_health_and_shutdown(probe).status,
            CheckStatus.FAIL,
        )

        # Healthy battery + PowerOff -> PASS
        self.write(
            "/etc/UPower/UPower.conf",
            "[UPower]\nPercentageAction=10\nCriticalPowerAction=PowerOff\n",
        )
        self.assertEqual(
            check_battery_ups_health_and_shutdown(probe).status,
            CheckStatus.PASS,
        )

    def test_08_thermal_headroom_thresholds(self) -> None:
        self.write("/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
        self.write("/sys/class/thermal/thermal_zone0/trip_point_0_type", "critical\n")
        self.write("/sys/class/thermal/thermal_zone0/trip_point_0_temp", "100000\n")
        probe = SystemProbe(sysroot=self.root)

        self.write("/sys/class/thermal/thermal_zone0/temp", "60000\n")
        self.assertEqual(check_thermal_headroom(probe).status, CheckStatus.PASS)

        # 86C -> within 14C of 100C critical -> WARN
        self.write("/sys/class/thermal/thermal_zone0/temp", "86000\n")
        self.assertEqual(check_thermal_headroom(probe).status, CheckStatus.WARN)

        # 96C -> within 4C of critical -> FAIL
        self.write("/sys/class/thermal/thermal_zone0/temp", "96000\n")
        self.assertEqual(check_thermal_headroom(probe).status, CheckStatus.FAIL)

    def test_09_sshd_config_first_match_wins_dropin_precedence(self) -> None:
        # Ubuntu/Debian puts `Include /etc/ssh/sshd_config.d/*.conf` at the top.
        # First-match-wins means 01-hardening.conf beats 50-cloud-init.conf and main sshd_config!
        self.write(
            "/etc/ssh/sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\n"
            "PasswordAuthentication yes\n"
            "PermitRootLogin yes\n",
        )
        self.write(
            "/etc/ssh/sshd_config.d/50-cloud-init.conf",
            "PasswordAuthentication yes\n",
        )
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(check_ssh_hardening(probe).status, CheckStatus.FAIL)

        self.write(
            "/etc/ssh/sshd_config.d/01-hardening.conf",
            "PasswordAuthentication no\n"
            "PermitRootLogin no\n"
            "KbdInteractiveAuthentication no\n",
        )
        pass_res = check_ssh_hardening(probe)
        self.assertEqual(pass_res.status, CheckStatus.PASS)
        self.assertIn("01-hardening.conf", pass_res.evidence)

        # Conversely, if main sshd_config puts PasswordAuthentication yes BEFORE Include, main wins!
        self.write(
            "/etc/ssh/sshd_config",
            "PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n",
        )
        fail_res = check_ssh_hardening(probe)
        self.assertEqual(fail_res.status, CheckStatus.FAIL)
        self.assertIn("/etc/ssh/sshd_config)", fail_res.evidence)

    def test_10_overlay_network_tailscale_key_expiry_and_wireguard(self) -> None:
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(check_overlay_network_resilience(probe).status, CheckStatus.FAIL)

        self.write("/sys/class/net/tailscale0/operstate", "unknown\n")
        self.write(
            "/var/lib/laptop-server-doctor/tailscale-status.json",
            json.dumps(
                {
                    "BackendState": "Running",
                    "Self": {"KeyExpiry": "2026-08-01T00:00:00Z"},
                }
            ),
        )
        warn_res = check_overlay_network_resilience(probe)
        self.assertEqual(warn_res.status, CheckStatus.WARN)
        self.assertIn("KeyExpiry", warn_res.evidence)

        self.write(
            "/var/lib/laptop-server-doctor/tailscale-status.json",
            json.dumps(
                {
                    "BackendState": "Running",
                    "Self": {
                        "KeyExpiry": "0001-01-01T00:00:00Z",
                        "KeyExpiryDisabled": True,
                    },
                }
            ),
        )
        self.assertEqual(check_overlay_network_resilience(probe).status, CheckStatus.PASS)

    def test_11_docker_lan_bypass_ufw_trap(self) -> None:
        self.mkdir("/etc/docker")
        self.write("/etc/ufw/ufw.conf", "ENABLED=yes\n")
        self.write("/etc/ufw/after.rules", "*filter\n:ufw-after-input - [0:0]\nCOMMIT\n")

        def docker_ps_runner(argv):
            if list(argv)[:2] == ["docker", "ps"]:
                return CommandResult(0, "open-webui 0.0.0.0:3000->8080/tcp\n", "")
            return CommandResult(1, "", "")

        probe = SystemProbe(sysroot=self.root, command_runner=docker_ps_runner)
        fail_res = check_docker_lan_bypass_firewall(probe)
        self.assertEqual(fail_res.status, CheckStatus.FAIL)
        self.assertIn("DOCKER-USER", fail_res.evidence)

        self.write(
            "/etc/ufw/after.rules",
            "*filter\n:DOCKER-USER - [0:0]\n"
            "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n"
            "-A DOCKER-USER -i enp1s0 -j DROP\nCOMMIT\n",
        )
        self.assertEqual(check_docker_lan_bypass_firewall(probe).status, CheckStatus.PASS)

    def test_12_docker_log_rotation_and_live_restore(self) -> None:
        self.mkdir("/etc/docker")
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(
            check_docker_log_rotation_and_live_restore(probe).status,
            CheckStatus.FAIL,
        )

        self.write(
            "/etc/docker/daemon.json",
            json.dumps({"log-opts": {"max-size": "10m", "max-file": "3"}}),
        )
        self.assertEqual(
            check_docker_log_rotation_and_live_restore(probe).status,
            CheckStatus.WARN,
        )

        self.write(
            "/etc/docker/daemon.json",
            json.dumps(
                {
                    "log-driver": "json-file",
                    "log-opts": {"max-size": "20m", "max-file": "5"},
                    "live-restore": True,
                }
            ),
        )
        self.assertEqual(
            check_docker_log_rotation_and_live_restore(probe).status,
            CheckStatus.PASS,
        )

    def test_13_journald_disk_cap(self) -> None:
        self.write("/etc/systemd/journald.conf", "[Journal]\n#SystemMaxUse=\n")
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(check_journald_disk_cap(probe).status, CheckStatus.FAIL)

        self.write(
            "/etc/systemd/journald.conf.d/99-cap.conf",
            "[Journal]\nSystemMaxUse=500M\n",
        )
        self.assertEqual(check_journald_disk_cap(probe).status, CheckStatus.PASS)

    def test_14_oom_critical_daemon_protection(self) -> None:
        self.mkdir("/etc/systemd/system")
        probe = SystemProbe(sysroot=self.root)
        self.assertEqual(check_oom_critical_daemon_protection(probe).status, CheckStatus.FAIL)

        self.write("/etc/default/earlyoom", 'EARLYOOM_ARGS="-r 60"\n')
        self.assertEqual(check_oom_critical_daemon_protection(probe).status, CheckStatus.WARN)

        self.write(
            "/etc/systemd/system/ssh.service.d/99-oom.conf",
            "[Service]\nOOMScoreAdjust=-900\n",
        )
        self.assertEqual(check_oom_critical_daemon_protection(probe).status, CheckStatus.PASS)

    def test_15_filesystem_and_inode_headroom(self) -> None:
        # 50% disk, 10% inodes -> PASS
        probe_ok = SystemProbe(
            sysroot=self.root,
            statvfs_override={
                "/": StatVfsSnapshot(1000, 500, 500, 1000, 900, 900),
            },
        )
        self.assertEqual(check_filesystem_and_inode_headroom(probe_ok).status, CheckStatus.PASS)

        # 86% inodes -> WARN
        probe_warn = SystemProbe(
            sysroot=self.root,
            statvfs_override={
                "/": StatVfsSnapshot(1000, 500, 500, 1000, 140, 140),
            },
        )
        self.assertEqual(check_filesystem_and_inode_headroom(probe_warn).status, CheckStatus.WARN)

        # 93% disk -> FAIL
        probe_fail = SystemProbe(
            sysroot=self.root,
            statvfs_override={
                "/": StatVfsSnapshot(1000, 70, 70, 1000, 900, 900),
            },
        )
        self.assertEqual(check_filesystem_and_inode_headroom(probe_fail).status, CheckStatus.FAIL)

    def test_16_ssd_nvme_wear_indicators_and_cap_sys_admin_hint(self) -> None:
        self.write("/sys/class/nvme/nvme0/state", "live\n")
        probe = SystemProbe(sysroot=self.root)
        warn_res = check_ssd_nvme_wear_indicators(probe)
        self.assertEqual(warn_res.status, CheckStatus.WARN)
        self.assertIn("CAP_SYS_ADMIN", warn_res.remediation_cmd)

        self.write(
            "/var/lib/laptop-server-doctor/nvme-smart.json",
            json.dumps({"critical_warning": 0, "percentage_used": 12, "available_spare": 100, "media_errors": 0}),
        )
        self.assertEqual(check_ssd_nvme_wear_indicators(probe).status, CheckStatus.PASS)

        self.write(
            "/var/lib/laptop-server-doctor/nvme-smart.json",
            json.dumps({"critical_warning": 1, "percentage_used": 97, "available_spare": 10, "media_errors": 4}),
        )
        self.assertEqual(check_ssd_nvme_wear_indicators(probe).status, CheckStatus.FAIL)

    def test_17_systemd_failed_units_and_watchdog(self) -> None:
        self.write("/etc/systemd/system.conf", "[Manager]\n")

        def failed_runner(argv):
            if list(argv)[:3] == ["systemctl", "list-units", "--state=failed"]:
                return CommandResult(0, "docker.service loaded failed failed Docker\n", "")
            return CommandResult(1, "", "")

        res_fail = check_systemd_failed_units_and_watchdog(
            SystemProbe(sysroot=self.root, command_runner=failed_runner)
        )
        self.assertEqual(res_fail.status, CheckStatus.FAIL)
        self.assertIn("docker.service", res_fail.evidence)

        def clean_runner(argv):
            if list(argv)[:3] == ["systemctl", "list-units", "--state=failed"]:
                return CommandResult(0, "", "")
            return CommandResult(1, "", "")

        probe_clean = SystemProbe(sysroot=self.root, command_runner=clean_runner)
        self.assertEqual(check_systemd_failed_units_and_watchdog(probe_clean).status, CheckStatus.WARN)

        self.write("/etc/systemd/system.conf.d/99-wd.conf", "[Manager]\nRuntimeWatchdogSec=30s\n")
        self.assertEqual(check_systemd_failed_units_and_watchdog(probe_clean).status, CheckStatus.PASS)

    def test_18_score_math_and_skip_exclusion(self) -> None:
        # Empty sysroot skips Docker/NVMe/WakeOnAc/etc.; verify SKIP does not crash or count as FAIL
        self.write("/etc/systemd/logind.conf", "[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\n")
        self.write("/etc/systemd/sleep.conf", "[Sleep]\nAllowSuspend=no\nAllowHibernation=no\n")
        self.write("/etc/crypttab", "# none\n")
        self.write("/proc/cmdline", "root=/dev/sda1 ro\n")
        self.write("/etc/ssh/sshd_config", "PasswordAuthentication no\nPermitRootLogin no\nKbdInteractiveAuthentication no\n")
        self.write("/sys/class/net/wg0/operstate", "unknown\n")
        self.write("/etc/systemd/journald.conf", "[Journal]\nSystemMaxUse=500M\n")
        self.write("/etc/default/earlyoom", 'EARLYOOM_ARGS="--avoid sshd"\n')
        self.write("/etc/systemd/system.conf", "[Manager]\nRuntimeWatchdogSec=30s\n")
        self.write("/var/lib/laptop-server-doctor/failed-units.txt", "")
        probe = SystemProbe(
            sysroot=self.root,
            statvfs_override={"/": StatVfsSnapshot(1000, 700, 700, 1000, 900, 900)},
        )
        results = run_all_checks(probe)
        self.assertEqual(len(results), 15)
        report = build_report("homelab-node-01", str(self.root), results)
        self.assertGreaterEqual(report.counts["SKIP"], 4)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.verdict, Verdict.PRODUCTION_READY)


class TestDemoAndCLI(BaseSysrootTestCase):
    """Tests for built-in demo profiles and CLI flags/formats."""

    def test_19_demo_profiles_exact_scores(self) -> None:
        unhardened = run_demo_profile("unhardened")
        hardened = run_demo_profile("hardened")
        self.assertEqual(unhardened.score, 32)
        self.assertEqual(unhardened.verdict, Verdict.NOT_SAFE_UNATTENDED)
        self.assertEqual(hardened.score, 98)
        self.assertEqual(hardened.verdict, Verdict.PRODUCTION_READY)

    def test_20_cli_demo_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["demo", "--profile", "compare", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["unhardened"]["score"], 32)
        self.assertEqual(payload["hardened"]["score"], 98)
        self.assertEqual(len(payload["unhardened"]["checks"]), 15)
        self.assertEqual(len(payload["hardened"]["checks"]), 15)

    def test_21_cli_audit_sysroot_json_and_strict(self) -> None:
        # Unhardened sysroot should fail --strict
        self.write("/etc/hostname", "homelab-node-01\n")
        self.write("/etc/systemd/logind.conf", "[Login]\n#HandleLidSwitch=suspend\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["audit", "--sysroot", str(self.root), "--format", "json", "--strict"])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["hostname"], "homelab-node-01")
        self.assertEqual(data["verdict"], "NOT_SAFE_UNATTENDED")

    def test_22_cli_audit_markdown_and_missing_sysroot(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["demo", "--profile", "unhardened", "--format", "markdown"])
        self.assertEqual(rc, 0)
        md = buf.getvalue()
        self.assertIn("# laptop-server-doctor Audit:", md)
        self.assertIn("## Prioritized Remediation Runbook", md)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_missing = cli_main(["audit", "--sysroot", str(self.root / "nonexistent")])
        self.assertEqual(rc_missing, 2)


if __name__ == "__main__":
    unittest.main()
