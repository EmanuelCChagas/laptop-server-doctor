# laptop-server-doctor

**A 100% read-only, zero-dependency survival auditor for Linux laptops repurposed as unattended 24/7 headless servers.**

Repurposed consumer and workstation laptops are arguably the highest-value homelab and local AI/agent servers you can deploy:

- **Built-in UPS:** The internal battery absorbs grid flickers and brownouts that crash mini-PCs and Raspberry Pis mid-write.
- **High single-core burst + low idle draw:** Modern mobile CPUs idle at 6–15 W while outperforming older rack servers on single-threaded agent loops, builds, and containers.
- **Zero extra hardware cost:** You already own the chassis, NVMe storage, NIC, and keyboard/screen for emergency local recovery.

**The catch:** A default Ubuntu or Debian desktop/server install on laptop hardware fails catastrophically when left unattended. Closing the lid suspends SSH. A reboot drops to an unreachable LUKS passphrase prompt—or hangs inside Plymouth even when Clevis auto-unlock is configured. `docker run -p 8080:80` silently punches straight through UFW onto your LAN. Unbounded logs or a runaway build triggers the kernel OOM killer against `sshd`.

`laptop-server-doctor` audits those **15 non-obvious Linux/BIOS/Docker traps**, computes a weighted **Survival Readiness Score (0–100)**, and prints a prioritized copy-paste remediation runbook—without ever mutating your system or requiring `sudo`.

---

## Non-Destructive Philosophy

- **100% read-only:** Reads configuration files, `/sys`, `/proc`, and read-only status commands (`systemctl`, `docker ps`, `iptables -S`, `tailscale status --json`). Never writes files, restarts services, or alters firewall/kernel state.
- **Zero external dependencies:** Pure Python 3.10+ standard library. Inspect the entire codebase in minutes; run it safely on production homelab nodes without installing `pip` packages.
- **No `sudo` required:** Works cleanly as an unprivileged user and handles permission-restricted hardware telemetry (such as raw NVMe SMART ioctls) gracefully, documenting least-privilege collector patterns where root is otherwise required.
- **Deterministic offline `--sysroot` auditing:** Every probe routes through `SystemProbe(sysroot=...)` so entire OS trees can be audited and unit-tested deterministically in CI or on macOS/Linux.

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI (audit / demo)"] --> PROBE["SystemProbe (sysroot + CommandRunner + statvfs)"]
    PROBE --> FS["/etc, /proc, /sys Virtual Tree"]
    PROBE --> CMD["Read-Only Allowlisted Commands"]
    FS --> CHECKS["15 Survival Checks (checks.py)"]
    CMD --> CHECKS
    CHECKS --> SCORE["Weighted Scoring & Verdict (report.py)"]
    SCORE --> OUT["ANSI Table / Markdown / JSON + Runbook"]
```

---

## Quickstart

Run directly from source with zero installation:

```bash
# Compare a typical unhardened gaming laptop (32/100) vs a hardened node (98/100)
PYTHONPATH=src python3 -m laptop_server_doctor demo --profile compare

# Audit the local Linux host
PYTHONPATH=src python3 -m laptop_server_doctor audit

# Export JSON or Markdown for automation / documentation
PYTHONPATH=src python3 -m laptop_server_doctor audit --format json
PYTHONPATH=src python3 -m laptop_server_doctor audit --format markdown

# Fail CI or provisioning checks if the host is not PRODUCTION_READY
PYTHONPATH=src python3 -m laptop_server_doctor audit --strict

# Audit an offline sysroot snapshot
PYTHONPATH=src python3 -m laptop_server_doctor audit --sysroot /mnt/target-root
```

Or install as a console script:

```bash
pip install --no-build-isolation --no-deps -e .
laptop-server-doctor demo --profile compare
laptop-server-doctor audit
```

---

## The 15 Survival Checks

| # | Check ID | Weight | What It Inspects | Why Unattended Laptops Fail Here |
| --- | --- | ---: | --- | --- |
| 1 | `LID_SUSPEND_GUARD` | 9 | `/etc/systemd/logind.conf` & `logind.conf.d/*.conf` | Default `HandleLidSwitch=suspend` drops SSH & containers the moment the lid closes. |
| 2 | `UNATTENDED_LUKS_BOOT` | 9 | `/etc/crypttab`, `/proc/cmdline`, Clevis/TPM2 | Manual LUKS passphrases block boot forever—and `splash` without `plymouth.enable=0` races Clevis and hangs early boot. |
| 3 | `SSH_HARDENING` | 9 | `/etc/ssh/sshd_config` & `sshd_config.d/*.conf` | Evaluates OpenSSH **first-match-wins** `Include` precedence (`50-cloud-init.conf` silently re-enables passwords if ordered first). |
| 4 | `DOCKER_LAN_BYPASS_FIREWALL` | 9 | `/etc/ufw/after.rules`, `daemon.json`, `docker ps` | Docker injects `iptables` `DNAT` chains that bypass `ufw` `INPUT` rules, exposing `-p 8080:80` to the whole LAN unless `DOCKER-USER` drops it. |
| 5 | `SYSTEMD_SLEEP_DISABLED` | 7 | `/etc/systemd/sleep.conf` & `sleep.conf.d/*.conf` | Idle desktop timers or DBus callers can still suspend/hibernate unless `AllowSuspend=no` & `AllowHibernation=no`. |
| 6 | `OVERLAY_NETWORK_RESILIENCE` | 7 | `/sys/class/net/tailscale*`, `wg*`, `tailscale status --json` | CGNAT/dynamic ISP IPs cause lockout without VPN; Tailscale's 180-day `KeyExpiry` silently cuts off nodes if not disabled. |
| 7 | `OOM_CRITICAL_DAEMON_PROTECTION` | 7 | `earlyoom`, `systemd-oomd`, `ssh`/`tailscaled` `OOMScoreAdjust` | Runaway builds or local AI agents trigger kernel OOM-killer against `sshd`, stranding the node until physical reboot. |
| 8 | `FILESYSTEM_AND_INODE_HEADROOM` | 7 | `statvfs("/")` disk % and inode % (`>=85%` warn, `>=92%` fail) | Full disks or exhausted inodes break `apt`, Docker overlays, journald, and SSH logins. |
| 9 | `BATTERY_UPS_HEALTH_AND_SHUTDOWN` | 6 | `/sys/class/power_supply/BAT*`, `AC*`, `/etc/UPower/UPower.conf` | Default `CriticalPowerAction=HybridSleep` hangs when sleep is disabled; worn batteries (<35% health) drop power mid-write. |
| 10 | `DOCKER_LOG_ROTATION_AND_LIVE_RESTORE` | 6 | `/etc/docker/daemon.json` | Unbounded `json-file` logs fill root SSD; missing `live-restore: true` kills running containers on `dockerd` upgrades. |
| 11 | `JOURNALD_DISK_CAP` | 6 | `/etc/systemd/journald.conf` & `journald.conf.d/*.conf` | Uncapped journald consumes gigabytes during chatty hardware or Wi-Fi error loops. |
| 12 | `SYSTEMD_FAILED_UNITS_AND_WATCHDOG` | 6 | `system.conf` (`RuntimeWatchdogSec`), `systemctl --failed` | Kernel soft-lockups hang forever without a hardware/systemd watchdog; failed units signal silent service degradation. |
| 13 | `POWER_RETURN_WAKE_ON_AC` | 4 | `/sys/class/firmware-attributes/*/attributes/WakeOnAc` | After battery exhaustion, nodes stay dead on AC return unless BIOS `Wake on AC = Power On` and `Prompt on Warnings` is off. |
| 14 | `THERMAL_HEADROOM` | 4 | `/sys/class/thermal/thermal_zone*/temp` & `crit` trip points | Closed-lid sustained compute starves keyboard-intake cooling, risking thermal throttling or critical shutdown. |
| 15 | `SSD_NVME_WEAR_INDICATORS` | 4 | `/sys/class/nvme/nvme*/state` & cached SMART JSON | Raw NVMe SMART requires `CAP_SYS_ADMIN`; tracks controller `live` state and recommends a least-privilege cache timer. |

---

## Real-World Failure Stories Behind the Checks

1. **The Plymouth + Clevis LUKS Hang (`UNATTENDED_LUKS_BOOT`)**:
   You enroll Clevis/TPM2 on your encrypted root volume, test a reboot at your desk, and everything works—until a remote reboot hangs silently before networking starts. Why? `splash` in `/proc/cmdline` launches Plymouth, which races `cryptsetup`/`clevis-luks-askpass` for the console TTY. Removing `splash` and setting `plymouth.enable=0` eliminates the race.
2. **The UFW False Sense of Security (`DOCKER_LAN_BYPASS_FIREWALL`)**:
   `ufw status` prints `Default: deny (incoming)`, yet every machine on your coffee-shop or home Wi-Fi can hit your internal agent UI on port `3000`. Docker inserts `DNAT` rules into `PREROUTING` and forwards traffic through the `DOCKER` chain, bypassing `ufw-before-input`. Filtering inside `DOCKER-USER` in `/etc/ufw/after.rules` (and binding to `127.0.0.1` or Tailscale IP) closes the hole.
3. **Critical Battery Shutdown vs. Sudden Cut (`BATTERY_UPS_HEALTH_AND_SHUTDOWN`)**:
   You disable systemd sleep so the laptop never naps—but leave UPower at its default `CriticalPowerAction=HybridSleep`. During a 3-hour blackout, the battery hits 2%, UPower tries to hybrid-sleep, fails or hangs, and the BMS cuts power mid-transaction. Setting `CriticalPowerAction=PowerOff` at `PercentageAction=10` ensures a clean `sync` and shutdown.
4. **OOM-Killer Stranding `sshd` (`OOM_CRITICAL_DAEMON_PROTECTION`)**:
   A local LLM or multi-container compile spikes RAM + swap. With no `earlyoom` and no negative `OOMScoreAdjust` on `ssh.service` and `tailscaled.service`, the kernel picks a daemon or drops new fork allocations, leaving the node alive on power yet unreachable over SSH.

---

## Development & Testing

Run the full pure-stdlib test suite:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
