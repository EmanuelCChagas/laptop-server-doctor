"""Read-only system probe abstraction rooted at a configurable sysroot."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
import os
from pathlib import Path, PurePosixPath
import socket
import subprocess
from typing import Callable, Sequence


@dataclass(frozen=True)
class CommandResult:
    """Captured output of a read-only external command."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str]], CommandResult]


@dataclass(frozen=True)
class StatVfsSnapshot:
    """Filesystem space and inode capacity snapshot."""

    total_bytes: int
    free_bytes: int
    available_bytes: int
    total_inodes: int
    free_inodes: int
    available_inodes: int

    @property
    def disk_used_percent(self) -> float:
        """Return used disk percentage relative to non-root usable space (df-style)."""
        usable_total = (self.total_bytes - self.free_bytes) + self.available_bytes
        if usable_total <= 0:
            return 0.0
        used = self.total_bytes - self.free_bytes
        return max(0.0, min(100.0, (used / usable_total) * 100.0))

    @property
    def inode_used_percent(self) -> float:
        """Return used inode percentage."""
        if self.total_inodes <= 0:
            return 0.0
        used = self.total_inodes - self.free_inodes
        return max(0.0, min(100.0, (used / self.total_inodes) * 100.0))


@dataclass(frozen=True)
class SystemdIniData:
    """Merged systemd INI configuration and file provenance."""

    sections: dict[str, dict[str, str]]
    origins: dict[str, dict[str, str]]
    sources: list[str]

    def get(self, section: str, key: str, default: str | None = None) -> str | None:
        """Look up a key case-insensitively within a section."""
        sec_map = self.sections.get(section.lower())
        if not sec_map:
            return default
        return sec_map.get(key.lower(), default)

    def origin(self, section: str, key: str) -> str | None:
        """Return the file path that last set the given key."""
        sec_map = self.origins.get(section.lower())
        if not sec_map:
            return None
        return sec_map.get(key.lower())


@dataclass(frozen=True)
class SshdConfigData:
    """Effective OpenSSH server directives honoring first-match-wins semantics."""

    directives: dict[str, str]
    origins: dict[str, str]
    sources: list[str]
    has_match_blocks: bool
    unincluded_dropins: list[str]

    def get(self, key: str, default: str | None = None) -> str | None:
        """Return effective directive value (case-insensitive)."""
        return self.directives.get(key.lower(), default)

    def origin(self, key: str) -> str | None:
        """Return the file that established the effective directive value."""
        return self.origins.get(key.lower())


class SubprocessCommandRunner:
    """Strictly read-only subprocess runner for live host probes."""

    ALLOWED_COMMANDS = frozenset(
        {
            "clevis",
            "docker",
            "iptables",
            "nft",
            "systemctl",
            "tailscale",
            "ufw",
        }
    )

    def __init__(self, timeout: float = 3.0) -> None:
        self.timeout = timeout

    def __call__(self, argv: Sequence[str]) -> CommandResult:
        if not argv:
            return CommandResult(returncode=127, stderr="empty command")
        binary = Path(argv[0]).name
        if binary not in self.ALLOWED_COMMANDS:
            return CommandResult(
                returncode=126,
                stderr=f"command '{binary}' is outside the read-only allowlist",
            )
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                shell=False,
            )
            return CommandResult(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        except FileNotFoundError:
            return CommandResult(returncode=127, stderr=f"{binary}: not found")
        except subprocess.TimeoutExpired:
            return CommandResult(returncode=124, stderr=f"{binary}: timed out")
        except OSError as exc:
            return CommandResult(returncode=126, stderr=str(exc))


@dataclass
class SystemProbe:
    """Read-only abstraction over filesystem paths, command outputs, and statvfs."""

    sysroot: Path = Path("/")
    command_runner: CommandRunner | None = None
    statvfs_override: dict[str, StatVfsSnapshot] = field(default_factory=dict)
    hostname_override: str | None = None

    def __post_init__(self) -> None:
        self.sysroot = Path(self.sysroot).resolve()

    @property
    def is_live_root(self) -> bool:
        """Return True when inspecting the live root filesystem."""
        return self.sysroot == Path("/")

    def resolve(self, virtual_path: str | Path) -> Path:
        """Map an absolute virtual path (e.g. '/etc/fstab') into sysroot safely."""
        posix = PurePosixPath(str(virtual_path))
        parts = [p for p in posix.parts if p not in ("/", "", ".")]
        if any(p == ".." for p in parts):
            raise ValueError(f"Path traversal not permitted: {virtual_path!r}")
        candidate = self.sysroot.joinpath(*parts) if parts else self.sysroot
        return candidate

    def virtual_path(self, resolved_path: Path) -> str:
        """Convert a resolved sysroot path back to a virtual '/' path string."""
        try:
            rel = resolved_path.relative_to(self.sysroot)
        except ValueError:
            return str(resolved_path)
        if str(rel) == ".":
            return "/"
        return "/" + rel.as_posix()

    def exists(self, virtual_path: str) -> bool:
        """Return True if the virtual path exists inside sysroot."""
        try:
            return self.resolve(virtual_path).exists()
        except OSError:
            return False

    def is_dir(self, virtual_path: str) -> bool:
        """Return True if the virtual path is an existing directory."""
        try:
            return self.resolve(virtual_path).is_dir()
        except OSError:
            return False

    def read_text(self, virtual_path: str) -> str | None:
        """Read UTF-8 text from a virtual path, returning None if missing/unreadable."""
        try:
            target = self.resolve(virtual_path)
            if not target.is_file():
                return None
            return target.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            return None

    def read_int(self, virtual_path: str) -> int | None:
        """Read an integer from a virtual sysfs/proc file."""
        content = self.read_text(virtual_path)
        if content is None:
            return None
        text = content.strip()
        if not text:
            return None
        try:
            return int(text, 10)
        except ValueError:
            return None

    def read_json(self, virtual_path: str) -> dict | list | None:
        """Read and parse JSON from a virtual path, returning None on error."""
        content = self.read_text(virtual_path)
        if content is None:
            return None
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return None

    def list_dir(self, virtual_dir: str) -> list[str]:
        """Return sorted virtual child paths inside virtual_dir."""
        try:
            target = self.resolve(virtual_dir)
            if not target.is_dir():
                return []
            children = sorted(target.iterdir(), key=lambda p: p.name)
            return [self.virtual_path(child) for child in children]
        except OSError:
            return []

    def glob(self, virtual_pattern: str) -> list[str]:
        """Return sorted virtual paths matching a POSIX glob inside sysroot."""
        posix = PurePosixPath(virtual_pattern)
        parts = [p for p in posix.parts if p not in ("/", "", ".")]
        if any(p == ".." for p in parts):
            return []
        if not parts:
            return ["/"] if self.exists("/") else []

        matches: list[Path] = [self.sysroot]
        for part in parts:
            next_matches: list[Path] = []
            has_glob = any(ch in part for ch in ("*", "?", "["))
            for parent in matches:
                if not parent.is_dir():
                    continue
                if has_glob:
                    try:
                        for child in parent.iterdir():
                            if fnmatch.fnmatch(child.name, part):
                                next_matches.append(child)
                    except OSError:
                        continue
                else:
                    candidate = parent / part
                    if candidate.exists():
                        next_matches.append(candidate)
            matches = next_matches

        unique_sorted = sorted(set(matches), key=lambda p: p.as_posix())
        return [self.virtual_path(p) for p in unique_sorted]

    def get_hostname(self) -> str:
        """Return hostname from override, /etc/hostname, or socket.gethostname()."""
        if self.hostname_override:
            return self.hostname_override
        etc_hostname = self.read_text("/etc/hostname")
        if etc_hostname:
            first_line = etc_hostname.strip().splitlines()[0].strip()
            if first_line:
                return first_line
        if self.is_live_root:
            return socket.gethostname()
        return "homelab-node-01"

    def run_command(self, argv: Sequence[str]) -> CommandResult:
        """Execute a read-only command via injected runner or live SubprocessCommandRunner."""
        if self.command_runner is not None:
            return self.command_runner(list(argv))
        if self.is_live_root:
            return SubprocessCommandRunner()(argv)
        return CommandResult(
            returncode=127,
            stdout="",
            stderr="live commands disabled when inspecting non-root sysroot",
        )

    def get_statvfs(self, mount_point: str = "/") -> StatVfsSnapshot | None:
        """Return filesystem space and inode snapshot for mount_point."""
        if mount_point in self.statvfs_override:
            return self.statvfs_override[mount_point]

        synthetic_stats = self.read_json("/var/lib/laptop-server-doctor/statvfs.json")
        if isinstance(synthetic_stats, dict) and mount_point in synthetic_stats:
            entry = synthetic_stats[mount_point]
            if isinstance(entry, dict):
                try:
                    return StatVfsSnapshot(
                        total_bytes=int(entry["total_bytes"]),
                        free_bytes=int(entry["free_bytes"]),
                        available_bytes=int(entry["available_bytes"]),
                        total_inodes=int(entry["total_inodes"]),
                        free_inodes=int(entry["free_inodes"]),
                        available_inodes=int(entry["available_inodes"]),
                    )
                except (KeyError, TypeError, ValueError):
                    return None

        if not self.is_live_root:
            return None

        try:
            st = os.statvfs(mount_point)
        except OSError:
            return None

        block_size = st.f_frsize or st.f_bsize
        return StatVfsSnapshot(
            total_bytes=st.f_blocks * block_size,
            free_bytes=st.f_bfree * block_size,
            available_bytes=st.f_bavail * block_size,
            total_inodes=st.f_files,
            free_inodes=st.f_ffree,
            available_inodes=st.f_favail,
        )

    def read_systemd_ini_merged(
        self,
        base_file: str,
        dropin_dir: str | None = None,
    ) -> SystemdIniData:
        """Parse a systemd config file and its lexicographically ordered *.conf drop-ins."""
        sections: dict[str, dict[str, str]] = {}
        origins: dict[str, dict[str, str]] = {}
        sources: list[str] = []

        candidate_files = [base_file]
        if dropin_dir:
            candidate_files.extend(self.glob(f"{dropin_dir.rstrip('/')}/*.conf"))

        for vpath in candidate_files:
            text = self.read_text(vpath)
            if text is None:
                continue
            sources.append(vpath)
            current_section = ""
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    current_section = line[1:-1].strip().lower()
                    sections.setdefault(current_section, {})
                    origins.setdefault(current_section, {})
                    continue
                if "=" not in line:
                    continue
                key_raw, val_raw = line.split("=", 1)
                key = key_raw.strip().lower()
                val = val_raw.strip()
                sec_dict = sections.setdefault(current_section, {})
                orig_dict = origins.setdefault(current_section, {})
                if val == "":
                    sec_dict.pop(key, None)
                    orig_dict.pop(key, None)
                else:
                    sec_dict[key] = val
                    orig_dict[key] = vpath

        return SystemdIniData(sections=sections, origins=origins, sources=sources)

    def read_sshd_effective_config(
        self,
        base_file: str = "/etc/ssh/sshd_config",
        dropin_dir: str = "/etc/ssh/sshd_config.d",
    ) -> SshdConfigData:
        """Parse sshd_config honoring Include directives and first-match-wins precedence."""
        directives: dict[str, str] = {}
        origins: dict[str, str] = {}
        sources: list[str] = []
        visited: set[str] = set()
        has_match_blocks = False

        def _parse_file(vpath: str) -> None:
            nonlocal has_match_blocks
            if vpath in visited:
                return
            text = self.read_text(vpath)
            if text is None:
                return
            visited.add(vpath)
            sources.append(vpath)

            in_match_block = False
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                # Strip inline comments only outside quoted tokens simply
                if "#" in line:
                    line = _strip_sshd_comment(line)
                    if not line:
                        continue

                parts = line.split(None, 1)
                if not parts:
                    continue
                keyword = parts[0].lower()
                arg = parts[1].strip() if len(parts) > 1 else ""

                if keyword == "match":
                    in_match_block = True
                    has_match_blocks = True
                    continue

                if in_match_block:
                    continue

                if keyword == "include" and arg:
                    for pattern in arg.split():
                        resolved_pattern = (
                            pattern
                            if pattern.startswith("/")
                            else f"/etc/ssh/{pattern.lstrip('./')}"
                        )
                        for inc_path in self.glob(resolved_pattern):
                            _parse_file(inc_path)
                    continue

                if keyword not in directives and arg:
                    directives[keyword] = arg
                    origins[keyword] = vpath

        _parse_file(base_file)
        all_dropins = self.glob(f"{dropin_dir.rstrip('/')}/*.conf")
        unincluded_dropins = [p for p in all_dropins if p not in visited]

        return SshdConfigData(
            directives=directives,
            origins=origins,
            sources=sources,
            has_match_blocks=has_match_blocks,
            unincluded_dropins=unincluded_dropins,
        )


def _strip_sshd_comment(line: str) -> str:
    """Strip '#' comments while preserving '#' inside quotes."""
    in_quotes = False
    quote_char = ""
    for idx, ch in enumerate(line):
        if ch in ('"', "'"):
            if not in_quotes:
                in_quotes = True
                quote_char = ch
            elif quote_char == ch:
                in_quotes = False
        elif ch == "#" and not in_quotes:
            return line[:idx].strip()
    return line.strip()
