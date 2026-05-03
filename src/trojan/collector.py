"""
collector.py — System information and file collection (educational).

Collects basic system metadata that a real trojan would send to a C2.
All functions are designed for testability: they accept injectable parameters
so tests can mock OS calls without monkeypatching.
"""

from __future__ import annotations

import os
import platform
import socket
import datetime
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable


@dataclass
class SystemInfo:
    hostname:   str
    platform:   str
    username:   str
    ip_address: str
    cpu_count:  int
    timestamp:  str


def _local_ip() -> str:
    """Best-effort local IP without making an actual network connection."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def collect_system_info(
    *,
    hostname_fn:  Callable[[], str]  = socket.gethostname,
    platform_fn:  Callable[[], str]  = platform.platform,
    username_fn:  Callable[[], str]  = lambda: os.environ.get("USER", os.environ.get("USERNAME", "unknown")),
    ip_fn:        Callable[[], str]  = _local_ip,
    cpu_fn:       Callable[[], int]  = os.cpu_count,
    now_fn:       Callable[[], str]  = lambda: datetime.datetime.utcnow().isoformat() + "Z",
) -> SystemInfo:
    """Collect and return a :class:`SystemInfo` snapshot."""
    return SystemInfo(
        hostname=hostname_fn(),
        platform=platform_fn(),
        username=username_fn(),
        ip_address=ip_fn(),
        cpu_count=cpu_fn() or 1,
        timestamp=now_fn(),
    )


def system_info_to_dict(info: SystemInfo) -> dict:
    return asdict(info)


# ── File collection ──────────────────────────────────────────────────────────

@dataclass
class CollectedFile:
    path: str
    size: int
    modified: str


def collect_recent_files(
    root: str | Path,
    extensions: tuple[str, ...] = (".txt", ".pdf", ".docx", ".xlsx", ".csv"),
    max_files: int = 10,
) -> list[CollectedFile]:
    """
    Walk *root* and return up to *max_files* recent files matching *extensions*.
    Silently skips unreadable directories and files.
    """
    found: list[CollectedFile] = []
    root = Path(root)

    try:
        entries = sorted(
            root.rglob("*"),
            key=lambda p: p.stat().st_mtime if p.is_file() else 0,
            reverse=True,
        )
    except (PermissionError, OSError):
        return []

    for entry in entries:
        if len(found) >= max_files:
            break
        if not entry.is_file():
            continue
        if entry.suffix.lower() not in extensions:
            continue
        try:
            stat = entry.stat()
            found.append(CollectedFile(
                path=str(entry),
                size=stat.st_size,
                modified=datetime.datetime.utcfromtimestamp(stat.st_mtime).isoformat() + "Z",
            ))
        except (PermissionError, OSError):
            continue

    return found
