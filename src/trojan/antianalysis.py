"""
antianalysis.py — Sandbox and analysis-environment detection (educational).

Demonstrates the heuristics real malware uses to detect sandboxes so it can
avoid triggering during automated analysis.  Understanding these techniques
is essential for analysts who need to configure sandboxes that evade detection.

All checks are read-only — no system changes are made.
"""

from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from typing import Callable


@dataclass
class SandboxIndicator:
    name: str
    detected: bool
    detail: str


def _check_env_var() -> SandboxIndicator:
    suspicious = ("SANDBOX", "CUCKOO", "ANY_RUN", "VXSTREAM", "VMWARE")
    for var in suspicious:
        if os.environ.get(var):
            return SandboxIndicator("env_var", True, f"Env var {var} is set")
    return SandboxIndicator("env_var", False, "No sandbox env vars")


def _check_low_cpu(cpu_count_fn: Callable[[], int] = os.cpu_count) -> SandboxIndicator:
    count = cpu_count_fn() or 0
    if count < 2:
        return SandboxIndicator("low_cpu", True, f"CPU count = {count} (< 2)")
    return SandboxIndicator("low_cpu", False, f"CPU count = {count}")


def _check_vm_artifacts() -> SandboxIndicator:
    """Check for filesystem artifacts left by hypervisors."""
    artifacts = (
        "/proc/scsi/scsi",          # VMware SCSI controller
        "/sys/class/dmi/id/product_name",  # checked below
    )
    # VMware leaves a distinctive product name
    prod_file = "/sys/class/dmi/id/product_name"
    if os.path.exists(prod_file):
        try:
            name = open(prod_file).read().strip().lower()
            vm_keywords = ("vmware", "virtualbox", "kvm", "qemu", "xen", "hyper-v")
            for kw in vm_keywords:
                if kw in name:
                    return SandboxIndicator("vm_artifact", True, f"Product name: {name}")
        except OSError:
            pass
    return SandboxIndicator("vm_artifact", False, "No VM artifacts found")


def _check_suspicious_username() -> SandboxIndicator:
    username = (os.environ.get("USER") or os.environ.get("USERNAME") or "").lower()
    suspicious = ("sandbox", "malware", "virus", "analysis", "cuckoo", "vmware",
                  "tester", "test", "sample", "admin")
    if username in suspicious:
        return SandboxIndicator("suspicious_username", True, f"Username: {username}")
    return SandboxIndicator("suspicious_username", False, f"Username: {username}")


def _check_low_uptime() -> SandboxIndicator:
    """Very low uptime suggests a freshly-booted sandbox VM."""
    try:
        with open("/proc/uptime") as f:
            uptime_sec = float(f.read().split()[0])
        if uptime_sec < 300:  # < 5 minutes
            return SandboxIndicator("low_uptime", True, f"Uptime {uptime_sec:.0f}s < 300s")
        return SandboxIndicator("low_uptime", False, f"Uptime {uptime_sec:.0f}s")
    except OSError:
        return SandboxIndicator("low_uptime", False, "Uptime unavailable (non-Linux)")


def get_indicators(
    cpu_count_fn: Callable[[], int] = os.cpu_count,
) -> list[SandboxIndicator]:
    """Run all checks and return the full list of indicators."""
    return [
        _check_env_var(),
        _check_low_cpu(cpu_count_fn),
        _check_vm_artifacts(),
        _check_suspicious_username(),
        _check_low_uptime(),
    ]


def is_sandbox(cpu_count_fn: Callable[[], int] = os.cpu_count) -> bool:
    """Return True if any sandbox indicator is detected."""
    return any(i.detected for i in get_indicators(cpu_count_fn))
