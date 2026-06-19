"""
Angel Monitors — BaseMonitor and registry.

All monitors share a unified interface via BaseMonitor.
The MONITORS dict maps config keys to monitor instances,
replacing the if-block chain in core.py's run_once().
"""

from abc import ABC, abstractmethod
from typing import Any

# Top-level imports — no lazy loading needed
from .secrets import scan_secrets
from .git_secrets import scan_git_secrets
from .credentials import check_credential_leaks
from .ports import scan_ports
from .processes import check_processes
from .file_integrity import check_integrity
from .deep import scan_deep
from .yara_scanner import scan_yara


class BaseMonitor(ABC):
    """Unified interface for all security monitors."""

    @abstractmethod
    def run(self, monitor_config: dict, full_config: dict, state: Any, learning: Any) -> list[dict]:
        """Run the monitor and return a list of findings."""
        ...


class SecretsMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return scan_secrets(monitor_config, learning)


class GitSecretsMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return scan_git_secrets(monitor_config, learning)


class CredentialsMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        identities = full_config.get("identities", {})
        return check_credential_leaks(monitor_config, identities, learning)


class PortsMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return scan_ports(monitor_config, learning)


class ProcessesMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return check_processes(monitor_config, learning)


class FileIntegrityMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return check_integrity(monitor_config, state, learning)


class DeepMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return scan_deep(monitor_config, learning)


class YaraMonitor(BaseMonitor):
    def run(self, monitor_config, full_config, state, learning):
        return scan_yara(monitor_config, learning)


# Registry: config key → monitor instance
MONITORS: dict[str, BaseMonitor] = {
    "secrets": SecretsMonitor(),
    "git_secrets": GitSecretsMonitor(),
    "credential_leaks": CredentialsMonitor(),
    "ports": PortsMonitor(),
    "processes": ProcessesMonitor(),
    "file_integrity": FileIntegrityMonitor(),
    "deep": DeepMonitor(),
    "yara_scanner": YaraMonitor(),
}
