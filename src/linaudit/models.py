"""Core data types shared by every check."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    """How serious a finding is.

    IntEnum means severities can be compared and sorted directly,
    e.g. `Severity.HIGH > Severity.LOW` is True.
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass
class Finding:
    """One problem (or note) reported by a check."""

    check: str
    severity: Severity
    title: str
    detail: str
    path: str | None = None
    remediation: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        return data


@dataclass
class AuditContext:
    """Everything a check needs to know about the system it is auditing.

    `root` defaults to "/" (the real machine). Tests point it at a temporary
    directory containing a fake filesystem, so every check can be tested
    without touching the real system. This is a simple form of
    dependency injection.
    """

    root: Path = Path("/")

    def path(self, absolute: str) -> Path:
        """Map an absolute path like '/etc/passwd' onto the audit root."""
        return self.root / absolute.lstrip("/")

    def display(self, full: Path) -> str:
        """Turn a real path back into the absolute path it represents."""
        rel = full.relative_to(self.root).as_posix()
        return "/" if rel == "." else "/" + rel
