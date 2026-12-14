"""Turn findings into human-readable text or machine-readable JSON."""

from __future__ import annotations

import json
from collections import Counter

from linaudit import __version__
from linaudit.models import Finding, Severity

# ANSI escape codes: the terminal interprets these as colours.
COLOURS = {
    Severity.HIGH: "\033[1;31m",  # bold red
    Severity.MEDIUM: "\033[33m",  # yellow
    Severity.LOW: "\033[36m",  # cyan
    Severity.INFO: "\033[2m",  # dim
}
RESET = "\033[0m"
BOLD = "\033[1m"


def render_text(findings: list[Finding], colour: bool = True) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if colour else text

    lines = [paint(f"linaudit {__version__} - Linux security audit", BOLD), ""]

    if not findings:
        lines.append("No issues found.")
        return "\n".join(lines)

    ordered = sorted(findings, key=lambda f: (-f.severity, f.check, f.path or ""))
    for f in ordered:
        label = paint(f"[{f.severity.name:<6}]", COLOURS[f.severity])
        lines.append(f"{label} {f.title}")
        if f.path:
            lines.append(f"         where: {f.path}")
        lines.append(f"         why:   {f.detail}")
        if f.remediation:
            lines.append(f"         fix:   {f.remediation}")
        lines.append("")

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(paint(f"{counts[s]} {s.name}", COLOURS[s]) for s in sorted(Severity, reverse=True) if counts[s])
    lines.append(f"Summary: {summary}")
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    counts = Counter(f.severity.name for f in findings)
    return json.dumps(
        {
            "tool": "linaudit",
            "version": __version__,
            "summary": {s.name: counts.get(s.name, 0) for s in Severity},
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )
