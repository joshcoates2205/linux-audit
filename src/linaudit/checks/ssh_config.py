"""Check the SSH server configuration for weak settings.

sshd reads /etc/ssh/sshd_config. Two details matter when parsing it:

1. **First value wins.** For most keywords, sshd uses the *first* value it
   sees and ignores later ones. That's why distros put
   `Include /etc/ssh/sshd_config.d/*.conf` at the top of the file: drop-in
   files override the main file by being read first.
2. **Match blocks are conditional.** Settings after a `Match` line only apply
   to certain users or addresses, so this parser stops there and only
   reports the global configuration.

If a keyword is missing, sshd uses its built-in default, which this check
also takes into account (e.g. PasswordAuthentication defaults to yes).
"""

from __future__ import annotations

import glob
from pathlib import Path

from linaudit.models import AuditContext, Finding, Severity

NAME = "ssh"
DESCRIPTION = "Weak SSH server settings (root login, passwords, etc.)"

CONFIG = "/etc/ssh/sshd_config"

# OpenSSH's built-in defaults for the settings we check.
DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "x11forwarding": "no",
    "maxauthtries": "6",
}

MAX_INCLUDE_DEPTH = 8


def parse_sshd_config(ctx: AuditContext, path: Path, settings: dict[str, str], depth: int = 0) -> bool:
    """Read `path` into `settings` using sshd's first-value-wins rule.

    Returns True if a Match block was reached (so the caller stops too).
    """
    if depth > MAX_INCLUDE_DEPTH:
        return False
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return False

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""

        if key == "match":
            return True

        if key == "include":
            for pattern in value.split():
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern  # relative includes live here
                for included in sorted(glob.glob(str(ctx.path(pattern)))):
                    if parse_sshd_config(ctx, Path(included), settings, depth + 1):
                        return True
            continue

        settings.setdefault(key, value.lower())

    return False


def run(ctx: AuditContext) -> list[Finding]:
    config_path = ctx.path(CONFIG)
    if not config_path.exists():
        return [
            Finding(
                check=NAME,
                severity=Severity.INFO,
                title="No SSH server config found",
                detail=f"{CONFIG} does not exist, so the SSH server is probably not installed.",
                path=CONFIG,
            )
        ]

    explicit: dict[str, str] = {}
    parse_sshd_config(ctx, config_path, explicit)

    def get(key: str) -> tuple[str, str]:
        if key in explicit:
            return explicit[key], "set in config"
        return DEFAULTS[key], "OpenSSH default"

    findings: list[Finding] = []

    def add(severity: Severity, title: str, key: str, value: str, source: str, fix: str) -> None:
        findings.append(
            Finding(
                check=NAME,
                severity=severity,
                title=title,
                detail=f"{key} is '{value}' ({source}).",
                path=CONFIG,
                remediation=fix,
            )
        )

    value, source = get("permitrootlogin")
    if value == "yes":
        add(
            Severity.HIGH,
            "Root can log in over SSH with a password",
            "PermitRootLogin",
            value,
            source,
            "Set 'PermitRootLogin no' and log in as a normal user, then use sudo.",
        )

    value, source = get("permitemptypasswords")
    if value == "yes":
        add(
            Severity.HIGH,
            "SSH allows accounts with empty passwords",
            "PermitEmptyPasswords",
            value,
            source,
            "Set 'PermitEmptyPasswords no'.",
        )

    value, source = get("passwordauthentication")
    if value == "yes":
        add(
            Severity.MEDIUM,
            "SSH password authentication is enabled",
            "PasswordAuthentication",
            value,
            source,
            "Use SSH keys, then set 'PasswordAuthentication no' to stop brute-force attacks.",
        )

    value, source = get("x11forwarding")
    if value == "yes":
        add(
            Severity.LOW,
            "X11 forwarding is enabled",
            "X11Forwarding",
            value,
            source,
            "Set 'X11Forwarding no' unless graphical apps over SSH are needed.",
        )

    value, source = get("maxauthtries")
    if value.isdigit() and int(value) > 4:
        add(
            Severity.LOW,
            "High number of SSH login attempts allowed",
            "MaxAuthTries",
            value,
            source,
            "Set 'MaxAuthTries 4' or lower.",
        )

    return findings
