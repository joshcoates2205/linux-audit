"""Check user accounts and the password file for dangerous settings.

- /etc/passwd lists accounts as `name:x:UID:GID:comment:home:shell`.
  The kernel decides who is root by UID, not by name: any account with
  UID 0 *is* root. A second UID 0 account is a classic backdoor.
- /etc/shadow holds the password hashes. Only root (and the `shadow` group
  on Debian/Ubuntu) should be able to read it, otherwise anyone can copy
  the hashes and crack them offline. An empty hash field means the account
  has no password at all.
"""

from __future__ import annotations

import stat

from linaudit.models import AuditContext, Finding, Severity

NAME = "accounts"
DESCRIPTION = "Extra root accounts, /etc/shadow permissions, empty passwords"


def _check_uid_zero(ctx: AuditContext) -> list[Finding]:
    findings = []
    try:
        lines = ctx.path("/etc/passwd").read_text().splitlines()
    except OSError:
        return findings
    for line in lines:
        fields = line.split(":")
        if len(fields) >= 3 and fields[2] == "0" and fields[0] != "root":
            findings.append(
                Finding(
                    check=NAME,
                    severity=Severity.HIGH,
                    title="Extra account with root privileges (UID 0)",
                    detail=f"Account '{fields[0]}' has UID 0, which makes it equivalent to root.",
                    path="/etc/passwd",
                    remediation=f"Remove the account or give it a normal UID: usermod -u <uid> {fields[0]}",
                )
            )
    return findings


def _check_shadow(ctx: AuditContext) -> list[Finding]:
    shadow = ctx.path("/etc/shadow")
    findings = []
    try:
        mode = shadow.stat().st_mode
    except OSError:
        return findings

    if mode & (stat.S_IROTH | stat.S_IWOTH):
        findings.append(
            Finding(
                check=NAME,
                severity=Severity.HIGH,
                title="/etc/shadow is accessible to all users",
                detail=f"Permissions are {stat.filemode(mode)}. Any user can read or change password hashes.",
                path="/etc/shadow",
                remediation="chmod 640 /etc/shadow  (Debian/Ubuntu) or chmod 000 /etc/shadow (RHEL)",
            )
        )

    try:
        lines = shadow.read_text().splitlines()
    except PermissionError:
        findings.append(
            Finding(
                check=NAME,
                severity=Severity.INFO,
                title="Could not read /etc/shadow",
                detail="Run as root to check for accounts with empty passwords.",
                path="/etc/shadow",
            )
        )
        return findings
    except OSError:
        return findings

    for line in lines:
        fields = line.split(":")
        if len(fields) >= 2 and fields[1] == "":
            findings.append(
                Finding(
                    check=NAME,
                    severity=Severity.HIGH,
                    title="Account has no password",
                    detail=f"Account '{fields[0]}' has an empty password field, so it may log in without one.",
                    path="/etc/shadow",
                    remediation=f"passwd -l {fields[0]}  (lock it) or set a password",
                )
            )
    return findings


def run(ctx: AuditContext) -> list[Finding]:
    return _check_uid_zero(ctx) + _check_shadow(ctx)
