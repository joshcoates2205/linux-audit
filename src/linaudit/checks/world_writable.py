"""Find files and directories that any user on the system can modify.

Linux permissions have three classes: owner (u), group (g) and other (o).
"World-writable" means the `o+w` bit is set (stat.S_IWOTH, octal 0o002),
so every account on the machine, including compromised service accounts,
can change the file.

Directories like /tmp are meant to be world-writable, but they should also
have the *sticky bit* (stat.S_ISVTX, the `t` in drwxrwxrwt). With the sticky
bit, users can only delete or rename their own files inside the directory.
"""

from __future__ import annotations

import stat

from linaudit.models import AuditContext, Finding, Severity
from linaudit.walk import iter_entries

NAME = "world-writable"
DESCRIPTION = "Files and directories any user can modify"

# Contents of temp directories are expected to be world-writable.
TEMP_DIRS = {"/tmp", "/var/tmp", "/dev/shm"}

# A world-writable file here could let any user hijack the system.
SENSITIVE_PREFIXES = ("/etc/", "/bin/", "/sbin/", "/usr/", "/lib", "/boot/", "/root/")


def run(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []

    for shown, _full, st in iter_entries(ctx, skip=TEMP_DIRS):
        mode = st.st_mode
        if stat.S_ISLNK(mode) or not mode & stat.S_IWOTH:
            continue  # symlinks always show 777; their target is what matters

        perms = stat.filemode(mode)

        if stat.S_ISDIR(mode):
            if mode & stat.S_ISVTX:
                continue  # sticky bit set, like /tmp: this is fine
            findings.append(
                Finding(
                    check=NAME,
                    severity=Severity.MEDIUM,
                    title="World-writable directory without sticky bit",
                    detail=f"{perms}: any user can delete or replace other users' files here.",
                    path=shown,
                    remediation=f"chmod o-w {shown}  (or chmod +t {shown} if it must be shared)",
                )
            )
        elif stat.S_ISREG(mode):
            sensitive = shown.startswith(SENSITIVE_PREFIXES)
            findings.append(
                Finding(
                    check=NAME,
                    severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                    title="World-writable file" + (" in a system location" if sensitive else ""),
                    detail=f"{perms}: any user can modify this file.",
                    path=shown,
                    remediation=f"chmod o-w {shown}",
                )
            )

    return findings
