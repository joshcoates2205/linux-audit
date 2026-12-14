"""Find unexpected SUID and SGID binaries.

Normally a program runs with the permissions of the user who started it.
A SUID (set-user-ID) program instead runs as the file's *owner*. When the
owner is root, any user who runs it temporarily gets root's powers.

A few programs genuinely need this: `passwd` must write /etc/shadow, which
only root can do. But if a general-purpose program such as `find`, `vim` or
`python3` is SUID root, any user can use it to get a root shell. This is a
classic privilege-escalation technique (see https://gtfobins.github.io).

SGID (set-group-ID) is the same idea for the file's group.
"""

from __future__ import annotations

import stat

from linaudit.models import AuditContext, Finding, Severity
from linaudit.walk import iter_entries

NAME = "suid"
DESCRIPTION = "Unexpected SUID/SGID binaries (privilege escalation risk)"

# SUID/SGID binaries shipped by common distros. Matching is done on the
# path with any leading /usr removed, so /bin/su and /usr/bin/su both match.
EXPECTED = {
    "/bin/su",
    "/bin/sudo",
    "/bin/passwd",
    "/bin/chsh",
    "/bin/chfn",
    "/bin/newgrp",
    "/bin/gpasswd",
    "/bin/mount",
    "/bin/umount",
    "/bin/pkexec",
    "/bin/ping",
    "/bin/fusermount",
    "/bin/fusermount3",
    "/bin/crontab",
    "/bin/at",
    "/bin/expiry",
    "/bin/chage",
    "/bin/wall",
    "/bin/write",
    "/bin/ssh-agent",
    "/bin/bsd-write",
    "/bin/dotlockfile",
    "/bin/ntfs-3g",
    "/sbin/unix_chkpwd",
    "/sbin/pam_extrausers_chkpwd",
    "/sbin/mount.nfs",
    "/sbin/mount.cifs",
    "/lib/openssh/ssh-keysign",
    "/lib/x86_64-linux-gnu/utempter/utempter",
    "/lib/aarch64-linux-gnu/utempter/utempter",
    "/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/lib/policykit-1/polkit-agent-helper-1",
    "/lib/polkit-1/polkit-agent-helper-1",
    "/libexec/openssh/ssh-keysign",
    "/libexec/polkit-agent-helper-1",
}

# Programs that can spawn a shell or write arbitrary files. If one of
# these is SUID, getting root is usually trivial.
DANGEROUS = {
    "bash",
    "sh",
    "dash",
    "zsh",
    "find",
    "vim",
    "vi",
    "nano",
    "less",
    "more",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "lua",
    "php",
    "node",
    "awk",
    "gawk",
    "nmap",
    "cp",
    "mv",
    "tar",
    "zip",
    "env",
    "tee",
    "dd",
    "chmod",
    "chown",
    "docker",
    "git",
    "ed",
    "sed",
}


def _normalise(path: str) -> str:
    return path[4:] if path.startswith("/usr/") else path


def _base_name(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    # python3.11 -> python3, so versioned interpreters are caught too
    return name.split(".")[0] if name.startswith("python") else name


def run(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []

    for shown, _full, st in iter_entries(ctx):
        mode = st.st_mode
        if not stat.S_ISREG(mode):
            continue
        is_suid = bool(mode & stat.S_ISUID)
        is_sgid = bool(mode & stat.S_ISGID)
        if not (is_suid or is_sgid):
            continue
        if _normalise(shown) in EXPECTED:
            continue

        kind = "SUID" if is_suid else "SGID"
        owner = "root" if st.st_uid == 0 else f"uid {st.st_uid}"
        dangerous = _base_name(shown) in DANGEROUS

        if is_suid and dangerous and st.st_uid == 0:
            severity = Severity.HIGH
            detail = (
                f"{stat.filemode(mode)} owned by {owner}. This program can spawn a "
                "shell or write files, so any user can likely become root with it."
            )
        elif is_suid:
            severity = Severity.MEDIUM
            detail = f"{stat.filemode(mode)} owned by {owner}. Not a standard SUID binary; confirm it is needed."
        else:
            severity = Severity.LOW
            detail = f"{stat.filemode(mode)}. Not a standard SGID binary; confirm it is needed."

        findings.append(
            Finding(
                check=NAME,
                severity=severity,
                title=f"Unexpected {kind} binary",
                detail=detail,
                path=shown,
                remediation=f"chmod {'u-s' if is_suid else 'g-s'} {shown}",
            )
        )

    return findings
