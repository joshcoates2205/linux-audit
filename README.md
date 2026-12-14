# linaudit

[![CI](https://github.com/joshcoates2205/linux-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/joshcoates2205/linux-audit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

A small, dependency-free command-line tool that audits a Linux machine for common
security misconfigurations and explains how to fix each one.

```
$ sudo linaudit
linaudit 0.1.0 - Linux security audit

[HIGH  ] Unexpected SUID binary
         where: /usr/bin/find
         why:   -rwsr-xr-x owned by root. This program can spawn a shell or write files,
                so any user can likely become root with it.
         fix:   chmod u-s /usr/bin/find

[HIGH  ] Root can log in over SSH with a password
         where: /etc/ssh/sshd_config
         why:   PermitRootLogin is 'yes' (set in config).
         fix:   Set 'PermitRootLogin no' and log in as a normal user, then use sudo.

[MEDIUM] SSH password authentication is enabled
         where: /etc/ssh/sshd_config
         why:   PasswordAuthentication is 'yes' (OpenSSH default).
         fix:   Use SSH keys, then set 'PasswordAuthentication no' to stop brute-force attacks.
...
Summary: 8 HIGH, 2 MEDIUM, 2 LOW
```

## What it checks

| Check            | What it looks for                                                    | Why it matters |
|------------------|----------------------------------------------------------------------|----------------|
| `world-writable` | Files any user can modify; shared directories without the sticky bit | Any account can tamper with config or scripts |
| `suid`           | SUID/SGID binaries that aren't on a known-good list                  | SUID-root shell-capable programs give instant root ([GTFOBins](https://gtfobins.github.io)) |
| `ssh`            | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `X11Forwarding`, `MaxAuthTries` | Weak SSH settings are the most common way servers get brute-forced |
| `ports`          | TCP services listening on `0.0.0.0` / `::`, flagging databases, Redis, Docker API, Telnet, etc. | Services meant to be local end up reachable from the network |
| `accounts`       | Extra UID 0 accounts, readable `/etc/shadow`, accounts with no password | Classic backdoors and offline password cracking |

The SSH check understands `Include` drop-in files, sshd's **first-value-wins** rule,
`Match` blocks and OpenSSH's built-in defaults, so it reports what sshd will
actually do rather than just what's written in one file.

## Install

Requires Python 3.10+ and nothing else.

```bash
git clone https://github.com/joshcoates2205/linux-audit.git
cd linux-audit
pip install .
```

Or run it without installing:

```bash
PYTHONPATH=src python3 -m linaudit
```

## Usage

```bash
sudo linaudit                          # full audit (root sees more files)
linaudit --check ssh --check ports     # run selected checks only
linaudit --min-severity medium         # hide LOW and INFO findings
linaudit --json > report.json          # machine-readable output
linaudit --fail-on medium              # exit 1 if anything MEDIUM or worse is found
linaudit --root /mnt/disk-image        # audit a mounted filesystem
linaudit --list-checks
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0    | No findings at or above `--fail-on` (default: HIGH) |
| 1    | At least one finding at or above `--fail-on` |
| 2    | Invalid arguments |

This makes it easy to use as a gate in a CI pipeline or provisioning script.

## Try it on a deliberately insecure machine

The `demo/` folder contains a Docker image with planted problems: a SUID `find`,
weak SSH settings, a backdoor UID 0 account, a world-readable `/etc/shadow`, a
passwordless account and an exposed "Docker API" port.

```bash
docker build -f demo/Dockerfile -t linaudit-demo .
docker run --rm -it linaudit-demo
```

## How it's built

```
src/linaudit/
├── cli.py            # argument parsing, exit codes
├── models.py         # Severity, Finding, AuditContext
├── walk.py           # shared filesystem walker (skips /proc, /sys, symlinks)
├── report.py         # coloured text and JSON output
└── checks/
    ├── __init__.py   # registry of all checks
    ├── world_writable.py
    ├── suid.py
    ├── ssh_config.py
    ├── open_ports.py
    └── accounts.py
```

- **Pluggable checks.** Each check is a module with `NAME`, `DESCRIPTION` and
  `run(ctx) -> list[Finding]`. Adding a check means writing one module and adding
  it to the registry.
- **Testable by design.** Every check reads the system through an `AuditContext`
  whose `root` can point at any directory. The tests build small fake
  filesystems in a temp folder, so they never touch the real machine.
- **Fault-tolerant.** If one check crashes, it's reported as a finding and the
  rest still run.
- **No dependencies.** Standard library only, so it runs on any server with Python.

## Development

```bash
pip install -e ".[dev]"
pytest          # 39 tests
ruff check .    # lint
```

## Roadmap

- [ ] Show which process owns each listening port (map socket inodes via `/proc/<pid>/fd`)
- [ ] Firewall status check (nftables / ufw)
- [ ] Sudoers check (`NOPASSWD`, wildcards)
- [ ] Map each check to the relevant CIS Benchmark control

## Disclaimer

This is a learning project and a quick first-pass check, not a replacement for a
full audit tool like [Lynis](https://cisofy.com/lynis/). Only run it on systems you
own or are authorised to audit.

## License

MIT
