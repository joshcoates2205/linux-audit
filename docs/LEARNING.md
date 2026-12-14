# Learning guide

A walkthrough of every concept and technique used in this project, in the
order I'd suggest studying them. For each part: read the section, read the
code file, then do the "prove it" exercise without looking anything up.

---

## Part 1: Linux concepts

### 1.1 File permissions (read with `world_writable.py`)

`ls -l` shows something like `-rwxr-x---`:

```
-    rwx    r-x    ---
type owner  group  other
```

Each class gets read (r=4), write (w=2) and execute (x=1). Add them up per
class to get octal notation: `rwxr-x---` = 7,5,0 = `750`.

**World-writable** means the *other* class has `w`. In Python that bit is
`stat.S_IWOTH` (octal `0o002`), and you test it with a bitwise AND:
`mode & stat.S_IWOTH`.

**The sticky bit** (`t`, octal `1000`) on a directory means users can only
delete their own files in it. `/tmp` is `drwxrwxrwt` (`1777`): everyone can
write, but nobody can delete anyone else's files.

**Prove it:** run `touch f; chmod 646 f; ls -l f`. What does `o+w` look like?
What does `chmod 1777` look like on a directory?

### 1.2 SUID and SGID (read with `suid.py`)

Normally a process runs as the user who started it. If a file has the
**SUID** bit (`s` in the owner's x position, octal `4000`), it runs as the
file's *owner* instead. `passwd` is SUID root because it must write
`/etc/shadow`.

The danger: if a program that can run commands (`find -exec`, `vim :!sh`,
`python3 -c 'import os; os.system("sh")'`) is SUID root, any user can get a
root shell. GTFOBins (https://gtfobins.github.io) catalogues these.

**SGID** (octal `2000`) is the same but for the group.

**Prove it:** run `find / -perm -4000 -type f 2>/dev/null`. Which of the
results does `suid.py`'s `EXPECTED` list cover, and why does `passwd` need it?

### 1.3 SSH server hardening (read with `ssh_config.py`)

| Setting | Risk |
|---|---|
| `PermitRootLogin yes` | Attackers only need to guess one password, for the most powerful account |
| `PasswordAuthentication yes` | Allows brute-force guessing; keys are far stronger |
| `PermitEmptyPasswords yes` | Accounts with no password can log in |
| `MaxAuthTries` high | More guesses per connection |
| `X11Forwarding yes` | Extra attack surface most servers don't need |

Three parsing rules that make this check correct:

1. **First value wins.** sshd uses the first value it reads for most keywords.
2. **`Include` is processed in place**, which is why Debian/Ubuntu put
   `Include /etc/ssh/sshd_config.d/*.conf` at the *top*: drop-ins win.
3. **`Match` blocks are conditional**, so the parser stops there.

Missing keywords fall back to OpenSSH defaults (`PasswordAuthentication`
defaults to `yes`, so an empty config is *not* safe).

**Prove it:** on a machine with OpenSSH, compare `sudo sshd -T | grep -i permitrootlogin`
(the effective value) with what's written in the config files.

### 1.4 Listening ports and /proc (read with `open_ports.py`)

`/proc` is a virtual filesystem: the kernel generates its contents on demand.
`/proc/net/tcp` is the kernel's TCP socket table, and `ss`/`netstat` just read it.

A line like `0: 0100007F:0016 00000000:0000 0A` means:

- `0100007F` is the IP in **little-endian** byte order. Reverse the bytes:
  `7F 00 00 01` = `127.0.0.1`.
- `0016` is the port in hex (big-endian): `0x16` = 22.
- `0A` is the state: LISTEN.

`127.0.0.1` = only reachable from this machine. `0.0.0.0` = every interface,
so reachable from the network.

**Prove it:** run `cat /proc/net/tcp` and decode one line by hand, then
check it against `ss -tln`.

### 1.5 Accounts (read with `accounts.py`)

- `/etc/passwd` is world-readable and has no passwords in it any more
  (`x` means "see shadow"). Format: `name:x:UID:GID:comment:home:shell`.
- **UID 0 is root.** The kernel checks the number, not the name.
- `/etc/shadow` holds password hashes. `*` or `!` means locked. An **empty**
  field means no password at all.

**Prove it:** run `awk -F: '$3 == 0' /etc/passwd`. What does it print, and why?

---

## Part 2: Python and software techniques

### 2.1 Dataclasses (`models.py`)
`@dataclass` generates `__init__`, `__repr__` and `__eq__` from type hints.
`asdict()` converts one to a dictionary, which `to_dict()` uses for JSON.

### 2.2 IntEnum (`models.py`)
`Severity(IntEnum)` lets severities be compared and sorted as numbers:
`Severity.HIGH > Severity.LOW`. `--min-severity` and `--fail-on` rely on this.

### 2.3 Dependency injection for testability (`AuditContext`)
Checks never hard-code `/etc/passwd`. They call `ctx.path("/etc/passwd")`,
which joins it onto `ctx.root`. Real runs use `/`; tests use a temp folder.
**This is the most important design decision in the project. Be ready to explain it.**

### 2.4 Plugin/registry pattern (`checks/__init__.py`)
Every check module has the same interface (`NAME`, `DESCRIPTION`, `run`).
The CLI loops over a list and never needs to know about individual checks.
This is the Open/Closed principle: open for extension, closed for modification.

### 2.5 Generators (`walk.py`)
`iter_entries` uses `yield`, so it produces one file at a time instead of
building a list of every file on the disk. That keeps memory use flat.
Editing `dirnames[:]` in place is how you tell `os.walk` which folders to skip.

### 2.6 lstat vs stat
`os.stat` follows symlinks; `os.lstat` doesn't. The walker uses `lstat` so a
symlink to `/` can't make it loop, and so symlinks (always `777`) aren't
reported as world-writable.

### 2.7 Error isolation (`cli.py: run_checks`)
Each check runs inside `try/except`. A crash becomes an INFO finding instead
of killing the whole audit. Ask yourself: why is catching `Exception` OK here
but usually a bad idea?

### 2.8 Exit codes and CLI design (`cli.py`)
`0` = OK, `1` = problems found, `2` = usage error. Unix tools communicate
results through exit codes, which is what lets this run in CI pipelines.
Status messages go to `stderr` so `--json > file` stays clean.

### 2.9 ANSI colours (`report.py`)
`\033[31m` is an escape sequence the terminal reads as "switch to red".
Colour is turned off automatically when output isn't a terminal (`isatty()`)
or when the `NO_COLOR` environment variable is set.

### 2.10 Testing with pytest (`tests/`)
- **Fixtures** (`conftest.py`): `fake_root` gives each test a fresh fake filesystem.
- **Arrange / act / assert**: build files, run the check, check the findings.
- `[finding] = check.run(...)` unpacks *and* asserts there's exactly one result.
- `capsys` captures printed output so CLI tests can inspect it.

### 2.11 Packaging and CI
- `pyproject.toml` defines the package, the `linaudit` command and dev tools.
- `src/` layout stops tests accidentally importing the un-installed code.
- `.github/workflows/ci.yml` runs lint and tests on Python 3.10-3.13 for every push.

---

## Part 3: Interview practice questions

1. Walk me through what happens when you run `linaudit`.
2. Why does the tool take a `--root` argument?
3. What's the difference between SUID on `passwd` and SUID on `find`?
4. Why is `/tmp` world-writable, and why is that OK?
5. An empty `sshd_config` — is it secure? Why not?
6. How does the tool know a port is listening, without running `ss`?
7. How would you add a check for `NOPASSWD` in sudoers? (Answer: new module,
   add to the registry, write tests with a fake `/etc/sudoers`.)
8. What are the limitations? (Allowlist can go stale; doesn't map ports to
   processes; doesn't check firewall rules; a static check, not a pentest.)
9. Why no third-party dependencies?
10. What would you do differently with more time?

## Part 4: Extend it yourself

The best way to prove you understand the code is to add to it. Good first
additions, roughly easiest first:

1. Flag SSH `Protocol 1` or `PermitUserEnvironment yes`.
2. Check that `/etc/passwd` is not world-writable.
3. Sudoers check: flag `NOPASSWD: ALL`.
4. Map listening sockets to process names via `/proc/<pid>/fd` symlinks.
