"""List TCP ports that are listening on every network interface.

The kernel publishes its socket table in /proc/net/tcp (IPv4) and
/proc/net/tcp6 (IPv6). Tools like `ss` and `netstat` just read these files.
Each line looks like:

    sl  local_address rem_address   st ...
     0: 0100007F:0016 00000000:0000 0A ...

- `local_address` is IP:PORT in hexadecimal. The IP is stored in the
  kernel's native byte order (little-endian on x86/ARM), so 0100007F
  reversed is 7F.00.00.01 = 127.0.0.1. The port is big-endian: 0x0016 = 22.
- `st` is the TCP state. 0A means LISTEN.

A service listening on 127.0.0.1 can only be reached from the machine
itself. One listening on 0.0.0.0 (or :: for IPv6) accepts connections from
any network the machine is on, which is fine for a web server but risky
for a database or cache that was never meant to be public.
"""

from __future__ import annotations

import ipaddress

from linaudit.models import AuditContext, Finding, Severity

NAME = "ports"
DESCRIPTION = "TCP services listening on all network interfaces"

LISTEN = "0A"

# Services that should almost never be reachable from the network.
RISKY_PORTS = {
    21: "FTP (unencrypted)",
    23: "Telnet (unencrypted)",
    2375: "Docker API (unauthenticated root access)",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


def decode_address(hex_addr: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    """Decode '0100007F:0016' into (IPv4Address('127.0.0.1'), 22)."""
    ip_hex, port_hex = hex_addr.split(":")
    raw = bytes.fromhex(ip_hex)
    if len(raw) == 4:
        ip = ipaddress.IPv4Address(raw[::-1])
    else:
        # IPv6 is stored as four 32-bit words, each little-endian.
        words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        ip = ipaddress.IPv6Address(words)
    return ip, int(port_hex, 16)


def listening_sockets(ctx: AuditContext) -> list[tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address, int]]:
    sockets = []
    for proto, table in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6")):
        try:
            lines = ctx.path(table).read_text().splitlines()[1:]  # skip header
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != LISTEN:
                continue
            ip, port = decode_address(fields[1])
            sockets.append((proto, ip, port))
    return sockets


def run(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[int] = set()

    for proto, ip, port in sorted(listening_sockets(ctx), key=lambda s: s[2]):
        if not ip.is_unspecified or port in seen:
            continue  # only 0.0.0.0 / :: are exposed on every interface
        seen.add(port)

        if port in RISKY_PORTS:
            findings.append(
                Finding(
                    check=NAME,
                    severity=Severity.HIGH,
                    title=f"{RISKY_PORTS[port]} exposed on all interfaces",
                    detail=f"Port {port}/{proto} is listening on {ip}, so any network can reach it.",
                    path=f"{ip}:{port}",
                    remediation="Bind the service to 127.0.0.1, or block the port with a firewall.",
                )
            )
        else:
            findings.append(
                Finding(
                    check=NAME,
                    severity=Severity.LOW,
                    title=f"Port {port} listening on all interfaces",
                    detail=f"Port {port}/{proto} accepts connections from any network. Confirm this is intended.",
                    path=f"{ip}:{port}",
                    remediation="Check which process owns it with: ss -tlnp",
                )
            )

    return findings
