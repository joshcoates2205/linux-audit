import ipaddress

from linaudit.checks import open_ports
from linaudit.models import Severity

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def row(n, local, state):
    return f"   {n}: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1234\n"


def test_decode_ipv4_loopback():
    ip, port = open_ports.decode_address("0100007F:0016")
    assert ip == ipaddress.IPv4Address("127.0.0.1")
    assert port == 22


def test_decode_ipv6_any():
    ip, port = open_ports.decode_address("00000000000000000000000000000000:1F90")
    assert ip == ipaddress.IPv6Address("::")
    assert port == 8080


def test_decode_ipv6_loopback():
    ip, _ = open_ports.decode_address("00000000000000000000000001000000:0050")
    assert ip == ipaddress.IPv6Address("::1")


def test_loopback_and_non_listening_sockets_are_ignored(fake_root):
    fake_root.write(
        "/proc/net/tcp",
        HEADER
        + row(0, "0100007F:0CEA", "0A")  # 127.0.0.1:3306 listening - local only
        + row(1, "00000000:0050", "01"),  # 0.0.0.0:80 ESTABLISHED, not listening
    )
    assert open_ports.run(fake_root.ctx) == []


def test_risky_service_on_all_interfaces_is_high(fake_root):
    fake_root.write("/proc/net/tcp", HEADER + row(0, "00000000:18EB", "0A"))  # 0.0.0.0:6379 Redis
    [finding] = open_ports.run(fake_root.ctx)
    assert finding.severity == Severity.HIGH
    assert "Redis" in finding.title


def test_other_exposed_port_is_low_and_deduplicated(fake_root):
    fake_root.write("/proc/net/tcp", HEADER + row(0, "00000000:0016", "0A"))  # 0.0.0.0:22
    fake_root.write("/proc/net/tcp6", HEADER + row(0, "00000000000000000000000000000000:0016", "0A"))  # [::]:22
    [finding] = open_ports.run(fake_root.ctx)
    assert finding.severity == Severity.LOW
    assert "22" in finding.title
