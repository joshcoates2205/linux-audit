from linaudit.checks import suid
from linaudit.models import Severity


def test_expected_suid_binaries_are_ignored(fake_root):
    fake_root.write("/usr/bin/passwd", "", mode=0o4755)
    fake_root.write("/usr/bin/sudo", "", mode=0o4755)
    assert suid.run(fake_root.ctx) == []


def test_suid_shell_escape_binary_is_high(fake_root):
    fake_root.write("/usr/bin/find", "", mode=0o4755)
    [finding] = suid.run(fake_root.ctx)
    # tmp files are owned by the test runner; only root-owned counts as HIGH
    import os

    expected = Severity.HIGH if os.geteuid() == 0 else Severity.MEDIUM
    assert finding.severity == expected
    assert finding.path == "/usr/bin/find"


def test_versioned_python_is_recognised_as_dangerous():
    assert suid._base_name("/usr/bin/python3.12") == "python3"


def test_unknown_suid_binary_is_reported(fake_root):
    fake_root.write("/opt/vendor/helper", "", mode=0o4755)
    [finding] = suid.run(fake_root.ctx)
    assert finding.severity in (Severity.MEDIUM, Severity.HIGH)
    assert "SUID" in finding.title


def test_unexpected_sgid_is_low(fake_root):
    fake_root.write("/opt/vendor/reporter", "", mode=0o2755)
    [finding] = suid.run(fake_root.ctx)
    assert finding.severity == Severity.LOW
    assert "SGID" in finding.title


def test_normal_binaries_are_ignored(fake_root):
    fake_root.write("/usr/bin/ls", "", mode=0o755)
    assert suid.run(fake_root.ctx) == []
