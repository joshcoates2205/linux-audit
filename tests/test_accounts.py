from linaudit.checks import accounts
from linaudit.models import Severity

PASSWD = "root:x:0:0:root:/root:/bin/bash\njosh:x:1000:1000::/home/josh:/bin/bash\n"
SHADOW = "root:$y$j9T$abc:19700:0:99999:7:::\njosh:$y$j9T$def:19700:0:99999:7:::\n"


def test_clean_accounts_have_no_findings(fake_root):
    fake_root.write("/etc/passwd", PASSWD, mode=0o644)
    fake_root.write("/etc/shadow", SHADOW, mode=0o640)
    assert accounts.run(fake_root.ctx) == []


def test_second_uid_zero_account_is_high(fake_root):
    fake_root.write("/etc/passwd", PASSWD + "toor:x:0:0::/root:/bin/bash\n", mode=0o644)
    [finding] = accounts.run(fake_root.ctx)
    assert finding.severity == Severity.HIGH
    assert "toor" in finding.detail


def test_world_readable_shadow_is_high(fake_root):
    fake_root.write("/etc/shadow", SHADOW, mode=0o644)
    [finding] = accounts.run(fake_root.ctx)
    assert finding.severity == Severity.HIGH
    assert "/etc/shadow" in finding.title


def test_empty_password_is_high(fake_root):
    fake_root.write("/etc/shadow", SHADOW + "guest::19700:0:99999:7:::\n", mode=0o640)
    [finding] = accounts.run(fake_root.ctx)
    assert "guest" in finding.detail


def test_locked_accounts_are_not_empty_passwords(fake_root):
    fake_root.write("/etc/shadow", SHADOW + "daemon:*:19700:0:99999:7:::\nbin:!:19700::::::\n", mode=0o640)
    assert accounts.run(fake_root.ctx) == []
