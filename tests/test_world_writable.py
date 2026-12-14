from linaudit.checks import world_writable
from linaudit.models import Severity


def test_clean_system_has_no_findings(fake_root):
    fake_root.write("/etc/hosts", "127.0.0.1 localhost", mode=0o644)
    assert world_writable.run(fake_root.ctx) == []


def test_world_writable_system_file_is_high(fake_root):
    fake_root.write("/etc/cron.d/backup", "* * * * * root /backup.sh", mode=0o666)
    [finding] = world_writable.run(fake_root.ctx)
    assert finding.severity == Severity.HIGH
    assert finding.path == "/etc/cron.d/backup"


def test_world_writable_file_elsewhere_is_medium(fake_root):
    fake_root.write("/opt/app/settings.ini", "", mode=0o646)
    [finding] = world_writable.run(fake_root.ctx)
    assert finding.severity == Severity.MEDIUM


def test_sticky_directory_is_fine_but_plain_one_is_not(fake_root):
    fake_root.mkdir("/tmp", mode=0o1777)  # like the real /tmp
    fake_root.mkdir("/srv/shared", mode=0o777)  # no sticky bit
    findings = world_writable.run(fake_root.ctx)
    assert [f.path for f in findings] == ["/srv/shared"]


def test_contents_of_temp_dirs_are_ignored(fake_root):
    fake_root.mkdir("/tmp", mode=0o1777)
    fake_root.write("/tmp/scratch.txt", "", mode=0o666)
    assert world_writable.run(fake_root.ctx) == []


def test_symlinks_are_ignored(fake_root):
    target = fake_root.write("/etc/real.conf", "", mode=0o644)
    (fake_root.root / "etc" / "link.conf").symlink_to(target)
    assert world_writable.run(fake_root.ctx) == []
