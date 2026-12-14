from linaudit.checks import ssh_config
from linaudit.models import Severity

HARDENED = """
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
"""


def titles(findings):
    return {f.title for f in findings}


def test_missing_config_is_info(fake_root):
    [finding] = ssh_config.run(fake_root.ctx)
    assert finding.severity == Severity.INFO


def test_hardened_config_has_no_findings(fake_root):
    fake_root.write("/etc/ssh/sshd_config", HARDENED)
    assert ssh_config.run(fake_root.ctx) == []


def test_defaults_are_applied_when_keywords_missing(fake_root):
    fake_root.write("/etc/ssh/sshd_config", "# empty config\n")
    findings = ssh_config.run(fake_root.ctx)
    # PasswordAuthentication defaults to yes, MaxAuthTries to 6
    assert titles(findings) == {
        "SSH password authentication is enabled",
        "High number of SSH login attempts allowed",
    }
    assert all("OpenSSH default" in f.detail for f in findings)


def test_root_login_and_empty_passwords_are_high(fake_root):
    fake_root.write("/etc/ssh/sshd_config", "PermitRootLogin yes\nPermitEmptyPasswords yes\n" + HARDENED)
    high = {f.title for f in ssh_config.run(fake_root.ctx) if f.severity == Severity.HIGH}
    assert high == {
        "Root can log in over SSH with a password",
        "SSH allows accounts with empty passwords",
    }


def test_first_value_wins(fake_root):
    # sshd uses the first value it sees, so the later 'yes' is ignored.
    fake_root.write("/etc/ssh/sshd_config", "PermitRootLogin no\nPermitRootLogin yes\n")
    assert "Root can log in over SSH with a password" not in titles(ssh_config.run(fake_root.ctx))


def test_include_files_are_read_first_and_override(fake_root):
    fake_root.write("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n" + HARDENED)
    fake_root.write("/etc/ssh/sshd_config.d/50-cloud.conf", "PasswordAuthentication yes\n")
    assert "SSH password authentication is enabled" in titles(ssh_config.run(fake_root.ctx))


def test_relative_include_is_resolved_against_etc_ssh(fake_root):
    fake_root.write("/etc/ssh/sshd_config", "Include extra.conf\n" + HARDENED)
    fake_root.write("/etc/ssh/extra.conf", "PermitRootLogin yes\n")
    assert "Root can log in over SSH with a password" in titles(ssh_config.run(fake_root.ctx))


def test_match_blocks_are_not_treated_as_global(fake_root):
    fake_root.write("/etc/ssh/sshd_config", HARDENED + "Match User backup\n    PermitRootLogin yes\n")
    assert ssh_config.run(fake_root.ctx) == []


def test_keywords_are_case_insensitive(fake_root):
    fake_root.write("/etc/ssh/sshd_config", "permitrootlogin YES\n" + HARDENED)
    assert "Root can log in over SSH with a password" in titles(ssh_config.run(fake_root.ctx))
