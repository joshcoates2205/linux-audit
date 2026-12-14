import json

from linaudit.cli import main


def test_clean_root_exits_zero(fake_root, capsys):
    fake_root.write("/etc/hosts", "", mode=0o644)
    assert main(["--root", str(fake_root.root), "--check", "world-writable"]) == 0
    assert "No issues found" in capsys.readouterr().out


def test_high_finding_exits_one(fake_root, capsys):
    fake_root.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n", mode=0o644)
    assert main(["--root", str(fake_root.root), "--check", "accounts"]) == 1


def test_fail_on_threshold(fake_root):
    fake_root.write("/opt/app.ini", "", mode=0o666)  # MEDIUM finding
    args = ["--root", str(fake_root.root), "--check", "world-writable"]
    assert main(args) == 0  # default: fail on HIGH only
    assert main(args + ["--fail-on", "medium"]) == 1


def test_json_output(fake_root, capsys):
    fake_root.write("/etc/shadow", "", mode=0o666)
    main(["--root", str(fake_root.root), "--check", "accounts", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["HIGH"] == 1
    assert report["findings"][0]["severity"] == "HIGH"


def test_min_severity_hides_low_findings(fake_root, capsys):
    fake_root.write("/etc/ssh/sshd_config", "PasswordAuthentication no\n")  # leaves MaxAuthTries LOW
    main(["--root", str(fake_root.root), "--check", "ssh", "--min-severity", "medium", "--json"])
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_list_checks(capsys):
    assert main(["--list-checks"]) == 0
    out = capsys.readouterr().out
    for name in ("world-writable", "suid", "ssh", "ports", "accounts"):
        assert name in out


def test_bad_root_exits_two(tmp_path):
    assert main(["--root", str(tmp_path / "missing")]) == 2
