"""Tests for pam-audit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pam_audit import __version__
from pam_audit.cli import main
from pam_audit.core import PamAuditError, audit_target, audit_text

WEAK_CONFIG = """\
# weak sample
auth       required     pam_permit.so
auth       sufficient   /usr/bin/../lib/security/pam_rootok.so
auth       [success=1 default=ignore] pam_unix.so nullok md5
password   requisite    pam_pwquality.so minlen=6
password   required     pam_unix.so nullok_secure
session    optional     pam_exec.so /tmp/helper.sh
account    required     pam_debug.so
account    required     pam_tally2.so
@include common-auth
"""


def test_weak_config_findings() -> None:
    result = audit_text(WEAK_CONFIG, "demo", "demo")
    codes = [finding.code for finding in result.findings]
    assert len(result.rules) == 9
    assert codes == [
        "pam-permit",
        "nullok",
        "nullok",
        "pam-exec-tmp",
        "md5",
        "weak-minlen",
        "pam-debug",
        "pam-rootok",
        "pam-tally2",
    ]
    assert result.findings[0].severity == "high"
    assert result.findings[0].line == 2
    assert (
        result.findings[3].message
        == "pam_exec.so runs a command from a temporary path: /tmp/helper.sh"
    )
    assert result.findings[6].message == "pam_debug.so is loaded in the stack"
    assert result.rules[2].control == "[success=1 default=ignore]"
    assert result.rules[2].module_name == "pam_unix.so"
    assert result.rules[8].kind == "@include"


def test_clean_config_has_no_findings() -> None:
    text = """
# hardened
auth required pam_faillock.so preauth
auth [success=1 default=ignore] pam_unix.so try_first_pass
auth required pam_deny.so
password requisite pam_pwquality.so minlen=12
password required pam_unix.so sha512 shadow
session required pam_limits.so
@include common-auth
"""
    result = audit_text(text, "clean", "clean")
    assert result.findings == ()
    assert len(result.rules) == 7


def test_minlen_edges_and_other_module_nullok() -> None:
    text = """
password requisite pam_pwquality.so minlen=8
password requisite pam_pwquality.so minlen=abc
password required pam_unix.so nullok
password required pam_other.so nullok
session optional pam_exec.so /usr/local/bin/helper
"""
    result = audit_text(text, "edge", "edge")
    pairs = [(finding.code, finding.severity) for finding in result.findings]
    assert ("invalid-minlen", "low") in pairs
    assert ("pam-exec", "medium") in pairs
    assert ("nullok", "high") in pairs
    assert len([code for code, _ in pairs if code == "nullok"]) == 2
    assert len(result.findings) == 4


def test_malformed_lines() -> None:
    text = """
bogus required pam_permit.so
auth
auth required
auth [success=1 pam_unix.so
auth [success=1 default=ignore]
"""
    result = audit_text(text, "bad", "bad")
    assert result.rules == ()
    assert len(result.findings) == 5
    assert all(finding.code == "malformed-line" for finding in result.findings)
    assert [finding.line for finding in result.findings] == [2, 3, 4, 5, 6]


def test_directory_audit_and_hidden_file(tmp_path: Path) -> None:
    pam_dir = tmp_path / "pam.d"
    pam_dir.mkdir()
    (pam_dir / "login").write_text("auth required pam_permit.so\n")
    (pam_dir / "sshd").write_text("auth required pam_unix.so\n")
    (pam_dir / ".hidden").write_text("auth required pam_permit.so\n")
    sub = pam_dir / "subdir"
    sub.mkdir()
    result = audit_target(str(pam_dir))
    assert len(result.files) == 2
    assert [audit.service for audit in result.files] == ["login", "sshd"]
    assert len(result.findings) == 1
    assert result.findings[0].service == "login"


def test_empty_directory_and_empty_file(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    result = audit_target(str(empty_dir))
    assert result.files == ()
    assert result.findings == ()
    empty_file = tmp_path / "empty-file"
    empty_file.write_text("\n# only comments\n")
    result_file = audit_target(str(empty_file))
    assert len(result_file.files) == 1
    assert result_file.findings == ()


def test_cli_text_json_strict_and_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "demo"
    target.write_text(WEAK_CONFIG)
    assert main([str(target)]) == 0
    out = capsys.readouterr().out
    assert "files: 1" in out
    assert "rules: 9" in out
    assert "findings: 9" in out
    assert "[high] demo:2 pam-permit:" in out
    assert main([str(target), "--strict"]) == 2
    capsys.readouterr()
    assert main([str(target), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"] == {
        "files": 1,
        "rules": 9,
        "findings": 9,
        "high": 4,
        "medium": 3,
        "low": 2,
    }
    assert data["files"][0]["rules"][2]["control"] == "[success=1 default=ignore]"
    assert data["findings"][0]["code"] == "pam-permit"
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert str(exc.value.code) == "0"
    assert capsys.readouterr().out.strip() == f"pam-audit {__version__}"


def test_clean_cli_strict_returns_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "clean"
    target.write_text("auth required pam_unix.so\n")
    assert main([str(target), "--strict"]) == 0
    assert "findings: 0" in capsys.readouterr().out


def test_missing_target_raises_and_cli_reports_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "nope"
    with pytest.raises(PamAuditError, match="path does not exist"):
        audit_target(str(missing))
    assert main([str(missing)]) == 1
    assert "error: path does not exist" in capsys.readouterr().err


def test_pam_exec_options_and_missing_command() -> None:
    text = """\
session optional pam_exec.so seteuid /tmp/helper.sh
session optional pam_exec.so quiet log=/tmp/x /usr/local/bin/helper
session optional pam_exec.so seteuid quiet
session optional pam_exec.so type=account /dev/shm/hook
"""
    result = audit_text(text, "exec", "exec")
    pairs = [(finding.line, finding.code, finding.severity) for finding in result.findings]
    assert pairs == [
        (1, "pam-exec-tmp", "high"),
        (4, "pam-exec-tmp", "high"),
        (2, "pam-exec", "medium"),
        (3, "pam-exec", "medium"),
    ]
    assert "/tmp/helper.sh" in result.findings[0].message
    assert result.findings[2].message == "pam_exec.so runs an external program"
    assert result.findings[3].message == "pam_exec.so has no command argument"


def test_pam_env_tally_crypt_and_faillock() -> None:
    text = """\
account required pam_env.so user_readenv=1 envfile=/tmp/env:/etc/security/pam_env.conf
account required pam_env.so user_readenv=0 envfile=/etc/security/pam_env.conf
auth required pam_tally.so
password required pam_unix.so bigcrypt
account required pam_faillock.so deny=0
account required pam_faillock.so deny=abc
account required pam_faillock.so deny=5
"""
    result = audit_text(text, "env", "env")
    pairs = [(finding.line, finding.code, finding.severity) for finding in result.findings]
    assert (1, "pam-env-user-readenv", "medium") in pairs
    assert (1, "pam-env-tmp", "high") in pairs
    assert (3, "pam-tally2", "low") in pairs
    assert (4, "weak-crypt", "low") in pairs
    assert (5, "weak-deny", "medium") in pairs
    assert (6, "invalid-deny", "low") in pairs
    assert not any(line in {2, 7} for line, _, _ in pairs)
    env_message = next(f.message for f in result.findings if f.code == "pam-env-tmp")
    assert "/tmp/env" in env_message


def test_binary_pam_file_is_rejected(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe\x00auth required pam_permit.so")
    with pytest.raises(PamAuditError, match="not valid UTF-8"):
        audit_target(str(binary))
    assert main([str(binary)]) == 1
    assert "not valid UTF-8" in capsys.readouterr().err


def test_fuzz_random_pam_text_never_crashes() -> None:
    import random

    rng = random.Random(2026)
    alphabet = "abc .@[]=_/0123456789\t\n#-"
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 220)))
        audit = audit_text(text, "fuzz", "fuzz")
        assert all(finding.service == "fuzz" for finding in audit.findings)
