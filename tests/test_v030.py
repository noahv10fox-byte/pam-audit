"""Tests for 0.3.0 features."""

from __future__ import annotations

from pam_audit.core import audit_text


def test_v030_pam_exec_relative_command() -> None:
    result = audit_text("auth required pam_exec.so helper.sh\n", "demo", "demo")
    matching = [f for f in result.findings if f.code == "pam-exec-relative"]
    assert matching and matching[0].severity == "medium"
    absolute = audit_text("auth required pam_exec.so /usr/local/sbin/helper\n", "demo", "demo")
    assert all(f.code != "pam-exec-relative" for f in absolute.findings)
