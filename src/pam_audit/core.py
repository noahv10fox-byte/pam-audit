"""PAM configuration parsing and rule checks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

VALID_TYPES = {"auth", "account", "password", "session"}
SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
PAM_EXEC_OPTIONS = {
    "seteuid": None,
    "quiet": None,
    "quiet_log": None,
    "stdout": None,
    "stderr": None,
}
TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")


class PamAuditError(ValueError):
    """Raised when the audit target cannot be read."""


@dataclass(frozen=True)
class PamRule:
    service: str
    line: int
    kind: str
    control: str
    module: str
    args: tuple[str, ...]

    @property
    def module_name(self) -> str:
        return self.module.rsplit("/", 1)[-1]


@dataclass(frozen=True)
class Finding:
    service: str
    line: int
    severity: str
    code: str
    message: str


@dataclass(frozen=True)
class FileAudit:
    path: str
    service: str
    rules: tuple[PamRule, ...]
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class AuditResult:
    target: str
    files: tuple[FileAudit, ...]
    findings: tuple[Finding, ...]


def parse_rules(text: str, service: str) -> tuple[list[PamRule], list[Finding]]:
    """Parse one PAM configuration file into rules and syntax findings."""
    rules: list[PamRule] = []
    findings: list[Finding] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if tokens[0] == "@include":
            if len(tokens) != 2:
                findings.append(
                    Finding(
                        service,
                        lineno,
                        "medium",
                        "malformed-line",
                        "@include needs exactly one service name",
                    )
                )
                continue
            rules.append(PamRule(service, lineno, "@include", "include", tokens[1], ()))
            continue
        if tokens[0] not in VALID_TYPES:
            findings.append(
                Finding(
                    service,
                    lineno,
                    "medium",
                    "malformed-line",
                    f"unknown PAM type {tokens[0]!r}",
                )
            )
            continue
        if len(tokens) < 3:
            findings.append(
                Finding(
                    service,
                    lineno,
                    "medium",
                    "malformed-line",
                    "expected type, control, module and optional arguments",
                )
            )
            continue
        if tokens[1].startswith("["):
            end = next((idx for idx in range(1, len(tokens)) if tokens[idx].endswith("]")), None)
            if end is None:
                findings.append(
                    Finding(
                        service,
                        lineno,
                        "medium",
                        "malformed-line",
                        "unterminated bracket control",
                    )
                )
                continue
            control = " ".join(tokens[1 : end + 1])
            module_index = end + 1
        else:
            control = tokens[1]
            module_index = 2
        if module_index >= len(tokens):
            findings.append(
                Finding(service, lineno, "medium", "malformed-line", "missing PAM module")
            )
            continue
        module = tokens[module_index]
        args = tuple(tokens[module_index + 1 :])
        rules.append(PamRule(service, lineno, tokens[0], control, module, args))
    return rules, findings


def _pam_exec_command(args: tuple[str, ...]) -> str:
    """Return the command argument of pam_exec.so, skipping its options."""

    for arg in args:
        lower = arg.lower()
        if lower in PAM_EXEC_OPTIONS or lower.startswith(("log=", "type=")):
            continue
        return arg
    return ""


def _check_rule(rule: PamRule) -> list[Finding]:
    if rule.kind == "@include":
        return []
    name = rule.module_name.lower()
    args_lower = [arg.lower() for arg in rule.args]
    args_set = set(args_lower)
    found: list[Finding] = []

    def add(severity: str, code: str, message: str) -> None:
        found.append(Finding(rule.service, rule.line, severity, code, message))

    if name == "pam_permit.so":
        add("high", "pam-permit", "pam_permit.so allows access without credential checks")
    elif name == "pam_rootok.so":
        add("low", "pam-rootok", "pam_rootok.so allows UID 0 without a password")
    elif name == "pam_exec.so":
        command = _pam_exec_command(rule.args)
        if command.startswith(TMP_PREFIXES):
            add(
                "high",
                "pam-exec-tmp",
                f"pam_exec.so runs a command from a temporary path: {command}",
            )
        elif not command:
            add("medium", "pam-exec", "pam_exec.so has no command argument")
        elif not command.startswith("/"):
            add(
                "medium",
                "pam-exec-relative",
                f"pam_exec.so runs a command by relative path: {command}",
            )
        else:
            add("medium", "pam-exec", "pam_exec.so runs an external program")
    elif name == "pam_env.so":
        if "user_readenv=1" in args_set or "user_readenv=yes" in args_set:
            add(
                "medium",
                "pam-env-user-readenv",
                "pam_env.so reads ~/.pam_environment, which lets users change PAM "
                "environment variables",
            )
        for arg in rule.args:
            if arg.lower().startswith("envfile=") and ":" in arg:
                for candidate in arg.split("=", 1)[1].split(":"):
                    if candidate.startswith(TMP_PREFIXES):
                        add(
                            "high",
                            "pam-env-tmp",
                            f"pam_env.so loads an environment file from a temporary path: "
                            f"{candidate}",
                        )
                        break
    elif name == "pam_debug.so":
        add("medium", "pam-debug", "pam_debug.so is loaded in the stack")
    elif name in {"pam_tally2.so", "pam_tally.so"}:
        add(
            "low",
            "pam-tally2",
            f"legacy {name} lockout module is loaded; prefer pam_faillock.so",
        )
    elif name == "pam_unix.so":
        if "nullok" in args_set or "nullok_secure" in args_set:
            add("high", "nullok", "pam_unix.so allows blank passwords (nullok)")
        if "md5" in args_set:
            add("medium", "md5", "pam_unix.so enables MD5 password hashing (md5)")
        if "bigcrypt" in args_set or "crypt" in args_set:
            add("low", "weak-crypt", "pam_unix.so enables legacy DES/bigcrypt hashing")
    elif name == "pam_pwquality.so":
        for arg in rule.args:
            lower = arg.lower()
            if not lower.startswith("minlen="):
                continue
            raw_value = arg.split("=", 1)[1]
            try:
                value = int(raw_value)
            except ValueError:
                add(
                    "low",
                    "invalid-minlen",
                    f"pam_pwquality.so has a non-numeric minlen value: {raw_value}",
                )
                continue
            if value < 8:
                add(
                    "medium",
                    "weak-minlen",
                    f"pam_pwquality.so minlen={value} is below 8",
                )
    elif name == "pam_faillock.so":
        for arg in rule.args:
            lower = arg.lower()
            if lower.startswith("deny="):
                raw_value = arg.split("=", 1)[1]
                try:
                    deny = int(raw_value)
                except ValueError:
                    add(
                        "low",
                        "invalid-deny",
                        f"pam_faillock.so has a non-numeric deny value: {raw_value}",
                    )
                    continue
                if deny <= 0:
                    add(
                        "medium",
                        "weak-deny",
                        f"pam_faillock.so deny={deny} disables account lockout",
                    )
    if "nullok" in args_set and name != "pam_unix.so":
        add("high", "nullok", f"{name} is configured with nullok, which allows blank passwords")
    return found


def audit_text(text: str, service: str, path: str) -> FileAudit:
    """Parse and audit the text of one PAM configuration file."""
    rules, findings = parse_rules(text, service)
    for rule in rules:
        findings.extend(_check_rule(rule))
    findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.line, item.code))
    return FileAudit(
        path=path,
        service=service,
        rules=tuple(rules),
        findings=tuple(findings),
    )


def _read_file(path: Path) -> FileAudit:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise PamAuditError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PamAuditError(f"cannot read {path}: not valid UTF-8 text") from exc
    return audit_text(text, path.name, str(path))


def audit_target(target: str) -> AuditResult:
    """Audit a PAM file or every regular file in a PAM directory."""
    path = Path(target)
    if not path.exists():
        raise PamAuditError(f"path does not exist: {target}")
    if path.is_dir():
        try:
            children = sorted(
                (
                    child
                    for child in path.iterdir()
                    if child.is_file() and not child.name.startswith(".")
                ),
                key=lambda item: item.name,
            )
        except OSError as exc:
            raise PamAuditError(f"cannot list {path}: {exc.strerror or exc}") from exc
        audits = tuple(_read_file(child) for child in children)
    else:
        audits = (_read_file(path),)
    findings = [finding for audit in audits for finding in audit.findings]
    findings.sort(
        key=lambda item: (SEVERITY_RANK[item.severity], item.service, item.line, item.code)
    )
    return AuditResult(target=target, files=audits, findings=tuple(findings))
