# pam-audit

[![CI](https://github.com/noahv10fox-byte/pam-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/pam-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`pam-audit` reads PAM configuration files offline and reports risky stacks:
`pam_permit.so`, blank-password `nullok`, MD5 and legacy hashing,
short password policies, disabled faillock lockout, temporary-path commands
and environment files, `pam_exec.so` and `pam_debug.so` usage, legacy
`pam_tally2.so`/`pam_tally.so` and malformed lines. It audits one file or a
whole directory such as `/etc/pam.d`.

## Installation

```sh
python -m pip install -e .
pam-audit --version
```

## Showcase

Input (`demo`):

```text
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
```

Run:

```console
$ pam-audit demo
target: demo
files: 1
rules: 9
findings: 9
  [high] demo:2 pam-permit: pam_permit.so allows access without credential checks
  [high] demo:4 nullok: pam_unix.so allows blank passwords (nullok)
  [high] demo:6 nullok: pam_unix.so allows blank passwords (nullok)
  [high] demo:7 pam-exec-tmp: pam_exec.so runs a command from a temporary path: /tmp/helper.sh
  [medium] demo:4 md5: pam_unix.so enables MD5 password hashing (md5)
  [medium] demo:5 weak-minlen: pam_pwquality.so minlen=6 is below 8
  [medium] demo:8 pam-debug: pam_debug.so is loaded in the stack
  [low] demo:3 pam-rootok: pam_rootok.so allows UID 0 without a password
  [low] demo:9 pam-tally2: legacy pam_tally2.so lockout module is loaded; prefer pam_faillock.so
```

Directory audit, JSON and CI gate:

```sh
pam-audit /etc/pam.d
pam-audit /etc/pam.d --json
pam-audit /etc/pam.d/sshd --strict
```

- A directory audits every regular, non-hidden file directly inside it and
  uses the file name as the service name. Subdirectories are ignored.
- `--strict` exits with status 2 when there are findings, 1 on read or
  encoding errors and 0 when clean.
- JSON output contains `target`, `files` (path, service, parsed `rules` and
  per-file `findings`), `summary` (files, rules, findings, severity counts)
  and a flat `findings` list.
- Input must be valid UTF-8; binary files are rejected with an error.

## Checks

- **Blank passwords**: `nullok` or `nullok_secure` anywhere is `high`
  (`nullok`).
- **Module rules**:
  - `pam_permit.so` is `high` (`pam-permit`); `pam_rootok.so` is `low`
    (`pam-rootok`); `pam_debug.so` is `medium` (`pam-debug`).
  - `pam_exec.so` inspects the command argument after skipping its options
    (`seteuid`, `quiet`, `quiet_log`, `stdout`, `stderr`, `log=`, `type=`).
    A command under `/tmp/`, `/var/tmp/` or `/dev/shm/` is `high`
    (`pam-exec-tmp`), another command is `medium` (`pam-exec`) and a missing
    command is `medium` (`pam-exec`).
  - `pam_env.so` with `user_readenv=1` (or `yes`) is `medium`
    (`pam-env-user-readenv`); an `envfile=` list that includes a temporary
    path is `high` (`pam-env-tmp`).
  - `pam_unix.so`: `nullok`/`nullok_secure` (`high`), `md5` (`medium`),
    `bigcrypt`/`crypt` (`low`, `weak-crypt`).
  - `pam_pwquality.so`: `minlen` below 8 is `medium` (`weak-minlen`); a
    non-numeric value is `low` (`invalid-minlen`).
  - `pam_faillock.so`: `deny=` at or below 0 is `medium` (`weak-deny`); a
    non-numeric value is `low` (`invalid-deny`).
  - `pam_tally2.so` and `pam_tally.so` are `low` (`pam-tally2`).
- **Syntax**: unknown PAM types, too few fields, malformed `@include`,
  unterminated `[...]` controls and missing modules are `medium`
  (`malformed-line`). Bracket controls with spaces are parsed as one control.
- **Arguments**: other modules given `nullok` are reported as `high`
  (`nullok`).

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
pam-audit /etc/pam.d --format sarif > pam-audit.sarif

# Gate only on high findings, hide low findings from reports
pam-audit /etc/pam.d --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
pam-audit /etc/pam.d --write-baseline baseline.json
pam-audit /etc/pam.d --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
pam-audit /etc/pam.d --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a static review of PAM text, not a live authentication test. It does
  not resolve `@include` files, so rules pulled in from `common-auth`,
  `common-password` and similar files are only audited when those files are
  present in the audited directory or given directly.
- Argument parsing is a token split; quoted arguments containing spaces are
  not supported, and PAM does not use shell quoting anyway.
- The module and argument lists are fixed. Site-specific modules, LDAP/SSSD
  settings, `pam_faillock` timers and the actual control flow (jumps, resets,
  substacks) are not evaluated. A `sufficient pam_unix.so` line can still be
  bypassed by order; this tool does not model stack order.
- Control values such as `optional`, `sufficient` or `[default=done]` are
  parsed but not judged on their own; findings come from modules and
  arguments.
- Password quality rules are not simulated; `minlen` and lockout values are
  compared against fixed thresholds.
- Directory audits are one level deep, skip hidden files and follow file
  symlinks only as regular files. Input must be UTF-8 with no size limit.
- All output is advisory and should be reviewed by an administrator before
  changing authentication configuration.

- - Included files are not followed; run the tool on the directory when a service
  uses `@include` and you need the included stack checked separately.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
