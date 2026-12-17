# pam-audit

[![CI](https://github.com/noahv10fox-byte/pam-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/pam-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`pam-audit` reads Linux-PAM configuration files offline and reports weak
modules, risky options and malformed lines. It accepts one service file or a
directory such as `/etc/pam.d`, and each regular file in a directory is
audited separately. It emits text or JSON and uses only the Python standard
library.

## Installation

```sh
python -m pip install -e .
pam-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

With a sample PAM service file named `demo-pam`:

```text
# demo PAM config
auth       required     pam_permit.so
auth       [success=1 default=ignore] pam_unix.so nullok md5
password   requisite    pam_pwquality.so minlen=6
session    optional     pam_exec.so /tmp/helper.sh
```

running the tool prints:

```text
$ pam-audit demo-pam
target: demo-pam
files: 1
rules: 4
findings: 5
  [high] demo-pam:2 pam-permit: pam_permit.so allows access without credential checks
  [high] demo-pam:3 nullok: pam_unix.so allows blank passwords (nullok)
  [high] demo-pam:5 pam-exec-tmp: pam_exec.so runs a command from a temporary path: /tmp/helper.sh
  [medium] demo-pam:3 md5: pam_unix.so enables MD5 password hashing (md5)
  [medium] demo-pam:4 weak-minlen: pam_pwquality.so minlen=6 is below 8
```

Emit JSON:

```sh
pam-audit /etc/pam.d --json
```

The JSON object contains `target`, `files` (each with `path`, `service`,
`rules` and `findings`), a `summary` and a flat `findings` list.

Use `--strict` to return exit status 2 when the audit has findings:

```sh
pam-audit /etc/pam.d --strict
```

## What is checked

- **Parsing**: blank lines and lines whose first non-space character is `#` are
  ignored. A rule has a type (`auth`, `account`, `password`, `session`) or
  `@include`, a control field (including bracketed controls such as
  `[success=1 default=ignore]`), a module path and optional arguments.
  Malformed lines are reported as `malformed-line` (medium).
- **`pam_permit.so`** (high): allows access without credential checks.
- **`pam_unix.so`**:
  - `nullok` or `nullok_secure` (high): allows blank passwords.
  - `md5` (medium): enables MD5 password hashing.
- **Other modules with `nullok`** (high): treated as allowing blank passwords.
- **`pam_pwquality.so`**: `minlen=N` below 8 is medium; a non-numeric
  `minlen` value is low.
- **`pam_exec.so`**: medium, or high when the command path is under `/tmp`,
  `/var/tmp` or `/dev/shm`.
- **`pam_debug.so`** (medium): debug module loaded in the stack.
- **`pam_rootok.so`** (low): allows UID 0 without a password.
- **`pam_tally2.so`** (low): legacy lockout module; `pam_faillock.so` is
  preferred.
- **Module matching**: the basename of the module path is used, so
  `/lib/x86_64-linux-gnu/security/pam_unix.so` matches `pam_unix.so`.
- **Includes**: `@include service` lines are parsed as include rules and are
  not followed.

Findings are ordered by severity (high, medium, low), then service, line and
code.

## Limits

- This is a static text audit. It does not execute PAM, test authentication,
  or prove the effective stack works.
- `@include` and other include mechanisms are not resolved. When auditing a
  directory, every file is checked on its own, and cross-file policy problems
  are not reported.
- The parser handles one rule per physical line. Backslash line continuations
  are not supported. Comments must start at the beginning of a line; inline
  comments are not stripped and can create extra arguments or malformed lines.
- The control field is parsed but control flow is not analyzed. Contradictory
  stacks, unreachable rules and side effects are not detected.
- Module paths are not resolved or checked for existence, permissions or
  writable directories. Only the rules listed above are checked.
- External configuration such as `pwquality.conf`, `faillock.conf`,
  `pam_unix.conf`, `/etc/security/limits.conf` and password hashes is not read.
- In directory mode, only regular files directly inside the directory are
  read, hidden files are skipped and subdirectories are ignored. Binary or
  non-UTF-8 files are read with replacement characters.
- The `pam_exec.so` temporary-path check is a simple prefix match. It does not
  inspect the command's arguments, file ownership or writability.
- `--strict` returns status 2 for any finding, including low-severity ones.
  It returns 0 when the audit has no findings and 1 for input errors.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
