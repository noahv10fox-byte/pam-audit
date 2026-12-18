# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added `pam-exec-relative` for `pam_exec.so` commands that do not start with
  `/`.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- `pam_env.so` checks: `user_readenv` (`pam-env-user-readenv`) and
  temporary `envfile=` paths (`pam-env-tmp`).
- `pam_faillock.so` `deny=` validation (`weak-deny`, `invalid-deny`).
- `pam_tally.so` alongside `pam_tally2.so`, and legacy `bigcrypt`/`crypt`
  hashing in `pam_unix.so`.
- `pam_exec.so` option-aware command extraction and a finding when no command
  is given.

### Fixed

- `pam_exec.so seteuid /tmp/helper.sh` now reports the temporary-path finding
  instead of treating `seteuid` as the command.

### Changed

- PAM files are decoded as strict UTF-8; binary files give a clear error.

### Tests

- Added tests for option-aware `pam_exec` parsing, `pam_env`, faillock,
  tally, legacy hashing, binary input and a 300-case random fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Offline audit of PAM configuration files and directories for risky modules
  and arguments: `pam_permit.so`, `nullok`, `md5`, `pam_pwquality` minlen,
  `pam_exec.so`, `pam_debug.so` and `pam_tally2.so`.
- Syntax checks for malformed lines and bracket controls.
- Text and JSON reports, `--strict` exit code.
- Tests, CI, tag-driven release workflow and MIT license.
