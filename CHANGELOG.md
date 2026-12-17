# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- PAM configuration parser for service types, plain and bracketed control
  fields, module arguments and `@include` lines.
- Checks for `pam_permit.so`, `pam_rootok.so`, `pam_exec.so`, `pam_debug.so`,
  `pam_tally2.so`, `pam_unix.so` options and `pam_pwquality.so` minimum length.
- Single-file and directory audits, deterministic severity ordering and
  malformed-line findings.
- Text and `--json` output, `--strict` mode, tests, CI, tag-driven release
  workflow and MIT license.
