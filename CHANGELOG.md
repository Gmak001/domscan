# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-15

### Fixed

- DNS queries waited the full `--timeout` on each unresponsive nameserver in
  the system list before trying the next one. The per-server wait is now at
  most 2 seconds; `--timeout` still bounds each lookup. A full scan on a
  machine with one dead resolver went from 56 s to 14 s.

### Changed

- README sample output and live tests use example.com.
- Security problems are reported through GitHub private vulnerability
  reporting (see README) instead of `SECURITY.md`.

## [0.1.0] - 2026-12-14

### Added

- Email checks: SPF (qualifier, uniqueness, recursive lookup count), DMARC,
  DKIM key strength at common and user-supplied selectors, MX, MTA-STS,
  TLS-RPT, BIMI, and lock-down advice for domains without MX.
- HTTP header checks: HSTS, CSP, X-Content-Type-Options, framing protection,
  Referrer-Policy, Permissions-Policy, version disclosure, cookie attributes.
- TLS checks: certificate expiry, hostname match, chain validity, TLS 1.0/1.1
  acceptance, HTTP to HTTPS redirect.
- DNS checks: CAA, DNSSEC (DS record), dangling CNAMEs for named subdomains.
- Well-known files: security.txt validation, robots.txt presence.
- Text and JSON output (schema version 1), exit codes for CI use.
- Python API: `run_checks(domain, groups=..., options=...)`.
- SSRF protection with IP pinning, redirect revalidation, response size
  limits, and sanitizing of network-derived output.

[Unreleased]: https://github.com/Gmak001/domscan/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Gmak001/domscan/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Gmak001/domscan/releases/tag/v0.1.0
