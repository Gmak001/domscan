# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.5] - 2026-12-29

### Added

- `headers.homepage_status`: WARN when the final homepage status is not 2xx,
  because the header results may then describe an error or block page.
- Exit code 130 for Ctrl+C and 141 when the output pipe is closed early. Both
  exit without a traceback.

### Fixed

- DMARC: without `_dmarc.<domain>`, parent domains are tried up to two labels.
  The parent's `sp=` applies, or `p=` without `sp=`, and the finding says which
  domain the policy is inherited from. The non-sending domain check uses the
  same lookup.
- HTTP: the deadline now applies to every socket read and write, including the
  status line and headers. A server sending one byte at a time can no longer
  hold a request open past it. Checks run on daemon threads, so the process
  exits after the total timeout even if a check is stuck.
- HTTP to HTTPS: "Plain HTTP is not served" is reported only when the HTTP
  connection itself fails. A redirect that cannot be followed is a WARN with
  the reason.
- SPF: nested `redirect=` chains are followed within the depth and loop limits.
  A failed DNS lookup is an ERROR instead of "SPF has no all mechanism" or
  "SPF record has errors", and the lookup count is then marked incomplete. A
  redirect loop or a target without exactly one SPF record is a FAIL that says
  so.
- CAA: records without `issue` or `issuewild` are a WARN instead of a PASS.
- Version disclosure: the finding says "versions" only when a version number is
  present; otherwise it says the header reveals the software name.

## [0.1.4] - 2026-12-29

### Fixed

- A target that does not exist (NXDOMAIN) no longer gets a report of missing
  records. domscan prints `domscan: error: <name> does not exist (NXDOMAIN)`
  to stderr, writes nothing to stdout and exits 2. `run_checks` raises the new
  `DomainNotFoundError`. A name without A/AAAA records is still scanned, and so
  is a CNAME whose target is missing. DNS timeouts and SERVFAIL keep the
  previous behavior.
- Text output lists an unreachable host once per section: ERROR findings with
  the same title and detail are shown as one entry naming the affected checks.
  JSON output, summary counts and exit codes are unchanged.
- security.txt: a failed request (connection, TLS, blocked address) is now
  ERROR "security.txt could not be retrieved" with the reason, instead of WARN
  "security.txt not found". An HTTP 404 is still WARN "not found". A scan where
  this is the only problem now exits 3 instead of 0.

## [0.1.3] - 2026-12-16

### Fixed

- README links to the JSON schema, the takeover fingerprint list and the
  license now use full GitHub URLs, so they work on PyPI.

## [0.1.2] - 2026-12-15

### Fixed

- MTA-STS: `max_age` below one week now gives a warning, as the README and
  the fix text say. Previously only values below one day did.
- Referrer-Policy: `origin-when-cross-origin` was described as leaking full
  URLs. It sends only the origin; the warning now says that it does so on
  HTTPS to HTTP navigation.

## 0.1.1 - 2026-12-15

### Fixed

- DNS queries waited the full `--timeout` on each unresponsive nameserver in
  the system list before trying the next one. The per-server wait is now at
  most 2 seconds; `--timeout` still bounds each lookup. A full scan on a
  machine with one dead resolver went from 56 s to 14 s.

### Changed

- README sample output and live tests use example.com.
- Security problems are reported through GitHub private vulnerability
  reporting (see README) instead of `SECURITY.md`.

## 0.1.0 - 2026-12-14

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

[Unreleased]: https://github.com/Gmak001/domscan/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/Gmak001/domscan/releases/tag/v0.1.5
[0.1.4]: https://github.com/Gmak001/domscan/releases/tag/v0.1.4
[0.1.3]: https://github.com/Gmak001/domscan/releases/tag/v0.1.3
[0.1.2]: https://github.com/Gmak001/domscan/releases/tag/v0.1.2
