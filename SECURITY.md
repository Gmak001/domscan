# Security policy

## Supported versions

Security fixes are released for the latest minor version only.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report privately through GitHub:
[Report a vulnerability](https://github.com/Gmak001/domscan/security/advisories/new)
(repository **Security** tab, **Advisories**, **Report a vulnerability**).

Include:

- the domscan version (`domscan --version`) and Python version,
- what you did, what happened and what you expected,
- a proof of concept if you have one (a DNS record, HTTP response or
  certificate that triggers the problem is ideal).

You can expect an acknowledgement within 7 days and an assessment within 14.
Fixes are released as soon as they are ready, and reporters are credited in
the advisory unless they prefer otherwise.

## In scope

domscan processes data controlled by the hosts it checks. Of particular
interest:

- bypasses of the private-address (SSRF) blocklist or of IP pinning,
- redirect handling that reaches a refused address or scheme,
- terminal escape or bidi characters that survive into text or JSON output,
- unbounded memory, CPU or time from crafted DNS, HTTP or TLS responses,
- crashes that abort a whole scan instead of producing an ERROR finding.

## Out of scope

- Findings that are wrong or missing for a particular domain: please open a
  normal issue.
- `tests/data/test_server_key.pem`, a throwaway key for the loopback test
  server.
