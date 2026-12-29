# domscan

Passive security configuration checks for a domain, in one command. domscan
reads public DNS records, fetches the homepage and a few well-known files,
inspects the TLS handshake, and tells you what is misconfigured and how to fix
it.

```
pip install domscan
domscan example.com
```

It does not scan ports, brute-force paths or subdomains, try logins, fuzz, or
probe for vulnerabilities. See [Responsible use](#responsible-use).

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Sample output](#sample-output)
- [Command-line reference](#command-line-reference)
- [Exit codes](#exit-codes)
- [Python API](#python-api)
- [Checks](#checks)
- [What domscan sends over the network](#what-domscan-sends-over-the-network)
- [Responsible use](#responsible-use)
- [Development](#development)
- [Reporting security problems](#reporting-security-problems)

## Install

Requires Python 3.9 or newer. The only dependency is
[dnspython](https://www.dnspython.org/).

```
pip install domscan
```

or, isolated:

```
pipx install domscan
```

## Quick start

```
domscan example.com                         # all check groups
domscan example.com --email                 # only SPF, DMARC, DKIM, MX, ...
domscan example.com --headers --tls         # combine groups
domscan example.com --json --output r.json  # machine-readable report
domscan example.com --dkim-selector s2024   # also try your DKIM selector
domscan example.com --subdomain www --subdomain docs   # dangling CNAME check
domscan example.com --fail-on warn          # exit 1 on any WARN or FAIL (CI)
```

## Sample output

Text, from `domscan example.com` (colors removed, DKIM lines shortened):

```
domscan 0.1.5: example.com

Email
  [PASS ] SPF ends with -all (hard fail)
          > v=spf1 -all
  [PASS ] SPF uses 0 of 10 DNS lookups
  [PASS ] DMARC policy is reject
          > v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  [WARN ] DMARC has no rua= reporting address
          Without aggregate reports you cannot see who sends mail as this domain.
          fix: Add rua=mailto:<address> to the record.
  [INFO ] DKIM selector default is revoked (empty p=)
          > default: v=DKIM1; p=
  ... (the same for google, selector1, selector2, k1, mail, dkim)
  [PASS ] Null MX: domain declares it accepts no mail
  [INFO ] MTA-STS not configured
          Inbound SMTP TLS can be stripped by an active attacker.
          fix: Publish _mta-sts.example.com TXT "v=STSv1; id=<date>" and a policy at https://mta-sts.example.com/.well-known/mta-sts.txt.
  [INFO ] TLS-RPT not configured
          You will not receive reports about failed TLS delivery to your MX hosts.
          fix: Publish _smtp._tls.example.com TXT "v=TLSRPTv1; rua=mailto:<address>".
  [INFO ] No BIMI record
          Optional. Requires DMARC at quarantine/reject.
  [PASS ] No-mail domain is locked down (v=spf1 -all, p=reject)

HTTP headers
  [INFO ] Homepage returned HTTP 200
  [FAIL ] HSTS header missing
          Browsers may connect over plain HTTP first, allowing SSL stripping.
          fix: Send Strict-Transport-Security: max-age=31536000; includeSubDomains
  [WARN ] CSP header missing
          A CSP limits the impact of cross-site scripting.
          fix: Start with Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' and refine from there.
  [WARN ] X-Content-Type-Options missing
          Browsers may MIME-sniff responses into executable types.
          fix: Send X-Content-Type-Options: nosniff
  [WARN ] No framing protection
          The page can be embedded by other sites (clickjacking).
          fix: Send Content-Security-Policy: frame-ancestors 'self' (and optionally X-Frame-Options: SAMEORIGIN for old browsers).
  [WARN ] Referrer-Policy missing
          Browsers fall back to their default, which varies.
          fix: Send Referrer-Policy: strict-origin-when-cross-origin
  [WARN ] Permissions-Policy missing
          Powerful browser features are not explicitly disabled.
          fix: Send e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()
  [PASS ] No version details in response headers
  [INFO ] Homepage sets no cookies

TLS
  [PASS ] Certificate valid for 55 more days
          > valid 2026-11-24 to 2027-02-22
  [PASS ] Certificate covers example.com
          > example.com, *.example.com
  [PASS ] Certificate chain is trusted
          Negotiated TLSv1.3.
          > issuer: Cloudflare TLS Issuing ECC CA 3
  [FAIL ] Server accepts TLSv1.0 and TLSv1.1
          These versions are deprecated (RFC 8996) and have known weaknesses.
          fix: Allow only TLS 1.2 and 1.3 in the server configuration.
  [FAIL ] HTTP does not redirect to HTTPS
          http://example.com/ returned 200 over plain HTTP.
          fix: Redirect all HTTP requests to HTTPS with a 301.
          > http://example.com/

DNS
  [WARN ] No CAA records
          Any public CA may issue certificates for this domain.
          fix: Publish CAA for your CA, e.g. example.com CAA 0 issue "letsencrypt.org", plus 0 iodef "mailto:security@<domain>".
  [PASS ] DNSSEC enabled (DS record published)
          > 2371 13 2 c988ec423e3880eb8dd8a46fe06ca230ee23f35b578d64e78b29c3e1c83d245a
  [INFO ] No subdomains given
          This check never enumerates subdomains.
          fix: Pass --subdomain NAME for each subdomain you want checked.

Well-known files
  [WARN ] security.txt not found
          https://example.com/.well-known/security.txt: HTTP 404. Researchers have no published way to report vulnerabilities.
          fix: Publish /.well-known/security.txt with at least Contact: and Expires: fields (RFC 9116).
  [INFO ] robots.txt not present
          HTTP 404

Summary: 10 pass, 8 warn, 3 fail, 0 error, 14 info (14.3s)
```

`--quiet` hides PASS and INFO lines. Colors are used only on a terminal and
can be disabled with `--no-color` or the `NO_COLOR` environment variable.

JSON, from `domscan example.com --email --json` (other results omitted):

```json
{
  "schema_version": "1",
  "tool": {"name": "domscan", "version": "0.1.5"},
  "target": {"hostname": "example.com", "ascii": "example.com"},
  "groups": ["email"],
  "started_at": "2026-12-15T09:43:40Z",
  "finished_at": "2026-12-15T09:43:54Z",
  "summary": {"info": 10, "pass": 5, "warn": 1, "fail": 0, "error": 0},
  "worst": "WARN",
  "results": [
    {
      "check_id": "email.dmarc",
      "group": "email",
      "title": "DMARC policy",
      "duration_ms": 2029,
      "findings": [
        {
          "severity": "PASS",
          "title": "DMARC policy is reject",
          "detail": "",
          "fix": null,
          "evidence": ["v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"]
        },
        {
          "severity": "WARN",
          "title": "DMARC has no rua= reporting address",
          "detail": "Without aggregate reports you cannot see who sends mail as this domain.",
          "fix": "Add rua=mailto:<address> to the record.",
          "evidence": []
        }
      ]
    }
  ]
}
```

The format is described by a JSON Schema shipped with the package:
[`src/domscan/report/schema_v1.json`](https://github.com/Gmak001/domscan/blob/main/src/domscan/report/schema_v1.json).
`schema_version` changes only on incompatible changes.

## Command-line reference

```
domscan <domain> [--email] [--headers] [--tls] [--dns] [--web]
        [--json] [--output FILE] [--quiet] [--no-color]
        [--dkim-selector NAME ...] [--subdomain NAME ...]
        [--timeout SECONDS] [--fail-on {warn,fail}]
        [--allow-private] [--debug] [--version]
```

| Option | Meaning |
|---|---|
| `domain` | A bare hostname such as `example.com` or `bücher.example`. URLs, ports, paths, credentials, wildcards and IP addresses are rejected. |
| `--email` `--headers` `--tls` `--dns` `--web` | Run only these groups. No group flag runs all of them. |
| `--json` | Print the JSON report instead of text. |
| `--output FILE` | Write the report to `FILE` (UTF-8) instead of standard output. |
| `--quiet` | Text output: show only WARN, FAIL and ERROR. |
| `--no-color` | Never use ANSI colors. |
| `--dkim-selector NAME` | Extra DKIM selector to look up; repeatable, up to 20. |
| `--subdomain NAME` | Subdomain to test for a dangling CNAME; repeatable. `www` means `www.<domain>`. Must be within the target domain. |
| `--timeout SECONDS` | Per-request timeout, 1 to 120 (default 10). The whole scan is capped at 120 seconds. |
| `--fail-on {warn,fail}` | Lowest severity that produces exit code 1 (default `fail`). |
| `--allow-private` | Permit connections to private, loopback and link-local addresses, for internal hosts you own. |
| `--debug` | Log each DNS query and connection to stderr and show tracebacks. |
| `--version` | Print the version. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above the `--fail-on` level, and every check completed. |
| 1 | At least one finding at or above `--fail-on` (WARN or FAIL). |
| 2 | Usage or input error: bad option, invalid hostname, subdomain outside the target, or a domain that does not exist (NXDOMAIN). Nothing is written to stdout. |
| 3 | Network or runtime error: at least one check could not complete (and nothing reached `--fail-on`), or the report could not be written. |
| 130 | Interrupted with Ctrl+C. |
| 141 | The output pipe was closed early, for example by `head`. |

Exit code 1 takes precedence over 3.

## Python API

```python
from domscan import ScanOptions, Severity, run_checks

report = run_checks(
    "example.com",
    groups=["email", "dns"],
    options=ScanOptions(dkim_selectors=("s2024",), timeout=5),
)
for result in report.results:
    for finding in result.findings:
        if finding.severity >= Severity.WARN:
            print(result.check_id, finding.severity.label, finding.title, finding.fix)
```

`run_checks` raises `InvalidTargetError` for bad input and
`DomainNotFoundError` if DNS answers NXDOMAIN for the target, before any check
runs. A name that is a CNAME to a missing name is still scanned. Both errors
are importable from `domscan` and subclass `DomscanError`. Other network
problems, including DNS timeouts and SERVFAIL, never raise: they become `ERROR`
findings on the affected checks. All models (`Report`, `CheckResult`, `Finding`, `Target`) are frozen
dataclasses. `Severity` is an ordered `IntEnum`:
`INFO < PASS < WARN < FAIL < ERROR`.

To run checks without the network, pass your own implementations of the
`DnsResolver`, `HttpClient`, `TlsInspector` and `Clock` protocols from
`domscan.ports` as `run_checks(..., ports=Ports(dns, http, tls, clock))`.
The test suite does exactly this.

Render a report yourself with `domscan.report.render_json(report)` or
`domscan.report.TextRenderer(color=False).render(report)`.

## Checks

Every finding has a severity:

- **PASS**: configured correctly.
- **WARN**: works, but weaker than recommended.
- **FAIL**: missing or misconfigured in a way that matters.
- **INFO**: context, or an optional feature that is not set up.
- **ERROR**: the check could not complete (timeout, unreachable, refused).

### Email (`--email`)

| Check | Why it matters | How to fix |
|---|---|---|
| **SPF** (`email.spf`) | Lists the servers allowed to send mail for the domain. Without it, or with `+all`/`?all`, anyone can pass as you. More than one `v=spf1` record, or more than 10 DNS lookups (counted recursively through `include:` and `redirect=`), is a permanent error and receivers ignore the record. Nested `redirect=` chains are followed to find the effective `all`; a loop or a target without exactly one SPF record is a FAIL, and a failed DNS lookup is an ERROR. | Publish exactly one TXT record ending in `-all`. `~all` is a WARN: fine while testing. Reduce lookups by removing unused `include:` entries or replacing `a`/`mx` with `ip4:`/`ip6:`. Drop `ptr`. |
| **DMARC** (`email.dmarc`) | Tells receivers what to do with mail that fails SPF and DKIM alignment, and where to send reports. `p=none` only monitors. Without `_dmarc.<domain>`, parent domains are tried up to two labels, and the parent's `sp=` (or `p=` if there is no `sp=`) is reported as inherited. | Publish `_dmarc.<domain>` TXT `v=DMARC1; p=none; rua=mailto:...`, read the reports, then move to `p=quarantine` and `p=reject`. Keep `pct` at 100 and do not set `sp=none`. |
| **DKIM** (`email.dkim`) | Signs outgoing mail. Keys under 2048 bits are below current guidance; under 1024 bits they can be factored. | Rotate to 2048-bit RSA or Ed25519. Selectors are arbitrary, so a missing key at the common selectors (`default`, `google`, `selector1`, `selector2`, `k1`, `mail`, `dkim`) is INFO, never FAIL. Pass yours with `--dkim-selector`. |
| **MX** (`email.mx`) | Every MX host must resolve, or mail to it is lost. A null MX (`0 .`, RFC 7505) states the domain accepts no mail. | Fix or remove MX records whose host has no A/AAAA. Never point MX at an IP. Use a null MX alone, not mixed with other MX records. |
| **MTA-STS** (`email.mta_sts`) | Without it, an attacker on the path can strip STARTTLS from mail sent to you. | Publish `_mta-sts.<domain>` TXT `v=STSv1; id=...` and serve `https://mta-sts.<domain>/.well-known/mta-sts.txt` (HTTP 200, no redirect, valid certificate) with `mode: enforce`, a `max_age` of at least a week, and `mx:` lines covering every MX host. |
| **TLS-RPT** (`email.tls_rpt`) | Sends you reports when other servers fail to deliver to you over TLS. | Publish `_smtp._tls.<domain>` TXT `v=TLSRPTv1; rua=mailto:...`. |
| **BIMI** (`email.bimi`) | Optional brand logo in supporting mail clients. Reported as INFO. | If used, host the SVG over HTTPS. BIMI requires DMARC at quarantine or reject. |
| **Non-sending domain** (`email.parked`) | Domains with no MX can still be spoofed in phishing mail unless they say they send nothing. A DMARC policy inherited from a parent counts. | Publish `v=spf1 -all` and `_dmarc` `v=DMARC1; p=reject`. |

### HTTP headers (`--headers`)

Evaluated on the final response of `GET https://<domain>/` after redirects.

| Check | Why it matters | How to fix |
|---|---|---|
| **Homepage status** (`headers.homepage_status`) | If the final status is not 2xx, the other header results may describe an error or block page (WARN) rather than the site. | Make sure the homepage loads normally from outside your network. |
| **HSTS** (`headers.hsts`) | Forces browsers to use HTTPS and blocks SSL stripping. | `Strict-Transport-Security: max-age=31536000; includeSubDomains`. A max-age under 15768000 (six months) is a WARN, `max-age=0` is a FAIL. |
| **CSP** (`headers.csp`) | Limits the damage of cross-site scripting. `'unsafe-inline'` (without nonces or hashes), `'unsafe-eval'` and wildcard script sources remove most of that protection. Report-only policies block nothing. | Start from `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`, use nonces or hashes for inline scripts. |
| **X-Content-Type-Options** (`headers.content_type_options`) | Stops browsers from MIME-sniffing responses into executable types. | `X-Content-Type-Options: nosniff`. |
| **Framing** (`headers.framing`) | Prevents clickjacking. Passes with CSP `frame-ancestors` or `X-Frame-Options: DENY`/`SAMEORIGIN`. | `Content-Security-Policy: frame-ancestors 'self'`. |
| **Referrer-Policy** (`headers.referrer_policy`) | Controls how much of your URLs leaks to other sites. `unsafe-url` sends full URLs everywhere. | `Referrer-Policy: strict-origin-when-cross-origin`. |
| **Permissions-Policy** (`headers.permissions_policy`) | Disables browser features (camera, microphone, geolocation) the site does not use. | `Permissions-Policy: camera=(), microphone=(), geolocation=()`. Replace the old `Feature-Policy`. |
| **Version disclosure** (`headers.version_leak`) | Version numbers in `Server`, `X-Powered-By` and similar headers help attackers match known exploits. `X-Powered-By` and similar headers without a version still reveal the software name. | Remove `X-Powered-By`; `server_tokens off` (nginx) or `ServerTokens Prod` (Apache). |
| **Cookies** (`headers.cookies`) | Cookies without `Secure` leak over HTTP (FAIL); without `HttpOnly` they are readable by injected scripts; without `SameSite` they ride along on cross-site requests. Only cookie names are reported, never values. | Set `Secure`, `HttpOnly` (unless JavaScript needs the cookie) and `SameSite=Lax` or `Strict`. |

### TLS (`--tls`)

| Check | Why it matters | How to fix |
|---|---|---|
| **Expiry** (`tls.expiry`) | Expired certificates break the site. WARN under 30 days, FAIL when expired or not yet valid. | Automate renewal (ACME). |
| **Hostname** (`tls.hostname`) | The certificate must name the host (subjectAltName, single-label wildcard). | Reissue including the hostname. |
| **Chain** (`tls.chain`) | The chain must validate against the system trust store, which needs the intermediates to be served. | Use a public CA and serve the full chain. |
| **Legacy TLS** (`tls.legacy_protocols`) | TLS 1.0 and 1.1 are deprecated (RFC 8996). One handshake is attempted per version. If the local OpenSSL cannot offer a version, the result is INFO "could not test", not PASS. | Allow only TLS 1.2 and 1.3. |
| **HTTP to HTTPS** (`tls.https_redirect`) | Visitors typing the bare domain should end on HTTPS, ideally in one hop. "Plain HTTP is not served" (INFO) means port 80 did not answer. If it answers with a redirect that cannot be followed (TLS error, redirect loop), that is a WARN with the reason. | Redirect `http://` to `https://` with a 301. |

### DNS (`--dns`)

| Check | Why it matters | How to fix |
|---|---|---|
| **CAA** (`dns.caa`) | Restricts which certificate authorities may issue for the domain. Inherited from parent domains. Records without any `issue` or `issuewild` (for example only `iodef`) restrict nothing and are a WARN. | `<domain> CAA 0 issue "<your CA>"`, optionally `0 iodef "mailto:..."`. |
| **DNSSEC** (`dns.dnssec`) | Signs DNS answers so they cannot be forged in transit. Checked by the presence of a DS record. | Enable DNSSEC at your DNS host and publish the DS record at the registrar. |
| **Dangling CNAME** (`dns.dangling_cname`) | A CNAME to a deleted cloud resource lets someone else claim that resource and serve content on your subdomain. Only subdomains passed with `--subdomain` are checked; nothing is enumerated. Targets are matched against [a list of takeover-prone services](https://github.com/Gmak001/domscan/blob/main/src/domscan/checks/data/takeover_fingerprints.json). | Remove CNAMEs that point to resources you no longer own. |

### Well-known files (`--web`)

| Check | Why it matters | How to fix |
|---|---|---|
| **security.txt** (`web.security_txt`) | Tells researchers how to report vulnerabilities (RFC 9116). Must have `Contact:` and an `Expires:` that is in the future and less than a year away. | Serve `/.well-known/security.txt` as `text/plain`. |
| **robots.txt** (`web.robots_txt`) | Presence only, INFO. The file is public, so it should not list sensitive paths. | Nothing required. |

## What domscan sends over the network

- DNS queries through your system's configured resolvers.
- `GET https://<domain>/`, `GET http://<domain>/`,
  `GET https://<domain>/.well-known/security.txt`,
  `GET https://<domain>/robots.txt`, and, only when an MTA-STS record exists,
  `GET https://mta-sts.<domain>/.well-known/mta-sts.txt`.
- TLS handshakes to port 443: one to read the certificate, and one each
  limited to TLS 1.0 and 1.1. No data is sent over these connections.

Requests identify themselves as `domscan/<version> (passive security check)`.

Safeguards built into the client:

- **SSRF protection.** Every hostname is resolved first. Private, loopback,
  link-local, multicast, reserved, carrier-grade NAT and cloud metadata
  addresses (IPv4 and IPv6, including IPv4-mapped and NAT64 forms) are refused
  unless you pass `--allow-private`. The connection goes to the validated IP,
  with SNI and `Host` set to the hostname, so a DNS answer cannot change between
  check and use.
- **Redirects.** At most 5, every hop is re-validated, loops are detected, and
  non-HTTP(S) schemes or URLs with credentials are refused.
- **TLS** is always verified when fetching content. An unverified handshake is
  used only inside the TLS inspector, to describe a certificate that failed
  verification.
- **Limits.** Timeouts on every connection, bodies capped at 1 MB, headers at
  100 lines and 32 KB, DNS answers at 50 records, SPF recursion at depth 10 and
  40 queries, the whole scan at 120 seconds.
- **Output.** Terminal escape sequences, control characters and bidirectional
  overrides are stripped from everything that came from the network before it
  is printed. Full response bodies are never logged or printed.

## Responsible use

domscan reads only what any visitor or mail server can see, but you should
still **only check domains you own or are authorized to assess**. Some
organizations treat any unsolicited security tooling as hostile, and your
network's acceptable use policy may apply.

domscan never port-scans, brute-forces directories or subdomains, attempts
logins, fuzzes inputs, probes for vulnerabilities or exploits anything, and
these will not be added as options.

## Development

```
git clone https://github.com/Gmak001/domscan
cd domscan
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install

pytest                          # unit tests, no network access
pytest -m network               # live tests against public hosts
ruff check . && ruff format --check .
mypy
```

Unit tests use in-memory fakes for DNS, HTTP, TLS and time. Adapter tests run
against a loopback server on 127.0.0.1. `tests/data/test_server_key.pem` is a
throwaway key for that server and protects nothing.

Layout:

```
src/domscan/
  domain/    models, hostname validation, DER reader (no I/O)
  ports/     DnsResolver, HttpClient, TlsInspector, Clock protocols
  checks/    one module per group; pure logic over the ports
  adapters/  dnspython, http.client and ssl implementations of the ports
  app/       check registry and concurrent runner
  report/    text and JSON renderers, output sanitizing
  cli.py     argument parsing and exit codes
```

Checks never import adapters. Adding a check means writing a class with `id`,
`group`, `title` and `run(ctx) -> list[Finding]`, and adding it to the group's
tuple at the bottom of its module.

## Reporting security problems

Please do not open a public issue for a security problem in domscan. Report it
privately through the repository's
[Security tab](https://github.com/Gmak001/domscan/security/advisories/new).

## License

MIT. See [LICENSE](https://github.com/Gmak001/domscan/blob/main/LICENSE).
