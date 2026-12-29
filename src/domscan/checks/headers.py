"""HTTP security header checks, evaluated on the final HTTPS homepage response."""

from __future__ import annotations

import re
from dataclasses import dataclass

from domscan.checks.base import BaseCheck, CheckContext
from domscan.domain.models import Finding, Group
from domscan.ports import HttpResponse

HSTS_MIN_MAX_AGE = 15_768_000
MAX_COOKIES = 20
_HEADERS: Group = "headers"
_VERSION_PATTERN = re.compile(r"\d+\.\d+|/\s*\d|^\s*\d+(?:\.\d+)*\s*$")
_LEAKY_HEADERS = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")


def parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse a CSP header into directive -> source list. First occurrence wins."""
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens and tokens[0].lower() not in directives:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


class _HeaderCheck(BaseCheck):
    group = _HEADERS

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Fetch the homepage once (shared) and evaluate it."""
        return self.evaluate(ctx.homepage.get())

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Evaluate one response. Subclasses override."""
        raise NotImplementedError


class HomepageStatusCheck(_HeaderCheck):
    """HTTP status of the final homepage response the other header checks use."""

    id = "headers.homepage_status"
    title = "Homepage status"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Warn when the homepage did not answer with a 2xx status."""
        if 200 <= response.status < 300:
            return [self.info(f"Homepage returned HTTP {response.status}")]
        return [
            self.warn(
                f"Homepage returned HTTP {response.status}",
                f"{response.url} did not return a 2xx status, so the header results may "
                "describe an error or block page rather than the site itself.",
                "Check that the homepage loads normally for clients outside your network.",
            )
        ]


class HstsCheck(_HeaderCheck):
    """Strict-Transport-Security."""

    id = "headers.hsts"
    title = "Strict-Transport-Security"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Check presence, max-age and includeSubDomains."""
        if not response.url.lower().startswith("https://"):
            return [
                self.fail(
                    "Homepage did not end on HTTPS",
                    f"Final URL was {response.url}; HSTS only applies over HTTPS.",
                    "Serve the site over HTTPS and redirect HTTP to it.",
                )
            ]
        value = response.header("Strict-Transport-Security")
        if value is None:
            return [
                self.fail(
                    "HSTS header missing",
                    "Browsers may connect over plain HTTP first, allowing SSL stripping.",
                    "Send Strict-Transport-Security: max-age=31536000; includeSubDomains",
                )
            ]
        return self._assess(value)

    def _assess(self, value: str) -> list[Finding]:
        directives = {
            d.split("=", 1)[0].strip().lower(): d.partition("=")[2].strip().strip('"')
            for d in value.split(";")
            if d.strip()
        }
        evidence = (value,)
        raw_age = directives.get("max-age", "")
        if not raw_age.isdigit():
            return [
                self.fail("HSTS max-age missing or invalid", "", "Set max-age=31536000.", evidence)
            ]
        age = int(raw_age)
        if age == 0:
            return [
                self.fail("HSTS max-age=0 disables HSTS", "", "Set max-age=31536000.", evidence)
            ]
        findings = []
        if age < HSTS_MIN_MAX_AGE:
            findings.append(
                self.warn(
                    f"HSTS max-age is {age} seconds",
                    "Less than six months (15768000 s).",
                    "Raise max-age to at least 15768000; 31536000 is common.",
                    evidence,
                )
            )
        if "includesubdomains" not in directives:
            findings.append(
                self.warn(
                    "HSTS lacks includeSubDomains",
                    "Subdomains can still be reached over HTTP and used to set cookies.",
                    "Add includeSubDomains once every subdomain supports HTTPS.",
                    evidence,
                )
            )
        if not findings:
            findings.append(self.passed("HSTS enabled with a long max-age", evidence=evidence))
        return findings


class CspCheck(_HeaderCheck):
    """Content-Security-Policy."""

    id = "headers.csp"
    title = "Content-Security-Policy"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Check presence and script source weaknesses."""
        policy = response.header("Content-Security-Policy")
        if policy is None:
            if response.header("Content-Security-Policy-Report-Only") is not None:
                return [
                    self.warn(
                        "CSP is report-only",
                        "Violations are reported but nothing is blocked.",
                        "Promote the policy to Content-Security-Policy when reports are clean.",
                    )
                ]
            return [
                self.warn(
                    "CSP header missing",
                    "A CSP limits the impact of cross-site scripting.",
                    "Start with Content-Security-Policy: default-src 'self'; object-src 'none'; "
                    "base-uri 'self'; frame-ancestors 'self' and refine from there.",
                )
            ]
        return self._assess(policy)

    def _assess(self, policy: str) -> list[Finding]:
        directives = parse_csp(policy)
        evidence = (policy,)
        scripts = directives.get("script-src", directives.get("default-src"))
        if scripts is None:
            return [
                self.warn(
                    "CSP does not restrict scripts",
                    "Neither script-src nor default-src is set.",
                    "Add default-src 'self' or a script-src directive.",
                    evidence,
                )
            ]
        findings = []
        has_nonce_or_hash = any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts
        )
        if "'unsafe-inline'" in scripts and not has_nonce_or_hash:
            findings.append(
                self.warn(
                    "CSP allows 'unsafe-inline' scripts",
                    "Inline script injection is not blocked.",
                    "Use nonces or hashes for inline scripts and remove 'unsafe-inline'.",
                    evidence,
                )
            )
        if "'unsafe-eval'" in scripts:
            findings.append(
                self.warn(
                    "CSP allows 'unsafe-eval'",
                    "eval() and similar sinks remain usable by injected code.",
                    "Remove 'unsafe-eval' and refactor code that relies on eval.",
                    evidence,
                )
            )
        if any(s in ("*", "http:", "https:", "data:") for s in scripts):
            findings.append(
                self.warn(
                    "CSP script sources are overly broad",
                    "Wildcard or scheme-only sources allow scripts from almost anywhere.",
                    "List specific origins instead.",
                    evidence,
                )
            )
        return findings or [self.passed("CSP restricts script sources", evidence=evidence)]


class ContentTypeOptionsCheck(_HeaderCheck):
    """X-Content-Type-Options."""

    id = "headers.content_type_options"
    title = "X-Content-Type-Options"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Require nosniff."""
        value = response.header("X-Content-Type-Options")
        if value is None:
            return [
                self.warn(
                    "X-Content-Type-Options missing",
                    "Browsers may MIME-sniff responses into executable types.",
                    "Send X-Content-Type-Options: nosniff",
                )
            ]
        if value.strip().lower() != "nosniff":
            return [
                self.warn(
                    f"X-Content-Type-Options has unexpected value {value!r}", fix="Use nosniff."
                )
            ]
        return [self.passed("X-Content-Type-Options: nosniff")]


class FrameOptionsCheck(_HeaderCheck):
    """Clickjacking protection via frame-ancestors or X-Frame-Options."""

    id = "headers.framing"
    title = "Framing protection"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Accept CSP frame-ancestors or X-Frame-Options DENY/SAMEORIGIN."""
        csp = response.header("Content-Security-Policy")
        if csp is not None and "frame-ancestors" in parse_csp(csp):
            sources = parse_csp(csp)["frame-ancestors"]
            if "*" in sources:
                return [
                    self.warn("CSP frame-ancestors allows any origin", fix="Use 'self' or 'none'.")
                ]
            return [self.passed("CSP frame-ancestors set", evidence=(" ".join(sources),))]
        value = response.header("X-Frame-Options")
        if value is None:
            return [
                self.warn(
                    "No framing protection",
                    "The page can be embedded by other sites (clickjacking).",
                    "Send Content-Security-Policy: frame-ancestors 'self' (and optionally "
                    "X-Frame-Options: SAMEORIGIN for old browsers).",
                )
            ]
        normalized = value.strip().upper()
        if normalized in ("DENY", "SAMEORIGIN"):
            return [self.passed(f"X-Frame-Options: {normalized}")]
        return [
            self.warn(
                f"X-Frame-Options value {value!r} is not supported by modern browsers",
                fix="Use DENY or SAMEORIGIN, or CSP frame-ancestors.",
            )
        ]


class ReferrerPolicyCheck(_HeaderCheck):
    """Referrer-Policy."""

    id = "headers.referrer_policy"
    title = "Referrer-Policy"

    _UNSAFE = frozenset({"unsafe-url"})

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Flag missing or leaky policies."""
        value = response.header("Referrer-Policy")
        if value is None:
            return [
                self.warn(
                    "Referrer-Policy missing",
                    "Browsers fall back to their default, which varies.",
                    "Send Referrer-Policy: strict-origin-when-cross-origin",
                )
            ]
        policies = [p.strip().lower() for p in value.split(",") if p.strip()]
        effective = policies[-1] if policies else ""
        if effective in self._UNSAFE:
            return [
                self.fail(
                    "Referrer-Policy is unsafe-url",
                    "Full URLs, including paths and query strings, leak to every site.",
                    "Use strict-origin-when-cross-origin or no-referrer.",
                )
            ]
        if effective == "no-referrer-when-downgrade":
            return [
                self.warn(
                    "Referrer-Policy no-referrer-when-downgrade leaks full URLs cross-origin",
                    "Every HTTPS site you link to receives the full URL, including path "
                    "and query string.",
                    "Use strict-origin-when-cross-origin.",
                )
            ]
        if effective == "origin-when-cross-origin":
            return [
                self.warn(
                    "Referrer-Policy origin-when-cross-origin sends the origin over plain HTTP",
                    "Links from HTTPS pages to HTTP sites still send your origin unencrypted.",
                    "Use strict-origin-when-cross-origin, which omits it on HTTPS to HTTP.",
                )
            ]
        return [self.passed(f"Referrer-Policy: {effective}")]


class PermissionsPolicyCheck(_HeaderCheck):
    """Permissions-Policy."""

    id = "headers.permissions_policy"
    title = "Permissions-Policy"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Report presence."""
        if response.header("Permissions-Policy") is not None:
            return [self.passed("Permissions-Policy set")]
        if response.header("Feature-Policy") is not None:
            return [
                self.warn(
                    "Only the deprecated Feature-Policy header is set",
                    fix="Replace it with Permissions-Policy.",
                )
            ]
        return [
            self.warn(
                "Permissions-Policy missing",
                "Powerful browser features are not explicitly disabled.",
                "Send e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()",
            )
        ]


class VersionLeakCheck(_HeaderCheck):
    """Software version disclosure in response headers."""

    id = "headers.version_leak"
    title = "Server version disclosure"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Flag version numbers in Server and framework headers."""
        leaks = []
        versioned = False
        server = response.header("Server")
        if server is not None and _VERSION_PATTERN.search(server):
            leaks.append(f"Server: {server}")
            versioned = True
        for name in _LEAKY_HEADERS:
            value = response.header(name)
            if value is not None:
                leaks.append(f"{name}: {value}")
                versioned = versioned or bool(_VERSION_PATTERN.search(value))
        if leaks:
            title, detail = (
                (
                    "Response headers reveal software versions",
                    "Version details help attackers pick known exploits.",
                )
                if versioned
                else (
                    "Response headers reveal the software name",
                    "The software name tells attackers which exploits to try.",
                )
            )
            return [
                self.warn(
                    title,
                    detail,
                    "Remove X-Powered-By and similar headers and hide the version in Server "
                    "(e.g. server_tokens off in nginx, ServerTokens Prod in Apache).",
                    tuple(leaks),
                )
            ]
        return [self.passed("No version details in response headers")]


@dataclass(frozen=True)
class SetCookie:
    """Name and attributes of a Set-Cookie header. The value is never kept."""

    name: str
    attributes: dict[str, str]

    @property
    def secure(self) -> bool:
        """Secure attribute present."""
        return "secure" in self.attributes

    @property
    def http_only(self) -> bool:
        """HttpOnly attribute present."""
        return "httponly" in self.attributes

    @property
    def same_site(self) -> str | None:
        """SameSite value lowercased, or None."""
        value = self.attributes.get("samesite")
        return value.lower() if value is not None else None


def parse_set_cookie(header: str) -> SetCookie:
    """Parse a Set-Cookie header, discarding the cookie value."""
    first, *rest = header.split(";")
    name = first.split("=", 1)[0].strip()
    attributes = {}
    for part in rest:
        key, _, value = part.partition("=")
        if key.strip():
            attributes[key.strip().lower()] = value.strip()
    return SetCookie(name, attributes)


class CookieFlagsCheck(_HeaderCheck):
    """Secure, HttpOnly and SameSite on cookies set by the homepage."""

    id = "headers.cookies"
    title = "Cookie attributes"

    def evaluate(self, response: HttpResponse) -> list[Finding]:
        """Evaluate each Set-Cookie header (names only, never values)."""
        headers = response.header_all("Set-Cookie")
        if not headers:
            return [self.info("Homepage sets no cookies")]
        findings = [self._assess(parse_set_cookie(h)) for h in headers[:MAX_COOKIES]]
        if len(headers) > MAX_COOKIES:
            findings.append(
                self.info(f"Only the first {MAX_COOKIES} of {len(headers)} cookies checked")
            )
        return findings

    def _assess(self, cookie: SetCookie) -> Finding:
        name = cookie.name or "(unnamed)"
        problems = []
        if not cookie.secure:
            problems.append("no Secure")
        if not cookie.http_only:
            problems.append("no HttpOnly")
        if cookie.same_site is None:
            problems.append("no SameSite")
        elif cookie.same_site == "none" and not cookie.secure:
            problems.append("SameSite=None without Secure (rejected by browsers)")
        if not problems:
            return self.passed(f"Cookie {name} has Secure, HttpOnly and SameSite")
        fix = (
            "Set Secure on every cookie served over HTTPS, HttpOnly unless JavaScript must "
            "read it, and SameSite=Lax or Strict."
        )
        if not cookie.secure:
            return self.fail(f"Cookie {name}: " + ", ".join(problems), "", fix)
        return self.warn(f"Cookie {name}: " + ", ".join(problems), "", fix)


HEADER_CHECKS: tuple[type[BaseCheck], ...] = (
    HomepageStatusCheck,
    HstsCheck,
    CspCheck,
    ContentTypeOptionsCheck,
    FrameOptionsCheck,
    ReferrerPolicyCheck,
    PermissionsPolicyCheck,
    VersionLeakCheck,
    CookieFlagsCheck,
)
