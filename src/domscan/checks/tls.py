"""TLS certificate and protocol checks."""

from __future__ import annotations

from urllib.parse import urlsplit

from domscan.checks.base import BaseCheck, CheckContext
from domscan.domain.errors import NetworkError
from domscan.domain.models import Finding, Group
from domscan.ports import CertInfo

EXPIRY_WARN_DAYS = 30
_TLS: Group = "tls"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def hostname_matches(hostname: str, pattern: str) -> bool:
    """RFC 6125 matching: exact, or a ``*`` wildcard as the whole left-most label."""
    host = hostname.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if not pattern.startswith("*."):
        return host == pattern
    head, _, rest = host.partition(".")
    return bool(head) and bool(rest) and rest == pattern[2:] and rest.count(".") >= 1


def _require_certificate(ctx: CheckContext) -> CertInfo:
    probe = ctx.tls_probe.get()
    if probe.certificate is None:
        raise NetworkError("server presented no certificate")
    return probe.certificate


class CertificateExpiryCheck(BaseCheck):
    """Certificate validity period."""

    id = "tls.expiry"
    group = _TLS
    title = "Certificate expiry"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Warn before expiry, fail once expired or not yet valid."""
        cert = _require_certificate(ctx)
        now = ctx.clock.now()
        evidence = (f"valid {cert.not_before:%Y-%m-%d} to {cert.not_after:%Y-%m-%d}",)
        if now < cert.not_before:
            return [
                self.fail(
                    "Certificate is not yet valid",
                    fix="Check the server clock and certificate.",
                    evidence=evidence,
                )
            ]
        days_left = (cert.not_after - now).days
        if cert.not_after <= now:
            return [
                self.fail(
                    "Certificate has expired",
                    f"Expired {-days_left} day(s) ago.",
                    "Renew the certificate now and automate renewal (e.g. ACME).",
                    evidence,
                )
            ]
        if days_left < EXPIRY_WARN_DAYS:
            return [
                self.warn(
                    f"Certificate expires in {days_left} day(s)",
                    fix="Renew soon and confirm automated renewal works.",
                    evidence=evidence,
                )
            ]
        return [self.passed(f"Certificate valid for {days_left} more days", evidence=evidence)]


class HostnameMatchCheck(BaseCheck):
    """Certificate names cover the target."""

    id = "tls.hostname"
    group = _TLS
    title = "Certificate hostname match"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Match the target against the certificate's DNS names."""
        cert = _require_certificate(ctx)
        names = cert.dns_names or ((cert.subject_cn,) if cert.subject_cn else ())
        evidence = (", ".join(names[:20]) or "(no names)",)
        if any(hostname_matches(ctx.domain, n) for n in names):
            return [self.passed(f"Certificate covers {ctx.domain}", evidence=evidence)]
        return [
            self.fail(
                f"Certificate does not cover {ctx.domain}",
                "Browsers will show a name mismatch error.",
                "Issue a certificate that includes this hostname in subjectAltName.",
                evidence,
            )
        ]


class ChainValidityCheck(BaseCheck):
    """Chain validates against the system trust store."""

    id = "tls.chain"
    group = _TLS
    title = "Certificate chain"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Report chain verification result."""
        probe = ctx.tls_probe.get()
        issuer = probe.certificate.issuer_cn if probe.certificate else None
        evidence = (f"issuer: {issuer}",) if issuer else ()
        if probe.chain_verified:
            detail = f"Negotiated {probe.protocol}." if probe.protocol else ""
            return [self.passed("Certificate chain is trusted", detail, evidence)]
        return [
            self.fail(
                "Certificate chain is not trusted",
                probe.verify_error or "Verification failed.",
                "Install a certificate from a public CA and serve the full intermediate chain.",
                evidence,
            )
        ]


class LegacyProtocolCheck(BaseCheck):
    """TLS 1.0 and 1.1 must be refused."""

    id = "tls.legacy_protocols"
    group = _TLS
    title = "Legacy TLS versions"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """One handshake attempt per legacy version, only once normal TLS works."""
        ctx.tls_probe.get()
        support = ctx.tls.legacy_protocols(ctx.domain)
        accepted = sorted(v for v, s in support.items() if s == "accepted")
        untestable = sorted(v for v, s in support.items() if s == "untestable")
        findings = []
        if accepted:
            findings.append(
                self.fail(
                    "Server accepts " + " and ".join(accepted),
                    "These versions are deprecated (RFC 8996) and have known weaknesses.",
                    "Allow only TLS 1.2 and 1.3 in the server configuration.",
                )
            )
        if untestable:
            findings.append(
                self.info(
                    "Could not test " + " and ".join(untestable),
                    "The local TLS library does not offer these versions, "
                    "so acceptance is unknown.",
                )
            )
        if not findings:
            findings.append(self.passed("TLS 1.0 and 1.1 are refused"))
        return findings


class HttpsRedirectCheck(BaseCheck):
    """Plain HTTP redirects to HTTPS."""

    id = "tls.https_redirect"
    group = _TLS
    title = "HTTP to HTTPS redirect"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Fetch http:// and inspect where it ends up."""
        url = f"http://{ctx.domain}/"
        try:
            response = ctx.http.get(url, follow_redirects=False, max_body=0)
        except NetworkError as exc:
            return [self.info("Plain HTTP is not served", str(exc))]
        if response.status in _REDIRECT_STATUSES:
            location = response.header("Location") or ""
            try:
                response = ctx.http.get(url, max_body=0)
            except NetworkError as exc:
                return [
                    self.warn(
                        "HTTP redirect could not be followed",
                        f"{url} answered {response.status} to {location or '(no Location)'}, "
                        f"but following it failed: {exc}",
                        "Make the redirect lead to a working HTTPS page.",
                    )
                ]
        chain = (*response.redirect_chain, response.url)
        evidence = (" -> ".join(chain[:6]),)
        if urlsplit(response.url).scheme != "https":
            return [
                self.fail(
                    "HTTP does not redirect to HTTPS",
                    f"http://{ctx.domain}/ returned {response.status} over plain HTTP.",
                    "Redirect all HTTP requests to HTTPS with a 301.",
                    evidence,
                )
            ]
        first_hop = chain[1] if len(chain) > 1 else response.url
        if urlsplit(first_hop).scheme != "https":
            return [
                self.warn(
                    "HTTP redirects to another HTTP URL before HTTPS",
                    "The intermediate hop can be intercepted.",
                    "Make the first redirect go straight to https://.",
                    evidence,
                )
            ]
        return [self.passed("HTTP redirects to HTTPS", evidence=evidence)]


TLS_CHECKS: tuple[type[BaseCheck], ...] = (
    CertificateExpiryCheck,
    HostnameMatchCheck,
    ChainValidityCheck,
    LegacyProtocolCheck,
    HttpsRedirectCheck,
)
