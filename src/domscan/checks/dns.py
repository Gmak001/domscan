"""DNS hygiene checks: CAA, DNSSEC and dangling CNAMEs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources

from domscan.checks.base import BaseCheck, CheckContext
from domscan.domain.models import Finding, Group
from domscan.ports import DnsResolver

_DNS: Group = "dns"
MAX_SUBDOMAINS = 50


@dataclass(frozen=True)
class ServiceFingerprint:
    """A hosting service whose abandoned resources allow subdomain takeover."""

    service: str
    suffixes: tuple[str, ...]
    nxdomain: bool

    def matches(self, cname_target: str) -> bool:
        """True if ``cname_target`` is this service's hostname or a name under it."""
        target = cname_target.lower().rstrip(".")
        return any(target == s or target.endswith("." + s) for s in self.suffixes)


def load_fingerprints() -> tuple[ServiceFingerprint, ...]:
    """Load the bundled fingerprint data file."""
    text = (
        resources.files("domscan.checks")
        .joinpath("data/takeover_fingerprints.json")
        .read_text(encoding="utf-8")
    )
    return parse_fingerprints(text)


def parse_fingerprints(text: str) -> tuple[ServiceFingerprint, ...]:
    """Parse fingerprint JSON; raises ValueError on a malformed file."""
    data = json.loads(text)
    try:
        return tuple(
            ServiceFingerprint(
                str(entry["service"]),
                tuple(str(s).lower() for s in entry["suffixes"]),
                bool(entry["nxdomain"]),
            )
            for entry in data["services"]
        )
    except (KeyError, TypeError) as exc:
        raise ValueError(f"malformed fingerprint file: {exc}") from exc


def parent_domains(domain: str) -> list[str]:
    """``a.b.example.com`` -> ``[a.b.example.com, b.example.com, example.com]``.

    Stops at two labels; without a public suffix list this is the usual
    approximation of the registrable domain.
    """
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


class CaaCheck(BaseCheck):
    """CAA records restrict which CAs may issue certificates."""

    id = "dns.caa"
    group = _DNS
    title = "CAA records"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Find the closest CAA record set (CAA is inherited from parents)."""
        for name in parent_domains(ctx.domain):
            records = ctx.dns.resolve(name, "CAA").records
            if records:
                return [self._assess(name, ctx.domain, records)]
        return [
            self.warn(
                "No CAA records",
                "Any public CA may issue certificates for this domain.",
                f'Publish CAA for your CA, e.g. {ctx.domain} CAA 0 issue "letsencrypt.org", '
                'plus 0 iodef "mailto:security@<domain>".',
            )
        ]

    def _assess(self, owner: str, domain: str, records: tuple[str, ...]) -> Finding:
        issuers = sorted({_caa_value(r) for r in records if _caa_tag(r) in ("issue", "issuewild")})
        where = "" if owner == domain else f" (inherited from {owner})"
        if not issuers:
            return self.warn(
                "CAA has no issue or issuewild records" + where,
                "Without issue or issuewild, CAA does not restrict which CA may issue.",
                f'Add an issue record for your CA, e.g. {owner} CAA 0 issue "letsencrypt.org".',
                records[:10],
            )
        title = f"CAA restricts issuance to {', '.join(issuers)}"
        return self.passed(title + where, evidence=records[:10])


def _caa_tag(record: str) -> str:
    parts = record.split(None, 2)
    return parts[1].lower() if len(parts) >= 2 else ""


def _caa_value(record: str) -> str:
    parts = record.split(None, 2)
    value = parts[2].strip().strip('"') if len(parts) == 3 else ""
    return value.split(";", 1)[0].strip() or "nobody"


class DnssecCheck(BaseCheck):
    """DNSSEC delegation (DS record at the parent)."""

    id = "dns.dnssec"
    group = _DNS
    title = "DNSSEC"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Look for a DS record."""
        answer = ctx.dns.resolve(ctx.domain, "DS")
        if answer.records:
            return [
                self.passed("DNSSEC enabled (DS record published)", evidence=answer.records[:4])
            ]
        return [
            self.warn(
                "DNSSEC not enabled",
                "No DS record found, so DNS answers for this zone are not signed end to end. "
                "For a subdomain inside a signed zone this is expected.",
                "Enable DNSSEC at your DNS provider, then publish the DS record at your registrar.",
            )
        ]


class DanglingCnameCheck(BaseCheck):
    """Takeover-prone CNAMEs on subdomains the user named explicitly."""

    id = "dns.dangling_cname"
    group = _DNS
    title = "Dangling CNAMEs"

    def __init__(self, fingerprints: tuple[ServiceFingerprint, ...] | None = None) -> None:
        self._fingerprints = fingerprints

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Inspect only the subdomains passed with --subdomain."""
        subdomains = ctx.options.subdomains[:MAX_SUBDOMAINS]
        if not subdomains:
            return [
                self.info(
                    "No subdomains given",
                    "This check never enumerates subdomains.",
                    "Pass --subdomain NAME for each subdomain you want checked.",
                )
            ]
        fingerprints = self._fingerprints if self._fingerprints is not None else load_fingerprints()
        return [self._assess(ctx.dns, name, fingerprints) for name in subdomains]

    def _assess(
        self, dns: DnsResolver, name: str, fingerprints: tuple[ServiceFingerprint, ...]
    ) -> Finding:
        cname = dns.resolve(name, "CNAME").records
        if not cname:
            return self.passed(f"{name} has no CNAME")
        target = cname[0].lower().rstrip(".")
        evidence = (f"{name} CNAME {target}",)
        service = next((f for f in fingerprints if f.matches(target)), None)
        resolves = _resolves(dns, target)
        if not resolves:
            label = f" ({service.service})" if service else ""
            return self.fail(
                f"{name} points to a non-existent target{label}",
                "Anyone who can register that name at the provider can serve content on "
                "your subdomain.",
                "Delete the CNAME, or recreate the resource it points to.",
                evidence,
            )
        if service is not None and not service.nxdomain:
            return self.info(
                f"{name} points to {service.service}",
                "This service answers for every hostname, so DNS alone cannot tell whether "
                "the resource still exists.",
                f"Confirm the resource still exists in your {service.service} account.",
                evidence,
            )
        return self.passed(f"{name} CNAME target resolves", evidence=evidence)


def _resolves(dns: DnsResolver, name: str) -> bool:
    return any(dns.resolve(name, rtype).records for rtype in ("A", "AAAA"))


DNS_CHECKS: tuple[type[BaseCheck], ...] = (CaaCheck, DnssecCheck, DanglingCnameCheck)
