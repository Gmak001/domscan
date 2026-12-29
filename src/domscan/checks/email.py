"""Email authentication and transport security checks."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import ClassVar

from domscan.checks.base import BaseCheck, CheckContext, parse_tag_list, txt_records_with_prefix
from domscan.checks.dns import parent_domains
from domscan.checks.spf_parser import SpfRecord, has_macro, is_spf_record, parse_spf
from domscan.domain import der
from domscan.domain.errors import DnsLookupError, NetworkError
from domscan.domain.models import Finding, Group, Severity
from domscan.domain.target import is_ip_address
from domscan.ports import DnsResolver

SPF_LOOKUP_LIMIT = 10
SPF_MAX_DEPTH = 10
SPF_MAX_QUERIES = 40
MAX_MX_HOSTS = 10
COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim")
DKIM_MIN_RSA_BITS = 2048
DKIM_BROKEN_RSA_BITS = 1024
MTA_STS_MAX_AGE_MIN = 604800  # one week

_EMAIL: Group = "email"


def fetch_spf_records(dns: DnsResolver, domain: str) -> tuple[str, ...]:
    """All TXT records at ``domain`` that are SPF records."""
    answer = dns.resolve(domain, "TXT")
    return tuple(r.strip() for r in answer.records if is_spf_record(r))


@dataclass(frozen=True)
class MxRecord:
    """One parsed MX record."""

    preference: int
    exchange: str

    @property
    def is_null(self) -> bool:
        """RFC 7505 null MX: ``0 .``."""
        return self.exchange in (".", "")


def fetch_mx(dns: DnsResolver, domain: str) -> tuple[MxRecord, ...]:
    """MX records at ``domain`` sorted by preference; malformed entries are skipped."""
    records = []
    for raw in dns.resolve(domain, "MX").records:
        pref, _, exchange = raw.strip().partition(" ")
        if pref.isdigit():
            records.append(MxRecord(int(pref), exchange.strip().rstrip(".").lower() or "."))
    return tuple(sorted(records, key=lambda r: (r.preference, r.exchange)))


# --------------------------------------------------------------------------- SPF


@dataclass
class _SpfWalk:
    dns: DnsResolver
    lookups: int = 0
    queries: int = 0
    problems: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    visited: set[str] = field(default_factory=set)


class _BrokenRedirectError(Exception):
    """The redirect= chain cannot be evaluated (loop, depth, or not one record)."""


class SpfCheck(BaseCheck):
    """SPF record presence, uniqueness, ``all`` qualifier and lookup count."""

    id = "email.spf"
    group = _EMAIL
    title = "SPF record"

    _QUALIFIER_RESULT: ClassVar[dict[str, tuple[Severity, str, str | None]]] = {
        "-": (Severity.PASS, "SPF ends with -all (hard fail)", None),
        "~": (
            Severity.WARN,
            "SPF ends with ~all (soft fail)",
            "Once every legitimate sender is listed, change ~all to -all.",
        ),
        "?": (
            Severity.FAIL,
            "SPF ends with ?all (neutral)",
            "?all gives receivers no guidance. Use -all, or ~all while testing.",
        ),
        "+": (
            Severity.FAIL,
            "SPF ends with +all: any server may send as this domain",
            "Replace +all with -all immediately.",
        ),
    }

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate the domain's SPF policy."""
        records = fetch_spf_records(ctx.dns, ctx.domain)
        if not records:
            return [
                self.fail(
                    "No SPF record",
                    "Receivers cannot tell which servers may send mail for this domain.",
                    'Publish a TXT record such as "v=spf1 include:<your provider> -all", '
                    'or "v=spf1 -all" if the domain sends no mail.',
                )
            ]
        if len(records) > 1:
            return [
                self.fail(
                    f"{len(records)} SPF records found",
                    "Multiple v=spf1 records cause a permanent error (RFC 7208 4.5).",
                    "Merge them into a single TXT record.",
                    records,
                )
            ]
        record = parse_spf(records[0])
        walk = _SpfWalk(ctx.dns, visited={ctx.domain})
        walk.lookups = self._count_lookups(walk, record, depth=0)
        findings = []
        qualifier = self._qualifier_finding(record, ctx.domain, walk, records[0])
        if qualifier is not None:
            findings.append(qualifier)
        findings.append(self._lookup_finding(walk))
        findings.extend(self._syntax_findings(record, walk))
        if walk.failures:
            findings.append(
                self.finding(
                    Severity.ERROR,
                    "SPF could not be fully checked",
                    "; ".join(dict.fromkeys(walk.failures)),
                )
            )
        return findings

    def _count_lookups(self, walk: _SpfWalk, record: SpfRecord, depth: int) -> int:
        total = record.local_lookups
        if depth >= SPF_MAX_DEPTH:
            walk.problems.append("include depth limit reached")
            return total
        children = list(record.includes)
        if record.redirect is not None and record.all_qualifier is None:
            children.append(record.redirect)
        for child in children:
            if total > SPF_LOOKUP_LIMIT or walk.queries >= SPF_MAX_QUERIES:
                break
            total += self._child_lookups(walk, child.lower().rstrip("."), depth)
        return total

    def _child_lookups(self, walk: _SpfWalk, domain: str, depth: int) -> int:
        if has_macro(domain):
            return 0
        if domain in walk.visited:
            walk.problems.append(f"loop: {domain} is referenced more than once in the chain")
            return 0
        walk.visited.add(domain)
        walk.queries += 1
        try:
            child_records = fetch_spf_records(walk.dns, domain)
        except DnsLookupError as exc:
            walk.failures.append(f"lookup of {domain} failed: {exc}")
            return 0
        if len(child_records) != 1:
            walk.problems.append(
                f"{domain} has {len(child_records) or 'no'} SPF record(s); include/redirect "
                "to it is a permanent error"
            )
            return 0
        result = self._count_lookups(walk, parse_spf(child_records[0]), depth + 1)
        walk.visited.discard(domain)
        return result

    def _effective_qualifier(self, record: SpfRecord, domain: str, dns: DnsResolver) -> str | None:
        """Qualifier of ``all``, following redirect= within the depth and loop limits.

        Raises DnsLookupError if a lookup fails and _BrokenRedirectError if the chain
        loops, is too deep or reaches a name without exactly one SPF record.
        """
        visited = {domain}
        for _ in range(SPF_MAX_DEPTH):
            if record.all_qualifier is not None or record.redirect is None:
                return record.all_qualifier
            target = record.redirect.lower().rstrip(".")
            if has_macro(target):
                return None
            if target in visited:
                raise _BrokenRedirectError(f"redirect loop: {target} is referenced more than once")
            visited.add(target)
            try:
                targets = fetch_spf_records(dns, target)
            except DnsLookupError as exc:
                raise DnsLookupError(f"lookup of {target} failed: {exc}") from exc
            if len(targets) != 1:
                raise _BrokenRedirectError(
                    f"redirect target {target} has {len(targets) or 'no'} SPF record(s)"
                )
            record = parse_spf(targets[0])
        raise _BrokenRedirectError(f"more than {SPF_MAX_DEPTH} nested redirects")

    def _qualifier_finding(
        self, record: SpfRecord, domain: str, walk: _SpfWalk, raw: str
    ) -> Finding | None:
        try:
            qualifier = self._effective_qualifier(record, domain, walk.dns)
        except DnsLookupError as exc:
            walk.failures.append(str(exc))
            return None
        except _BrokenRedirectError as exc:
            return self.fail(
                "SPF redirect chain is broken",
                f"{exc}. Receivers treat this as a permanent error.",
                "Point redirect= at a domain with exactly one SPF record that ends in -all.",
                (raw,),
            )
        if qualifier is None:
            return self.fail(
                "SPF has no all mechanism",
                "Without all, unmatched senders get a neutral result.",
                "End the record with -all.",
                (raw,),
            )
        severity, title, fix = self._QUALIFIER_RESULT[qualifier]
        return self.finding(severity, title, "", fix, (raw,))

    def _lookup_finding(self, walk: _SpfWalk) -> Finding:
        if walk.lookups > SPF_LOOKUP_LIMIT:
            return self.fail(
                f"SPF needs more than {SPF_LOOKUP_LIMIT} DNS lookups ({walk.lookups}+)",
                "Receivers stop at 10 lookups and treat the result as a permanent error.",
                "Remove unused include: entries, replace a/mx with ip4/ip6 ranges, "
                "or flatten nested includes.",
            )
        if walk.failures:
            return self.info(
                f"SPF uses at least {walk.lookups} of {SPF_LOOKUP_LIMIT} DNS lookups",
                "Not every include could be resolved, so the count is incomplete.",
            )
        return self.passed(f"SPF uses {walk.lookups} of {SPF_LOOKUP_LIMIT} DNS lookups")

    def _syntax_findings(self, record: SpfRecord, walk: _SpfWalk) -> list[Finding]:
        findings = []
        problems = list(record.errors) + walk.problems
        if problems:
            findings.append(
                self.fail(
                    "SPF record has errors",
                    "; ".join(problems),
                    "Fix the listed terms; receivers may treat the record as a permanent error.",
                )
            )
        if record.uses_ptr:
            findings.append(
                self.warn(
                    "SPF uses the deprecated ptr mechanism",
                    "ptr is slow, unreliable and discouraged by RFC 7208.",
                    "Replace ptr with ip4/ip6 ranges or include: entries.",
                )
            )
        return findings


# --------------------------------------------------------------------------- DMARC


def fetch_dmarc(dns: DnsResolver, domain: str) -> tuple[str, ...]:
    """DMARC records at ``_dmarc.<domain>``."""
    return txt_records_with_prefix(dns, f"_dmarc.{domain}", "v=DMARC1")


@dataclass(frozen=True)
class DmarcLookup:
    """DMARC records that apply to a domain and the domain they were found at."""

    domain: str
    owner: str
    records: tuple[str, ...]

    @property
    def inherited(self) -> bool:
        """True if the records belong to a parent domain."""
        return self.owner != self.domain

    def policy(self, tags: dict[str, str]) -> str:
        """Policy that applies to ``domain``: a parent's sp= if present, otherwise p=."""
        if self.inherited and tags.get("sp"):
            return tags["sp"].lower()
        return tags.get("p", "").lower()


def find_dmarc(dns: DnsResolver, domain: str) -> DmarcLookup:
    """DMARC records at ``domain`` or, failing that, the closest parent with any.

    Parents are tried up to two labels (see :func:`parent_domains`). If none has
    a record, ``records`` is empty and ``owner`` is ``domain``.
    """
    for name in parent_domains(domain):
        records = fetch_dmarc(dns, name)
        if records:
            return DmarcLookup(domain, name, records)
    return DmarcLookup(domain, domain, ())


class DmarcCheck(BaseCheck):
    """DMARC policy strength, reporting and coverage."""

    id = "email.dmarc"
    group = _EMAIL
    title = "DMARC policy"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate the DMARC record."""
        lookup = find_dmarc(ctx.dns, ctx.domain)
        records = lookup.records
        where = f" (inherited from {lookup.owner})" if lookup.inherited else ""
        if not records:
            return [
                self.fail(
                    "No DMARC record",
                    "Spoofed mail using this domain in From: is not rejected by policy.",
                    f'Publish TXT at _dmarc.{ctx.domain}: "v=DMARC1; p=none; '
                    'rua=mailto:dmarc@<your domain>", review reports, then move to '
                    "p=quarantine and p=reject.",
                )
            ]
        if len(records) > 1:
            return [
                self.fail(
                    f"{len(records)} DMARC records found{where}",
                    "Receivers ignore DMARC when more than one record exists.",
                    "Keep exactly one v=DMARC1 record.",
                    records,
                )
            ]
        tags = parse_tag_list(records[0])
        evidence = (records[0],)
        findings = [self._policy(lookup.policy(tags), where, evidence)]
        if not lookup.inherited:
            findings.extend(self._subdomain_policy(tags))
        findings.append(self._reporting(tags))
        findings.extend(self._percentage(tags))
        return findings

    def _policy(self, policy: str, where: str, evidence: tuple[str, ...]) -> Finding:
        if policy == "reject":
            return self.passed(f"DMARC policy is reject{where}", evidence=evidence)
        if policy == "quarantine":
            return self.passed(f"DMARC policy is quarantine{where}", evidence=evidence)
        if policy == "none":
            return self.warn(
                f"DMARC policy is none (monitoring only){where}",
                "Failing mail is still delivered.",
                "After reviewing aggregate reports, move to p=quarantine, then p=reject.",
                evidence,
            )
        return self.fail(
            f"DMARC record has no valid p= tag{where}",
            "A record without p=none|quarantine|reject is invalid.",
            "Add p=none to start monitoring, then tighten it.",
            evidence,
        )

    def _subdomain_policy(self, tags: dict[str, str]) -> list[Finding]:
        if tags.get("sp", "").lower() == "none" and tags.get("p", "").lower() != "none":
            return [
                self.warn(
                    "DMARC subdomain policy is none",
                    "sp=none leaves subdomains open to spoofing.",
                    "Remove sp= or set it to quarantine/reject.",
                )
            ]
        return []

    def _reporting(self, tags: dict[str, str]) -> Finding:
        if tags.get("rua"):
            return self.passed("DMARC aggregate reports are requested", tags["rua"])
        return self.warn(
            "DMARC has no rua= reporting address",
            "Without aggregate reports you cannot see who sends mail as this domain.",
            "Add rua=mailto:<address> to the record.",
        )

    def _percentage(self, tags: dict[str, str]) -> list[Finding]:
        if "pct" not in tags:
            return []
        raw = tags["pct"]
        if not raw.isdigit() or int(raw) > 100:
            return [self.warn(f"DMARC pct={raw} is invalid", fix="Use an integer 0-100.")]
        if int(raw) < 100:
            return [
                self.warn(
                    f"DMARC applies to {raw}% of failing mail",
                    "The rest is treated as if the policy were one step weaker.",
                    "Raise pct to 100 or remove it.",
                )
            ]
        return []


# --------------------------------------------------------------------------- DKIM


class DkimCheck(BaseCheck):
    """DKIM keys at common and user-supplied selectors."""

    id = "email.dkim"
    group = _EMAIL
    title = "DKIM keys"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Look up DKIM keys and assess their strength."""
        selectors = _unique(ctx.options.dkim_selectors + COMMON_DKIM_SELECTORS)
        findings: list[Finding] = []
        failed: list[str] = []
        for selector in selectors:
            name = f"{selector}._domainkey.{ctx.domain}"
            try:
                records = [r for r in ctx.dns.resolve(name, "TXT").records if _looks_like_dkim(r)]
            except DnsLookupError:
                failed.append(selector)
                continue
            findings.extend(self._assess(selector, record) for record in records[:1])
        if not findings:
            detail = "Selectors tried: " + ", ".join(selectors) + "."
            if failed:
                detail += " Lookup failed for: " + ", ".join(failed) + "."
            return [
                self.info(
                    "No DKIM key found at common selectors (selector unknown)",
                    detail,
                    "This is not an error: selectors are arbitrary. Pass the selector "
                    "your provider uses with --dkim-selector to check it.",
                )
            ]
        return findings

    def _assess(self, selector: str, record: str) -> Finding:
        tags = parse_tag_list(record)
        evidence = (f"{selector}: {_shorten(record)}",)
        key_type = tags.get("k", "rsa").lower()
        public_key = "".join(tags.get("p", "").split())
        if not public_key:
            return self.info(f"DKIM selector {selector} is revoked (empty p=)", evidence=evidence)
        if key_type == "ed25519":
            return self.passed(f"DKIM selector {selector} uses an Ed25519 key", evidence=evidence)
        if key_type != "rsa":
            return self.warn(f"DKIM selector {selector} has unknown key type k={key_type}")
        return self._assess_rsa(selector, public_key, evidence)

    def _assess_rsa(self, selector: str, public_key: str, evidence: tuple[str, ...]) -> Finding:
        try:
            bits = der.rsa_modulus_bits(base64.b64decode(public_key, validate=True))
        except (binascii.Error, ValueError):
            return self.fail(
                f"DKIM selector {selector} has a malformed public key",
                "The p= value is not a valid base64 DER RSA key.",
                "Republish the key exactly as your mail provider generated it.",
                evidence,
            )
        if bits is None:
            return self.warn(f"DKIM selector {selector}: k=rsa but key is not RSA", "", None)
        if bits < DKIM_BROKEN_RSA_BITS:
            return self.fail(
                f"DKIM selector {selector} uses a {bits}-bit RSA key",
                "Keys this short can be factored.",
                "Rotate to a 2048-bit RSA key.",
                evidence,
            )
        if bits < DKIM_MIN_RSA_BITS:
            return self.warn(
                f"DKIM selector {selector} uses a {bits}-bit RSA key",
                "1024-bit keys are below current recommendations.",
                "Rotate to a 2048-bit RSA key.",
                evidence,
            )
        return self.passed(f"DKIM selector {selector} uses a {bits}-bit RSA key", "", evidence)


def _looks_like_dkim(record: str) -> bool:
    tags = parse_tag_list(record)
    return tags.get("v", "DKIM1").upper() == "DKIM1" and "p" in tags


def _unique(items: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(i.lower() for i in items))


def _shorten(text: str, limit: int = 120) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --------------------------------------------------------------------------- MX


class MxCheck(BaseCheck):
    """MX records exist and every exchange resolves."""

    id = "email.mx"
    group = _EMAIL
    title = "MX records"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate MX records."""
        records = fetch_mx(ctx.dns, ctx.domain)
        if not records:
            return [
                self.info(
                    "No MX records",
                    "Mail would fall back to the A/AAAA record, or the domain receives no mail.",
                    'If the domain receives no mail, publish a null MX: "0 ." (RFC 7505).',
                )
            ]
        if any(r.is_null for r in records):
            if len(records) > 1:
                return [
                    self.fail(
                        "Null MX mixed with other MX records",
                        "RFC 7505 requires the null MX to be the only MX record.",
                        "Remove either the null MX or the other records.",
                        tuple(f"{r.preference} {r.exchange}" for r in records),
                    )
                ]
            return [self.passed("Null MX: domain declares it accepts no mail")]
        return [self._resolve(ctx.dns, r) for r in records[:MAX_MX_HOSTS]]

    def _resolve(self, dns: DnsResolver, record: MxRecord) -> Finding:
        label = f"{record.preference} {record.exchange}"
        if is_ip_address(record.exchange):
            return self.fail(
                f"MX {record.exchange} is an IP address",
                "MX targets must be hostnames.",
                "Point the MX at a hostname with A/AAAA records.",
            )
        addresses: list[str] = []
        for rtype in ("A", "AAAA"):
            addresses.extend(dns.resolve(record.exchange, rtype).records)
        if not addresses:
            return self.fail(
                f"MX {record.exchange} does not resolve",
                "Mail for this exchange cannot be delivered.",
                "Fix the exchange hostname or remove the MX record.",
                (label,),
            )
        return self.passed(f"MX {record.exchange} resolves", evidence=(label,))


# --------------------------------------------------------------------------- MTA-STS


def mx_matches_pattern(host: str, pattern: str) -> bool:
    """MTA-STS ``mx:`` matching: exact, or ``*.`` wildcard for one left-most label."""
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        head, _, rest = host.partition(".")
        return bool(head) and rest == pattern[2:]
    return host == pattern


def parse_sts_policy(text: str) -> dict[str, list[str]]:
    """Parse an MTA-STS policy file into key -> values (``mx`` may repeat)."""
    policy: dict[str, list[str]] = {}
    for line in text.splitlines()[:200]:
        key, sep, value = line.partition(":")
        if sep:
            policy.setdefault(key.strip().lower(), []).append(value.strip())
    return policy


class MtaStsCheck(BaseCheck):
    """MTA-STS TXT record and policy file."""

    id = "email.mta_sts"
    group = _EMAIL
    title = "MTA-STS"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate MTA-STS configuration."""
        records = txt_records_with_prefix(ctx.dns, f"_mta-sts.{ctx.domain}", "v=STSv1")
        if not records:
            return [
                self.info(
                    "MTA-STS not configured",
                    "Inbound SMTP TLS can be stripped by an active attacker.",
                    f'Publish _mta-sts.{ctx.domain} TXT "v=STSv1; id=<date>" and a policy at '
                    f"https://mta-sts.{ctx.domain}/.well-known/mta-sts.txt.",
                )
            ]
        if len(records) > 1:
            return [self.fail("Multiple MTA-STS TXT records", fix="Keep exactly one.")]
        if not parse_tag_list(records[0]).get("id"):
            return [self.fail("MTA-STS TXT record has no id=", fix="Add id=<unique value>.")]
        url = f"https://mta-sts.{ctx.domain}/.well-known/mta-sts.txt"
        try:
            response = ctx.http.get(url, follow_redirects=False)
        except NetworkError as exc:
            return [self._unreachable(url, str(exc))]
        if response.status != 200:
            return [self._unreachable(url, f"HTTP {response.status}")]
        return self._assess_policy(ctx, parse_sts_policy(response.text()))

    def _unreachable(self, url: str, reason: str) -> Finding:
        return self.fail(
            "MTA-STS policy file unreachable",
            f"{url}: {reason}. Senders will treat MTA-STS as not configured.",
            "Serve the policy over HTTPS with a valid certificate, status 200, no redirects.",
        )

    def _assess_policy(self, ctx: CheckContext, policy: dict[str, list[str]]) -> list[Finding]:
        if policy.get("version") != ["STSv1"]:
            return [self.fail("MTA-STS policy has no version: STSv1 line")]
        mode = (policy.get("mode") or [""])[0].lower()
        findings = [self._mode_finding(mode)]
        findings.extend(self._max_age(policy))
        if mode != "none":
            findings.extend(self._mx_coverage(ctx, policy.get("mx", [])))
        return findings

    def _mode_finding(self, mode: str) -> Finding:
        if mode == "enforce":
            return self.passed("MTA-STS mode is enforce")
        if mode == "testing":
            return self.warn(
                "MTA-STS mode is testing",
                "Failures are reported but mail is still delivered without TLS.",
                "Switch to mode: enforce after reviewing TLS-RPT reports.",
            )
        if mode == "none":
            return self.warn("MTA-STS mode is none", fix="Use mode: enforce.")
        return self.fail(f"MTA-STS policy has invalid mode {mode!r}", fix="Use mode: enforce.")

    def _max_age(self, policy: dict[str, list[str]]) -> list[Finding]:
        raw = (policy.get("max_age") or [""])[0]
        if not raw.isdigit():
            return [self.fail("MTA-STS policy max_age missing or invalid")]
        if int(raw) < MTA_STS_MAX_AGE_MIN:
            return [
                self.warn(
                    f"MTA-STS max_age is {raw} seconds",
                    "Short lifetimes weaken protection between refreshes.",
                    "Use at least 604800 (one week); 31557600 is common.",
                )
            ]
        return []

    def _mx_coverage(self, ctx: CheckContext, patterns: list[str]) -> list[Finding]:
        hosts = [r.exchange for r in fetch_mx(ctx.dns, ctx.domain) if not r.is_null]
        uncovered = [h for h in hosts if not any(mx_matches_pattern(h, p) for p in patterns)]
        if uncovered:
            return [
                self.fail(
                    "MTA-STS policy does not cover all MX hosts",
                    "Senders in enforce mode will refuse to deliver to: " + ", ".join(uncovered),
                    "Add mx: lines for these hosts to the policy.",
                    tuple(patterns),
                )
            ]
        return []


# --------------------------------------------------------------------------- TLS-RPT


class TlsRptCheck(BaseCheck):
    """SMTP TLS reporting record."""

    id = "email.tls_rpt"
    group = _EMAIL
    title = "SMTP TLS reporting (TLS-RPT)"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate the TLS-RPT record."""
        records = txt_records_with_prefix(ctx.dns, f"_smtp._tls.{ctx.domain}", "v=TLSRPTv1")
        if not records:
            return [
                self.info(
                    "TLS-RPT not configured",
                    "You will not receive reports about failed TLS delivery to your MX hosts.",
                    f'Publish _smtp._tls.{ctx.domain} TXT "v=TLSRPTv1; rua=mailto:<address>".',
                )
            ]
        if len(records) > 1:
            return [self.fail("Multiple TLS-RPT records", fix="Keep exactly one.")]
        rua = parse_tag_list(records[0]).get("rua", "")
        targets = [t.strip() for t in rua.split(",") if t.strip()]
        if not targets or not all(t.startswith(("mailto:", "https:")) for t in targets):
            return [
                self.fail(
                    "TLS-RPT record has no valid rua=",
                    fix="Use rua=mailto:<address> or rua=https://<endpoint>.",
                    evidence=records,
                )
            ]
        return [self.passed("TLS-RPT reporting configured", evidence=records)]


# --------------------------------------------------------------------------- BIMI


class BimiCheck(BaseCheck):
    """BIMI record (informational)."""

    id = "email.bimi"
    group = _EMAIL
    title = "BIMI"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Report on the default BIMI record."""
        records = txt_records_with_prefix(ctx.dns, f"default._bimi.{ctx.domain}", "v=BIMI1")
        if not records:
            return [self.info("No BIMI record", "Optional. Requires DMARC at quarantine/reject.")]
        tags = parse_tag_list(records[0])
        logo = tags.get("l", "")
        if logo and not logo.lower().startswith("https://"):
            return [
                self.warn(
                    "BIMI logo URL is not HTTPS",
                    fix="Host the SVG logo over HTTPS.",
                    evidence=records[:1],
                )
            ]
        return [self.info("BIMI record present", evidence=records[:1])]


# --------------------------------------------------------------------------- Parked


class ParkedDomainCheck(BaseCheck):
    """Hardening for domains that do not receive mail."""

    id = "email.parked"
    group = _EMAIL
    title = "Non-sending domain hardening"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Recommend lock-down records when the domain has no MX."""
        mx = fetch_mx(ctx.dns, ctx.domain)
        if mx and not all(r.is_null for r in mx):
            return [self.info("Domain has MX records; not treated as parked")]
        spf = fetch_spf_records(ctx.dns, ctx.domain)
        dmarc = find_dmarc(ctx.dns, ctx.domain)
        spf_locked = len(spf) == 1 and " ".join(spf[0].lower().split()) == "v=spf1 -all"
        dmarc_locked = (
            len(dmarc.records) == 1 and dmarc.policy(parse_tag_list(dmarc.records[0])) == "reject"
        )
        if spf_locked and dmarc_locked:
            return [self.passed("No-mail domain is locked down (v=spf1 -all, p=reject)")]
        missing = []
        if not spf_locked:
            missing.append('TXT "v=spf1 -all"')
        if not dmarc_locked:
            missing.append(f'_dmarc.{ctx.domain} TXT "v=DMARC1; p=reject"')
        return [
            self.warn(
                "Domain has no MX but is not locked down against spoofing",
                "Domains that send no mail are still spoofable unless they say so.",
                "Publish: " + "; ".join(missing) + ".",
            )
        ]


EMAIL_CHECKS: tuple[type[BaseCheck], ...] = (
    SpfCheck,
    DmarcCheck,
    DkimCheck,
    MxCheck,
    MtaStsCheck,
    TlsRptCheck,
    BimiCheck,
    ParkedDomainCheck,
)
