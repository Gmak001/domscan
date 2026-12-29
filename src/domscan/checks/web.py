"""Well-known files: security.txt and robots.txt."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from domscan.checks.base import BaseCheck, CheckContext
from domscan.domain.errors import NetworkError
from domscan.domain.models import Finding, Group, Severity
from domscan.ports import HttpResponse

_WEB: Group = "web"
MAX_SECURITY_TXT_LINES = 500
EXPIRES_RECOMMENDED_MAX = timedelta(days=366)


def is_text_file(response: HttpResponse) -> bool:
    """200 response that is not an HTML soft-404 page."""
    if response.status != 200:
        return False
    content_type = (response.header("Content-Type") or "").lower()
    if "html" in content_type:
        return False
    return response.body.lstrip()[:1] != b"<"


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Parse RFC 9116 fields (lowercased names), ignoring comments and PGP armor."""
    lines = _strip_pgp(text.splitlines()[:MAX_SECURITY_TXT_LINES])
    fields: dict[str, list[str]] = {}
    for line in lines:
        if line.startswith("#"):
            continue
        name, sep, value = line.partition(":")
        if sep and name.strip() and " " not in name.strip():
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def _strip_pgp(lines: list[str]) -> list[str]:
    if not lines or not lines[0].startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        return lines
    body: list[str] = []
    in_body = False
    for line in lines[1:]:
        if line.startswith("-----BEGIN PGP SIGNATURE-----"):
            break
        if in_body:
            body.append(line[2:] if line.startswith("- ") else line)
        elif not line.strip():
            in_body = True
    return body


def parse_expires(value: str) -> datetime | None:
    """Parse an RFC 3339 timestamp; None if invalid or without a timezone."""
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


class SecurityTxtCheck(BaseCheck):
    """/.well-known/security.txt per RFC 9116."""

    id = "web.security_txt"
    group = _WEB
    title = "security.txt"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Fetch and validate security.txt."""
        url = f"https://{ctx.domain}/.well-known/security.txt"
        try:
            response = ctx.http.get(url)
        except NetworkError as exc:
            return [
                self.finding(Severity.ERROR, "security.txt could not be retrieved", f"{url}: {exc}")
            ]
        if not is_text_file(response):
            return [self._missing(url, f"HTTP {response.status}")]
        fields = parse_security_txt(response.text())
        findings = [self._contact(fields), self._expires(fields, ctx.clock.now())]
        return [f for f in findings if f is not None] or [
            self.passed("security.txt has Contact and a current Expires")
        ]

    def _missing(self, url: str, reason: str) -> Finding:
        return self.warn(
            "security.txt not found",
            f"{url}: {reason}. Researchers have no published way to report vulnerabilities.",
            "Publish /.well-known/security.txt with at least Contact: and Expires: fields "
            "(RFC 9116).",
        )

    def _contact(self, fields: dict[str, list[str]]) -> Finding | None:
        if fields.get("contact"):
            return None
        return self.fail(
            "security.txt has no Contact field",
            fix="Add Contact: mailto:security@<domain> or an https:// URL.",
        )

    def _expires(self, fields: dict[str, list[str]], now: datetime) -> Finding | None:
        values = fields.get("expires", [])
        if not values:
            return self.warn("security.txt has no Expires field", fix="Add Expires: within a year.")
        expires = parse_expires(values[0])
        if expires is None:
            return self.warn(
                f"security.txt Expires is not a valid timestamp: {values[0]!r}",
                fix="Use RFC 3339, e.g. Expires: 2027-01-01T00:00:00Z",
            )
        if expires <= now:
            return self.fail(
                f"security.txt expired on {expires:%Y-%m-%d}",
                "Researchers are told to treat an expired file as stale.",
                "Update the file and set a new Expires date within a year.",
            )
        if expires - now > EXPIRES_RECOMMENDED_MAX:
            return self.warn(
                "security.txt Expires is more than a year away",
                fix="RFC 9116 recommends an Expires value less than a year in the future.",
            )
        return None


class RobotsTxtCheck(BaseCheck):
    """robots.txt presence only."""

    id = "web.robots_txt"
    group = _WEB
    title = "robots.txt"

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Report whether robots.txt exists. Contents are not parsed or followed."""
        try:
            response = ctx.http.get(f"https://{ctx.domain}/robots.txt")
        except NetworkError as exc:
            return [self.info("robots.txt not retrieved", str(exc))]
        if is_text_file(response):
            return [
                self.info(
                    "robots.txt present",
                    "Remember it is public: do not list sensitive paths in it.",
                )
            ]
        return [self.info("robots.txt not present", f"HTTP {response.status}")]


WEB_CHECKS: tuple[type[BaseCheck], ...] = (SecurityTxtCheck, RobotsTxtCheck)
