"""Extract the fields the checks need from a DER X.509 certificate."""

from __future__ import annotations

from datetime import datetime, timezone

from domscan.domain import der
from domscan.ports import CertInfo

OID_COMMON_NAME = "2.5.4.3"
OID_SUBJECT_ALT_NAME = "2.5.29.17"
_TAG_VERSION = 0xA0
_TAG_EXTENSIONS = 0xA3
_TAG_DNS_NAME = 0x82
_STRING_TAGS = frozenset(
    {der.TAG_UTF8_STRING, der.TAG_PRINTABLE_STRING, der.TAG_IA5_STRING, 0x14, 0x1E}
)
MAX_DNS_NAMES = 500


def parse_certificate(data: bytes) -> CertInfo:
    """Parse a DER certificate. Raises ValueError if it is malformed."""
    cert = der.parse_single(data).children()
    if len(cert) != 3 or cert[0].tag != der.TAG_SEQUENCE:
        raise ValueError("not an X.509 certificate")
    tbs = cert[0].children()
    if tbs and tbs[0].tag == _TAG_VERSION:
        tbs = tbs[1:]
    if len(tbs) < 6:
        raise ValueError("truncated TBSCertificate")
    issuer, validity, subject = tbs[2], tbs[3], tbs[4]
    not_before, not_after = (_parse_time(t) for t in validity.children()[:2])
    return CertInfo(
        subject_cn=_common_name(subject),
        issuer_cn=_common_name(issuer),
        dns_names=_dns_names(tbs[6:]),
        not_before=not_before,
        not_after=not_after,
    )


def _common_name(name: der.Element) -> str | None:
    for rdn in name.children():
        for attribute in rdn.children():
            parts = attribute.children()
            if (
                len(parts) == 2
                and der.decode_oid(parts[0].value) == OID_COMMON_NAME
                and parts[1].tag in _STRING_TAGS
            ):
                return _decode_string(parts[1])
    return None


def _decode_string(element: der.Element) -> str:
    if element.tag == 0x1E:
        return element.value.decode("utf-16-be", errors="replace")
    return element.value.decode("utf-8", errors="replace")


def _dns_names(optional: list[der.Element]) -> tuple[str, ...]:
    for element in optional:
        if element.tag != _TAG_EXTENSIONS:
            continue
        for extension in der.parse_single(element.value).children():
            parts = extension.children()
            if parts and der.decode_oid(parts[0].value) == OID_SUBJECT_ALT_NAME:
                names = der.parse_single(parts[-1].value).children()
                return tuple(
                    n.value.decode("ascii", errors="replace")
                    for n in names[:MAX_DNS_NAMES]
                    if n.tag == _TAG_DNS_NAME
                )
    return ()


def _parse_time(element: der.Element) -> datetime:
    text = element.value.decode("ascii", errors="replace")
    if element.tag == der.TAG_UTC_TIME:
        fmt = "%y%m%d%H%M%SZ"
    elif element.tag == der.TAG_GENERALIZED_TIME:
        fmt = "%Y%m%d%H%M%SZ"
    else:
        raise ValueError("unexpected time encoding")
    try:
        return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f"invalid certificate time {text!r}") from exc
