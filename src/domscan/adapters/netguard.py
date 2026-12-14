"""SSRF protection: decide which resolved addresses may be connected to."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from domscan.domain.errors import BlockedAddressError, NetworkError
from domscan.ports import DnsResolver

_EXTRA_BLOCKED = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "100.64.0.0/10",  # carrier-grade NAT, includes Alibaba metadata 100.100.100.200
        "169.254.0.0/16",  # link-local, includes 169.254.169.254 cloud metadata
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "64:ff9b:1::/48",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",  # unique local, includes fd00:ec2::254 AWS metadata
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)
MAX_ADDRESSES = 8


def is_public_address(address: str) -> bool:
    """True only for globally routable unicast addresses.

    IPv4-mapped, NAT64 (64:ff9b::/96), 6to4 and Teredo addresses are judged
    by the IPv4 address they embed.
    """
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            return _ipv4_is_public(embedded)
        return _ipv6_is_public(ip)
    return _ipv4_is_public(ip)


def _ipv4_is_public(ip: ipaddress.IPv4Address) -> bool:
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    return not any(ip in net for net in _EXTRA_BLOCKED if net.version == 4)


def _ipv6_is_public(ip: ipaddress.IPv6Address) -> bool:
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_site_local:
        return False
    return not any(ip in net for net in _EXTRA_BLOCKED if net.version == 6)


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    if ip in ipaddress.ip_network("::/96"):  # deprecated IPv4-compatible
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


@dataclass(frozen=True)
class AddressPolicy:
    """Connection policy. ``allow_private`` disables the SSRF blocklist."""

    allow_private: bool = False

    def permits(self, address: str) -> bool:
        """True if connecting to ``address`` is allowed."""
        if self.allow_private:
            try:
                ipaddress.ip_address(address.split("%", 1)[0])
            except ValueError:
                return False
            return True
        return is_public_address(address)


def resolve_allowed(hostname: str, dns: DnsResolver, policy: AddressPolicy) -> list[str]:
    """Resolve ``hostname`` (A then AAAA) and return the addresses the policy permits.

    Raises :class:`BlockedAddressError` if addresses exist but none are
    permitted, and :class:`NetworkError` if the name has no addresses.
    """
    if _is_ip(hostname):
        candidates = [hostname]
    else:
        candidates = []
        for rtype in ("A", "AAAA"):
            candidates.extend(dns.resolve(hostname, rtype).records)
    if not candidates:
        raise NetworkError(f"{hostname} has no A or AAAA records")
    allowed = [a for a in candidates if policy.permits(a)]
    if not allowed:
        raise BlockedAddressError(
            f"refusing to connect to {hostname}: it resolves only to non-public addresses "
            f"({', '.join(candidates[:4])}); use --allow-private for internal hosts you own"
        )
    return allowed[:MAX_ADDRESSES]


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True
