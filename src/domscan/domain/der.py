"""Minimal, bounds-checked DER reader.

Enough to walk X.509 certificates and RSA public keys. Every malformed input
raises ``ValueError``; nothing here allocates more than the input size.
"""

from __future__ import annotations

from dataclasses import dataclass

TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_PRINTABLE_STRING = 0x13
TAG_IA5_STRING = 0x16
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_SEQUENCE = 0x30
TAG_SET = 0x31

RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1"
_MAX_LENGTH_OCTETS = 4


@dataclass(frozen=True)
class Element:
    """One DER TLV: tag byte and raw value bytes."""

    tag: int
    value: bytes

    def children(self) -> list[Element]:
        """Parse the value as a sequence of TLVs (for constructed types)."""
        return parse_all(self.value)


def parse_one(data: bytes, offset: int = 0) -> tuple[Element, int]:
    """Parse the TLV at ``offset``; return it and the offset just past it."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER header")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte DER tags are not supported")
    first = data[offset + 1]
    position = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > _MAX_LENGTH_OCTETS:
            raise ValueError("unsupported DER length encoding")
        if position + count > len(data):
            raise ValueError("truncated DER length")
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    end = position + length
    if end > len(data):
        raise ValueError("DER value runs past end of input")
    return Element(tag, data[position:end]), end


def parse_all(data: bytes) -> list[Element]:
    """Parse consecutive TLVs filling ``data`` exactly."""
    elements: list[Element] = []
    offset = 0
    while offset < len(data):
        element, offset = parse_one(data, offset)
        elements.append(element)
    return elements


def parse_single(data: bytes) -> Element:
    """Parse ``data`` that must contain exactly one TLV."""
    element, end = parse_one(data)
    if end != len(data):
        raise ValueError("trailing bytes after DER element")
    return element


def decode_oid(value: bytes) -> str:
    """Decode an OBJECT IDENTIFIER value to dotted form."""
    if not value:
        raise ValueError("empty OID")
    first = value[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(current)
            current = 0
    return ".".join(str(p) for p in parts)


def rsa_modulus_bits(key_der: bytes) -> int | None:
    """Return the RSA modulus size of a public key, or None if it is not RSA.

    Accepts SubjectPublicKeyInfo and bare PKCS#1 RSAPublicKey encodings.
    """
    top = parse_single(key_der)
    if top.tag != TAG_SEQUENCE:
        raise ValueError("public key is not a DER SEQUENCE")
    parts = top.children()
    if parts and parts[0].tag == TAG_INTEGER:
        return _integer_bits(parts[0].value)
    if len(parts) != 2 or parts[0].tag != TAG_SEQUENCE or parts[1].tag != TAG_BIT_STRING:
        raise ValueError("not a SubjectPublicKeyInfo structure")
    algorithm = parts[0].children()
    if not algorithm or algorithm[0].tag != TAG_OID:
        raise ValueError("missing algorithm identifier")
    if decode_oid(algorithm[0].value) != RSA_ENCRYPTION_OID:
        return None
    bits = parts[1].value
    if not bits or bits[0] != 0:
        raise ValueError("unexpected BIT STRING padding")
    rsa_key = parse_single(bits[1:]).children()
    if not rsa_key or rsa_key[0].tag != TAG_INTEGER:
        raise ValueError("malformed RSAPublicKey")
    return _integer_bits(rsa_key[0].value)


def _integer_bits(value: bytes) -> int:
    return int.from_bytes(value, "big").bit_length()
