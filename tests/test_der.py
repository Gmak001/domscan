from __future__ import annotations

import base64
from pathlib import Path

import pytest

from domscan.domain import der

DATA = Path(__file__).parent / "data"


def _key(name: str) -> bytes:
    return base64.b64decode((DATA / name).read_text().strip())


@pytest.mark.parametrize(("name", "bits"), [("dkim_rsa1024.b64", 1024), ("dkim_rsa2048.b64", 2048)])
def test_rsa_modulus_bits_spki(name: str, bits: int) -> None:
    assert der.rsa_modulus_bits(_key(name)) == bits


def test_rsa_modulus_bits_pkcs1() -> None:
    spki = der.parse_single(_key("dkim_rsa2048.b64")).children()
    pkcs1 = spki[1].value[1:]
    assert der.rsa_modulus_bits(pkcs1) == 2048


def test_non_rsa_key_returns_none() -> None:
    assert der.rsa_modulus_bits(_key("dkim_ed25519_spki.b64")) is None


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"\x30",
        b"\x30\x05\x02\x01",
        b"\x30\x85\x00\x00\x00\x00\x01",
        b"\x30\x80",
        b"\x1f\x01\x00",
        b"\x02\x01\x01",
        b"\x30\x03\x02\x01\x01\x00",
        b"\x30\x04\x30\x00\x03\x00",
    ],
)
def test_malformed_der_raises_value_error(blob: bytes) -> None:
    with pytest.raises(ValueError):
        der.rsa_modulus_bits(blob)


def test_decode_oid() -> None:
    assert der.decode_oid(bytes.fromhex("2a864886f70d010101")) == der.RSA_ENCRYPTION_OID
    assert der.decode_oid(bytes.fromhex("550403")) == "2.5.4.3"
    with pytest.raises(ValueError):
        der.decode_oid(b"")


def test_long_form_length() -> None:
    payload = b"\x04\x81\x80" + b"a" * 128
    element, end = der.parse_one(payload)
    assert element.tag == der.TAG_OCTET_STRING
    assert len(element.value) == 128
    assert end == len(payload)
