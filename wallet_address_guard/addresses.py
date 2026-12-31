"""Address classification and checksum validation, dependency-free.

Supported families:

- EVM (``0x`` + 40 hex) with EIP-55 mixed-case checksum validation.
- Bitcoin bech32 (``bc1...`` / ``tb1...``) with BIP-173 checksum.
- Bitcoin legacy / P2SH and Tron via Base58Check (double-SHA256).
- Solana (Base58 decoding to exactly 32 bytes; no checksum exists).

Validation answers "is this string a well-formed address?" only. It says
nothing about who owns the address — that is what the trusted-address
comparison in :mod:`wallet_address_guard.guard` is for.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .keccak import keccak256

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {char: i for i, char in enumerate(BASE58_ALPHABET)}

_EVM_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BECH32_RE = re.compile(r"^(bc|tb)1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$", re.I)
_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]+$")


@dataclass(frozen=True)
class AddressInfo:
    raw: str
    family: str  # "evm" | "bitcoin-bech32" | "bitcoin-base58" | "tron" | "solana" | "unknown"
    valid: bool
    checksum: str  # "valid" | "invalid" | "absent" | "not-applicable"
    normalised: str  # canonical form used for comparisons
    reason: str


def base58_decode(text: str) -> bytes | None:
    if not text or not _BASE58_RE.match(text):
        return None
    number = 0
    for char in text:
        number = number * 58 + _BASE58_INDEX[char]
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_ones = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_ones + body


def _base58check_payload(text: str) -> bytes | None:
    decoded = base58_decode(text)
    if decoded is None or len(decoded) < 5:
        return None
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return payload if checksum == expected else None


def eip55_checksum_address(address: str) -> str:
    """Return the EIP-55 checksummed form of an EVM address."""
    lower = address.lower().removeprefix("0x")
    digest = keccak256(lower.encode("ascii")).hex()
    checksummed = "".join(
        char.upper() if char in "abcdef" and int(digest[i], 16) >= 8 else char
        for i, char in enumerate(lower)
    )
    return "0x" + checksummed


def _classify_evm(raw: str) -> AddressInfo:
    body = raw[2:]
    normalised = "0x" + body.lower()
    if body == body.lower() or body == body.upper():
        return AddressInfo(raw, "evm", True, "absent", normalised,
                           "well-formed EVM address without an EIP-55 checksum")
    if raw == eip55_checksum_address(raw):
        return AddressInfo(raw, "evm", True, "valid", normalised,
                           "EIP-55 checksum matches")
    return AddressInfo(raw, "evm", False, "invalid", normalised,
                       "mixed-case EVM address whose EIP-55 checksum does not match; "
                       "at least one character was probably altered or mistyped")


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _classify_bech32(raw: str) -> AddressInfo:
    lower = raw.lower()
    hrp, _, data_part = lower.rpartition("1")
    if raw != lower and raw != raw.upper():
        return AddressInfo(raw, "bitcoin-bech32", False, "invalid", lower,
                           "bech32 addresses must be all lower-case or all upper-case")
    data = [_BECH32_CHARSET.find(char) for char in data_part]
    hrp_expanded = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    # BIP-173 checksum constant is 1; BIP-350 (bech32m, taproot) is 0x2bc830a3.
    polymod = _bech32_polymod(hrp_expanded + data)
    if polymod in (1, 0x2BC830A3):
        kind = "bech32" if polymod == 1 else "bech32m"
        return AddressInfo(raw, "bitcoin-bech32", True, "valid", lower,
                           f"{kind} checksum matches")
    return AddressInfo(raw, "bitcoin-bech32", False, "invalid", lower,
                       "bech32 checksum does not match")


def classify(address: str) -> AddressInfo:
    """Classify one address string and validate its checksum if it has one."""
    raw = address.strip()
    if _EVM_RE.match(raw):
        return _classify_evm(raw)
    if _BECH32_RE.match(raw):
        return _classify_bech32(raw)
    if _BASE58_RE.match(raw):
        payload = _base58check_payload(raw)
        if payload is not None and len(payload) == 21 and payload[0] in (0x00, 0x05):
            return AddressInfo(raw, "bitcoin-base58", True, "valid", raw,
                               "Base58Check checksum matches (Bitcoin P2PKH/P2SH)")
        if payload is not None and len(payload) == 21 and payload[0] == 0x41:
            return AddressInfo(raw, "tron", True, "valid", raw,
                               "Base58Check checksum matches (Tron)")
        decoded = base58_decode(raw)
        if decoded is not None and len(decoded) == 32 and 32 <= len(raw) <= 44:
            return AddressInfo(raw, "solana", True, "not-applicable", raw,
                               "decodes to 32 bytes (Solana has no address checksum)")
        if raw.startswith(("1", "3", "T")) and 26 <= len(raw) <= 35:
            family = "tron" if raw.startswith("T") else "bitcoin-base58"
            return AddressInfo(raw, family, False, "invalid", raw,
                               "looks like a Base58Check address but the checksum "
                               "does not match")
    return AddressInfo(raw, "unknown", False, "not-applicable", raw,
                       "does not match any supported address format")
