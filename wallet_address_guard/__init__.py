"""Wallet Address Guard: address-poisoning detection for communities."""

from .addresses import AddressInfo, classify, eip55_checksum_address
from .guard import TrustedEntry, Verdict, check, load_trusted, scan_text

__version__ = "0.1.0"
__all__ = [
    "AddressInfo", "TrustedEntry", "Verdict", "__version__",
    "check", "classify", "eip55_checksum_address", "load_trusted", "scan_text",
]
