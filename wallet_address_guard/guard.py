"""Trusted-address comparison: the address-poisoning detector.

Address poisoning works because wallets and explorers truncate addresses
to something like ``0x5aAe...eAed``. An attacker generates a lookalike
address sharing the visible prefix and suffix, sends a tiny transfer from
it so it lands in the victim's history, and waits for the victim to copy
the wrong entry. The full strings differ in the middle nobody reads.

This module compares a candidate against a book of addresses the user
already trusts and flags the poisoning signature explicitly: same family,
same visible edges, different middle.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .addresses import AddressInfo, classify

# Candidate extraction for pasted messages. Deliberately permissive: every
# hit is classified afterwards, so false candidates are reported as invalid
# rather than silently dropped.
_CANDIDATE_RE = re.compile(
    r"0x[0-9a-fA-F]{40}"
    r"|(?:bc|tb)1[qpzry9x8gf2tvdw0s3jn54khce6mua7lQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{11,71}"
    r"|[1-9A-HJ-NP-Za-km-z]{26,44}"
)


@dataclass(frozen=True)
class TrustedEntry:
    label: str
    address: str
    info: AddressInfo


@dataclass(frozen=True)
class Verdict:
    candidate: AddressInfo
    status: str  # "trusted" | "poisoning-suspect" | "near-miss" | "unknown" | "invalid"
    matched_label: str | None
    shared_prefix: int
    shared_suffix: int
    explanation: str
    details: dict = field(default_factory=dict)


def load_trusted(path: str | Path) -> list[TrustedEntry]:
    """Load a trusted-address book from JSON.

    Accepts either a list of ``{"label": ..., "address": ...}`` objects or
    a plain ``{label: address}`` mapping. Invalid entries raise, because a
    silently skipped trusted address would turn a real match into an
    "unknown" verdict.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    pairs: list[tuple[str, str]] = []
    if isinstance(data, dict):
        pairs = [(str(label), str(address)) for label, address in data.items()]
    elif isinstance(data, list):
        pairs = [(str(item["label"]), str(item["address"])) for item in data]
    else:
        raise ValueError("trusted file must be a JSON object or a list of entries")
    entries = []
    for label, address in pairs:
        info = classify(address)
        if not info.valid:
            raise ValueError(f"trusted entry {label!r} is not a valid address: {info.reason}")
        entries.append(TrustedEntry(label, address, info))
    return entries


def _shared_edges(a: str, b: str) -> tuple[int, int]:
    prefix = 0
    while prefix < min(len(a), len(b)) and a[prefix] == b[prefix]:
        prefix += 1
    suffix = 0
    while (suffix < min(len(a), len(b)) - prefix
           and a[-1 - suffix] == b[-1 - suffix]):
        suffix += 1
    return prefix, suffix


def _edit_distance(a: str, b: str, cap: int = 4) -> int:
    """Levenshtein distance, early-exiting above ``cap`` (returns cap+1)."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (char_a != char_b)))
        if min(current) > cap:
            return cap + 1
        previous = current
    return previous[-1]


def check(candidate: str, trusted: list[TrustedEntry],
          edge: int = 4) -> Verdict:
    """Check one candidate address against the trusted book.

    ``edge`` is how many leading/trailing characters a wallet typically
    shows (4 by default). A candidate sharing at least that much of both
    edges with a trusted address, without being that address, carries the
    poisoning signature.
    """
    info = classify(candidate)
    if not info.valid:
        return Verdict(info, "invalid", None, 0, 0,
                       f"Not a usable address: {info.reason}.")
    best: tuple[int, int, TrustedEntry] | None = None
    for entry in trusted:
        if entry.info.family != info.family:
            continue
        if entry.info.normalised == info.normalised:
            return Verdict(info, "trusted", entry.label, len(info.normalised),
                           len(info.normalised),
                           f"Exact match with trusted address {entry.label!r}.")
        prefix, suffix = _shared_edges(info.normalised, entry.info.normalised)
        if best is None or prefix + suffix > best[0] + best[1]:
            best = (prefix, suffix, entry)
    if best is not None:
        prefix, suffix, entry = best
        if prefix >= edge and suffix >= edge:
            return Verdict(
                info, "poisoning-suspect", entry.label, prefix, suffix,
                f"Shares the first {prefix} and last {suffix} characters with "
                f"trusted address {entry.label!r} but differs in the middle. "
                "That is the address-poisoning signature: do not send to it "
                "unless you verified the full string through a separate channel.",
                {"trusted_address": entry.address})
        distance = _edit_distance(info.normalised, entry.info.normalised)
        if distance <= 3:
            return Verdict(
                info, "near-miss", entry.label, prefix, suffix,
                f"Only {distance} character edit(s) away from trusted address "
                f"{entry.label!r}. Likely a mistype or a crafted lookalike.",
                {"trusted_address": entry.address, "edit_distance": distance})
    return Verdict(info, "unknown", None, 0, 0,
                   "Valid address, but it is not in the trusted book. Verify it "
                   "through a separate channel before sending anything of value.")


def scan_text(text: str, trusted: list[TrustedEntry],
              edge: int = 4) -> list[Verdict]:
    """Extract every address-shaped string from a message and check each."""
    seen: set[str] = set()
    verdicts = []
    for match in _CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        if candidate in seen:
            continue
        seen.add(candidate)
        verdicts.append(check(candidate, trusted, edge=edge))
    return verdicts
