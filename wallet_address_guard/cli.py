"""Command-line interface.

Exit codes are designed for scripts and moderator bots:

- ``0`` every checked address is trusted
- ``1`` at least one address is invalid
- ``2`` at least one address looks like address poisoning / a near miss
- ``3`` addresses are valid but none is in the trusted book
"""

from __future__ import annotations

import argparse
import json
import sys

from .guard import Verdict, check, load_trusted, scan_text

_EXIT = {"trusted": 0, "invalid": 1, "poisoning-suspect": 2,
         "near-miss": 2, "unknown": 3}
_PRIORITY = {"poisoning-suspect": 4, "near-miss": 3, "invalid": 2,
             "unknown": 1, "trusted": 0}


def _verdict_dict(verdict: Verdict) -> dict:
    return {
        "address": verdict.candidate.raw,
        "family": verdict.candidate.family,
        "valid": verdict.candidate.valid,
        "checksum": verdict.candidate.checksum,
        "status": verdict.status,
        "matched_label": verdict.matched_label,
        "shared_prefix": verdict.shared_prefix,
        "shared_suffix": verdict.shared_suffix,
        "explanation": verdict.explanation,
        **verdict.details,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wallet-address-guard",
        description="Detect address-poisoning lookalikes against a trusted "
                    "address book and validate address checksums.")
    parser.add_argument("addresses", nargs="*",
                        help="addresses to check (omit with --scan)")
    parser.add_argument("--trusted", required=True,
                        help="JSON trusted-address book (see examples/trusted.json)")
    parser.add_argument("--scan", metavar="TEXT",
                        help="extract and check every address inside this text "
                             "(use --scan - to read the message from stdin)")
    parser.add_argument("--edge", type=int, default=4,
                        help="visible prefix/suffix length wallets show (default 4)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    try:
        trusted = load_trusted(args.trusted)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: cannot load trusted book: {error}", file=sys.stderr)
        return 1

    if args.scan is not None:
        text = sys.stdin.read() if args.scan == "-" else args.scan
        verdicts = scan_text(text, trusted, edge=args.edge)
        if not verdicts:
            print("no address-shaped strings found", file=sys.stderr)
            return 3
    elif args.addresses:
        verdicts = [check(address, trusted, edge=args.edge)
                    for address in args.addresses]
    else:
        parser.error("give at least one address or use --scan")

    if args.json:
        print(json.dumps([_verdict_dict(v) for v in verdicts], indent=2))
    else:
        for verdict in verdicts:
            label = f" [{verdict.matched_label}]" if verdict.matched_label else ""
            print(f"{verdict.status.upper()}{label}  {verdict.candidate.raw}")
            print(f"  {verdict.explanation}")
    worst = max(verdicts, key=lambda v: _PRIORITY[v.status])
    return _EXIT[worst.status]


if __name__ == "__main__":
    raise SystemExit(main())
