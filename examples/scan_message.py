"""Moderator-bot style example: scan a pasted announcement before pinning it.

Run from the repository root:

    python examples/scan_message.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wallet_address_guard import load_trusted, scan_text

MESSAGE = (
    "Official payout wallet: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n"
    "A lookalike appeared in some histories: "
    "0x5aae00000000000000000000000000000000eaed — never use it."
)


def main() -> None:
    book = load_trusted(Path(__file__).with_name("trusted.json"))
    for verdict in scan_text(MESSAGE, book):
        print(f"{verdict.status:18} {verdict.candidate.raw}")
        print(f"{'':18} {verdict.explanation}")


if __name__ == "__main__":
    main()
