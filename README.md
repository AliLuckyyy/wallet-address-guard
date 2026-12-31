# Wallet Address Guard

**Detect address-poisoning lookalikes before anyone sends to them.**

A zero-dependency Python library and CLI for community moderators, support
teams and anyone who publishes wallet addresses in Discord, Telegram or X.
It compares a candidate address against a book of addresses you already
trust, validates the address checksum, and explains the verdict in plain
language a moderator can paste into a thread.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## The attack this stops

Wallets and explorers truncate addresses to `0x5aAe...eAed`. An attacker
generates a lookalike address that shares the visible prefix and suffix,
sends a tiny transfer from it so it appears in the victim's history, and
waits. The next time the victim copies an address from history, they copy
the attacker's. The full strings differ in the middle nobody reads — and
the transfer is irreversible.

Checking "is this a valid address?" does not help: the lookalike *is*
valid. The only reliable question is "is this **exactly** an address I
already trust, and if not, does it merely *look* like one?" That is the
question this tool answers.

## Quick start

No installation or dependencies needed — Python 3.10+ standard library only:

```bash
git clone https://github.com/AliLuckyyy/wallet-address-guard
cd wallet-address-guard

# Check one address against your trusted book
python -m wallet_address_guard \
  0x5aae00000000000000000000000000000000eaed \
  --trusted examples/trusted.json
```

Real output:

```text
POISONING-SUSPECT [treasury-evm]  0x5aae00000000000000000000000000000000eaed
  Shares the first 6 and last 4 characters with trusted address 'treasury-evm' but differs in the middle. That is the address-poisoning signature: do not send to it unless you verified the full string through a separate channel.
```

Or install it as a package (`pip install .`) and use the
`wallet-address-guard` command anywhere.

## Scan a whole message

Moderators usually receive a pasted announcement, not a bare address.
`--scan` extracts every address-shaped string and checks each one:

```bash
python -m wallet_address_guard --scan - --trusted examples/trusted.json < announcement.txt
python examples/scan_message.py   # runnable demo
```

## The trusted book

A small JSON file you control — the project's official wallets, your own
cold wallet, payout addresses. Two shapes are accepted:

```json
[
  {"label": "treasury-evm", "address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"},
  {"label": "btc-cold-wallet", "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}
]
```

An invalid entry in the book is a hard error, never silently skipped: a
skipped trusted address would turn a real match into a false "unknown".

## Verdicts and exit codes

| Status | Meaning | Exit code |
| --- | --- | --- |
| `trusted` | Exact match with a book entry | 0 |
| `invalid` | Malformed, or checksum does not match | 1 |
| `poisoning-suspect` | Shares the visible prefix **and** suffix with a trusted address, differs in the middle | 2 |
| `near-miss` | Within 3 character edits of a trusted address | 2 |
| `unknown` | Valid, but not in the book — verify out-of-band | 3 |

Exit codes make it scriptable in bots and CI: a payout pipeline can refuse
to proceed on anything but `0`. Add `--json` for machine-readable output,
and `--edge N` if your wallet shows more than 4 leading/trailing characters.

## Supported address families

| Family | Validation |
| --- | --- |
| EVM (`0x...`) | EIP-55 mixed-case checksum, via a bundled pure-Python Keccak-256 |
| Bitcoin bech32 / bech32m (`bc1...`, `tb1...`) | BIP-173 / BIP-350 polymod checksum |
| Bitcoin legacy & P2SH (`1...`, `3...`) | Base58Check (double-SHA256) |
| Tron (`T...`) | Base58Check with the `0x41` prefix |
| Solana | Base58 decoding to exactly 32 bytes (Solana has no checksum) |

A broken checksum is reported as `invalid`, which catches single-character
mistypes and copy errors before they become lost funds.

## Python API

```python
from wallet_address_guard import load_trusted, check, scan_text

book = load_trusted("examples/trusted.json")

verdict = check("0x5aae00000000000000000000000000000000eaed", book)
print(verdict.status)        # "poisoning-suspect"
print(verdict.explanation)   # moderator-ready explanation

for verdict in scan_text(pasted_announcement, book):
    if verdict.status == "poisoning-suspect":
        alert_moderators(verdict)
```

## How it works

```text
wallet_address_guard/
├── keccak.py     Pure-Python Keccak-256 (EIP-55 needs Keccak, not NIST SHA3)
├── addresses.py  Classification + checksum validation per family
├── guard.py      Trusted-book comparison: exact / poisoning / near-miss
└── cli.py        CLI, JSON output, script-friendly exit codes
```

The poisoning rule is deliberately simple and explainable: same family,
shared prefix and suffix at least as long as what wallets display
(default 4), different middle. No ML model, no network calls, no API keys —
it runs offline inside a bot, a CI job or an air-gapped ops machine.

## Honest limitations

- It can only compare against addresses **you** put in the book. An
  `unknown` verdict means "not in your book", not "scam".
- Checksum validation proves the string is well-formed, not that the
  owner is who they claim to be. First contact with any address still
  needs out-of-band verification.
- Solana addresses carry no checksum, so a mistyped Solana address can
  still be "valid" — the trusted-book comparison is the protection there.

## Tests

20 unit tests cover published Keccak-256 and BIP-173 vectors, the EIP-55
specification example, Base58Check addresses, poisoning/near-miss/unknown
verdicts, message scanning and CLI exit codes:

```bash
python -m unittest discover -s tests -v
```

CI runs the suite on Python 3.10–3.13 and smoke-tests the CLI against the
poisoning example above.

## Why this exists

Built by a Web3 community manager who has watched address poisoning hit
real communities. Companion project:
[discord-scam-guard](https://github.com/AliLuckyyy/discord-scam-guard)
scores scam *messages*; this one guards the *addresses* inside them.

## License

MIT — use it in your community's tooling freely.
