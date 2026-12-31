import json
import tempfile
import unittest
from pathlib import Path

from wallet_address_guard import check, classify, load_trusted, scan_text
from wallet_address_guard.cli import main
from wallet_address_guard.keccak import keccak256

# EIP-55 specification example.
EVM_TRUSTED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
# Same visible edges (0x5aae ... eaed), different middle: the poisoning shape.
EVM_POISON = "0x5aae" + "0" * 32 + "eaed"
BTC_BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"  # BIP-173 example
BTC_LEGACY = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"  # genesis-block address
TRON_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"  # USDT contract on Tron
SOL_SYSTEM = "11111111111111111111111111111111"  # Solana system program
SOL_WSOL = "So11111111111111111111111111111111111111112"  # wrapped SOL mint


def make_book(entries):
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(entries, handle)
    handle.close()
    return load_trusted(handle.name), handle.name


class KeccakTests(unittest.TestCase):
    def test_empty_string_vector(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_abc_vector(self):
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

    def test_long_input_spans_multiple_blocks(self):
        # 200 bytes > 136-byte rate; digest must still be 32 bytes and stable.
        digest = keccak256(b"a" * 200)
        self.assertEqual(len(digest), 32)
        self.assertEqual(digest, keccak256(b"a" * 200))
        self.assertNotEqual(digest, keccak256(b"a" * 199))


class ClassifyTests(unittest.TestCase):
    def test_eip55_valid_checksum(self):
        info = classify(EVM_TRUSTED)
        self.assertTrue(info.valid)
        self.assertEqual(info.family, "evm")
        self.assertEqual(info.checksum, "valid")

    def test_evm_lowercase_has_no_checksum_but_is_valid(self):
        info = classify(EVM_TRUSTED.lower())
        self.assertTrue(info.valid)
        self.assertEqual(info.checksum, "absent")

    def test_evm_broken_checksum_is_invalid(self):
        broken = "0x5aaEb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        info = classify(broken)
        self.assertFalse(info.valid)
        self.assertEqual(info.checksum, "invalid")

    def test_bech32_valid_and_corrupted(self):
        self.assertTrue(classify(BTC_BECH32).valid)
        corrupted = BTC_BECH32[:-1] + "5"
        self.assertFalse(classify(corrupted).valid)

    def test_bitcoin_legacy_base58check(self):
        info = classify(BTC_LEGACY)
        self.assertTrue(info.valid)
        self.assertEqual(info.family, "bitcoin-base58")

    def test_tron_base58check(self):
        info = classify(TRON_USDT)
        self.assertTrue(info.valid)
        self.assertEqual(info.family, "tron")

    def test_solana_decodes_to_32_bytes(self):
        for address in (SOL_SYSTEM, SOL_WSOL):
            info = classify(address)
            self.assertTrue(info.valid, address)
            self.assertEqual(info.family, "solana")

    def test_garbage_is_unknown(self):
        info = classify("not an address")
        self.assertFalse(info.valid)
        self.assertEqual(info.family, "unknown")


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.book, self.book_path = make_book(
            [{"label": "treasury", "address": EVM_TRUSTED},
             {"label": "btc-cold", "address": BTC_BECH32}])

    def test_exact_match_is_trusted_case_insensitively_for_evm(self):
        verdict = check(EVM_TRUSTED.lower(), self.book)
        self.assertEqual(verdict.status, "trusted")
        self.assertEqual(verdict.matched_label, "treasury")

    def test_poisoning_lookalike_is_flagged(self):
        verdict = check(EVM_POISON, self.book)
        self.assertEqual(verdict.status, "poisoning-suspect")
        self.assertEqual(verdict.matched_label, "treasury")
        self.assertGreaterEqual(verdict.shared_prefix, 4)
        self.assertGreaterEqual(verdict.shared_suffix, 4)

    def test_unrelated_valid_address_is_unknown(self):
        verdict = check(TRON_USDT, self.book)
        self.assertEqual(verdict.status, "unknown")

    def test_invalid_address_short_circuits(self):
        verdict = check("0x1234", self.book)
        self.assertEqual(verdict.status, "invalid")

    def test_edge_parameter_controls_sensitivity(self):
        # With an unrealistic 8-char edge requirement the same lookalike
        # no longer matches the signature (its edges only share 6/4).
        verdict = check(EVM_POISON, self.book, edge=8)
        self.assertNotEqual(verdict.status, "poisoning-suspect")

    def test_scan_text_finds_trusted_and_poison_in_one_message(self):
        message = (f"Send prizes to {EVM_TRUSTED} only. "
                   f"Ignore copies like {EVM_POISON} that appeared in history.")
        statuses = [v.status for v in scan_text(message, self.book)]
        self.assertEqual(statuses, ["trusted", "poisoning-suspect"])

    def test_mapping_style_book_and_invalid_entry_raises(self):
        book, _ = make_book({"treasury": EVM_TRUSTED})
        self.assertEqual(book[0].label, "treasury")
        with self.assertRaises(ValueError):
            make_book([{"label": "bad", "address": "0x1234"}])


class CliTests(unittest.TestCase):
    def setUp(self):
        _, self.book_path = make_book(
            [{"label": "treasury", "address": EVM_TRUSTED}])

    def test_exit_codes(self):
        self.assertEqual(main([EVM_TRUSTED, "--trusted", self.book_path]), 0)
        self.assertEqual(main([EVM_POISON, "--trusted", self.book_path]), 2)
        self.assertEqual(main([TRON_USDT, "--trusted", self.book_path]), 3)
        self.assertEqual(main(["0x1234", "--trusted", self.book_path]), 1)

    def test_missing_book_is_an_error_not_a_pass(self):
        missing = str(Path(tempfile.gettempdir()) / "no-such-book.json")
        self.assertEqual(main([EVM_TRUSTED, "--trusted", missing]), 1)


if __name__ == "__main__":
    unittest.main()
