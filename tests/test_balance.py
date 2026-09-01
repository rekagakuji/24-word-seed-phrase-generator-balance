"""Unit tests for mnemonic encoding, checksum validation and derivation."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest

from wordseed.core import (
    MnemonicError,
    checksum_valid,
    derive_addresses,
    entropy_to_mnemonic,
    load_wordlist,
    mnemonic_to_entropy,
    validate_mnemonic,
)


def _sample_wordlist() -> list:
    """Build a deterministic 2048 word wordlist for tests without a fixture file."""
    return ["word%04d" % index for index in range(2048)]


class WordlistTests(unittest.TestCase):
    def test_load_wordlist_rejects_incomplete_file(self) -> None:
        handle, path = tempfile.mkstemp(suffix=".txt")
        os.close(handle)
        try:
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("alpha\nbeta\ngamma\n")
            with self.assertRaises(MnemonicError):
                load_wordlist(path)
        finally:
            os.unlink(path)

    def test_load_wordlist_accepts_full_list(self) -> None:
        handle, path = tempfile.mkstemp(suffix=".txt")
        os.close(handle)
        try:
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("\n".join(_sample_wordlist()))
            words = load_wordlist(path)
            self.assertEqual(len(words), 2048)
            self.assertEqual(words[0], "word0000")
        finally:
            os.unlink(path)


class MnemonicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wordlist = _sample_wordlist()

    def test_round_trip_24_words(self) -> None:
        entropy = hashlib.sha256(b"twenty four word seed").digest()
        mnemonic = entropy_to_mnemonic(entropy, self.wordlist)
        self.assertEqual(len(mnemonic.split()), 24)
        self.assertEqual(mnemonic_to_entropy(mnemonic, self.wordlist), entropy)
        self.assertTrue(checksum_valid(mnemonic, self.wordlist))
        self.assertEqual(validate_mnemonic(mnemonic, self.wordlist), [])

    def test_round_trip_12_words(self) -> None:
        entropy = hashlib.sha256(b"twelve word seed").digest()[:16]
        mnemonic = entropy_to_mnemonic(entropy, self.wordlist)
        self.assertEqual(len(mnemonic.split()), 12)
        self.assertEqual(mnemonic_to_entropy(mnemonic, self.wordlist), entropy)

    def test_checksum_mismatch_is_reported(self) -> None:
        entropy = hashlib.sha256(b"checksum case").digest()
        mnemonic = entropy_to_mnemonic(entropy, self.wordlist)
        words = mnemonic.split()
        words[-1] = self.wordlist[(self.wordlist.index(words[-1]) + 1) % 2048]
        broken = " ".join(words)
        self.assertFalse(checksum_valid(broken, self.wordlist))
        self.assertIn("checksum mismatch", validate_mnemonic(broken, self.wordlist))

    def test_unknown_word_is_reported(self) -> None:
        mnemonic = " ".join(["word0000"] * 11 + ["notaword"])
        problems = validate_mnemonic(mnemonic, self.wordlist)
        self.assertTrue(any("unknown words" in problem for problem in problems))

    def test_derived_addresses_are_stable_and_distinct(self) -> None:
        entropy = hashlib.sha256(b"derive accounts").digest()
        mnemonic = entropy_to_mnemonic(entropy, self.wordlist)
        first = derive_addresses(mnemonic, count=2)
        second = derive_addresses(mnemonic, count=2)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)
        self.assertNotEqual(first[0]["btc"], first[1]["btc"])
        self.assertNotEqual(first[0]["eth"], first[1]["eth"])
        self.assertTrue(first[0]["eth"].startswith("0x"))
        self.assertEqual(len(first[0]["eth"]), 42)


if __name__ == "__main__":
    unittest.main()
