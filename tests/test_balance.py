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


