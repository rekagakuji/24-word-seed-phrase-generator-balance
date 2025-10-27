"""Core BIP39 logic: wordlist handling, mnemonic encoding and address derivation.

The module is deliberately dependency free. Address derivation uses a compact
Keccak-f[1600] sponge so that Ethereum style addresses can be produced without
third party libraries, while Bitcoin style addresses use a double SHA-256
checksum over a Base58 payload.
"""

from __future__ import annotations

import hashlib
import hmac
import unicodedata
from typing import Dict, List, Sequence

ENTROPY_BITS = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}
WORD_COUNTS = tuple(sorted(ENTROPY_BITS))

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BTC_VERSION = 0
_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


