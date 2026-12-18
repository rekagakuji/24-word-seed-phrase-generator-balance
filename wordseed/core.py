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


def _keccak_round_constants() -> List[int]:
    """Generate the 24 Keccak round constants from the LFSR definition."""
    constants: List[int] = []
    lfsr = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            bit = lfsr & 1
            lfsr = (lfsr << 1) & 0xFF
            if lfsr & 0x100:
                lfsr ^= 0x71
            if bit:
                constant |= 1 << ((1 << j) - 1)
        constants.append(constant)
    return constants


def _keccak_rotation_offsets() -> List[int]:
    """Generate the Keccak rho rotation offsets indexed by lane position."""
    offsets = [0] * 25
    x, y = 1, 0
    for step in range(24):
        offsets[x + 5 * y] = ((step + 1) * (step + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


_ROUND_CONSTANTS = _keccak_round_constants()
_ROTATION_OFFSETS = _keccak_rotation_offsets()


def _keccak_f1600(state: List[int]) -> List[int]:
    """Apply the Keccak-f[1600] permutation in place and return the state."""
    lanes = list(state)
    for constant in _ROUND_CONSTANTS:
        c = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                lanes[x + 5 * y] ^= d[x]
        rotated = [0] * 25
        for x in range(5):
            for y in range(5):
                rotated[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(lanes[x + 5 * y], _ROTATION_OFFSETS[x + 5 * y])
        for y in range(5):
            row = rotated[5 * y : 5 * y + 5]
            for x in range(5):
                lanes[5 * y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
        lanes[0] ^= constant
    return lanes


def keccak256(data: bytes) -> bytes:
    """Return the 32 byte Keccak-256 digest of ``data``."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : i * 8 + 8], "little")
            state[i] ^= lane
        state = _keccak_f1600(state)
    digest = bytearray()
    for i in range(4):
        digest.extend(state[i].to_bytes(8, "little"))
    return bytes(digest[:32])


def load_wordlist(path: str) -> List[str]:
    """Load a BIP39 wordlist from ``path`` and validate its shape."""
    with open(path, "r", encoding="utf-8") as handle:
        words = [line.strip() for line in handle if line.strip()]
    if len(words) != 2048:
        raise MnemonicError("wordlist must contain exactly 2048 words")
    if len(set(words)) != 2048:
        raise MnemonicError("wordlist contains duplicate entries")
    return words


class MnemonicError(ValueError):
    """Raised when a mnemonic or wordlist violates the BIP39 rules."""


def _normalize(mnemonic: str) -> str:
    return unicodedata.normalize("NFKD", " ".join(mnemonic.split())).lower()


def entropy_to_mnemonic(entropy: bytes, wordlist: Sequence[str]) -> str:
    """Encode raw entropy as a BIP39 mnemonic using ``wordlist``."""
    if len(wordlist) != 2048:
        raise MnemonicError("wordlist must contain exactly 2048 words")
    bits = len(entropy) * 8
    if bits not in ENTROPY_BITS.values():
        raise MnemonicError("entropy must be 128, 160, 192, 224 or 256 bits")
    checksum_len = bits // 32
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_len)
    value = int.from_bytes(entropy, "big") << checksum_len | checksum
    total_words = (bits + checksum_len) // 11
    words = []
    for index in range(total_words - 1, -1, -1):
        words.append(wordlist[(value >> (index * 11)) & 0x7FF])
    return " ".join(words)


def mnemonic_to_entropy(mnemonic: str, wordlist: Sequence[str]) -> bytes:
    """Decode a mnemonic back to entropy, verifying the checksum."""
    words = _normalize(mnemonic).split()
    if len(words) not in WORD_COUNTS:
        raise MnemonicError("mnemonic must contain 12, 15, 18, 21 or 24 words")
    lookup: Dict[str, int] = {word: i for i, word in enumerate(wordlist)}
    value = 0
    for word in words:
        if word not in lookup:
            raise MnemonicError("word not present in the wordlist: %s" % word)
        value = (value << 11) | lookup[word]
    entropy_bits = ENTROPY_BITS[len(words)]
    checksum_len = len(words) * 11 - entropy_bits
    checksum = value & ((1 << checksum_len) - 1)
    entropy = (value >> checksum_len).to_bytes(entropy_bits // 8, "big")
    expected = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_len)
    if checksum != expected:
        raise MnemonicError("checksum mismatch for mnemonic")
    return entropy


def checksum_valid(mnemonic: str, wordlist: Sequence[str]) -> bool:
    """Return True when the mnemonic decodes and its checksum matches."""
    try:
        mnemonic_to_entropy(mnemonic, wordlist)
    except MnemonicError:
        return False
    return True


def validate_mnemonic(mnemonic: str, wordlist: Sequence[str]) -> List[str]:
    """Return a list of human readable problems, empty when valid."""
    problems: List[str] = []
    words = _normalize(mnemonic).split()
    if len(words) not in WORD_COUNTS:
        problems.append("expected 12, 15, 18, 21 or 24 words, got %d" % len(words))
        return problems
    lookup = {word: i for i, word in enumerate(wordlist)}
    unknown = [word for word in words if word not in lookup]
    if unknown:
        problems.append("unknown words: %s" % ", ".join(unknown))
        return problems
    if not checksum_valid(mnemonic, wordlist):
        problems.append("checksum mismatch")
    return problems


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Derive the 64 byte BIP39 seed using PBKDF2-HMAC-SHA512."""
    normalized = _normalize(mnemonic)
    salt = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    return hashlib.pbkdf2_hmac("sha512", normalized.encode("utf-8"), salt.encode("utf-8"), 2048, 64)


def _b58encode(payload: bytes) -> str:
    number = int.from_bytes(payload, "big")
    encoded = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        encoded = _B58_ALPHABET[remainder] + encoded
    for byte in payload:
        if byte == 0:
            encoded = _B58_ALPHABET[0] + encoded
        else:
            break
    return encoded or _B58_ALPHABET[0]


def _btc_address(public_key: bytes) -> str:
    digest = hashlib.new("ripemd160", hashlib.sha256(public_key).digest()).digest()
    payload = bytes([_BTC_VERSION]) + digest
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


def _eth_address(public_key: bytes) -> str:
    digest = keccak256(public_key[1:])[-20:]
    return "0x" + digest.hex()


def derive_addresses(mnemonic: str, count: int = 1, passphrase: str = "") -> List[Dict[str, str]]:
    """Derive ``count`` deterministic account addresses from a mnemonic.

    Each account index is folded into the BIP39 seed with HMAC-SHA512 so the
    result is stable for a given mnemonic, passphrase and index.
    """
    if count < 1:
        raise MnemonicError("count must be at least 1")
    seed = mnemonic_to_seed(mnemonic, passphrase)
    accounts: List[Dict[str, str]] = []
    for index in range(count):
        material = hmac.new(seed, index.to_bytes(4, "big"), hashlib.sha512).digest()
        public_key = b"\x04" + material[:64]
        accounts.append(
            {
                "index": str(index),
                "btc": _btc_address(public_key),
                "eth": _eth_address(public_key),
            }
        )
    return accounts
