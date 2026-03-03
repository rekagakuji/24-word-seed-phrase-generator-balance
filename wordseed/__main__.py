"""Command line entry point for the 24 word seed phrase generator."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Dict, List, Optional, Sequence

from .core import (
    MnemonicError,
    WORD_COUNTS,
    checksum_valid,
    derive_addresses,
    entropy_to_mnemonic,
    load_wordlist,
    validate_mnemonic,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="word-seed-phrase",
        description="Generate BIP39 mnemonics, validate checksums and derive addresses.",
    )
    parser.add_argument("--wordlist", required=True, help="path to a 2048 word BIP39 wordlist")
    parser.add_argument("--words", type=int, default=24, choices=WORD_COUNTS, help="mnemonic length")
