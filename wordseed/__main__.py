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


