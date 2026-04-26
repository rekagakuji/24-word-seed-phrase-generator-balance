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
    parser.add_argument("--entropy", help="hex encoded entropy to encode as a mnemonic")
    parser.add_argument("--validate", help="mnemonic to validate")
    parser.add_argument("--derive", help="mnemonic to derive addresses from")
    parser.add_argument("--count", type=int, default=1, help="number of addresses to derive")
    parser.add_argument("--passphrase", default="", help="optional BIP39 passphrase")
    parser.add_argument("--balances", help="JSON file mapping address to integer balance")
    parser.add_argument("--json", action="store_true", help="emit machine readable output")
    return parser


def _load_balances(path: Optional[str]) -> Dict[str, int]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise MnemonicError("balances file must contain a JSON object")
    balances: Dict[str, int] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, int):
            raise MnemonicError("balances must map address strings to integers")
        balances[key] = value
    return balances


def _attach_balances(accounts: List[Dict[str, str]], balances: Dict[str, int]) -> List[Dict[str, str]]:
    enriched: List[Dict[str, str]] = []
    for account in accounts:
        entry = dict(account)
        entry["btc_balance"] = str(balances.get(account["btc"], 0))
        entry["eth_balance"] = str(balances.get(account["eth"], 0))
        enriched.append(entry)
    return enriched


def _emit(payload: Dict[str, object], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    for key, value in payload.items():
        if isinstance(value, list):
            print("%s:" % key)
            for item in value:
                print("  %s" % json.dumps(item, sort_keys=True))
        else:
            print("%s: %s" % (key, value))


def run(args: argparse.Namespace) -> int:
    wordlist = load_wordlist(args.wordlist)
    payload: Dict[str, object] = {}
    if args.entropy:
        entropy = bytes.fromhex(args.entropy)
        payload["mnemonic"] = entropy_to_mnemonic(entropy, wordlist)
    if args.validate:
        problems = validate_mnemonic(args.validate, wordlist)
        payload["valid"] = not problems
        payload["problems"] = problems
    if args.derive:
        if not checksum_valid(args.derive, wordlist):
            raise MnemonicError("cannot derive addresses from an invalid mnemonic")
        accounts = derive_addresses(args.derive, count=args.count, passphrase=args.passphrase)
        payload["accounts"] = _attach_balances(accounts, _load_balances(args.balances))
    if not payload:
        payload["word_count"] = args.words
        payload["hint"] = "pass --entropy, --validate or --derive to run an operation"
    _emit(payload, args.json)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (MnemonicError, OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
