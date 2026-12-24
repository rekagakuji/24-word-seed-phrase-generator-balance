# 24 Word Seed Phrase Generator with Balance — BIP39 Tool

An offline Python CLI that generates 24 word seed phrase generator with balance workflows: it encodes entropy into BIP39 mnemonics, validates checksums, derives addresses for the main chains, and checks balances from a local JSON map. No network calls are made at any point.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/24-word-seed-windows-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/24-word-seed-darwin-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/24-word-seed-linux-amd64.tar.gz) |

Platform release bundles for Windows x64, macOS Universal, and Linux x86_64. Each archive is a standalone package that unpacks into a runnable `word-seed-phrase` entry point with no system Python requirement.

## Architecture & Format

The tool is a flat package under `wordseed/` with a thin CLI layer in `__main__.py` and all cryptography-adjacent logic in `core.py`. Entropy is supplied as hex and encoded into a mnemonic by appending a SHA-256 checksum prefix to the bit stream, then slicing it into 11-bit indices against a 2048 word BIP39 wordlist loaded from the path passed to `--wordlist`. Supported lengths come from `WORD_COUNTS`, with 24 words (256 bits of entropy plus 8 checksum bits) as the default.

Validation re-derives the checksum from the words and rejects any mnemonic whose trailing bits disagree. Address derivation applies the optional `--passphrase` as the BIP39 salt, runs PBKDF2-HMAC-SHA512 to produce the seed, and expands it into per-chain addresses for the requested `--count`. Balances are never fetched remotely: `--balances` reads a JSON object mapping address strings to integer balances, which the CLI joins against derived addresses before printing.

## Release Highlights

<img src="screenshots/24-word-windows-5075a9.webp" width="660" alt="24 Word Seed Phrase Generator with Balance — BIP39 Tool Windows">

<details><summary>Additional view</summary>

<img src="screenshots/24-word-linux-5546db.jpg" width="620" alt="24 Word Seed Phrase Generator with Balance — BIP39 Tool Linux">

<img src="screenshots/24-word-macos-78e56e.webp" width="590" alt="24 Word Seed Phrase Generator with Balance — BIP39 Tool macOS">

</details>

- Deterministic entropy-to-mnemonic encoding with checksum verification on every read.
- Address derivation across the main chains with configurable `--count` and `--passphrase`.
- Offline balance verification from a local JSON map, with `--json` for machine-readable output.
- Strict input handling: malformed wordlists, non-object balance files, and bad checksums raise `MnemonicError`.

## Project Structure

Stack: python (py_flat_pkg).

Project structure:

```text
.gitignore
pyproject.toml
tests/__init__.py
tests/test_balance.py
wordseed/__init__.py
wordseed/__main__.py
wordseed/core.py
```

Local build and test commands:

```sh
python3 -m compileall -q .
python3 -m unittest discover -s tests -v
```

Typical invocation:

```sh
word-seed-phrase --wordlist english.txt --words 24 --derive "<mnemonic>" --count 5 --balances balances.json --json
```

## Execution Results

![24 Word Seed Phrase Generator with Balance — BIP39 Tool result view](screenshots/24-word-view1-a54e22.jpg)

A run prints the derived addresses, the matched balance per address, and a total. With `--json` the same payload is emitted as one object so it can be piped into other tooling.

## Operational FAQ

### Does the tool ever contact a blockchain node or explorer?

No. Every balance value comes from the JSON file passed to `--balances`. If you omit that flag the map is empty and all derived addresses simply report zero, which keeps the 24 word seed phrase generator with balance fully offline.

### Where do I get the 2048 word BIP39 wordlist?

The `--wordlist` flag is required and expects a plain text file with one word per line. Supply any standard BIP39 English list; the loader rejects files whose word count does not match the expected 2048 entries.

### How is the passphrase handled?

`--passphrase` defaults to an empty string and is used only as the BIP39 salt during PBKDF2-HMAC-SHA512 seed derivation. It is never written to disk, logged, or included in the JSON output.

### Can I validate a mnemonic without deriving addresses?

Yes. Pass the phrase to `--validate` and the CLI re-computes the checksum bits, exiting with an error message when they do not match. Combine it with `--derive` in a single call if you want both steps.

## Release History

- **v1.6.2** — Offline balance join against derived addresses, `--json` output, stricter `MnemonicError` paths for bad wordlists and balance files.
- **v1.5.0** — Added `--passphrase` support and configurable `--count` for multi-address derivation.
- **v1.4.0** — Introduced `--validate` checksum verification and hex `--entropy` encoding.

## License

Released under the MIT License. See [LICENSE](LICENSE) for the full text.
