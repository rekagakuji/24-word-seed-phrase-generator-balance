# 24-word

24-word is a 24 word seed phrase generator with balance checking for offline wallet verification. It creates BIP39 mnemonics, derives addresses for the main chains, and reports balances without touching wallet files.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/24-word-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/24-word-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/24-word-linux-x86_64.tar.gz) |

Clear diagnostics identify malformed records without exposing full secret material.

## What's New

The release adds deterministic mnemonic generation, a bundled wordlist, checksum validation, and a 12-word mode alongside the standard 24-word workflow.

<img src="screenshots/24-word-windows-5075a9.webp" width="660" alt="24-word Windows">

<details><summary>Additional view</summary>

<img src="screenshots/24-word-linux-5546db.jpg" width="620" alt="24-word Linux">

<img src="screenshots/24-word-macos-78e56e.webp" width="590" alt="24-word macOS">

</details>

Keep candidate lists and output reports together for repeatable local checks.

## Output

Generate a mnemonic, validate its checksum against the built-in wordlist, and derive addresses for the supported chains in one local run.

Results list the mnemonic, derived addresses, and observed balances in a compact report that can be saved or reviewed directly.

![24-word result view](screenshots/24-word-view1-a54e22.jpg)

Stable field names make reports easy to compare across separate runs. Always confirm recovered material manually before moving any funds.

## Changelog

Release notes and checksum details live in [CHANGELOG.md](CHANGELOG.md) and [CHECKSUMS.md](CHECKSUMS.md).

- Added wordlist validation and checksum diagnostics.
- Added 12-word mode plus multi-chain address derivation.
- Added offline balance summary output and archive checksums.
- Extract the archive and keep sensitive inputs in a private local folder.

## License

Released under the MIT license. See [LICENSE](LICENSE).
