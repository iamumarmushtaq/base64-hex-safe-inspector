# base64-hex-safe-inspector

[![CI](https://github.com/iamumarmushtaq/base64-hex-safe-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/base64-hex-safe-inspector/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/base64-hex-safe-inspector/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/base64-hex-safe-inspector) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Decode a Base64, Base64url or hex blob and describe what is inside without running it.**

Found a long encoded string in a log, an email or a config file? This tells you what it is before you touch it: the encoding, decoded size, SHA-256, how much of it is printable, its Shannon entropy and a best guess at the content (JSON, plain text, gzip, ZIP, PNG, PDF, PEM, an executable, or high-entropy bytes that are probably encrypted). The preview escapes every non-printable byte, and nothing is written to disk unless you ask with `--out`.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 base64_hex_safe_inspector.py examples/email-attachment.b64
```

More ways to use it:

```bash
python3 base64_hex_safe_inspector.py 'aGVsbG8gd29ybGQ='          # string as an argument
python3 base64_hex_safe_inspector.py blob.txt --preview 128      # file, longer preview
pbpaste | python3 base64_hex_safe_inspector.py - --json          # stdin, JSON report
python3 base64_hex_safe_inspector.py blob.txt --out decoded.bin  # save bytes (mode 600)
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/base64-hex-safe-inspector` and run `base64-hex-safe-inspector`.

## Sample output

```console
$ python3 base64_hex_safe_inspector.py examples/email-attachment.b64
Encoding:   base64
Size:       168 chars -> 124 bytes
SHA-256:    0cf6398784d7fbfe2f8c063341d3c0e861fc188c0cc87400337ba2280aaf0ec5
Printable:  45.2%
Entropy:    3.69 bits/byte (max 6.95 at this length)
Looks like: Windows PE / DOS executable (MZ header)
Preview:    MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00{7}@\x00{35}\x80\x00\x00\x00 ... (+60 bytes)
[WARN] decoded data looks like an executable: Windows PE / DOS executable (MZ header)
```

```console
$ python3 base64_hex_safe_inspector.py examples/settings.b64
Encoding:   base64
Size:       156 chars -> 117 bytes
SHA-256:    b35c0747758b3f5e39c2319fe8554504867f708da65ca2833f9eaf9f3448855b
Printable:  100.0%
Entropy:    4.34 bits/byte (max 6.87 at this length)
Looks like: JSON text
Preview:    {"service": "billing-worker", "region": "eu-west-1", "retries":  ... (+53 bytes)
No red flags. Nothing was executed or written to disk.
```

## What it detects

- Encodings: hex (with or without `0x`, spaces or colons), standard Base64, Base64url, missing padding, `data:` URIs
- Headers: MZ/PE, ELF, Mach-O, Java class, WebAssembly, shebang scripts, gzip, ZIP, bzip2, 7-Zip, Zstandard, PNG, JPEG, GIF, PDF, SQLite, PEM
- JSON, plain text, and text that is itself another encoded layer
- High entropy: within 8% of the maximum possible for the data's length, with no known header
- Previews fold long runs of the same byte, like `\x00{35}`, so headers stay readable

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Decoded, nothing alarming |
| `1` | Decoded data looks like an executable or script, or is very high entropy with no known header |
| `2` | Not valid hex/Base64, or `--out` would overwrite a file |

## Scope

Never executes, imports or opens the decoded data, and never writes it anywhere unless you pass `--out`, which refuses to overwrite an existing file without `--force`. The sample blobs in `examples/` are harmless: the MZ sample is a header with no program in it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
