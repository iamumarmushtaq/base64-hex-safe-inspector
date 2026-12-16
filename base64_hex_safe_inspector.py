"""base64-hex-safe-inspector: decode a Base64, Base64url or hex blob and describe what is inside without running it."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter

__version__ = "0.1.0"

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
DATA_URI_RE = re.compile(r"^data:[^,;]*(?:;[^,;]+)*;base64,", re.I)

# (prefix, offset, label, kind) kind: exec = flag it, archive/media/doc = informational
MAGIC = [
    (b"MZ", 0, "Windows PE / DOS executable (MZ header)", "exec"),
    (b"\x7fELF", 0, "Linux ELF executable", "exec"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O executable (64-bit)", "exec"),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O executable (32-bit)", "exec"),
    (b"\xca\xfe\xba\xbe", 0, "Java class file or Mach-O universal binary", "exec"),
    (b"\x00asm", 0, "WebAssembly module", "exec"),
    (b"#!", 0, "script with a shebang line", "exec"),
    (b"\x1f\x8b", 0, "gzip compressed data", "archive"),
    (b"PK\x03\x04", 0, "ZIP archive (also docx, xlsx, jar, apk)", "archive"),
    (b"BZh", 0, "bzip2 compressed data", "archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", "archive"),
    (b"\x28\xb5\x2f\xfd", 0, "Zstandard compressed data", "archive"),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", "media"),
    (b"\xff\xd8\xff", 0, "JPEG image", "media"),
    (b"GIF87a", 0, "GIF image", "media"),
    (b"GIF89a", 0, "GIF image", "media"),
    (b"%PDF-", 0, "PDF document", "doc"),
    (b"SQLite format 3\x00", 0, "SQLite database", "doc"),
    (b"-----BEGIN ", 0, "PEM block (certificate or key)", "doc"),
]


class InspectError(ValueError):
    pass


def clean(text: str) -> str:
    s = text.strip()
    s = DATA_URI_RE.sub("", s)
    return re.sub(r"\s+", "", s)


def detect(s: str) -> str:
    """Guess the encoding of a cleaned string: hex, base64 or base64url."""
    if not s:
        raise InspectError("input is empty")
    hexish = s[2:] if s[:2].lower() == "0x" else s
    hexish = hexish.replace(":", "")
    if HEX_RE.match(hexish) and len(hexish) % 2 == 0:
        return "hex"
    unpadded = s.rstrip("=")
    if B64_RE.match(s) and not re.search(r"[-_]", s):
        return "base64"
    if B64URL_RE.match(s) and not re.search(r"[+/]", unpadded):
        return "base64url"
    raise InspectError("input is not valid hex, Base64 or Base64url")


def decode(s: str, encoding: str) -> bytes:
    try:
        if encoding == "hex":
            h = s[2:] if s[:2].lower() == "0x" else s
            return bytes.fromhex(h.replace(":", ""))
        body = s.rstrip("=")
        if len(body) % 4 == 1:
            raise InspectError(f"{encoding} length is impossible (one character too many or too few)")
        padded = body + "=" * (-len(body) % 4)
        if encoding == "base64":
            return base64.b64decode(padded, validate=True)
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        if isinstance(exc, InspectError):
            raise
        raise InspectError(f"could not decode as {encoding}: {exc}") from exc


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 1.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def _esc(b: int) -> str:
    named = {10: "\\n", 13: "\\r", 9: "\\t", 92: "\\\\"}
    if b in named:
        return named[b]
    return chr(b) if 32 <= b < 127 else f"\\x{b:02x}"


def preview(data: bytes, limit: int = 64) -> str:
    """Escape every non-printable byte and fold runs of 4+ equal non-printables into \\xNN{count}."""
    out = []
    chunk = data[:limit]
    i = 0
    while i < len(chunk):
        b = chunk[i]
        j = i
        while j < len(chunk) and chunk[j] == b:
            j += 1
        run = j - i
        if run >= 4 and not 32 <= b < 127:
            out.append(f"{_esc(b)}{{{run}}}")
            i = j
        else:
            out.append(_esc(b))
            i += 1
    return "".join(out) + (f" ... (+{len(data) - limit} bytes)" if len(data) > limit else "")


def max_entropy(n: int) -> float:
    return math.log2(min(n, 256)) if n > 1 else 0.0


def is_high_entropy(data: bytes, ent: float) -> bool:
    """Close to the maximum possible entropy for this length: looks random, encrypted or compressed."""
    if len(data) < 32:
        return False
    return ent >= 0.92 * max_entropy(len(data))


def classify(data: bytes) -> dict:
    ent = entropy(data)
    ratio = printable_ratio(data)
    for prefix, offset, label, kind in MAGIC:
        if data[offset:offset + len(prefix)] == prefix:
            return {"guess": label, "kind": kind}
    if ratio >= 0.95:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None:
            stripped = text.strip()
            if stripped[:1] in "{[":
                try:
                    json.loads(stripped)
                    return {"guess": "JSON text", "kind": "text"}
                except ValueError:
                    pass
            if len(stripped) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped):
                return {"guess": "text that looks like another encoded layer; inspect it again", "kind": "text"}
            return {"guess": "plain text", "kind": "text"}
    if is_high_entropy(data, ent):
        return {"guess": "high-entropy bytes: random, encrypted or compressed without a header", "kind": "random"}
    return {"guess": "binary data of unknown type", "kind": "binary"}


def inspect(text: str, encoding: str = "auto", preview_len: int = 64) -> dict:
    s = clean(text)
    enc = detect(s) if encoding == "auto" else encoding
    data = decode(s, enc)
    ent = entropy(data)
    info = classify(data)
    flags = []
    if info["kind"] == "exec":
        flags.append(f"decoded data looks like an executable: {info['guess']}")
    if info["kind"] == "random":
        flags.append("decoded data is very high entropy and has no known header")
    return {
        "encoding": enc,
        "encoded_chars": len(s),
        "decoded_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "printable_ratio": round(printable_ratio(data), 3),
        "entropy_bits_per_byte": round(ent, 3),
        "entropy_max_for_length": round(max_entropy(len(data)), 3),
        "guess": info["guess"],
        "kind": info["kind"],
        "preview": preview(data, preview_len),
        "flags": flags,
        "_data": data,
    }


def read_input(source: str | None) -> str:
    if source is None or source == "-":
        return sys.stdin.read()
    if os.path.isfile(source):
        with open(source, encoding="utf-8", errors="strict") as fh:
            return fh.read()
    return source


def write_out(path: str, data: bytes, force: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="base64-hex-safe-inspector", description=__doc__)
    p.add_argument("data", nargs="?", help="the encoded string, a file holding it, or - for stdin (default stdin)")
    p.add_argument("--encoding", choices=("auto", "base64", "base64url", "hex"), default="auto")
    p.add_argument("--preview", type=int, default=64, metavar="N", help="bytes to show in the preview (default 64)")
    p.add_argument("--out", metavar="FILE", help="write the decoded bytes here (mode 600, never overwrites)")
    p.add_argument("--force", action="store_true", help="let --out overwrite an existing file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        r = inspect(read_input(a.data), a.encoding, max(0, a.preview))
        if a.out:
            write_out(a.out, r["_data"], a.force)
    except (OSError, ValueError) as exc:
        print(f"base64-hex-safe-inspector: {exc}", file=sys.stderr)
        return 2
    report = {k: v for k, v in r.items() if not k.startswith("_")}
    if a.out:
        report["written_to"] = a.out
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        rows = [
            ("Encoding", r["encoding"]),
            ("Size", f"{r['encoded_chars']} chars -> {r['decoded_bytes']} bytes"),
            ("SHA-256", r["sha256"]),
            ("Printable", f"{r['printable_ratio'] * 100:.1f}%"),
            ("Entropy", f"{r['entropy_bits_per_byte']:.2f} bits/byte "
                        f"(max {r['entropy_max_for_length']:.2f} at this length)"),
            ("Looks like", r["guess"]),
            ("Preview", r["preview"]),
        ]
        if a.out:
            rows.append(("Written to", a.out))
        for label, value in rows:
            print(f"{label + ':':<12}{value}")
        for f in r["flags"]:
            print(f"[WARN] {f}")
        if not r["flags"]:
            print("No red flags. Nothing was executed or written to disk." if not a.out else "No red flags.")
    return 1 if r["flags"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
