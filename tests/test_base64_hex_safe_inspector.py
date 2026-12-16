import base64
import contextlib
import io
import json
import os
import tempfile
import unittest

import base64_hex_safe_inspector as bhi

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = bhi.main(list(args))
    return code, out.getvalue()


class InspectorTests(unittest.TestCase):
    def test_detect_encodings(self):
        self.assertEqual(bhi.detect("deadbeef"), "hex")
        self.assertEqual(bhi.detect("0xDE:AD:BE:EF"), "hex")
        self.assertEqual(bhi.detect("aGVsbG8+Pz8/"), "base64")
        self.assertEqual(bhi.detect("aGVsbG8-Pz8_"), "base64url")
        with self.assertRaises(bhi.InspectError):
            bhi.detect("not base64!")

    def test_decode_roundtrip_and_data_uri(self):
        r = bhi.inspect("data:text/plain;base64,aGVsbG8gd29ybGQ=")
        self.assertEqual(r["_data"], b"hello world")
        self.assertEqual(r["guess"], "plain text")
        self.assertEqual(bhi.inspect("68 65 6c 6c 6f")["_data"], b"hello")
        self.assertEqual(bhi.inspect("aGVsbG8gd29ybGQ")["_data"], b"hello world")  # missing padding

    def test_entropy_and_printable(self):
        self.assertEqual(bhi.entropy(b"aaaa"), 0.0)
        self.assertAlmostEqual(bhi.entropy(bytes(range(256))), 8.0)
        self.assertEqual(bhi.printable_ratio(b"ab\x00\x01"), 0.5)

    def test_preview_escapes_and_folds(self):
        self.assertEqual(bhi.preview(b"A\x00\x00\x00\x00\nB"), "A\\x00{4}\\nB")
        self.assertTrue(bhi.preview(b"x" * 100, 10).endswith("(+90 bytes)"))

    def test_magic_detection(self):
        for raw, kind in ((b"\x7fELF\x02\x01", "exec"), (b"\x89PNG\r\n\x1a\n\x00", "media"),
                          (b"\x1f\x8b\x08\x00", "archive"), (b"%PDF-1.7\n", "doc")):
            enc = base64.b64encode(raw).decode()
            self.assertEqual(bhi.inspect(enc)["kind"], kind, raw)

    def test_examples_and_exit_codes(self):
        code, out = run(os.path.join(EX, "email-attachment.b64"))
        self.assertEqual(code, 1)
        self.assertIn("MZ header", out)
        self.assertEqual(run(os.path.join(EX, "install-hook.b64"))[0], 1)
        self.assertEqual(run(os.path.join(EX, "blob.hex"))[0], 1)
        code, out = run(os.path.join(EX, "settings.b64"), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["guess"], "JSON text")
        self.assertEqual(run("%%%")[0], 2)

    def test_out_writes_only_when_asked_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "decoded.bin")
            self.assertEqual(run("aGVsbG8=", "--out", target)[0], 0)
            with open(target, "rb") as fh:
                self.assertEqual(fh.read(), b"hello")
            self.assertEqual(run("aGVsbG8=", "--out", target)[0], 2)
            self.assertEqual(run("aGk=", "--out", target, "--force")[0], 0)
            self.assertEqual(sorted(os.listdir(tmp)), ["decoded.bin"])


if __name__ == "__main__":
    unittest.main()
