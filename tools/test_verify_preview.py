import hashlib
import io
import stat
import struct
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from verify_preview import verify

COMMIT = "a" * 40


def binary(machine=183, segment=1):
    # Minimal synthetic header/segment, never executed.
    data = bytearray(128)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", data, 16,
                     2, machine, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", data, 64, segment, 5, 0, 0x400000,
                     0, len(data), len(data), 4096)
    return bytes(data)


def entries(data=None):
    data = binary() if data is None else data
    return [("nexus", data),
            ("nexus.sha256", (hashlib.sha256(data).hexdigest() + "  nexus\n").encode()),
            ("commit.txt", (COMMIT + "\n").encode())]


def archive(rows):
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in rows:
                z.writestr(name, data)
    return buf.getvalue()


class PreviewVerifierTests(unittest.TestCase):
    def check(self, data, commit=COMMIT, digest=None):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "preview.zip"
            path.write_bytes(data)
            before = path.read_bytes()
            try:
                return verify(path, commit, digest or hashlib.sha256(data).hexdigest())
            finally:
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(list(Path(d).iterdir()), [path])

    def test_valid(self):
        v = self.check(archive(entries()))
        self.assertEqual(v["commit"], COMMIT)
        self.assertEqual(v["binary_bytes"], 128)
        self.assertFalse(v["binary_executed"])
        self.assertFalse(v["apply_enabled"])

    def test_refusal(self):
        rows = entries()
        link = zipfile.ZipInfo("nexus")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for name, data in [
            ("duplicate", archive(rows + [rows[0]])),
            ("traversal", archive(rows[1:] + [("../nexus", binary())])),
            ("extra", archive(rows + [("manifest.json", b"{}")])),
            ("missing", archive(rows[:-1])),
            ("symlink", archive([(link, binary())] + rows[1:])),
            ("bad checksum", archive([rows[0], ("nexus.sha256", b"0" * 64 + b"  nexus\n"), rows[2]])),
            ("bad commit", archive(rows[:2] + [("commit.txt", b"b" * 40 + b"\n")])),
            ("oversized metadata", archive(rows[:2] + [("commit.txt", b"x" * 42)])),
            ("wrong architecture", archive(entries(binary(machine=62)))),
            ("dynamic", archive(entries(binary(segment=2)))),
            ("interpreter", archive(entries(binary(segment=3)))),
            ("non ELF", archive(entries(b"not an executable"))),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check(data)
        with self.assertRaises(ValueError):
            self.check(archive(rows), digest="f" * 64)
        with self.assertRaises(ValueError):
            self.check(archive(rows), commit="a" * 7)


if __name__ == "__main__":
    unittest.main()
