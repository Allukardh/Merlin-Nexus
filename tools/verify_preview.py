#!/usr/bin/env python3
"""Verify an offline preview ZIP without extraction or binary execution."""
import argparse
import hashlib
import json
import re
import stat
import struct
import sys
import zipfile
from pathlib import Path

MAX_ARCHIVE = 32 << 20
MAX_BINARY = 64 << 20
LIMITS = {"nexus": MAX_BINARY, "nexus.sha256": 72, "commit.txt": 41}
HEX = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_elf(data):
    # ELF64, little endian, executable, AArch64. Inspect program headers
    # without invoking or trusting the executable.
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01", "invalid ELF class/data")
    fields = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, _, _, _ = fields
    require(kind == 2 and machine == 183 and version == 1 and ehsize == 64, "not AArch64 executable")
    require(phsize == 56 and 0 < phnum <= 128 and 64 <= phoff <= len(data)
            and phoff + phsize * phnum <= len(data), "invalid ELF program headers")
    entry_loaded = False
    for i in range(phnum):
        typ, flags, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phsize)
        require(typ not in (2, 3), "dynamic/interpreter segment present")
        require(offset <= len(data) and filesz <= len(data) - offset, "invalid ELF segment")
        if typ == 1:
            require(filesz <= memsz, "invalid load segment")
            if flags & 1 and vaddr <= entry < vaddr + filesz:
                entry_loaded = True
    require(entry_loaded, "entry not in executable load segment")


def verify(path, commit, archive_sha):
    require(COMMIT.fullmatch(commit) and HEX.fullmatch(archive_sha), "invalid expected commit or hash")
    with Path(path).open("rb") as stream:
        # Bound before parsing; read owned bytes so hash and ZIP parser
        # see the same document even if the input file changes later.
        data = stream.read(MAX_ARCHIVE + 1)
    require(0 < len(data) <= MAX_ARCHIVE, "archive size outside limit")
    require(hashlib.sha256(data).hexdigest() == archive_sha, "archive SHA-256 mismatch")
    import io
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        entries = z.infolist()
        require(len(entries) == 3 and {x.filename for x in entries} == set(LIMITS),
                "unexpected or duplicate ZIP entries")
        for item in entries:
            mode = item.external_attr >> 16
            require(not item.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                    and not (item.flag_bits & 1)
                    and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and 0 < item.file_size <= LIMITS[item.filename], "unsafe ZIP entry")
        contents = {}
        for item in entries:
            with z.open(item) as member:
                payload = member.read(LIMITS[item.filename] + 1)
            require(len(payload) == item.file_size, "ZIP member size mismatch")
            contents[item.filename] = payload
    require(contents["commit.txt"] == (commit + "\n").encode("ascii"), "commit mismatch")
    binary = contents["nexus"]
    digest = hashlib.sha256(binary).hexdigest()
    require(contents["nexus.sha256"] == (digest + "  nexus\n").encode("ascii"),
            "binary checksum mismatch")
    verify_elf(binary)
    return {"schema": 1, "stage": "offline-preview", "commit": commit,
            "archive_sha256": archive_sha, "binary_sha256": digest,
            "binary_bytes": len(binary), "elf": "linux-arm64-static-shape",
            "binary_executed": False, "apply_enabled": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--archive-sha256", required=True)
    args = p.parse_args()
    try:
        result = verify(args.archive, args.commit, args.archive_sha256)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError, struct.error):
        print("preview verification failed; do not execute artifact", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
