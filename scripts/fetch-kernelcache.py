#!/usr/bin/env python3
"""Fetch the exact iPad14,5 / 27.0.1 (24A446) kernelcache from Apple's IPSW.

Uses HTTP Range requests against the remote IPSW (ZIP + ZIP64), so only the
central directory and the kernelcache member are downloaded (~23 MB instead of
11.4 GB). The result is verified against the pinned SHA-256.

Usage:
  python3 scripts/fetch-kernelcache.py [--output PATH] [--force]
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys
import urllib.error
import urllib.request
import zlib

IPSW_URL = (
    "https://updates.cdn-apple.com/2026FallFCS/"
    "d7131bd9-b044-460c-aefc-945aaf9f7c37/"
    "iPad14,3,iPad14,4,iPad14,5,iPad14,6_27.0.1_24A446_Restore.ipsw"
)
ENTRY_NAME = "kernelcache.release.ipad14"
EXPECTED_SIZE = 23296892
EXPECTED_SHA256 = "8532b3a97533aeab4c1a89018d4eff7945c055d6b20f368e416f7de8a29d2850"

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "kernelcache" / "ipad14,5-24A446.im4p"
UA = "terminus-fetch-kernelcache/1.0"

EOCD_SIG = b"PK\x05\x06"
EOCD64_LOC_SIG = b"PK\x06\x07"
EOCD64_SIG = b"PK\x06\x06"
CD_SIG = b"PK\x01\x02"
LFH_SIG = b"PK\x03\x04"


class RemoteError(RuntimeError):
    pass


def http_range(url: str, start: int, end: int, retries: int = 4) -> bytes:
    if start > end:
        return b""
    last = None
    for _ in range(retries):
        req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001 - retried
            last = exc
    raise RemoteError(f"range {start}-{end} failed: {last}")


def content_length(url: str) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="HEAD")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return int(resp.headers["Content-Length"])


class ZipEntry:
    __slots__ = ("name", "method", "csize", "usize", "offset", "crc")


def _zip64_field(extra: bytes, want_usize: bool, want_csize: bool, want_offset: bool,
                 usize: int, csize: int, offset: int):
    i = 0
    while i + 4 <= len(extra):
        hid, hlen = struct.unpack_from("<HH", extra, i)
        payload = extra[i + 4 : i + 4 + hlen]
        i += 4 + hlen
        if hid != 0x0001:
            continue
        p = 0
        if want_usize and p + 8 <= len(payload):
            usize = struct.unpack_from("<Q", payload, p)[0]
            p += 8
        if want_csize and p + 8 <= len(payload):
            csize = struct.unpack_from("<Q", payload, p)[0]
            p += 8
        if want_offset and p + 8 <= len(payload):
            offset = struct.unpack_from("<Q", payload, p)[0]
    return csize, usize, offset


class RemoteZip:
    def __init__(self, url: str):
        self.url = url
        self.size = content_length(url)
        tail = http_range(url, max(0, self.size - 256 * 1024), self.size - 1)
        eocd_pos = self._find_eocd(tail)
        if eocd_pos is None:
            raise RemoteError("EOCD not found in IPSW tail")
        eocd = tail[eocd_pos : eocd_pos + 22]
        (_disk, _cd_disk, _n_disk, entries_total, cd_size, cd_offset, _clen) = struct.unpack_from(
            "<HHHHIIH", eocd, 4
        )
        if entries_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
            loc = tail[eocd_pos - 20 : eocd_pos]
            if loc[:4] != EOCD64_LOC_SIG:
                raise RemoteError("ZIP64 locator not found")
            _disk64, eocd64_offset, _total_disks = struct.unpack_from("<IQI", loc, 4)
            rec = http_range(url, eocd64_offset, eocd64_offset + 55)
            if rec[:4] != EOCD64_SIG:
                raise RemoteError("ZIP64 EOCD record not found")
            cd_size, cd_offset = struct.unpack_from("<QQ", rec, 40)

        cd = http_range(url, cd_offset, cd_offset + cd_size - 1)
        self.entries: dict[str, ZipEntry] = {}
        pos = 0
        while pos + 46 <= len(cd) and cd[pos : pos + 4] == CD_SIG:
            (_vm, _vn, _flags, method, _mt, _md, crc, csize, usize, fnlen, extralen,
             commentlen, _ds, _ia, _ea, offset) = struct.unpack_from("<HHHHHHIIIHHHHHII", cd, pos + 4)
            name = cd[pos + 46 : pos + 46 + fnlen].decode("utf-8", "replace")
            extra = cd[pos + 46 + fnlen : pos + 46 + fnlen + extralen]
            if csize == 0xFFFFFFFF or usize == 0xFFFFFFFF or offset == 0xFFFFFFFF:
                csize, usize, offset = _zip64_field(
                    extra, usize == 0xFFFFFFFF, csize == 0xFFFFFFFF, offset == 0xFFFFFFFF,
                    usize, csize, offset)
            e = ZipEntry()
            e.name, e.method, e.csize, e.usize, e.offset, e.crc = name, method, csize, usize, offset, crc
            self.entries[name] = e
            pos += 46 + fnlen + extralen + commentlen

    @staticmethod
    def _find_eocd(tail: bytes):
        start = len(tail) - 22
        while start >= 0:
            pos = tail.rfind(EOCD_SIG, 0, start + 4)
            if pos < 0:
                return None
            if pos + 22 <= len(tail):
                clen = struct.unpack_from("<H", tail, pos + 20)[0]
                if pos + 22 + clen == len(tail):
                    return pos
            start = pos - 1
        return None

    def extract(self, entry: ZipEntry, out_path: pathlib.Path) -> tuple[int, str]:
        lfh = http_range(self.url, entry.offset, entry.offset + 29)
        if lfh[:4] != LFH_SIG:
            raise RemoteError(f"bad local header at {entry.offset}")
        fnlen, extralen = struct.unpack_from("<HH", lfh, 26)
        data_start = entry.offset + 30 + fnlen + extralen
        data_end = data_start + entry.csize - 1

        out_path.parent.mkdir(parents=True, exist_ok=True)
        dec = zlib.decompressobj(-15) if entry.method == 8 else None
        sha = hashlib.sha256()
        crc = 0
        written = 0
        with open(out_path, "wb") as f:
            pos = data_start
            while pos <= data_end:
                end = min(pos + 8 * 1024 * 1024 - 1, data_end)
                buf = http_range(self.url, pos, end)
                if dec is not None:
                    buf = dec.decompress(buf)
                crc = zlib.crc32(buf, crc)
                sha.update(buf)
                f.write(buf)
                written += len(buf)
                print(f"  {entry.name}: {written}/{entry.usize} B", end="\r", file=sys.stderr)
                pos = end + 1
            if dec is not None:
                tail = dec.flush()
                if tail:
                    crc = zlib.crc32(tail, crc)
                    sha.update(tail)
                    f.write(tail)
                    written += len(tail)
        print(file=sys.stderr)
        if entry.method not in (0, 8):
            raise RemoteError(f"unsupported compression method {entry.method}")
        if written != entry.usize:
            raise RemoteError(f"size mismatch: wrote {written}, expected {entry.usize}")
        if (crc & 0xFFFFFFFF) != entry.crc:
            raise RemoteError(f"CRC mismatch: {crc & 0xFFFFFFFF:08x} != {entry.crc:08x}")
        return written, sha.hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--output", type=pathlib.Path, default=DEFAULT_OUT)
    ap.add_argument("--force", action="store_true", help="re-download even if output exists")
    args = ap.parse_args()

    out: pathlib.Path = args.output
    if out.exists() and not args.force:
        if out.stat().st_size == EXPECTED_SIZE and sha256_file(out) == EXPECTED_SHA256:
            print(f"kernelcache already present: {out}")
            return 0
        print(f"existing file mismatch, re-downloading: {out}", file=sys.stderr)
        out.unlink()

    rz = RemoteZip(IPSW_URL)
    for candidate in (ENTRY_NAME + ".im4p", ENTRY_NAME):
        if candidate in rz.entries:
            entry = rz.entries[candidate]
            break
    else:
        raise RemoteError(f"{ENTRY_NAME} not found in IPSW ({len(rz.entries)} entries)")

    tmp = out.with_suffix(out.suffix + ".tmp")
    size, digest = rz.extract(entry, tmp)
    if size != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        tmp.unlink(missing_ok=True)
        raise RemoteError(f"kernelcache mismatch: {size} B sha256={digest}")
    tmp.replace(out)
    print(f"saved {out} ({size} B, sha256 {digest})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RemoteError, urllib.error.URLError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
