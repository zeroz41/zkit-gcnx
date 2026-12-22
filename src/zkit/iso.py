"""Minimal pure-Python ISO 9660 (+ Joliet) reader supporting standard 2048-byte ISOs and raw 2352/2448-byte MDF images."""

from __future__ import annotations

import struct
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterator

SECTOR = 2048
# (physical sector stride, user-data offset for Mode 1 / Mode 2 Form 1)
RAW_LAYOUTS: tuple[tuple[int, int], ...] = (
    (2048, 0),
    (2448, 16),
    (2448, 24),
    (2352, 16),
    (2352, 24),
)


def detect_layout(path: Path) -> tuple[int, int]:
    """Return `(sector_stride, data_offset)` by probing the ISO 9660 Primary Volume Descriptor at LBA 16."""
    with path.open("rb") as f:
        for stride, offset in RAW_LAYOUTS:
            f.seek(16 * stride + offset)
            sig = f.read(6)
            if len(sig) == 6 and sig[1:6] == b"CD001":
                return stride, offset
    raise ValueError(f"{path.name}: not a recognized ISO 9660 or raw 2352/2448-byte MDF image")


def raw2448_to_iso(src: Path, dst: Path) -> int:
    """Convert a raw 2448-byte MDF disc image (2352-byte CD sector + 96-byte subchannel) into a 2048-byte ISO."""
    sectors = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as fin, dst.open("wb") as fout:
        while True:
            raw = fin.read(2448)
            if len(raw) < 2072:
                break
            fout.write(raw[16:2064] if raw[15] == 1 else raw[24:2072])
            sectors += 1
    return sectors


class Iso:
    """Read-only ISO 9660 / Joliet reader supporting plain 2048-byte ISOs and raw 2352/2448-byte sector images."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.stride, self.offset = detect_layout(self.path)
        self._f = self.path.open("rb")
        self.joliet = False
        self.root = self._find_root()

    def close(self) -> None:
        if not self._f.closed:
            self._f.close()

    def __enter__(self) -> Iso:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _read_sector(self, lba: int) -> bytes:
        self._f.seek(lba * self.stride)
        if self.stride == SECTOR:
            return self._f.read(SECTOR)
        raw = self._f.read(self.stride)
        if len(raw) < 2072:
            return b""
        # Mode 1 user data starts at byte 16; Mode 2 Form 1 user data starts at byte 24.
        off = 16 if raw[15] == 1 else 24
        return raw[off : off + SECTOR]

    def _read_extent(self, extent: int, size: int) -> bytes:
        if self.stride == SECTOR:
            self._f.seek(extent * SECTOR)
            return self._f.read(size)
        out = bytearray()
        lba = extent
        left = size
        while left > 0:
            sec = self._read_sector(lba)
            if not sec:
                raise ValueError(f"{self.path.name}: short read at LBA {lba}")
            take = min(left, SECTOR)
            out.extend(sec[:take])
            left -= take
            lba += 1
        return bytes(out)

    def _find_root(self) -> bytes:
        pvd_root: bytes | None = None
        svd_root: bytes | None = None
        lba = 16
        while True:
            vd = self._read_sector(lba)
            if len(vd) < 190 or vd[1:6] != b"CD001":
                break
            vtype = vd[0]
            if vtype == 1 and pvd_root is None:
                pvd_root = vd[156:190]
            elif vtype == 2:
                esc = vd[88:120]
                if esc[:3] in (b"%/@", b"%/C", b"%/E"):
                    svd_root = vd[156:190]
            elif vtype == 255:
                break
            lba += 1
        if svd_root is not None:
            self.joliet = True
            return svd_root
        if pvd_root is None:
            raise ValueError(f"{self.path.name}: no ISO 9660 Primary Volume Descriptor found")
        return pvd_root

    def _decode_name(self, raw: bytes) -> str:
        name = raw.decode("utf-16-be", "replace") if self.joliet else raw.decode("ascii", "replace")
        return name.split(";")[0].rstrip(".")

    def _read_dir(self, extent: int, size: int) -> Iterator[tuple[str, bool, int, int]]:
        data = self._read_extent(extent, size)
        off = 0
        while off < len(data):
            rec_len = data[off]
            if rec_len == 0:
                off = (off // SECTOR + 1) * SECTOR
                continue
            rec = data[off : off + rec_len]
            if len(rec) < 33:
                break
            ext = struct.unpack_from("<I", rec, 2)[0]
            sz = struct.unpack_from("<I", rec, 10)[0]
            flags = rec[25]
            name_len = rec[32]
            raw = rec[33 : 33 + name_len]
            off += rec_len
            if raw in (b"\x00", b"\x01"):
                continue
            yield self._decode_name(raw), bool(flags & 2), ext, sz

    def walk(self, extent: int | None = None, size: int | None = None, prefix: str = "") -> Iterator[tuple[str, int, int]]:
        """Yield `(posix_path, extent, size)` for every file in the image."""
        if extent is None or size is None:
            extent = struct.unpack_from("<I", self.root, 2)[0]
            size = struct.unpack_from("<I", self.root, 10)[0]
        for name, is_dir, ext, sz in self._read_dir(extent, size):
            rel = f"{prefix}{name}"
            if is_dir:
                yield from self.walk(ext, sz, rel + "/")
            else:
                yield rel, ext, sz

    def read_bytes(self, extent: int, size: int) -> bytes:
        return self._read_extent(extent, size)

    def extract_file(self, extent: int, size: int, dest: Path) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("wb") as out:
            if self.stride == SECTOR:
                self._f.seek(extent * SECTOR)
                left = size
                while left > 0:
                    chunk = self._f.read(min(left, 1 << 20))
                    if not chunk:
                        raise ValueError(f"{self.path.name}: short read")
                    out.write(chunk)
                    left -= len(chunk)
            else:
                lba = extent
                left = size
                while left > 0:
                    sec = self._read_sector(lba)
                    if not sec:
                        raise ValueError(f"{self.path.name}: short read at LBA {lba}")
                    take = min(left, SECTOR)
                    out.write(sec[:take])
                    left -= take
                    lba += 1


def _safe_dest(folder: Path, rel: str, source: str) -> Path:
    parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".")]
    dest = folder.joinpath(*parts)
    if not dest.resolve().is_relative_to(folder.resolve()):
        raise ValueError(f"{source}: {rel} would land outside {folder}")
    return dest


def extract_iso(
    iso_path: Path,
    folder: Path,
    source: str = "",
    members: tuple[str, ...] = (),
    strip: int = 0,
    layout: list[dict[str, Any]] | None = None,
) -> int:
    """Extract files from an ISO 9660 / Joliet or raw 2448-byte MDF image into `folder`.

    With `layout`, each rule `{"from": <iso prefix or file>, "to": <dest subdir>, "files": [...]?}`
    copies matching files (case-insensitively) into `folder / to`. Otherwise filters by `strip` and `members`.
    """
    label = source or iso_path.name
    folder.mkdir(parents=True, exist_ok=True)
    count = 0
    with Iso(iso_path) as image:
        if layout:
            rules = []
            for rule in layout:
                src_norm = rule["from"].replace("\\", "/").strip("/")
                dst_sub = rule.get("to", "").replace("\\", "/").strip("/")
                only = {f.lower() for f in rule.get("files", ())} if rule.get("files") else None
                rules.append((src_norm.lower(), dst_sub, only))
            for rel, ext, sz in image.walk():
                rel_lower = rel.lower()
                for src_low, dst_sub, only in rules:
                    if rel_lower == src_low:
                        tail = rel.rsplit("/", 1)[-1]
                    elif rel_lower.startswith(src_low + "/"):
                        tail = rel[len(src_low) + 1 :]
                    else:
                        continue
                    if only is not None and tail.lower() not in only and tail.rsplit("/", 1)[-1].lower() not in only:
                        continue
                    target_rel = f"{dst_sub}/{tail}" if dst_sub else tail
                    dest = _safe_dest(folder, target_rel, label)
                    image.extract_file(ext, sz, dest)
                    dest.chmod(0o755)
                    count += 1
                    break
        else:
            norm_members = tuple(m.lower() for m in members)
            for rel, ext, sz in image.walk():
                parts = [p for p in rel.split("/") if p not in ("", ".")][strip:]
                if not parts:
                    continue
                joined = "/".join(parts)
                if norm_members and not any(fnmatchcase(joined.lower(), pat) for pat in norm_members):
                    continue
                dest = _safe_dest(folder, joined, label)
                image.extract_file(ext, sz, dest)
                dest.chmod(0o755)
                count += 1
    return count
