"""Minimal pure-Python Windows Installer (`.msi`) table reader & CAB extractor.

Lists and extracts files from legacy Windows Installer packages (e.g. Intel C++
Compiler 8.0 `Intel(R) C++ Compiler 8.0.msi` + `Data1.cab`) without needing
Windows or `msiexec`, using `7z` to dump the compound-file streams and
`cabextract` (or `7z`) to unpack the cabinet payload.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

MSITYPE_STRING = 0x0800
MSITYPE_TEMPORARY = 0x4000


def _read(directory: Path, name: str) -> bytes:
    return (directory / name).read_bytes()


def _load_strings(directory: Path) -> tuple[list[str], int]:
    pool = _read(directory, "!_StringPool")
    data = _read(directory, "!_StringData")
    codepage, flags = struct.unpack_from("<HH", pool, 0)
    enc = f"cp{codepage}" if codepage else "cp1252"
    words = struct.unpack_from(f"<{len(pool) // 2}H", pool)
    strings = [""]
    i, off = 2, 0
    while i + 1 < len(words):
        length, refs = words[i], words[i + 1]
        if length == 0 and refs == 0:
            strings.append("")
            i += 2
            continue
        if length == 0:
            length = (words[i + 3] << 16) | words[i + 2]
            i += 4
        else:
            i += 2
        strings.append(data[off : off + length].decode(enc, errors="replace"))
        off += length
    strref = 3 if (flags & 0x8000) else 2
    return strings, strref


def _columns_of(directory: Path, strings: list[str], strref: int) -> dict[str, list[tuple[str, int]]]:
    raw = _read(directory, "!_Columns")
    n = len(raw) // (2 * strref + 4)
    pos = 0

    def col(size: int) -> list[int]:
        nonlocal pos
        vals = [int.from_bytes(raw[pos + k * size : pos + (k + 1) * size], "little") for k in range(n)]
        pos += n * size
        return vals

    tables, numbers, names, types = col(strref), col(2), col(strref), col(2)
    out: dict[str, list[tuple[int, str, int]]] = {}
    for t, num, nm, ty in zip(tables, numbers, names, types):
        out.setdefault(strings[t], []).append((num ^ 0x8000, strings[nm], ty ^ 0x8000))
    return {t: [(nm, ty) for _, nm, ty in sorted(cols)] for t, cols in out.items()}


def _table(
    directory: Path,
    name: str,
    strings: list[str],
    strref: int,
    columns: dict[str, list[tuple[str, int]]],
) -> list[dict]:
    cols = [(nm, ty) for nm, ty in columns[name] if not (ty & MSITYPE_TEMPORARY)]
    sizes = [strref if (ty & MSITYPE_STRING) else (4 if (ty & 0xFF) == 4 else 2) for _, ty in cols]
    raw = _read(directory, "!" + name)
    row_size = sum(sizes)
    n = len(raw) // row_size if row_size else 0
    rows = [{} for _ in range(n)]
    pos = 0
    for (nm, ty), size in zip(cols, sizes):
        for k in range(n):
            v = int.from_bytes(raw[pos + k * size : pos + (k + 1) * size], "little")
            if ty & MSITYPE_STRING:
                v = strings[v] if v else None
            elif v == 0:
                v = None
            else:
                v ^= 0x80000000 if size == 4 else 0x8000
            rows[k][nm] = v
        pos += n * size
    return rows


def _long_name(s: str) -> str:
    return s.split("|")[-1]


def list_files(stream_dir: Path) -> list[tuple[str, str, str]]:
    """Return `[(file_key, cabinet_name, install_path), ...]` from `7z`-extracted MSI streams."""
    strings, strref = _load_strings(stream_dir)
    columns = _columns_of(stream_dir, strings, strref)
    get = lambda t: _table(stream_dir, t, strings, strref, columns)

    dirs = {r["Directory"]: r for r in get("Directory")}
    cache: dict[str, str] = {}

    def path_of(key: str) -> str:
        if key not in cache:
            r = dirs[key]
            target = (r["DefaultDir"] or "").split(":")[0]
            name = _long_name(target)
            parent = r["Directory_Parent"]
            if not parent or parent == key:
                cache[key] = ""
            else:
                base = path_of(parent)
                cache[key] = base if name == "." else (base + "/" + name).lstrip("/")
        return cache[key]

    comps = {r["Component"]: r for r in get("Component")}
    media = sorted(get("Media"), key=lambda r: r["DiskId"] or 0)

    def cabinet_of(seq: int) -> str:
        for m in media:
            if seq <= (m["LastSequence"] or 0):
                return (m["Cabinet"] or "").lstrip("#")
        return ""

    out: list[tuple[str, str, str]] = []
    for r in sorted(get("File"), key=lambda r: r["Sequence"] or 0):
        where = path_of(comps[r["Component_"]]["Directory_"])
        path = (where + "/" + _long_name(r["FileName"] or "")).lstrip("/")
        out.append((r["File"], cabinet_of(r["Sequence"] or 0), path))
    return out


def find_7z() -> str:
    import os

    found = shutil.which("7z") or shutil.which("7zz") or shutil.which("7za")
    if not found and os.name == "nt":
        for root in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
                     os.environ.get("LocalAppData"), r"C:\Program Files", r"C:\Program Files (x86)"):
            if not root:
                continue
            for rel in ("7-Zip\\7z.exe", "Programs\\7-Zip\\7z.exe"):
                cand = Path(root) / rel
                if cand.is_file():
                    return str(cand)
    if not found:
        raise ValueError("7z is required to unpack this Windows compiler archive (install p7zip / 7zip)")
    return found


def extract_msi(msi_path: Path, cab_path: Path, prefix: str, out_dir: Path) -> int:
    """Extract all files under `prefix` from `(msi_path, cab_path)` into `out_dir` (top folder uppercased)."""
    sevenz = find_7z()
    cab_tool = shutil.which("cabextract")
    norm_prefix = prefix.strip("/").lower() + "/"
    out_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    with tempfile.TemporaryDirectory(prefix="zkit-msi-", dir=out_dir.parent) as tmp:
        tmp_path = Path(tmp)
        streams = tmp_path / "streams"
        cab_dir = tmp_path / "cab"
        streams.mkdir()
        cab_dir.mkdir()
        res = subprocess.run([sevenz, "x", "-tCompound", "-y", f"-o{streams}", str(msi_path)],
                             capture_output=True, text=True)
        if res.returncode != 0:
            # Fallback without explicit -tCompound
            res = subprocess.run([sevenz, "x", "-y", f"-o{streams}", str(msi_path)],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                raise ValueError(f"7z failed extracting MSI {msi_path.name}: {res.stderr.strip()}")
        if cab_tool:
            res = subprocess.run([cab_tool, "-q", "-d", str(cab_dir), str(cab_path)],
                                 capture_output=True, text=True)
        else:
            res = subprocess.run([sevenz, "x", "-y", f"-o{cab_dir}", str(cab_path)],
                                 capture_output=True, text=True)
        if res.returncode != 0:
            raise ValueError(f"Failed extracting CAB {cab_path.name}: {res.stderr.strip()}")

        for key, _cab, path in list_files(streams):
            if not path.lower().startswith(norm_prefix):
                continue
            rest = path[len(norm_prefix):]
            if "/" not in rest:
                continue
            top, tail = rest.split("/", 1)
            src = cab_dir / key
            if not src.is_file():
                continue
            dst = out_dir / top.upper() / tail
            if not dst.resolve().is_relative_to(out_dir.resolve()):
                raise ValueError(f"MSI path {path!r} escapes {out_dir}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            dst.chmod(0o755)
            count += 1
    return count


def extract_embedded_cabs(
    msi_path: Path,
    prefixes: list[dict[str, str]],
    out_dir: Path,
) -> int:
    """Extract files from embedded merge-module CAB streams inside an MSI (e.g. VS.NET `vs_setup.msi`).

    Each entry in `prefixes` is `{"from": "<install prefix>", "to": "<dest subdir>"}`.
    """
    sevenz = find_7z()
    cab_tool = shutil.which("cabextract")
    norm_rules = [
        (r["from"].replace("\\", "/").strip("/").lower() + "/", r.get("to", "").replace("\\", "/").strip("/"))
        for r in prefixes
    ]
    out_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    with tempfile.TemporaryDirectory(prefix="zkit-msi-emb-", dir=out_dir.parent) as tmp:
        tmp_path = Path(tmp)
        streams = tmp_path / "streams"
        cabs_root = tmp_path / "cabs"
        streams.mkdir()
        cabs_root.mkdir()
        res = subprocess.run([sevenz, "x", "-tCompound", "-y", f"-o{streams}", str(msi_path)],
                             capture_output=True, text=True)
        if res.returncode != 0:
            res = subprocess.run([sevenz, "x", "-y", f"-o{streams}", str(msi_path)],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                raise ValueError(f"7z failed extracting MSI {msi_path.name}: {res.stderr.strip()}")
        unpacked: dict[str, Path] = {}
        for key, cab, path in list_files(streams):
            path_low = path.lower()
            matched_tail: str | None = None
            matched_to = ""
            for pref, dst_sub in norm_rules:
                if path_low.startswith(pref):
                    matched_tail = path[len(pref) :]
                    matched_to = dst_sub
                    break
            if matched_tail is None or not cab:
                continue
            cab_dir = unpacked.get(cab)
            if cab_dir is None:
                cab_stream = streams / cab
                if not cab_stream.is_file():
                    continue
                cab_dir = cabs_root / cab
                cab_dir.mkdir(parents=True, exist_ok=True)
                if cab_tool:
                    res = subprocess.run([cab_tool, "-q", "-d", str(cab_dir), str(cab_stream)],
                                         capture_output=True, text=True)
                else:
                    res = subprocess.run([sevenz, "x", "-y", f"-o{cab_dir}", str(cab_stream)],
                                         capture_output=True, text=True)
                if res.returncode != 0:
                    raise ValueError(f"Failed extracting embedded CAB {cab}: {res.stderr.strip()}")
                unpacked[cab] = cab_dir
            src = cab_dir / key
            if not src.is_file():
                continue
            dst = out_dir / matched_to / matched_tail if matched_to else out_dir / matched_tail
            if not dst.resolve().is_relative_to(out_dir.resolve()):
                raise ValueError(f"MSI path {path!r} escapes {out_dir}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            dst.chmod(0o755)
            count += 1
    return count
