"""Tests for first-class Win32 (PE32 / x86-32 / COFF) support in zkit."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from zkit import build, coff, delink, pe, platform, win32link
from zkit.project import Project


def _make_minimal_pe(code: bytes, data: bytes) -> bytes:
    """Build a valid 32-bit x86 PE32 image with .text (0x00401000) and .rdata (0x00402000)."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\0\0"
    coff_hdr = struct.pack("<HHIIIHH", 0x014C, 2, 0x4A77C026, 0, 0, 0xE0, 0x0102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)  # PE32
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", opt, 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    code_padded = code.ljust(0x200, b"\x00")
    data_padded = data.ljust(0x200, b"\x00")
    sh0 = struct.pack("<8sIIIIIIHHI", b".text\0\0\0", len(code), 0x1000, len(code_padded), 0x200, 0, 0, 0, 0, 0x60000020)
    sh1 = struct.pack("<8sIIIIIIHHI", b".rdata\0\0", len(data), 0x2000, len(data_padded), 0x400, 0, 0, 0, 0, 0x40000040)

    header = (bytes(dos) + pe_sig + coff_hdr + bytes(opt) + sh0 + sh1).ljust(0x200, b"\x00")
    return header + code_padded + data_padded


def _make_coff_obj(func_name: str, code: bytes, relocs: list[tuple[int, str, int]]) -> bytes:
    """Build a minimal i386 COFF .obj with one .text section and external symbols for relocs."""
    strtab = bytearray(4)

    def encode_name(name: str) -> bytes:
        b = name.encode("ascii")
        if len(b) <= 8:
            return b.ljust(8, b"\x00")
        off = len(strtab)
        strtab.extend(b + b"\x00")
        return struct.pack("<II", 0, off)

    syms: list[bytes] = [
        struct.pack("<8sIhhBB", b".text\0\0\0", 0, 1, 0, 3, 0),
        struct.pack("<8sIhhBB", encode_name(func_name), 0, 1, 0x20, 2, 0),
    ]
    ext_idx: dict[str, int] = {}
    rel_bytes = bytearray()
    for roff, sym_name, rtype in relocs:
        if sym_name not in ext_idx:
            ext_idx[sym_name] = len(syms)
            syms.append(struct.pack("<8sIhhBB", encode_name(sym_name), 0, 0, 0, 2, 0))
        rel_bytes.extend(struct.pack("<IIH", roff, ext_idx[sym_name], rtype))

    struct.pack_into("<I", strtab, 0, len(strtab))
    raw_ptr = 20 + 40
    rel_ptr = raw_ptr + len(code)
    sym_ptr = rel_ptr + len(rel_bytes)
    shdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\0\0\0", 0, 0, len(code), raw_ptr, rel_ptr if relocs else 0, 0, len(relocs), 0, 0x60000020,
    )
    hdr = struct.pack("<HHIIIHH", 0x014C, 1, 0, sym_ptr, len(syms), 0, 0)
    return hdr + shdr + code + bytes(rel_bytes) + b"".join(syms) + bytes(strtab)


def test_pe_decode_and_delink_and_strict_link(tmp_path: Path):
    # Function 1 @ 0x00401000 (11 B): mov eax, [0x00402000]; call 0x00401010; ret
    # disp = 0x00401010 - (0x00401005 + 5) = 6
    fn1 = b"\xa1" + struct.pack("<I", 0x00402000) + b"\xe8" + struct.pack("<i", 6) + b"\xc3"
    # Pad 5 bytes to 0x00401010, then Function 2 @ 0x00401010 (4 B): inc eax; ret; nop; nop
    fn2 = b"\x40\xc3\x90\x90"
    code = fn1 + b"\x90" * 5 + fn2
    rdata = struct.pack("<I", 0x12345678)

    pe_bytes = _make_minimal_pe(code, rdata)
    pe_path = tmp_path / "orig" / "test.exe"
    pe_path.parent.mkdir(parents=True)
    pe_path.write_bytes(pe_bytes)
    sha1 = hashlib.sha1(pe_bytes).hexdigest()

    img = pe.Pe.load(pe_path)
    assert img.image_base == 0x00400000
    assert img.entry == 0x00401000
    assert pe.direct_calls(img, 0x00401000, len(fn1)) == [(0x00401005, 0x00401010)]

    # Project setup
    cfg_dir = tmp_path / "config" / "TEST"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "symbols.txt").write_text(
        "_fn_main = .text:0x00401000; // type:function size:0xB scope:global\n"
        "_fn_helper = .text:0x00401010; // type:function size:0x2 scope:global\n"
        "_g_const = .rdata:0x00402000; // type:object size:0x4 scope:global\n",
        encoding="utf-8",
    )
    (cfg_dir / "splits.txt").write_text(
        "Sections:\n"
        "\t.text       type:code align:4\n"
        "\t.rdata      type:rodata align:4\n\n"
        "main.c:\n"
        "\t.text       start:0x00401000 end:0x0040100B\n\n"
        "helper.c:\n"
        "\t.text       start:0x00401010 end:0x00401012\n"
        "\t.rdata      start:0x00402000 end:0x00402004\n",
        encoding="utf-8",
    )
    manifest = tmp_path / "test.project.json"
    manifest.write_text(
        json.dumps({
            "schema_version": 1,
            "id": "win32-test",
            "repositories": {"decomp": {"root": ".", "role": "decomp"}},
            "targets": {
                "test": {
                    "repository": "decomp",
                    "platform": "win32",
                    "module": "main",
                    "original": "orig/test.exe",
                    "sha1": sha1,
                    "symbols": "config/TEST/symbols.txt",
                    "splits": "config/TEST/splits.txt",
                    "report": "build/TEST/report.json",
                    "build": {"compiler": "MSVC7.1"},
                }
            },
        }),
        encoding="utf-8",
    )
    project = Project.load(manifest)
    assert platform.platform_name(project.target("test")) == "win32"

    # 1. Delink produces ELF i386 objects with relocations cleared
    out_obj = tmp_path / "build" / "TEST" / "obj"
    dres = delink.delink(project, "test", cfg_dir / "splits.txt", out_obj)
    assert len(dres["units"]) == 2
    assert (out_obj / "main.o").is_file()
    assert dres["units"][0]["relocations"] == 2

    # 2. COFF -> ELF conversion preserves symbols & relocs cleanly
    src_obj_dir = tmp_path / "build" / "TEST" / "src"
    src_obj_dir.mkdir(parents=True)
    good_code = b"\xa1\x00\x00\x00\x00\xe8\x00\x00\x00\x00\xc3"
    good_coff = _make_coff_obj(
        "_fn_main",
        good_code,
        [(1, "_g_const", coff.IMAGE_REL_I386_DIR32), (6, "_fn_helper", coff.IMAGE_REL_I386_REL32)],
    )
    (src_obj_dir / "main.obj").write_bytes(good_coff)
    coff.coff_to_elf(src_obj_dir / "main.obj", src_obj_dir / "main.o")
    assert (src_obj_dir / "main.o").is_file()

    # 3. Strict win32link proves main.c linked & SHA-1 identical
    lres = win32link.link(project, "test", tmp_path / "build" / "TEST" / "link", mark_report=False)
    assert lres["identical"] is True
    assert lres["linked_units"] == ["main"]
    assert lres["units"][0]["relocs_verified"] == 2

    # 4. Strict win32link REFUSES unresolved symbols (zero silent byte adoption!)
    bad_coff = _make_coff_obj(
        "_fn_main",
        good_code,
        [(1, "_missing_global", coff.IMAGE_REL_I386_DIR32), (6, "_fn_helper", coff.IMAGE_REL_I386_REL32)],
    )
    (src_obj_dir / "main.obj").write_bytes(bad_coff)
    lres_bad = win32link.link(project, "test", tmp_path / "build" / "TEST" / "link", mark_report=False)
    assert lres_bad["linked_units"] == []
    assert any("unresolved symbol" in p for p in lres_bad["units"][0]["problems"])

    # 5. build.configure generates valid build/build.ninja & objdiff.json
    cres = build.configure(project, only="test")
    assert Path(cres["ninja"]).is_file()
    assert (tmp_path / "objdiff.json").is_file()

    # 6. objects.function_diff matches x86-32 functions at arbitrary relocation byte offsets
    from zkit import objects
    (src_obj_dir / "main.obj").write_bytes(good_coff)
    coff.coff_to_elf(src_obj_dir / "main.obj", src_obj_dir / "main.o")
    fdiff = objects.function_diff(out_obj / "main.o", src_obj_dir / "main.o", "_fn_main")
    assert fdiff["exact"] is True
    assert fdiff["machine"] == "x86"

    # 7. win32link.link_unit proves single COFF object strict linking
    u_res = win32link.link_unit(project, "test", "main.c", src_obj_dir / "main.obj")
    assert u_res["linked"] is True
    assert u_res["relocs_verified"] == 2


def _make_iso_dir_rec(name_bytes: bytes, extent: int, size: int, is_dir: bool) -> bytes:
    rec_len = 33 + len(name_bytes) + (1 if len(name_bytes) % 2 == 0 else 0)
    rec = bytearray(rec_len)
    rec[0] = rec_len
    struct.pack_into("<I", rec, 2, extent)
    struct.pack_into(">I", rec, 6, extent)
    struct.pack_into("<I", rec, 10, size)
    struct.pack_into(">I", rec, 14, size)
    rec[25] = 0x02 if is_dir else 0x00
    rec[32] = len(name_bytes)
    rec[33 : 33 + len(name_bytes)] = name_bytes
    return bytes(rec)


def _make_minimal_joliet_iso(files: dict[str, bytes]) -> bytes:
    """Build a minimal valid ISO 9660 + Joliet image with flat or nested paths (e.g. 'Vc7/bin/cl.exe')."""
    # Build directory tree
    tree: dict[str, dict] = {}
    for rel, payload in files.items():
        parts = rel.strip("/").split("/")
        cur = tree
        for d in parts[:-1]:
            cur = cur.setdefault(d, {})
        cur[parts[-1]] = payload

    # Allocate LBAs starting at 20 (16=PVD, 17=SVD/Joliet, 18=Terminator)
    sectors: dict[int, bytes] = {}
    next_lba = 20

    def emit_node(node: dict) -> tuple[int, int]:
        nonlocal next_lba
        # First emit children so we know their LBAs and sizes
        entries: list[tuple[str, bool, int, int]] = []
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                ext, sz = emit_node(val)
                entries.append((name, True, ext, sz))
            else:
                ext = next_lba
                n_sec = max(1, (len(val) + 2047) // 2048)
                for s in range(n_sec):
                    sectors[next_lba] = val[s * 2048 : (s + 1) * 2048].ljust(2048, b"\x00")
                    next_lba += 1
                entries.append((name, False, ext, len(val)))
        dir_lba = next_lba
        buf = bytearray()
        buf.extend(_make_iso_dir_rec(b"\x00", dir_lba, 2048, True))
        buf.extend(_make_iso_dir_rec(b"\x01", dir_lba, 2048, True))
        for name, is_dir, ext, sz in entries:
            enc = name.encode("utf-16-be")
            rec = _make_iso_dir_rec(enc, ext, sz, is_dir)
            if (len(buf) % 2048) + len(rec) > 2048:
                buf.extend(b"\x00" * (2048 - (len(buf) % 2048)))
            buf.extend(rec)
        dir_size = ((len(buf) + 2047) // 2048) * 2048
        buf.extend(b"\x00" * (dir_size - len(buf)))
        for s in range(dir_size // 2048):
            sectors[next_lba] = bytes(buf[s * 2048 : (s + 1) * 2048])
            next_lba += 1
        return dir_lba, dir_size

    root_lba, root_size = emit_node(tree)

    pvd = bytearray(2048)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[156:190] = _make_iso_dir_rec(b"\x00", root_lba, root_size, True)[:34]

    svd = bytearray(2048)
    svd[0] = 2
    svd[1:6] = b"CD001"
    svd[6] = 1
    svd[88:91] = b"%/E"
    svd[156:190] = _make_iso_dir_rec(b"\x00", root_lba, root_size, True)[:34]

    term = bytearray(2048)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    sectors[16] = bytes(pvd)
    sectors[17] = bytes(svd)
    sectors[18] = bytes(term)

    out = bytearray(next_lba * 2048)
    for lba, data in sectors.items():
        out[lba * 2048 : (lba + 1) * 2048] = data
    return bytes(out)


def _wrap_raw2448(iso_bytes: bytes) -> bytes:
    """Wrap a 2048-byte ISO image into raw 2448-byte Mode 1 MDF sectors (16B header + 2048B data + 384B ECC/sub)."""
    out = bytearray()
    for off in range(0, len(iso_bytes), 2048):
        sec = bytearray(2448)
        sec[0:12] = b"\x00" + b"\xff" * 10 + b"\x00"
        sec[15] = 1  # Mode 1
        sec[16:2064] = iso_bytes[off : off + 2048]
        out.extend(sec)
    return bytes(out)


def test_win32_iso_raw2448_7z_and_skip_present(tmp_path: Path):
    import shutil
    import subprocess
    import tarfile
    from zkit import fetch, iso

    payloads = {
        "Program Files/Microsoft Visual Studio .NET 2003/Vc7/bin/cl.exe": b"MZ_CL71",
        "Program Files/Microsoft Visual Studio .NET 2003/Vc7/include/stdio.h": b"/* stdio */",
        "Program Files/Microsoft Visual Studio .NET 2003/Common7/IDE/mspdb71.dll": b"MZ_PDB",
        "Win/System/msvcr71.dll": b"MZ_CRT",
    }
    iso_bytes = _make_minimal_joliet_iso(payloads)
    iso_path = tmp_path / "rainier.iso"
    iso_path.write_bytes(iso_bytes)

    # 1. Plain ISO extraction with layout rules (Rainier style)
    out_rainier = tmp_path / "out_rainier"
    layout = [
        {"from": "Program Files/Microsoft Visual Studio .NET 2003/Vc7/bin", "to": "BIN"},
        {"from": "Program Files/Microsoft Visual Studio .NET 2003/Common7/IDE/mspdb71.dll", "to": "BIN"},
        {"from": "Win/System/msvcr71.dll", "to": "BIN"},
    ]
    n = iso.extract_iso(iso_path, out_rainier, layout=layout)
    assert n == 3
    assert (out_rainier / "BIN" / "cl.exe").read_bytes() == b"MZ_CL71"
    assert (out_rainier / "BIN" / "mspdb71.dll").read_bytes() == b"MZ_PDB"
    assert (out_rainier / "BIN" / "msvcr71.dll").read_bytes() == b"MZ_CRT"

    # 2. Raw 2448-byte MDF ISO detection & direct extraction (MSVC7.1 style)
    mdf_bytes = _wrap_raw2448(iso_bytes)
    mdf_path = tmp_path / "VSPROD1.mdf"
    mdf_path.write_bytes(mdf_bytes)
    assert iso.detect_layout(mdf_path) == (2448, 16)
    out_mdf = tmp_path / "out_mdf"
    n_mdf = iso.extract_iso(mdf_path, out_mdf, layout=[
        {"from": "Program Files/Microsoft Visual Studio .NET 2003/Vc7/bin", "to": "BIN"},
        {"from": "Program Files/Microsoft Visual Studio .NET 2003/Vc7/include", "to": "INCLUDE"},
    ])
    assert n_mdf == 2
    assert (out_mdf / "BIN" / "cl.exe").read_bytes() == b"MZ_CL71"
    assert (out_mdf / "INCLUDE" / "stdio.h").read_bytes() == b"/* stdio */"

    # 3. 7z-wrapped MDF ISO (`format: "iso_7z"`) and 7z SFX (`format: "7z"` DirectX8.1 style)
    sevenz = shutil.which("7z") or shutil.which("7zz") or shutil.which("7za")
    if sevenz:
        mdf_stage = tmp_path / "stage_mdf" / "disc" / "image"
        mdf_stage.mkdir(parents=True)
        shutil.copy2(mdf_path, mdf_stage / "VSPROD1.mdf")
        arc_7z = tmp_path / "VSPROD1.7z"
        subprocess.run([sevenz, "a", "-y", str(arc_7z), str(tmp_path / "stage_mdf" / "disc")],
                       check=True, capture_output=True)
        out_7z_iso = tmp_path / "out_7z_iso"
        cnt = fetch._unpack_special(arc_7z, out_7z_iso, {
            "format": "iso_7z",
            "iso_member": "*/image/*.mdf",
            "layout": [{"from": "Program Files/Microsoft Visual Studio .NET 2003/Vc7/bin", "to": "BIN"}],
        }, "VSPROD1.7z")
        assert cnt == 1
        assert (out_7z_iso / "BIN" / "cl.exe").read_bytes() == b"MZ_CL71"

        dx_stage = tmp_path / "stage_dx" / "DXF" / "DXSDK"
        (dx_stage / "include").mkdir(parents=True)
        (dx_stage / "lib").mkdir(parents=True)
        (dx_stage / "include" / "d3d8.h").write_bytes(b"/* d3d8 */")
        (dx_stage / "lib" / "d3dx8.lib").write_bytes(b"LIB")
        dx_7z = tmp_path / "dx81.7z"
        subprocess.run([sevenz, "a", "-y", str(dx_7z), str(tmp_path / "stage_dx" / "DXF")],
                       check=True, capture_output=True)
        out_dx = tmp_path / "out_dx"
        cnt_dx = fetch._unpack_special(dx_7z, out_dx, {
            "format": "7z",
            "members": ["include/*", "lib/*"],
            "strip": 2,
        }, "dx81sdk_full.exe")
        assert cnt_dx == 2
        assert (out_dx / "include" / "d3d8.h").read_bytes() == b"/* d3d8 */"
        assert (out_dx / "lib" / "d3dx8.lib").read_bytes() == b"LIB"

    # 4. Tarball extraction (MSVC6.0_SP6 GitHub tar.gz style)
    vc6_stage = tmp_path / "MSVC600-commit" / "VC98" / "Bin"
    vc6_stage.mkdir(parents=True)
    (vc6_stage / "CL.EXE").write_bytes(b"MZ_VC6")
    vc6_tgz = tmp_path / "msvc6.tar.gz"
    with tarfile.open(vc6_tgz, "w:gz") as tf:
        tf.add(tmp_path / "MSVC600-commit", arcname="MSVC600-commit")
    out_vc6 = tmp_path / "out_vc6"
    assert fetch.unpack(vc6_tgz, out_vc6, "msvc6.tar.gz", strip=1) == 1
    assert (out_vc6 / "VC98" / "Bin" / "CL.EXE").read_bytes() == b"MZ_VC6"

    # 5. pending_archives skips compilers & SDKs already present in build/compilers/
    root = tmp_path / "proj"
    (root / "build" / "compilers" / "MSVC7.1" / "BIN").mkdir(parents=True)
    (root / "build" / "compilers" / "MSVC7.1" / "BIN" / "CL.EXE").write_bytes(b"MZ")
    (root / "build" / "compilers" / "DirectX8.1" / "include").mkdir(parents=True)
    (root / "build" / "compilers" / "DirectX8.1" / "include" / "d3d8.h").write_bytes(b"/* ok */")
    cfg = {
        "platform": "win32",
        "compilers": "build/compilers",
        "compiler": "MSVC7.1",
        "compiler_download": [
            {
                "url": "https://example.invalid/VSPROD1.7z",
                "sha256": "0" * 64,
                "folder": "build/compilers/MSVC7.1",
                "marker": "BIN/CL.EXE",
                "format": "iso_7z",
            },
            {
                "url": "https://example.invalid/dx81sdk_full.exe",
                "sha256": "1" * 64,
                "folder": "build/compilers/DirectX8.1",
                "marker": "include/d3d8.h",
                "sdk": True,
                "format": "7z",
            },
        ],
    }
    assert fetch.pending_archives(root, cfg) == []
    # Removing DirectX8.1 marker makes only DirectX8.1 pending (MSVC7.1 stays skipped!)
    (root / "build" / "compilers" / "DirectX8.1" / "include" / "d3d8.h").unlink()
    pending = fetch.pending_archives(root, cfg)
    assert len(pending) == 1
    assert pending[0][0]["folder"] == "build/compilers/DirectX8.1"
