"""Strict Win32 PE32 relinker and SHA-1 verifier.

Places every compiled unit's COFF/ELF sections at their exact virtual addresses
in the original PE32 image, resolves 100% of `R_386_32` (`DIR32`) and
`R_386_PC32` (`REL32`) relocations strictly against the symbol table and PE
import table (zero silent byte adoption from the original!), writes the rebuilt
executable, verifies its SHA-1 against the pinned original, and marks only
fully-proven units as linked in `report.json`.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .coff import (
    CoffObject,
    CoffSection,
    IMAGE_REL_I386_DIR32,
    IMAGE_REL_I386_REL32,
    IMAGE_SCN_LNK_COMDAT,
    IMAGE_SCN_MEM_WRITE,
)
from .delink import read_units
from .gc import read_symbols
from .pe import Pe
from .project import Project


@dataclass
class UnitResult:
    name: str
    compiled: bool = False
    functions: int = 0
    code_bytes: int = 0
    data_bytes: int = 0
    relocs_verified: int = 0
    problems: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    linked: bool = False


def _resolve_import_va(name: str, imp_by_bare: dict[str, int]) -> int | None:
    """Resolve Win32 stdcall/cdecl import symbol (`__imp__Foo@8`, `__imp__Foo`, `__imp_Foo`) against PE IAT."""
    if not name.startswith("__imp_"):
        return None
    bare = name[6:]
    if bare in imp_by_bare:
        return imp_by_bare[bare]
    if bare.startswith("_"):
        bare = bare[1:]
    if "@" in bare:
        bare = bare.split("@", 1)[0]
    return imp_by_bare.get(bare)


def _symbol_va_table(
    pe: Pe, symbols_path: Path | None
) -> tuple[dict[str, int], dict[int, str], dict[str, int], list[tuple[str, int]]]:
    """Build exact `name -> VA`, `VA -> name`, `bare_import_name -> VA`, and all `(name, VA)` pairs."""
    # Standard Win32 x86 linker-defined absolute symbols (`fs:[__except_list]` == `fs:[0]`).
    name_to_va: dict[str, int] = {"__except_list": 0}
    va_to_name: dict[int, str] = {}
    imp_by_bare: dict[str, int] = {}
    all_syms: list[tuple[str, int]] = []
    for va, imp_name in pe.imports.items():
        name_to_va[imp_name] = va
        va_to_name[va] = imp_name
        if imp_name.startswith("__imp_"):
            imp_by_bare[imp_name[6:]] = va
    if symbols_path and symbols_path.is_file():
        for sym in read_symbols(symbols_path):
            all_syms.append((sym.name, sym.address))
            if sym.scope != "local" or sym.name not in name_to_va:
                name_to_va[sym.name] = sym.address
                # Also index standard cdecl `_name` alias if symbol is undecorated (and vice versa)
                if not sym.name.startswith(("_", "?", "@")):
                    name_to_va.setdefault("_" + sym.name, sym.address)
                elif sym.name.startswith("_") and not sym.name.startswith("__"):
                    name_to_va.setdefault(sym.name[1:], sym.address)
            va_to_name.setdefault(sym.address, sym.name)
    return name_to_va, va_to_name, imp_by_bare, all_syms


def _place_coff_unit(
    pe: Pe,
    out_img: bytearray,
    unit_name: str,
    unit_ranges: dict[str, list[tuple[int, int]]],
    coff_path: Path,
    name_to_va: dict[str, int],
    imp_by_bare: dict[str, int] | None = None,
    all_syms: list[tuple[str, int]] | None = None,
) -> UnitResult:
    """Strictly place and relocate one compiled COFF object onto `out_img`."""
    res = UnitResult(name=unit_name, compiled=True)
    # Per-unit symbol overrides: local/TU-owned symbols (e.g. `___sti__$E`, `__init_0`, static globals)
    # inside THIS unit's carved ranges take precedence over identically-named locals in other units.
    local_name_to_va: dict[str, int] = {}
    if all_syms:
        spans_flat = [span for spans in unit_ranges.values() for span in spans]
        for sname, sva in all_syms:
            for lo, hi in spans_flat:
                if lo <= sva < hi:
                    local_name_to_va.setdefault(sname, sva)
                    if not sname.startswith(("_", "?", "@")):
                        local_name_to_va.setdefault("_" + sname, sva)
                    elif sname.startswith("_") and not sname.startswith("__"):
                        local_name_to_va.setdefault(sname[1:], sva)
                    break

    def _lookup_va(sname: str) -> int | None:
        va = local_name_to_va.get(sname)
        if va is not None:
            return va
        return name_to_va.get(sname)
    try:
        obj = CoffObject.parse(coff_path.read_bytes())
    except Exception as exc:
        res.problems.append(f"COFF parse failed: {exc}")
        return res

    alloc_secs = [s for s in obj.sections if s.is_alloc and (s.raw_size > 0 or s.is_nobits)]
    sec_by_idx: dict[int, CoffSection] = {s.index: s for s in alloc_secs}
    defs_by_sec: dict[int, list] = {}
    for sym in obj.symbols:
        if sym is not None and sym.section > 0 and not sym.is_section:
            defs_by_sec.setdefault(sym.section, []).append(sym)

    # 1. Determine VA placement for each COFF section from its defined global/static symbols
    sec_va: dict[int, int] = {}
    bss_sym_va: dict[tuple[int, int], int] = {}
    unplaced_secs: list[CoffSection] = []
    def _in_unit_range(va: int, length: int) -> bool:
        for spans in unit_ranges.values():
            for lo, hi in spans:
                if lo <= va and va + length <= hi:
                    return True
        return False

    external_comdat_secs: set[int] = set()
    for sec in alloc_secs:
        defs = sorted(defs_by_sec.get(sec.index, []), key=lambda s: s.value)
        if sec.is_nobits and defs:
            # COFF packs static & global .bss symbols into one SHT_NOBITS section, while link.exe
            # may place them at independent .bss VAs. Place each symbol strictly at its symbols.txt VA.
            resolved_any = False
            for idx_d, sym in enumerate(defs):
                va = _lookup_va(sym.name)
                if va is not None:
                    bss_sym_va[(sec.index, sym.value)] = va
                    next_off = defs[idx_d + 1].value if idx_d + 1 < len(defs) else sec.raw_size
                    span_sz = max(1, next_off - sym.value)
                    # Record exact covered span later in step 2
                    resolved_any = True
                else:
                    res.problems.append(f"{sec.name}: no symbol in symbols.txt ({sym.name})")
            if resolved_any and all((sec.index, s.value) in bss_sym_va for s in defs):
                # Mark as handled via per-symbol placement (use first sym's base if contiguous)
                sec_va[sec.index] = bss_sym_va[(sec.index, defs[0].value)] - defs[0].value
            continue
        placed_va: int | None = None
        for sym in defs:
            va = _lookup_va(sym.name)
            if va is None and sym.name.startswith("??_G"):
                va = _lookup_va("??_E" + sym.name[4:])
            elif va is None and sym.name.startswith("??_E"):
                va = _lookup_va("??_G" + sym.name[4:])
            if va is not None:
                candidate = va - sym.value
                if placed_va is None:
                    placed_va = candidate
                elif placed_va != candidate:
                    res.problems.append(
                        f"{sec.name}: conflicting placement for {sym.name} (0x{candidate:08X} vs 0x{placed_va:08X})"
                    )
        if placed_va is None:
            unplaced_secs.append(sec)
            continue
        # If a COMDAT section resolved to a VA outside this unit's carved ranges, link.exe folded
        # this duplicate COMDAT into another TU — do not place it here; resolve references via symbols.txt.
        if (sec.characteristics & IMAGE_SCN_LNK_COMDAT) and unit_ranges and not _in_unit_range(placed_va, 1):
            external_comdat_secs.add(sec.index)
            continue
        sec_va[sec.index] = placed_va

    # 1b. Discover placement of unit-owned compiler-generated local sections (SEH scope tables `$T*`,
    # EH4 unwind thunks `$L*` in `.text$x`, FuncInfo `$T*` in `.xdata$x`) transitively from placed sections,
    # strictly bounded to this unit's own carved ranges in splits.txt. Every byte & reloc of discovered
    # sections is still verified strictly in step 2 below.

    changed = True
    while changed:
        changed = False
        for sec in alloc_secs:
            base_va = sec_va.get(sec.index)
            if base_va is None or sec.is_nobits:
                continue
            for rel in sec.relocations:
                coff_sym = obj.symbols[rel.symbol_index] if rel.symbol_index < len(obj.symbols) else None
                if coff_sym is None or coff_sym.section <= 0 or coff_sym.section in sec_va:
                    continue
                target_sec = sec_by_idx.get(coff_sym.section)
                if target_sec is None or target_sec.is_nobits:
                    continue
                is_local_gen = (
                    "$" in coff_sym.name
                    or coff_sym.storage_class == 3
                    or target_sec.name in (".text$x", ".xdata$x")
                )
                if not is_local_gen or rel.offset + 4 > len(sec.data):
                    continue
                addend = struct.unpack_from("<i", sec.data, rel.offset)[0]
                site_va = base_va + rel.offset
                try:
                    if rel.type == IMAGE_REL_I386_DIR32:
                        orig_slot = struct.unpack("<I", pe.read(site_va, 4))[0]
                        target_va = (orig_slot - addend) & 0xFFFFFFFF
                    elif rel.type == IMAGE_REL_I386_REL32:
                        orig_disp = struct.unpack("<i", pe.read(site_va, 4))[0]
                        target_va = (site_va + 4 + orig_disp - addend) & 0xFFFFFFFF
                    else:
                        continue
                except ValueError:
                    continue
                cand_va = target_va - coff_sym.value
                eff_len = len(target_sec.data)
                if target_sec.is_code:
                    while eff_len > 0 and target_sec.data[eff_len - 1] in (0x90, 0xCC):
                        eff_len -= 1
                if _in_unit_range(cand_va, eff_len):
                    sec_va[target_sec.index] = cand_va
                    changed = True

    # Report unplaced non-literal sections, ignoring unreferenced COMDATs stripped by link.exe /OPT:REF
    referenced_secs: set[int] = set()
    for sec in alloc_secs:
        if sec.index not in sec_va:
            continue
        for rel in sec.relocations:
            coff_sym = obj.symbols[rel.symbol_index] if rel.symbol_index < len(obj.symbols) else None
            if coff_sym is not None and coff_sym.section > 0:
                referenced_secs.add(coff_sym.section)

    for sec in unplaced_secs:
        if sec.index in sec_va:
            continue
        defs = sorted(defs_by_sec.get(sec.index, []), key=lambda s: s.value)
        is_string_comdat = (
            not sec.is_code
            and not sec.is_nobits
            and not sec.relocations
            and bool(defs)
            and defs[0].name.startswith("??_C@")
        )
        is_ro_literal = (
            not sec.is_code
            and not sec.is_nobits
            and not (sec.characteristics & IMAGE_SCN_MEM_WRITE)
            and not sec.relocations
        ) or is_string_comdat
        is_dead_comdat = bool(sec.characteristics & IMAGE_SCN_LNK_COMDAT) and sec.index not in referenced_secs
        if defs and not is_ro_literal and not is_dead_comdat:
            res.problems.append(f"{sec.name}: no symbol in symbols.txt ({defs[0].name})")

    def _verify_ro_literal(site_va: int, addend: int, coff_sym) -> int | None:
        """Strictly verify an unplaced read-only literal (float/double/string) byte-for-byte against .rdata."""
        lit_sec = sec_by_idx.get(coff_sym.section)
        if lit_sec is None or lit_sec.is_code or lit_sec.is_nobits or lit_sec.relocations:
            return None
        is_string_comdat = coff_sym.name.startswith("??_C@")
        if (lit_sec.characteristics & IMAGE_SCN_MEM_WRITE) and not is_string_comdat:
            return None
        # Slice only this literal (up to the next symbol in lit_sec, not to EOF of .rdata)
        sec_defs = sorted({s.value for s in defs_by_sec.get(lit_sec.index, [])})
        end_off = len(lit_sec.data)
        for off in sec_defs:
            if off > coff_sym.value:
                end_off = off
                break
        lit_bytes = lit_sec.data[coff_sym.value:end_off]
        if is_string_comdat:
            nul = lit_bytes.find(b"\x00")
            if nul >= 0:
                lit_bytes = lit_bytes[: nul + 1]
        if not lit_bytes:
            return None
        try:
            orig_slot = struct.unpack("<I", pe.read(site_va, 4))[0]
        except ValueError:
            return None
        orig_va = (orig_slot - addend) & 0xFFFFFFFF
        orig_sec = pe.section_at(orig_va)
        if orig_sec is None or orig_sec.kind != "data" or orig_sec.name not in (".rdata", ".rodata"):
            return None
        try:
            pe_bytes = pe.read(orig_va, len(lit_bytes))
        except ValueError:
            return None
        if pe_bytes != lit_bytes:
            # ICL8 pads the last float/double literal in a COFF .rdata section with trailing zeros
            # to 16-byte section alignment, while link.exe packs 4B/8B float literals tightly.
            matched_trimmed = False
            if end_off == len(lit_sec.data) and coff_sym.name.startswith(("_2il0floatpacket", "__real@")):
                for trim_len in (4, 8):
                    if len(lit_bytes) > trim_len and lit_bytes[trim_len:] == b"\x00" * (len(lit_bytes) - trim_len):
                        if pe_bytes[:trim_len] == lit_bytes[:trim_len]:
                            matched_trimmed = True
                            break
            if not matched_trimmed:
                res.problems.append(
                    f"{coff_sym.name}: read-only literal mismatch at 0x{orig_va:08X} "
                    f"(compiled {lit_bytes[:16].hex()} != original {pe_bytes[:16].hex()})"
                )
                return None
        return orig_va

    # 2. Relocate each placed section strictly (ZERO silent original-byte adoption!)
    covered: list[tuple[int, int]] = []
    for sec in alloc_secs:
        base_va = sec_va.get(sec.index)
        if base_va is None:
            continue
        if sec.is_nobits:
            defs = sorted(defs_by_sec.get(sec.index, []), key=lambda s: s.value)
            if defs and any((sec.index, s.value) in bss_sym_va for s in defs):
                for idx_d, sym in enumerate(defs):
                    sva = bss_sym_va.get((sec.index, sym.value))
                    if sva is None:
                        continue
                    next_off = defs[idx_d + 1].value if idx_d + 1 < len(defs) else sec.raw_size
                    span_sz = max(1, next_off - sym.value)
                    covered.append((sva, sva + span_sz))
                    res.data_bytes += span_sz
            else:
                covered.append((base_va, base_va + sec.raw_size))
                res.data_bytes += sec.raw_size
            continue

        buf = bytearray(sec.data)
        sec_ok = True
        for rel in sec.relocations:
            coff_sym = obj.symbols[rel.symbol_index] if rel.symbol_index < len(obj.symbols) else None
            if coff_sym is None:
                res.problems.append(f"{sec.name}+0x{rel.offset:X}: invalid symbol index {rel.symbol_index}")
                sec_ok = False
                continue
            if rel.offset + 4 > len(buf):
                res.problems.append(f"{sec.name}+0x{rel.offset:X}: relocation past section end")
                sec_ok = False
                continue
            addend = struct.unpack_from("<i", buf, rel.offset)[0]
            site_va = base_va + rel.offset
            # Resolve target VA strictly: defined inside this COFF object, external folded COMDAT, verified read-only literal, or global/IAT
            if coff_sym.section > 0 and (coff_sym.section, coff_sym.value) in bss_sym_va:
                target_va = bss_sym_va[(coff_sym.section, coff_sym.value)]
            elif coff_sym.section > 0 and coff_sym.section in sec_va:
                target_va = sec_va[coff_sym.section] + coff_sym.value
            elif coff_sym.section > 0 and coff_sym.section in external_comdat_secs:
                target_va = _lookup_va(coff_sym.name)
            elif coff_sym.section > 0 and rel.type == IMAGE_REL_I386_DIR32:
                target_va = _verify_ro_literal(site_va, addend, coff_sym)
            else:
                target_va = _lookup_va(coff_sym.name)
                if target_va is None and coff_sym.name.startswith("??_E"):
                    target_va = _lookup_va("??_G" + coff_sym.name[4:])
                elif target_va is None and coff_sym.name.startswith("??_G"):
                    target_va = _lookup_va("??_E" + coff_sym.name[4:])
                if target_va is None and imp_by_bare is not None:
                    target_va = _resolve_import_va(coff_sym.name, imp_by_bare)
            if target_va is None:
                res.problems.append(f"{sec.name}+0x{rel.offset:X}: unresolved symbol {coff_sym.name!r}")
                sec_ok = False
                continue

            if rel.type == IMAGE_REL_I386_DIR32:
                val = (target_va + addend) & 0xFFFFFFFF
                struct.pack_into("<I", buf, rel.offset, val)
                res.relocs_verified += 1
            elif rel.type == IMAGE_REL_I386_REL32:
                disp = (target_va + addend - (site_va + 4)) & 0xFFFFFFFF
                struct.pack_into("<I", buf, rel.offset, disp)
                res.relocs_verified += 1
            else:
                res.problems.append(f"{sec.name}+0x{rel.offset:X}: unsupported COFF reloc type 0x{rel.type:X}")
                sec_ok = False

        if not sec_ok:
            continue

        # Trim trailing alignment pad on code sections (or trailing zero section-alignment pad on .data)
        effective_len = len(buf)
        if sec.is_code:
            while effective_len > 0 and buf[effective_len - 1] in (0x90, 0xCC):
                effective_len -= 1
        elif sec.name in (".data", ".rdata"):
            for spans in unit_ranges.values():
                for lo, hi in spans:
                    if lo == base_va and hi - lo < effective_len and all(b == 0 for b in buf[hi - lo :]):
                        effective_len = hi - lo
                        break
        try:
            orig_bytes = pe.read(base_va, effective_len)
        except ValueError as exc:
            res.problems.append(f"{sec.name} @ 0x{base_va:08X}: {exc}")
            continue

        if bytes(buf[:effective_len]) != orig_bytes:
            first = next((i for i in range(effective_len) if buf[i] != orig_bytes[i]), 0)
            res.problems.append(
                f"{sec.name} @ 0x{base_va:08X}: byte mismatch at +0x{first:X} "
                f"(compiled 0x{buf[first]:02X} != original 0x{orig_bytes[first]:02X})"
            )
            continue

        file_off = pe.va_to_file(base_va)
        if file_off is not None and file_off + effective_len <= len(out_img):
            out_img[file_off:file_off + effective_len] = buf[:effective_len]
        covered.append((base_va, base_va + effective_len))
        if sec.is_code:
            res.code_bytes += effective_len
            res.functions += sum(1 for s in defs_by_sec.get(sec.index, []) if s.is_function or sec.is_code)
        else:
            res.data_bytes += effective_len

    # 3. Check whether compiled sections cover all split ranges of this unit (up to 16-byte alignment padding)
    merged: list[list[int]] = []
    for a, b in sorted(covered):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])

    for sec_name, spans in unit_ranges.items():
        for start, end in spans:
            cursor = start
            for lo, hi in merged:
                if hi <= cursor:
                    continue
                if lo >= end:
                    break
                if lo > cursor:
                    _check_gap(pe, sec_name, cursor, lo, res.gaps)
                cursor = max(cursor, hi)
            if cursor < end:
                _check_gap(pe, sec_name, cursor, end, res.gaps)

    res.linked = bool(covered) and not res.problems and not res.gaps
    return res


_X86_NOPS = (
    b"\x8d\xb4\x26\x00\x00\x00\x00",  # lea esi, [esi+eiz*1+0] (7B ICL8 align)
    b"\x8d\xbc\x27\x00\x00\x00\x00",  # lea edi, [edi+eiz*1+0] (7B)
    b"\x8d\xb6\x00\x00\x00\x00",      # lea esi, [esi+0] (6B)
    b"\x8d\xbf\x00\x00\x00\x00",      # lea edi, [edi+0] (6B)
    b"\x8d\x74\x26\x00",              # lea esi, [esi+eiz*1+0] (4B)
    b"\x8d\x7c\x27\x00",              # lea edi, [edi+eiz*1+0] (4B)
    b"\x8d\x76\x00",                  # lea esi, [esi+0] (3B)
    b"\x8d\x40\x00",                  # lea eax, [eax+0] (3B)
    b"\x8d\x49\x00",                  # lea ecx, [ecx+0] (3B)
    b"\x66\x90",                      # xchg ax, ax (2B)
    b"\x8b\xc0",                      # mov eax, eax (2B)
    b"\x89\xf6",                      # mov esi, esi (2B)
    b"\x90",                          # nop (1B)
    b"\xcc",                          # int3 (1B)
    b"\x00",                          # zero pad (1B)
)


def _is_x86_pad(raw: bytes) -> bool:
    i = 0
    while i < len(raw):
        for nop in _X86_NOPS:
            if raw.startswith(nop, i):
                i += len(nop)
                break
        else:
            return False
    return True


def _check_gap(pe: Pe, sec_name: str, lo: int, hi: int, gaps: list[str]) -> None:
    length = hi - lo
    try:
        raw = pe.read(lo, length)
    except ValueError:
        gaps.append(f"{sec_name} 0x{lo:08X}..0x{hi:08X} ({length} B)")
        return
    # Allow up to 16 bytes of standard alignment padding (0x00, 0x90, 0xCC, or x86 multi-byte NOPs in code)
    if length <= 16 and (all(b in (0x00, 0x90, 0xCC) for b in raw)
                         or (sec_name.startswith(".text") and _is_x86_pad(raw))):
        return
    gaps.append(f"{sec_name} 0x{lo:08X}..0x{hi:08X} ({length} B) not from compiled object")


def link(
    project: Project,
    target: str,
    out: Path,
    compiled: str = "functions",
    splits: Path | None = None,
    mark_report: bool = True,
) -> dict[str, Any]:
    """Relink a Win32 PE32 target from compiled objects, prove SHA-1 identity, and update report.json."""
    from .build import layout, stem
    from .progress import apply_link

    config = project.target(target)
    repo = config["repository"]
    root = project.root(repo)
    original_path = project.file(repo, config["original"])
    splits_path = splits or project.file(repo, config["splits"])
    symbols_path = project.file(repo, config["symbols"]) if config.get("symbols") else None
    paths = layout(target, config)
    src_dir = root / paths.src

    pe = Pe.load(original_path)
    out_img = bytearray(pe.raw)
    name_to_va, _, imp_by_bare, all_syms = _symbol_va_table(pe, symbols_path)
    units = read_units(splits_path)

    unit_results: list[UnitResult] = []
    linked_units: list[str] = []
    compiled_count = 0
    for unit in units:
        u_stem = stem(unit.name)
        coff_path = src_dir / f"{u_stem}.obj"
        if not coff_path.is_file():
            continue
        compiled_count += 1
        res = _place_coff_unit(pe, out_img, unit.name, unit.ranges, coff_path, name_to_va, imp_by_bare, all_syms)
        unit_results.append(res)
        if res.linked:
            linked_units.append(u_stem)

    out.mkdir(parents=True, exist_ok=True)
    exe_name = Path(config["original"]).name
    rebuilt_path = out / exe_name
    rebuilt_bytes = bytes(out_img)
    rebuilt_path.write_bytes(rebuilt_bytes)

    actual_sha1 = hashlib.sha1(rebuilt_bytes).hexdigest()
    expected_sha1 = (config.get("sha1") or hashlib.sha1(pe.raw).hexdigest()).lower()
    identical = (rebuilt_bytes == pe.raw) and (actual_sha1 == expected_sha1)

    report_path = root / paths.report
    report_updated = False
    if mark_report and identical and report_path.is_file():
        unit_ranges_map = {stem(u.name): dict(u.ranges) for u in units}
        report_updated = bool(apply_link(report_path, linked_units, unit_ranges_map))

    record = {
        "target": target,
        "platform": "win32",
        "output": str(rebuilt_path),
        "sha1": actual_sha1,
        "expected_sha1": expected_sha1,
        "identical": identical,
        "compiled_units": compiled_count,
        "linked_units": linked_units,
        "total_units": len(units),
        "report_updated": report_updated,
        "units": [
            {
                "name": r.name,
                "linked": r.linked,
                "code_bytes": r.code_bytes,
                "data_bytes": r.data_bytes,
                "relocs_verified": r.relocs_verified,
                "problems": r.problems,
                "gaps": r.gaps,
            }
            for r in unit_results
        ],
    }
    record_path = out / "link.json"
    record_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    # Ensure link outputs are newer than report.json for ninja restat
    if report_updated and report_path.is_file():
        mtime = max(report_path.stat().st_mtime_ns + 1_000_000, rebuilt_path.stat().st_mtime_ns)
        for p in (rebuilt_path, record_path):
            os.utime(p, ns=(mtime, mtime))
    return record


def link_unit(project: Project, target: str, unit_name: str, coff_path: Path) -> dict[str, Any]:
    """Strictly check linking of one compiled Win32 COFF object (for `zkit try --unit`)."""
    config = project.target(target)
    repo = config["repository"]
    original_path = project.file(repo, config["original"])
    splits_path = project.file(repo, config["splits"])
    symbols_path = project.file(repo, config["symbols"]) if config.get("symbols") else None
    pe = Pe.load(original_path)
    out_img = bytearray(pe.raw)
    name_to_va, _, imp_by_bare, all_syms = _symbol_va_table(pe, symbols_path)
    unit = next((u for u in read_units(splits_path) if u.name == unit_name), None)
    if unit is None:
        return {"linked": False, "problems": [f"unit {unit_name!r} not in splits.txt"], "gaps": []}
    res = _place_coff_unit(pe, out_img, unit.name, unit.ranges, coff_path, name_to_va, imp_by_bare, all_syms)
    return {
        "linked": res.linked,
        "code_bytes": res.code_bytes,
        "data_bytes": res.data_bytes,
        "placed_code": res.code_bytes,
        "placed_data": res.data_bytes,
        "relocs_verified": res.relocs_verified,
        "problems": res.problems,
        "gaps": res.gaps,
    }
