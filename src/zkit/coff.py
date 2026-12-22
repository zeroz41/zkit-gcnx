"""i386 COFF `.obj` reader and ELF i386 converter.

MSVC (`cl.exe`) and Intel C++ (`icl.exe`) emit 32-bit COFF objects. Converting
a compiled COFF object to a relocatable ELF i386 object (`coff_to_elf`) lets
`objdiff-cli` compare it directly against `zkit delink`'s ELF i386 target
objects (which carry `.note.split` original virtual addresses and exact symbol
sizes) with identical relocation types (`R_386_32` and `R_386_PC32`).
"""

from __future__ import annotations

import collections
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .pe import R_386_32, R_386_PC32

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_REL_I386_DIR32 = 0x0006
IMAGE_REL_I386_DIR32NB = 0x0007
IMAGE_REL_I386_REL32 = 0x0014

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_LNK_INFO = 0x00000200
IMAGE_SCN_LNK_REMOVE = 0x00000800
IMAGE_SCN_LNK_COMDAT = 0x00001000
IMAGE_SCN_LNK_NRELOC_OVFL = 0x01000000
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3
IMAGE_SYM_CLASS_LABEL = 6
IMAGE_SYM_CLASS_FILE = 103
IMAGE_SYM_CLASS_WEAK_EXTERNAL = 105


@dataclass(frozen=True)
class CoffReloc:
    offset: int
    symbol_index: int
    type: int


@dataclass(frozen=True)
class CoffSymbol:
    index: int
    name: str
    value: int
    section: int  # 1-based section number; 0 = undef, -1 = abs, -2 = debug
    type: int
    storage_class: int
    aux_count: int

    @property
    def is_function(self) -> bool:
        return (self.type & 0x30) == 0x20

    @property
    def is_section(self) -> bool:
        return self.storage_class == IMAGE_SYM_CLASS_STATIC and self.value == 0 and self.aux_count > 0


@dataclass
class CoffSection:
    index: int  # 1-based
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int
    data: bytes
    relocations: list[CoffReloc] = field(default_factory=list)

    @property
    def align(self) -> int:
        bits = (self.characteristics >> 20) & 0xF
        return (1 << (bits - 1)) if bits else 4

    @property
    def is_nobits(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) and self.raw_offset == 0

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE))

    @property
    def is_alloc(self) -> bool:
        if self.characteristics & (IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE | IMAGE_SCN_MEM_DISCARDABLE):
            return False
        if self.name.startswith((".debug", ".drectve", ".sxdata", ".chks64")):
            return False
        return bool(
            self.characteristics
            & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA)
        )


@dataclass
class CoffObject:
    sections: list[CoffSection]
    symbols: list[CoffSymbol | None]  # raw slot index -> symbol (None for aux slots)
    source: str | None = None

    @classmethod
    def parse(cls, raw: bytes) -> "CoffObject":
        if len(raw) < 20:
            raise ValueError("COFF object is truncated")
        machine, num_secs, _ts, sym_ptr, num_syms, opt_sz, _chars = struct.unpack_from("<HHIIIHH", raw, 0)
        if machine != IMAGE_FILE_MACHINE_I386:
            raise ValueError(f"Unsupported COFF machine 0x{machine:04X}; expected i386 (0x014C)")
        strtab_off = sym_ptr + num_syms * 18
        strtab = raw[strtab_off:] if sym_ptr and strtab_off < len(raw) else b""

        def read_str(offset: int) -> str:
            if offset < 4 or offset >= len(strtab):
                return ""
            end = strtab.find(b"\x00", offset)
            return strtab[offset:end if end != -1 else len(strtab)].decode("latin1", "replace")

        def read_name(raw8: bytes) -> str:
            if raw8[:4] == b"\x00\x00\x00\x00":
                return read_str(struct.unpack_from("<I", raw8, 4)[0])
            text = raw8.rstrip(b"\x00").decode("latin1", "replace")
            if text.startswith("/") and text[1:].isdigit():
                return read_str(int(text[1:]))
            return text

        sections: list[CoffSection] = []
        sh_off = 20 + opt_sz
        for i in range(num_secs):
            off = sh_off + i * 40
            name = read_name(raw[off:off + 8])
            vsz, vaddr, rsz, rptr, relptr, _lnno, nreloc, _nln, chars = struct.unpack_from("<IIIIIIHHI", raw, off + 8)
            data = raw[rptr:rptr + rsz] if rptr and rsz else b""
            relocs: list[CoffReloc] = []
            if relptr and nreloc:
                start_idx = 0
                count = nreloc
                if (chars & IMAGE_SCN_LNK_NRELOC_OVFL) and nreloc == 0xFFFF:
                    count = struct.unpack_from("<I", raw, relptr)[0]
                    start_idx = 1
                for ri in range(start_idx, count):
                    rv, rsym, rtype = struct.unpack_from("<IIH", raw, relptr + ri * 10)
                    relocs.append(CoffReloc(rv, rsym, rtype))
            sections.append(CoffSection(i + 1, name, vsz, vaddr, rsz, rptr, chars, data, relocs))

        symbols: list[CoffSymbol | None] = []
        source: str | None = None
        i = 0
        while i < num_syms:
            off = sym_ptr + i * 18
            name = read_name(raw[off:off + 8])
            val, secnum, stype, sclass, aux = struct.unpack_from("<IhhBB", raw, off + 8)
            sym = CoffSymbol(i, name, val, secnum, stype, sclass, aux)
            symbols.append(sym)
            if sclass == IMAGE_SYM_CLASS_FILE and aux > 0 and source is None:
                aux_raw = raw[off + 18:off + 18 * (1 + aux)]
                source = aux_raw.split(b"\x00", 1)[0].decode("latin1", "replace") or None
            for _ in range(aux):
                symbols.append(None)
            i += 1 + aux
        return cls(sections, symbols, source)

    @classmethod
    def load(cls, path: Path) -> "CoffObject":
        return cls.parse(path.read_bytes())


def _trim_code_pad(blob: bytes, start: int, end: int) -> int:
    """Trim trailing MSVC/ICL alignment padding (`0x90` NOP / `0xCC` INT3) from a function span."""
    pos = end
    while pos > start and blob[pos - 1] in (0x90, 0xCC):
        pos -= 1
    return max(pos - start, 1 if end > start else 0)


def _canonical_section_name(name: str, is_code: bool, is_nobits: bool, is_write: bool) -> str:
    """Map MSVC/ICL COMDAT/grouped COFF section names to canonical ELF section names for objdiff."""
    if name == ".text$x":
        return ".text$x"
    if name == ".xdata$x":
        return ".xdata$x"
    if name.startswith(".text"):
        return ".text"
    if name.startswith(".rdata"):
        return ".rdata"
    if name.startswith(".bss"):
        return ".bss"
    if name.startswith(".data"):
        return ".data"
    if is_code:
        return ".text"
    if is_nobits:
        return ".bss"
    return ".data" if is_write else ".rdata"


def coff_to_elf(coff_path: Path, elf_path: Path) -> None:
    """Convert a compiled i386 COFF `.obj` into an ELF i386 `.o` suitable for `objdiff-cli`."""
    from . import delink

    obj = CoffObject.load(coff_path)
    alloc_secs = [s for s in obj.sections if s.is_alloc and (s.raw_size > 0 or s.is_nobits)]

    # Group COFF sections by canonical ELF section name (merging /Gy COMDAT .text fragments in order)
    grouped: dict[str, list[CoffSection]] = collections.defaultdict(list)
    for sec in alloc_secs:
        cname = _canonical_section_name(sec.name, sec.is_code, sec.is_nobits, bool(sec.characteristics & IMAGE_SCN_MEM_WRITE))
        grouped[cname].append(sec)

    # Concatenate grouped sections with their alignment preserved
    sec_offsets: dict[int, tuple[str, int]] = {}  # coff_sec_index -> (elf_sec_name, base_offset)
    elf_sections: list[tuple[str, int, bytes | int, int]] = []
    elf_blobs: dict[str, bytearray] = {}

    for cname, members in grouped.items():
        nobits = all(m.is_nobits for m in members)
        max_align = max((m.align for m in members), default=4)
        cursor = 0
        blob = bytearray()
        for m in members:
            align = max(m.align, 1)
            if cursor % align:
                pad = align - (cursor % align)
                if not nobits:
                    blob.extend((b"\x90" if m.is_code else b"\x00") * pad)
                cursor += pad
            sec_offsets[m.index] = (cname, cursor)
            if nobits:
                cursor += m.raw_size
            else:
                blob.extend(m.data)
                cursor += len(m.data)
        if nobits:
            elf_sections.append((cname, delink.SHT_NOBITS, cursor, max_align))
        else:
            elf_blobs[cname] = blob
            elf_sections.append((cname, delink.SHT_PROGBITS, bytes(blob), max_align))

    # Collect defined symbols per COFF section so we can compute exact symbol sizes
    defs_by_coff_sec: dict[int, list[CoffSymbol]] = collections.defaultdict(list)
    for sym in obj.symbols:
        if sym is None or sym.section <= 0 or sym.section not in sec_offsets:
            continue
        if sym.storage_class not in (IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_WEAK_EXTERNAL):
            continue
        if sym.is_section:
            continue
        defs_by_coff_sec[sym.section].append(sym)

    # Map COFF symbol index -> ELF symbol row index
    rows: list[dict] = []
    row_by_coff_idx: dict[int, int] = {}
    undef_by_name: dict[str, int] = {}

    def add_undef(name: str) -> int:
        # Normalize Win32 stdcall IAT import references (`__imp__LoadLibraryA@4` -> `__imp_LoadLibraryA`)
        # so objdiff-cli matches them 1:1 against PE IAT symbols emitted by `zkit delink`.
        if name.startswith("__imp__") and "@" in name[7:]:
            bare, suffix = name[7:].rsplit("@", 1)
            if suffix.isdigit():
                name = "__imp_" + bare
        if name not in undef_by_name:
            undef_by_name[name] = len(rows)
            rows.append({
                "name": name, "section": None, "value": 0, "size": 0,
                "kind": "notype", "bind": "global", "address": 0,
            })
        return undef_by_name[name]

    # Map COFF section index -> CoffSection for size lookup
    sec_by_index = {s.index: s for s in alloc_secs}
    # Section-base local symbols (for COFF relocations targeting a section symbol directly)
    sec_sym_row: dict[int, int] = {}

    for sec in alloc_secs:
        cname, base = sec_offsets[sec.index]
        # Register defined symbols with inferred sizes
        sec_defs = sorted(defs_by_coff_sec.get(sec.index, []), key=lambda s: (s.value, s.index))
        for i, sym in enumerate(sec_defs):
            next_val = sec_defs[i + 1].value if i + 1 < len(sec_defs) else sec.raw_size
            if sec.is_code and not sec.is_nobits:
                sz = _trim_code_pad(sec.data, sym.value, next_val)
            else:
                sz = max(next_val - sym.value, 0)
            bind = (
                "weak" if sym.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                else "local" if sym.storage_class == IMAGE_SYM_CLASS_STATIC
                else "global"
            )
            kind = "func" if (sym.is_function or sec.is_code) else "object"
            idx = len(rows)
            rows.append({
                "name": sym.name,
                "section": cname,
                "value": base + sym.value,
                "size": sz,
                "kind": kind,
                "bind": bind,
                "address": 0,
            })
            row_by_coff_idx[sym.index] = idx

    # Map remaining referenced symbols (section symbols & undefined externs)
    elf_relocs: dict[str, list[tuple[int, int, int, int]]] = collections.defaultdict(list)
    for sec in alloc_secs:
        if sec.is_nobits:
            continue
        cname, base = sec_offsets[sec.index]
        blob = elf_blobs[cname]
        for rel in sec.relocations:
            coff_sym = obj.symbols[rel.symbol_index] if rel.symbol_index < len(obj.symbols) else None
            if coff_sym is None:
                continue
            slot = base + rel.offset
            if slot + 4 > len(blob):
                continue
            raw_addend = struct.unpack_from("<i", blob, slot)[0]
            if rel.type == IMAGE_REL_I386_DIR32:
                elf_rtype = R_386_32
                addend = raw_addend
            elif rel.type == IMAGE_REL_I386_REL32:
                elf_rtype = R_386_PC32
                addend = raw_addend - 4
            else:
                continue

            if coff_sym.index in row_by_coff_idx:
                sym_idx = row_by_coff_idx[coff_sym.index]
            elif coff_sym.section > 0 and coff_sym.section in sec_offsets:
                # Relocation against a section symbol (e.g. `.rdata` / `$SG...` / `.text`)
                t_cname, t_base = sec_offsets[coff_sym.section]
                if coff_sym.section not in sec_sym_row:
                    t_sec = sec_by_index.get(coff_sym.section)
                    t_size = len(t_sec.data) if (t_sec is not None and not t_sec.is_nobits) else 0
                    sec_sym_row[coff_sym.section] = len(rows)
                    rows.append({
                        "name": f".sec_{coff_sym.section}_{t_cname}",
                        "section": t_cname,
                        "value": t_base,
                        "size": t_size,
                        "kind": "object",
                        "bind": "local",
                        "address": 0,
                    })
                sym_idx = sec_sym_row[coff_sym.section]
                addend += coff_sym.value
            elif coff_sym.name:
                sym_idx = add_undef(coff_sym.name)
            else:
                continue

            struct.pack_into("<I", blob, slot, 0)
            elf_relocs[cname].append((slot, elf_rtype, sym_idx, addend))

    # Update final section bytes after zeroing relocation slots
    final_sections = [
        (name, kind, bytes(elf_blobs[name]) if kind != delink.SHT_NOBITS else data, align)
        for name, kind, data, align in elf_sections
    ]
    delink.write_object(delink.X86, final_sections, rows, elf_relocs, elf_path, source=obj.source)
