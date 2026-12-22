"""Win32 PE32 executable reader and x86-32 (i386) code analysis.

Reads any 32-bit x86 PE image (including binaries whose section names were
post-link scrubbed or whose IAT was rebuilt), parses its Rich header and
import table, and decodes x86-32 direct calls, absolute references, and
relocatable instruction slots using Capstone.
"""

from __future__ import annotations

import collections
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

R_386_32 = 1
R_386_PC32 = 2

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

_CS = None


def _capstone():
    global _CS
    if _CS is None:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = True
        _CS = md
    return _CS


@dataclass(frozen=True)
class PeSection:
    index: int
    name: str
    raw_name: str
    kind: str  # "text" or "data"
    address: int  # absolute VA (image_base + rva)
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def size(self) -> int:
        return max(self.virtual_size, self.raw_size)

    @property
    def end(self) -> int:
        return self.address + self.size


@dataclass(frozen=True)
class RichEntry:
    product_id: int
    build: int
    count: int


class Pe:
    """A 32-bit x86 PE image. Reads are by virtual address, little-endian."""

    def __init__(self, raw: bytes, code_sections: tuple[str, ...] = ()):
        if len(raw) < 0x100 or raw[:2] != b"MZ":
            raise ValueError("File is not a valid PE image (missing MZ header)")
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        if e_lfanew + 24 > len(raw) or raw[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise ValueError("File is not a valid PE image (missing PE signature)")
        machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", raw, e_lfanew + 4
        )
        if machine != 0x014C:
            raise ValueError(f"Unsupported PE machine 0x{machine:04X}; expected i386 (0x014C)")
        opt_off = e_lfanew + 24
        magic = struct.unpack_from("<H", raw, opt_off)[0]
        if magic != 0x010B:
            raise ValueError(f"Unsupported PE optional header magic 0x{magic:04X}; expected PE32 (0x010B)")

        self.raw = raw
        self.e_lfanew = e_lfanew
        self.timestamp = timestamp
        self.characteristics = characteristics
        self.entry_rva = struct.unpack_from("<I", raw, opt_off + 16)[0]
        self.image_base = struct.unpack_from("<I", raw, opt_off + 28)[0]
        self.entry = self.image_base + self.entry_rva
        self.size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]
        self.num_data_dirs = struct.unpack_from("<I", raw, opt_off + 92)[0]
        self.data_dirs: list[tuple[int, int]] = []
        for i in range(min(self.num_data_dirs, 16)):
            rva, sz = struct.unpack_from("<II", raw, opt_off + 96 + i * 8)
            self.data_dirs.append((rva, sz))

        self.rich = _parse_rich(raw, e_lfanew)
        sh_off = opt_off + opt_size
        raw_secs = []
        for i in range(num_sections):
            off = sh_off + i * 40
            raw_name = raw[off:off + 8].rstrip(b"\x00").decode("latin1", "replace")
            vsz, rva, rsz, rptr = struct.unpack_from("<IIII", raw, off + 8)
            chars = struct.unpack_from("<I", raw, off + 36)[0]
            raw_secs.append((i, raw_name, rva, vsz, rptr, rsz, chars))

        self.sections: list[PeSection] = _classify_sections(
            raw, self.image_base, self.entry_rva, self.data_dirs, raw_secs, set(code_sections)
        )
        self.image_lo = min((s.address for s in self.sections), default=self.image_base)
        self.image_hi = max((s.end for s in self.sections), default=self.image_base + self.size_of_image)
        self.imports = _parse_imports(self)

    @classmethod
    def load(cls, path: Path, code_sections: tuple[str, ...] = ()) -> "Pe":
        return cls(path.read_bytes(), code_sections=code_sections)

    def section_at(self, address: int) -> PeSection | None:
        for sec in self.sections:
            if sec.address <= address < sec.end:
                return sec
        return None

    def va_to_file(self, address: int) -> int | None:
        sec = self.section_at(address)
        if sec is None:
            return None
        delta = address - sec.address
        if delta < sec.raw_size:
            return sec.raw_offset + delta
        return None

    def in_image(self, address: int) -> bool:
        return self.section_at(address) is not None

    def in_code(self, address: int) -> bool:
        sec = self.section_at(address)
        return sec is not None and sec.kind == "text"

    def read(self, address: int, size: int) -> bytes:
        if size <= 0:
            return b""
        sec = self.section_at(address)
        if sec is None or address + size > sec.end:
            raise ValueError(f"0x{address:08X}+0x{size:X} is not inside one PE section")
        delta = address - sec.address
        if delta >= sec.raw_size:
            return bytes(size)
        avail = min(size, sec.raw_size - delta)
        chunk = self.raw[sec.raw_offset + delta:sec.raw_offset + delta + avail]
        if avail < size:
            return chunk + bytes(size - avail)
        return chunk

    def words(self, address: int, size: int) -> list[int]:
        data = self.read(address, size - size % 4)
        return list(struct.unpack(f"<{len(data) // 4}I", data))


def _parse_rich(raw: bytes, e_lfanew: int) -> list[RichEntry]:
    rich_idx = raw.find(b"Rich", 0x40, e_lfanew)
    if rich_idx == -1 or rich_idx + 8 > e_lfanew:
        return []
    key = struct.unpack_from("<I", raw, rich_idx + 4)[0]
    words: list[int] = []
    off = rich_idx - 4
    while off >= 0x40:
        w = struct.unpack_from("<I", raw, off)[0] ^ key
        words.append(w)
        if w == 0x536E6144:  # "DanS"
            break
        off -= 4
    if not words or words[-1] != 0x536E6144:
        return []
    words.reverse()
    out: list[RichEntry] = []
    for i in range(4, len(words) - 1, 2):
        comp_id, count = words[i], words[i + 1]
        out.append(RichEntry((comp_id >> 16) & 0xFFFF, comp_id & 0xFFFF, count))
    return out


def _looks_like_eh4_thunks(raw: bytes, rptr: int, rsz: int) -> bool:
    """Detect a scrubbed `.text$x` section holding MSVC/ICL EH4 unwind thunks."""
    if rsz < 16 or rptr + rsz > len(raw):
        return False
    sample = raw[rptr:rptr + min(rsz, 4096)]
    # `mov eax, imm32; jmp rel32` (B8 .. .. .. .. E9 .. .. .. ..) repeated
    hits = sum(1 for i in range(0, len(sample) - 10) if sample[i] == 0xB8 and sample[i + 5] == 0xE9)
    return hits >= 4


def _looks_like_eh4_xdata(raw: bytes, rptr: int, rsz: int) -> bool:
    """Detect a scrubbed `.xdata$x` section holding MSVC/ICL EH4 FuncInfo tables (magic 0x19930520)."""
    if rsz < 16 or rptr + rsz > len(raw):
        return False
    sample = raw[rptr:rptr + min(rsz, 4096)]
    return sample.count(struct.pack("<I", 0x19930520)) >= 2


def _classify_sections(
    raw: bytes,
    image_base: int,
    entry_rva: int,
    data_dirs: list[tuple[int, int]],
    raw_secs: list[tuple[int, str, int, int, int, int, int]],
    explicit_code: set[str],
) -> list[PeSection]:
    import_rva = data_dirs[1][0] if len(data_dirs) > 1 else 0
    rsrc_rva = data_dirs[2][0] if len(data_dirs) > 2 else 0
    used_names: dict[str, int] = collections.Counter()
    out: list[PeSection] = []
    for idx, raw_name, rva, vsz, rptr, rsz, chars in raw_secs:
        span = max(vsz, rsz)
        contains_ep = rva <= entry_rva < rva + span
        contains_imp = bool(import_rva and rva <= import_rva < rva + span)
        contains_rsrc = bool(rsrc_rva and rva <= rsrc_rva < rva + span)
        is_eh_code = not raw_name and _looks_like_eh4_thunks(raw, rptr, rsz)
        is_eh_xdata = not raw_name and _looks_like_eh4_xdata(raw, rptr, rsz)

        if raw_name:
            name = raw_name
        elif contains_ep:
            name = ".text"
        elif is_eh_code:
            name = ".text$x"
        elif is_eh_xdata:
            name = ".xdata$x"
        elif contains_imp:
            name = ".idata"
        elif contains_rsrc:
            name = ".rsrc"
        elif idx == 2 and not raw_name:
            name = ".rdata"
        elif idx == 3 and not raw_name:
            name = ".data"
        else:
            name = f".sec{idx}"

        used_names[name] += 1
        if used_names[name] > 1:
            name = f"{name}_{idx}"

        is_code = (
            name in explicit_code
            or name.startswith(".text")
            or contains_ep
            or is_eh_code
            or bool((chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) and not contains_imp and name != ".tls")
        )
        out.append(
            PeSection(
                index=idx,
                name=name,
                raw_name=raw_name,
                kind="text" if is_code else "data",
                address=image_base + rva,
                rva=rva,
                virtual_size=vsz,
                raw_offset=rptr,
                raw_size=rsz,
                characteristics=chars,
            )
        )
    return out


def _parse_imports(pe: Pe) -> dict[int, str]:
    """Return {iat_slot_va: '__imp_<func>'} for every named/ordinal PE import."""
    if len(pe.data_dirs) <= 1:
        return {}
    imp_rva, imp_sz = pe.data_dirs[1]
    if not imp_rva or not imp_sz:
        return {}
    off = pe.va_to_file(pe.image_base + imp_rva)
    if off is None:
        return {}
    raw = pe.raw
    out: dict[int, str] = {}
    while off + 20 <= len(raw):
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", raw, off)
        if not (oft or name_rva or ft):
            break
        dll_off = pe.va_to_file(pe.image_base + name_rva)
        dll_name = "unknown"
        if dll_off is not None:
            end = raw.find(b"\x00", dll_off)
            if end != -1:
                dll_name = raw[dll_off:end].decode("latin1", "replace").rsplit(".", 1)[0]
        lookup_rva = oft or ft
        lookup_off = pe.va_to_file(pe.image_base + lookup_rva)
        slot_va = pe.image_base + ft
        idx = 0
        while lookup_off is not None and lookup_off + 4 <= len(raw):
            thunk = struct.unpack_from("<I", raw, lookup_off)[0]
            if thunk == 0:
                break
            if thunk & 0x80000000:
                ordinal = thunk & 0xFFFF
                sym = f"__imp_{dll_name}_ord_{ordinal}"
            else:
                hint_off = pe.va_to_file(pe.image_base + thunk)
                if hint_off is not None and hint_off + 2 < len(raw):
                    end = raw.find(b"\x00", hint_off + 2)
                    fname = raw[hint_off + 2:end].decode("latin1", "replace") if end != -1 else f"ord_{idx}"
                    sym = f"__imp_{fname}"
                else:
                    sym = f"__imp_{dll_name}_{idx}"
            out[slot_va + idx * 4] = sym
            lookup_off += 4
            idx += 1
        off += 20
    return out


# x86-32 instruction decoding

def _disasm_insns(pe: Pe, start: int, size: int):
    try:
        code = pe.read(start, size)
    except ValueError:
        return []
    return list(_capstone().disasm(code, start))


def direct_calls(pe: Pe, start: int, size: int) -> list[tuple[int, int]]:
    """(site_va, target_va) for direct `call rel32` and external tail `jmp rel32`."""
    end = start + size
    out: list[tuple[int, int]] = []
    for ins in _disasm_insns(pe, start, size):
        raw = ins.bytes
        if not raw:
            continue
        op = raw[0]
        if op == 0xE8 and len(raw) == 5:
            disp = struct.unpack_from("<i", raw, 1)[0]
            tgt = (ins.address + 5 + disp) & 0xFFFFFFFF
            if pe.in_code(tgt):
                out.append((ins.address, tgt))
        elif op == 0xE9 and len(raw) == 5:
            disp = struct.unpack_from("<i", raw, 1)[0]
            tgt = (ins.address + 5 + disp) & 0xFFFFFFFF
            if not (start <= tgt < end) and pe.in_code(tgt):
                out.append((ins.address, tgt))
    return out


def indirect_calls(pe: Pe, start: int, size: int) -> int:
    count = 0
    for ins in _disasm_insns(pe, start, size):
        if ins.mnemonic == "call" and ins.bytes and ins.bytes[0] != 0xE8:
            count += 1
    return count


def code_addresses(pe: Pe, start: int, size: int) -> list[tuple[int, int, str]]:
    """(pc, target_va, kind) for image addresses referenced by disp32 or imm32 operands."""
    out: list[tuple[int, int, str]] = []
    for ins in _disasm_insns(pe, start, size):
        raw = ins.bytes
        if not raw or raw[0] in (0xE8, 0xE9):
            continue
        disp_off = getattr(ins, "disp_offset", 0)
        disp_sz = getattr(ins, "disp_size", 0)
        if disp_off and disp_sz == 4 and disp_off + 4 <= len(raw):
            val = struct.unpack_from("<I", raw, disp_off)[0]
            if pe.in_image(val):
                kind = "store" if ins.mnemonic.startswith(("mov", "fst", "add", "sub", "inc", "dec", "or", "and", "xor")) else "load"
                out.append((ins.address, val, kind))
        imm_off = getattr(ins, "imm_offset", 0)
        imm_sz = getattr(ins, "imm_size", 0)
        if imm_off and imm_sz == 4 and imm_off + 4 <= len(raw):
            val = struct.unpack_from("<I", raw, imm_off)[0]
            if pe.in_image(val):
                out.append((ins.address, val, "addr"))
    return out


def code_relocations(
    pe: Pe,
    start: int,
    size: int,
    resolved: Callable[[int], bool],
) -> tuple[list[tuple[int, int, int, bool]], dict[int, int]]:
    """Extract x86-32 relocations from `[start, start+size)`.

    Returns `(relocs, cleared)` where:
    - `relocs`: `[(slot_va, r_type, target_va, False)]` using `R_386_32` (1) and `R_386_PC32` (2).
    - `cleared`: `{slot_va: 0}` — each 4-byte relocation slot to zero in the cut section bytes.
    """
    end = start + size
    relocs: list[tuple[int, int, int, bool]] = []
    cleared: dict[int, int] = {}
    for ins in _disasm_insns(pe, start, size):
        raw = ins.bytes
        if not raw:
            continue
        op = raw[0]
        # Direct near call / tail jump (E8 / E9 rel32)
        if op in (0xE8, 0xE9) and len(raw) == 5:
            disp = struct.unpack_from("<i", raw, 1)[0]
            tgt = (ins.address + 5 + disp) & 0xFFFFFFFF
            is_internal_branch = (op == 0xE9 and start <= tgt < end)
            if not is_internal_branch and pe.in_image(tgt) and not resolved(tgt):
                slot = ins.address + 1
                relocs.append((slot, R_386_PC32, tgt, False))
                cleared[slot] = 0
            continue
        # 32-bit absolute displacement (direct memory operand or SIB/indexed base+disp32)
        disp_off = getattr(ins, "disp_offset", 0)
        disp_sz = getattr(ins, "disp_size", 0)
        if disp_off and disp_sz == 4 and disp_off + 4 <= len(raw):
            val = struct.unpack_from("<I", raw, disp_off)[0]
            if pe.in_image(val):
                slot = ins.address + disp_off
                relocs.append((slot, R_386_32, val, False))
                cleared[slot] = 0
        # 32-bit immediate pointing into the PE image (push imm32, mov reg, imm32, etc.)
        imm_off = getattr(ins, "imm_offset", 0)
        imm_sz = getattr(ins, "imm_size", 0)
        if imm_off and imm_sz == 4 and imm_off + 4 <= len(raw):
            val = struct.unpack_from("<I", raw, imm_off)[0]
            if pe.in_image(val):
                slot = ins.address + imm_off
                relocs.append((slot, R_386_32, val, False))
                cleared[slot] = 0
    return relocs, cleared


def disasm_x86(
    pe: Pe,
    start: int,
    size: int,
    name_lookup: Callable[[int], str] | None = None,
    mark_address: int | None = None,
    max_lines: int = 400,
) -> tuple[str, bool]:
    """Format x86-32 disassembly with symbol resolution for `zkit asm`."""
    insns = _disasm_insns(pe, start, size)
    truncated = len(insns) > max_lines
    lines: list[str] = []
    for ins in insns[:max_lines]:
        note_parts: list[str] = []
        raw = ins.bytes
        if raw and raw[0] in (0xE8, 0xE9) and len(raw) == 5:
            disp = struct.unpack_from("<i", raw, 1)[0]
            tgt = (ins.address + 5 + disp) & 0xFFFFFFFF
            if name_lookup and not (raw[0] == 0xE9 and start <= tgt < start + size):
                nm = name_lookup(tgt)
                if nm:
                    note_parts.append(nm)
        else:
            for attr_off, attr_sz in (("disp_offset", "disp_size"), ("imm_offset", "imm_size")):
                off = getattr(ins, attr_off, 0)
                sz = getattr(ins, attr_sz, 0)
                if off and sz == 4 and off + 4 <= len(raw):
                    val = struct.unpack_from("<I", raw, off)[0]
                    if pe.in_image(val):
                        nm = pe.imports.get(val) or (name_lookup(val) if name_lookup else "")
                        if nm:
                            note_parts.append(f"=0x{val:08X} {nm}")
        hex_bytes = raw.hex()
        text = f"{ins.mnemonic} {ins.op_str}".rstrip()
        note = ("  ; " + ", ".join(note_parts)) if note_parts else ""
        mark = "   <=" if mark_address is not None and ins.address == mark_address != start else ""
        lines.append(f"{ins.address:08X}  {hex_bytes:<18}  {text}{note}{mark}")
    return "\n".join(lines), truncated


def detect_peetles_blocks(pe: Pe) -> list[tuple[int, int]]:
    """Find `(start_va, end_va)` of Peetles DRM zero-padded macro regions (`peetles__header` .. `peetles_begin`)."""
    out: list[tuple[int, int]] = []
    marker = b"peetles__header"
    end_marker = b"peetles_begin"
    for sec in pe.sections:
        if sec.kind != "text" or sec.raw_size == 0:
            continue
        blob = pe.raw[sec.raw_offset:sec.raw_offset + sec.raw_size]
        pos = 0
        while True:
            hit = blob.find(marker, pos)
            if hit == -1:
                break
            end = blob.find(end_marker, hit + len(marker), hit + 0x4000)
            if end != -1:
                out.append((sec.address + hit, sec.address + end + len(end_marker)))
                pos = end + len(end_marker)
            else:
                pos = hit + len(marker)
    return out
