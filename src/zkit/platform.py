"""What differs between consoles, behind one interface: how the original executable is read, how its code is
decoded, how addresses are written, and which disassembler and decompiler language fit.

- gamecube (also Wii): a DOL (or the main DOL inside a disc image), big-endian PowerPC, CodeWarrior names.
- switch: an NSO module or an ELF of one, little-endian AArch64, Itanium names. Addresses are stored as
  offsets from the module base and written base + offset (0x7100000000 by the usual convention).
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

SWITCH_BASE = 0x7100000000    # where a Switch module's offsets are written (the usual convention; display only)

ANY_HEX = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]{6,16})$")


@dataclass(frozen=True)
class Section:
    kind: str       # "text" or "data"
    address: int
    size: int


class Platform:
    name = "generic"
    pointer_size = 4
    endian = ">"
    base = 0
    digits = 8
    ghidra_language = ""
    # The compiler gives every translation unit its own copy of each literal and the linker keeps them apart
    # (CodeWarrior); clang's mergeable sections share one copy across units, so literals prove nothing there.
    literals_per_unit = False
    # Where a unit's data may start: CodeWarrior aligns every object's sections to a word; clang's string sections
    # are byte-aligned, so a unit's strings start anywhere.
    unit_alignment = 1
    # The code forms references are decoded from (said in the limits of what lists them).
    references = "straight-line address forms"

    def open(self, path: Path):
        raise NotImplementedError

    def sections(self, image) -> list[Section]:
        raise NotImplementedError

    def words(self, image, address: int, size: int) -> list[int]:
        return image.words(address, size)

    def read(self, image, address: int, size: int) -> bytes:
        return image.read(address, size)

    def calls(self, image, start: int, size: int) -> list[tuple[int, int]]:
        raise NotImplementedError

    def addresses(self, image, start: int, size: int, context: dict) -> list[tuple[int, int, str]]:
        """(pc, address, kind) for absolute addresses straight-line code forms; kind: addr, load, store, f32, f64."""
        raise NotImplementedError

    def indirect_calls(self, image, start: int, size: int) -> int:
        raise NotImplementedError

    def data_pointers(self, image) -> Iterable[tuple[int, int]]:
        """(holder, pointee) for pointer-sized words in data that point into the image."""
        raise NotImplementedError

    def in_image(self, image, value: int) -> bool:
        raise NotImplementedError

    def text(self, address: int) -> str:
        return f"0x{address + self.base:0{self.digits}X}"

    def parse(self, text: str) -> int | None:
        """An address as written by people or tools (with or without 0x, with or without the base)."""
        match = ANY_HEX.match(text.strip())
        if not match or (len(match[1]) < self.digits and not text.strip().lower().startswith("0x")):
            return None
        value = int(match[1], 16)
        return value - self.base if self.base and value >= self.base else value

    def cite_pattern(self) -> str:
        """Regex with one group finding original addresses cited in text."""
        raise NotImplementedError

    @property
    def cite_hint(self) -> str:
        """A character every cited address contains (a fast filter before the regex)."""
        if self.name == "gamecube":
            return "8"
        if self.name == "win32":
            return "0"
        return f"{self.base >> 32:X}"[:1] or "0"

    def cite_value(self, group: str) -> int:
        value = int(group, 16)
        return value - self.base if self.base and value >= self.base else value


class GameCube(Platform):
    name = "gamecube"
    ghidra_language = "PowerPC:BE:32:Gekko_Broadway"
    literals_per_unit = True
    unit_alignment = 4
    references = "straight-line lis/addi and r2/r13 forms"
    IMAGE = (0x80000000, 0x81800000)

    def open(self, path: Path):
        from .gc import Dol
        return Dol.load(path)

    def sections(self, image) -> list[Section]:
        return [Section(s.kind, s.address, s.size) for s in image.sections]

    def calls(self, image, start: int, size: int) -> list[tuple[int, int]]:
        from .gc import direct_calls
        return direct_calls(image, start, size)

    def addresses(self, image, start: int, size: int, context: dict) -> list[tuple[int, int, str]]:
        from .gc import track_addresses
        try:
            words = image.words(start, size)
        except ValueError:
            return []
        return [(pc, value, kind) for pc, (value, kind) in track_addresses(words, start, context.get("sda", {})).items()]

    def indirect_calls(self, image, start: int, size: int) -> int:
        try:
            return sum(1 for w in image.words(start, size) if w == 0x4E800421)  # bctrl
        except ValueError:
            return 0

    def data_pointers(self, image) -> Iterable[tuple[int, int]]:
        for section in image.sections:
            if section.kind != "data":
                continue
            raw = image.raw[section.offset:section.offset + section.size - section.size % 4]
            for index, word in enumerate(struct.unpack(f">{len(raw) // 4}I", raw)):
                if self.IMAGE[0] <= word < self.IMAGE[1]:
                    yield section.address + index * 4, word

    def in_image(self, image, value: int) -> bool:
        return self.IMAGE[0] <= value < self.IMAGE[1]

    def cite_pattern(self) -> str:
        return r"(?<![0-9A-Fa-f])(?:0x)?(8[01][0-9A-Fa-f]{6})(?![0-9A-Fa-f])"


class Switch(Platform):
    name = "switch"
    pointer_size = 8
    endian = "<"
    digits = 10
    ghidra_language = "AARCH64:LE:64:v8A"
    references = ("straight-line adrp/add, adrp/ldr/str and literal-load forms (a load through a GOT slot refers "
                  "to what the slot holds)")

    def __init__(self, base: int = SWITCH_BASE):
        self.base = base

    def open(self, path: Path):
        from .nx import load
        return load(path)

    def sections(self, image) -> list[Section]:
        return [Section("text" if s.kind == "code" else "data", s.offset, s.size) for s in image.segments
                if s.name != "bss"]

    def calls(self, image, start: int, size: int) -> list[tuple[int, int]]:
        from .aarch64 import direct_calls, tail_calls
        try:
            words = image.words(start, size)
        except ValueError:
            return []
        return direct_calls(words, start) + tail_calls(words, start, start + size)

    def addresses(self, image, start: int, size: int, context: dict) -> list[tuple[int, int, str]]:
        from .aarch64 import relative_references, track_addresses
        from .nxdata import int32_reader
        try:
            words = image.words(start, size)
        except ValueError:
            return []
        out, got = [], _got(image)
        for pc, (address, kind) in track_addresses(words, start, image.pointers.get).items():
            # A load from a pointer slot (a vtable reference) also refers to what the slot holds; from a GOT slot,
            # the linker's and no data of the program's, only to that (to nothing in the module for an import).
            if not (kind == "load" and any(a <= address < b for a, b in got)):
                out.append((pc, address, kind))
            if kind == "load" and address in image.pointers:
                out.append((pc, image.pointers[address], "addr"))
        relative = relative_references(words, start, int32_reader(image), context.get("extent"))
        out += [(pc, address, "addr") for pc, address in relative if self.in_image(image, address)]
        return out

    def indirect_calls(self, image, start: int, size: int) -> int:
        from .aarch64 import indirect_calls
        try:
            return indirect_calls(image.words(start, size))
        except ValueError:
            return 0

    def data_pointers(self, image) -> Iterable[tuple[int, int]]:
        got = _got(image)                              # code reaching through a GOT slot refers to what it holds
        return [(h, p) for h, p in image.pointers.items() if not any(a <= h < b for a, b in got)]

    def in_image(self, image, value: int) -> bool:
        return 0 <= value < len(image.image)

    def cite_pattern(self) -> str:
        high = f"{self.base >> 32:X}"
        return rf"(?<![0-9A-Fa-f])(?:0x)?({high}[0-9A-Fa-f]{{8}})(?![0-9A-Fa-f])"


def _got(image) -> list[tuple[int, int]]:
    """A module's global offset table (`.got`, `.got.plt`): slots the linker fills with addresses for code."""
    tables = getattr(image, "tables", {})
    return [tables[name] for name in (".got", ".got.plt") if name in tables]


def demangle_itanium(names: list[str]) -> list[str | None]:
    """Itanium C++ names demangled in one batch (llvm-cxxfilt or c++filt); None where nothing changes."""
    import shutil
    import subprocess
    from .fetch import llvm_tool
    tool = llvm_tool("llvm-cxxfilt") or shutil.which("c++filt")
    if tool is None or not names:
        return [None] * len(names)
    result = subprocess.run([tool], input="\n".join(names), capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=300)
    lines = result.stdout.splitlines()
    if len(lines) != len(names):
        return [None] * len(names)
    return [line if line != name else None for name, line in zip(names, lines)]


class Win32(Platform):
    name = "win32"
    pointer_size = 4
    endian = "<"
    base = 0
    digits = 8
    ghidra_language = "x86:LE:32:default"
    unit_alignment = 4
    references = "x86-32 call/jmp rel32 and absolute disp32/imm32 operands"

    def open(self, path: Path):
        from .pe import Pe
        return Pe.load(path)

    def sections(self, image) -> list[Section]:
        return [Section(s.kind, s.address, s.size) for s in image.sections if s.size > 0]

    def calls(self, image, start: int, size: int) -> list[tuple[int, int]]:
        from .pe import direct_calls
        return direct_calls(image, start, size)

    def addresses(self, image, start: int, size: int, context: dict) -> list[tuple[int, int, str]]:
        from .pe import code_addresses
        return code_addresses(image, start, size)

    def indirect_calls(self, image, start: int, size: int) -> int:
        from .pe import indirect_calls
        return indirect_calls(image, start, size)

    def data_pointers(self, image) -> Iterable[tuple[int, int]]:
        for section in image.sections:
            if section.kind != "data" or section.raw_size < 4:
                continue
            raw = image.raw[section.raw_offset:section.raw_offset + section.raw_size - section.raw_size % 4]
            for index, word in enumerate(struct.unpack(f"<{len(raw) // 4}I", raw)):
                if image.in_image(word):
                    yield section.address + index * 4, word

    def in_image(self, image, value: int) -> bool:
        return image.in_image(value)

    def cite_pattern(self) -> str:
        return r"(?<![0-9A-Fa-f])(?:0x)?(00[4-9A-Fa-f][0-9A-Fa-f]{5})(?![0-9A-Fa-f])"


def platform_name(target: dict) -> str:
    """A target's platform, "gamecube", "switch", or "win32", however its project spells it."""
    kind = (target.get("platform") or "gamecube").lower()
    if kind in ("gamecube", "wii", "gc"):
        return "gamecube"
    if kind in ("switch", "nx"):
        return "switch"
    if kind in ("win32", "pe", "pe32", "x86", "windows"):
        return "win32"
    raise ValueError(f"Unknown platform {kind!r}; use gamecube, switch, or win32")


def for_target(target: dict) -> Platform:
    name = platform_name(target)
    if name == "gamecube":
        return GameCube()
    if name == "win32":
        return Win32()
    base = target.get("base", SWITCH_BASE)
    return Switch(int(base, 0) if isinstance(base, str) else int(base))
