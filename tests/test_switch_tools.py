"""Read-only tools on a hand-built Switch module (an NSO with MOD0, a dynamic section and relocations): typed data
reads and strings, vtable slots, and the GOT, which code reaches through and no unit owns. No compiler needed."""

import support  # noqa: F401  (isolates config, cache and state)
import json
import os
import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from zkit import nx

RELATIVE, GLOB_DAT, JUMP_SLOT = nx.R_AARCH64_RELATIVE, nx.R_AARCH64_GLOB_DAT, nx.R_AARCH64_JUMP_SLOT
TEXT, RODATA, DATA, END = 0x0, 0x1000, 0x2000, 0x3000
VTABLE, NUMBERS, DYNAMIC, GOT_PLT, GOT, INIT = 0x2000, 0x2020, 0x2100, 0x2200, 0x2220, 0x2240
GNU_GOT = 0x21E0                                                       # .got right before .got.plt, as GNU ld puts it
SJIS, UTF8, LATIN = RODATA, RODATA + 0x10, RODATA + 0x30


def adrp(rd, pc, target):
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return 0x90000000 | (imm & 3) << 29 | (imm >> 2 & 0x7FFFF) << 5 | rd


def ldr(rt, rn, offset):
    return 0xF9400000 | (offset // 8) << 10 | rn << 5 | rt


def add(rd, rn, imm):
    return 0x91000000 | imm << 10 | rn << 5 | rd


RET = 0xD65F03C0


def module(got: int = GOT, bss: int = 0x100) -> bytes:
    """An NSO: two functions that reach a vtable and an import through the GOT and one that forms a table's address;
    the vtable (its methods relocated), a table of plain numbers, strings in three encodings, and the linker's
    tables laid out as Nintendo's linker does: .dynamic, .got.plt, .got (led by .dynamic's address), .init_array
    (or with the .got at `GNU_GOT`)."""
    image = bytearray(END)
    struct.pack_into("<I", image, 4, 0x8)                              # MOD0 at 8
    image[0x8:0xC] = b"MOD0"
    struct.pack_into("<6i", image, 0xC, DYNAMIC - 0x8, END - 0x8, END + 0x100 - 0x8, 0, 0, 0)
    code = {0x100: [adrp(8, 0x100, got + 8), ldr(8, 8, (got + 8) & 0xFFF), add(8, 8, 16), RET],
            0x120: [adrp(9, 0x120, got + 16), ldr(9, 9, (got + 16) & 0xFFF), RET],
            0x140: [adrp(10, 0x140, NUMBERS), add(10, 10, NUMBERS & 0xFFF), RET],
            0x160: [0x94000000 | ((0x100 - 0x160) >> 2 & 0x3FFFFFF), RET]}   # bl foo_set
    for start, words in code.items():
        struct.pack_into(f"<{len(words)}I", image, start, *words)
    image[SJIS:SJIS + 13] = "キャラツリー".encode("shift_jis") + b"\0"
    image[UTF8:UTF8 + 19] = "武器モーション".encode("utf-8") + b"\0"
    image[LATIN:LATIN + 6] = b"\x80Caf\xe9\0"                         # neither encoding: escaped
    struct.pack_into("<2Q", image, NUMBERS, 3, 10)                    # plain numbers, never relocated
    names = b"\0ext_func\0ext_data\0"
    symbols = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0) + \
        struct.pack("<IBBHQQ", 10, 0x11, 0, 0, 0, 0)
    relocations = [(VTABLE + 0x10, RELATIVE, 0, 0x100), (VTABLE + 0x18, RELATIVE, 0, 0x120),
                   (NUMBERS + 0x10, RELATIVE, 0, SJIS), (got + 8, RELATIVE, 0, VTABLE), (got + 16, GLOB_DAT, 2, 0),
                   (got + 24, RELATIVE, 0, NUMBERS), (INIT, RELATIVE, 0, 0x140)]
    rela = b"".join(struct.pack("<QQq", at, index << 32 | kind, addend) for at, kind, index, addend in relocations)
    plt = struct.pack("<QQq", GOT_PLT + 24, 1 << 32 | JUMP_SLOT, 0)
    symtab, strtab, rela_at, plt_at = RODATA + 0x100, RODATA + 0x148, RODATA + 0x200, RODATA + 0x300
    image[symtab:symtab + len(symbols)] = symbols
    image[strtab:strtab + len(names)] = names
    image[rela_at:rela_at + len(rela)] = rela
    image[plt_at:plt_at + len(plt)] = plt
    struct.pack_into("<Q", image, got, DYNAMIC)                       # GOT[0]: .dynamic, as linked
    tags = [(nx.DT_SYMTAB, symtab), (nx.DT_STRTAB, strtab), (nx.DT_STRSZ, len(names)), (nx.DT_RELA, rela_at),
            (nx.DT_RELASZ, len(rela)), (nx.DT_JMPREL, plt_at), (nx.DT_PLTRELSZ, len(plt)), (3, GOT_PLT),
            (nx.DT_INIT_ARRAY, INIT), (nx.DT_INIT_ARRAYSZ, 8), (nx.DT_NULL, 0)]
    for index, (tag, value) in enumerate(tags):
        struct.pack_into("<qQ", image, DYNAMIC + index * 16, tag, value)
    header = bytearray(0x100)
    header[:4] = b"NSO0"
    for index, (start, end) in enumerate(((TEXT, RODATA), (RODATA, DATA), (DATA, END))):
        struct.pack_into("<III", header, 0x10 + index * 0x10, 0x100 + start, start, end - start)
    struct.pack_into("<I", header, 0x3C, bss)                         # .bss
    struct.pack_into("<III", header, 0x60, RODATA - TEXT, DATA - RODATA, END - DATA)
    return bytes(header + image)


SYMBOLS = """foo_set = .text:0x00000100; // type:function size:0x10 scope:global
foo_data = .text:0x00000120; // type:function size:0xC scope:global
numbers = .text:0x00000140; // type:function size:0xC scope:global
lbl_7100001000 = .rodata:0x00001000; // type:object size:0x10 scope:global
lbl_7100001010 = .rodata:0x00001010; // type:object size:0x20 scope:global
lbl_7100001030 = .rodata:0x00001030; // type:object size:0x6 scope:global
_ZTV3Foo = .data:0x00002000; // type:object size:0x20 scope:global
lbl_7100002020 = .data:0x00002020; // type:object size:0x18 scope:global
lbl_7100002220 = .data:0x00002220; // type:object size:0x20 scope:global
"""
SPLITS = """a.cpp:
\t.text start:0x00000100 end:0x00000140
\t.data start:0x00002000 end:0x00002020

b.cpp:
\t.text start:0x00000140 end:0x00000150
\t.data start:0x00002020 end:0x00002038
"""


class SwitchToolTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        from zkit.index import close_connections
        self.addCleanup(close_connections)
        self.root = Path(temp.name)
        for var in ("XDG_CACHE_HOME", "XDG_STATE_HOME"):
            os.environ[var] = str(self.root / var.lower())
        os.environ["ZKIT_REFRESH_TTL"] = "0"
        (self.root / "main").write_bytes(module())
        (self.root / "symbols.txt").write_text(SYMBOLS, encoding="utf-8")
        (self.root / "splits.txt").write_text(SPLITS, encoding="utf-8")
        (self.root / "project.json").write_text(json.dumps({
            "schema_version": 1, "id": "switch-tools", "repositories": {"decomp": {"root": ".", "role": "decomp"}},
            "targets": {"t": {"repository": "decomp", "platform": "switch", "module": "main", "original": "main",
                              "symbols": "symbols.txt", "splits": "splits.txt"}}}), encoding="utf-8")
        from zkit.project import Project
        self.project = Project.load(self.root / "project.json")

    def test_bss_ends_where_mod0_says_not_at_the_page_rounded_size(self):
        """An NSO header gives .bss's size rounded up to a page; MOD0 gives where its objects end. The rest is
        padding: no unit's range reaches into it."""
        image = nx.load(self.root / "main")
        self.assertEqual(image.bss, (END, 0x100))
        (self.root / "main").write_bytes(module(bss=0x1000))
        image = nx.load(self.root / "main")
        self.assertEqual(image.bss, (END, 0x100))
        self.assertEqual(next(s for s in image.segments if s.name == "bss").size, 0x1000)
        from zkit import nxdata
        struct.pack_into("<I", image.image, DATA + 0x400, 0)                # nothing refers into .bss but a pointer
        image.pointers[DATA + 0x400] = END + 0x80
        found = {a: (size, section) for a, size, section in nxdata.objects(image, [])}
        self.assertEqual(found[END + 0x80], (0x80, ".bss"))                 # to MOD0's end, not the page's

    def test_a_section_placed_past_the_originals_end_is_a_problem_not_a_crash(self):
        """A section whose bytes would run past the end of the original image (an inline the original has no copy
        of, placed by a name that lands at its end) is reported, and the rebuilt image keeps its size."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.platform import Switch
        original = bytes(64)
        linker = SimpleNamespace(original=original, image=bytearray(original), platform=Switch(),
                                 segment=lambda at: None)
        section = SimpleNamespace(name=".text._Zfoo", size=16, type=1, flags=0)
        item = nxlink.Placed(section, 56, bytearray(16), "u", "name")
        result = nxlink.UnitLink("u", True)
        nxlink._compare(linker, item, result)
        self.assertEqual(len(linker.image), 64)
        self.assertTrue(any("run past the original's end" in p for p in result.problems))

    def test_a_link_reaches_a_structor_by_its_partner_when_the_original_names_one(self):
        """clang emits a class's complete- and base-object destructors (D1, D2) as one function under both names;
        the module keeps one. A derived destructor's call to its base's D2 lands on the base's D1, and a
        constructor's C1 on its C2; a pair the original names apart (a class with virtual bases) keeps its own."""
        from zkit import nxlink
        self.assertEqual(nxlink.structor_partner("_ZN2fw14CommonResourceD2Ev"), "_ZN2fw14CommonResourceD1Ev")
        self.assertEqual(nxlink.structor_partner("_ZN2ns3FooC1Ei"), "_ZN2ns3FooC2Ei")
        self.assertEqual(nxlink.structor_partner("_ZN2mm3mtl12PtrSingletonIN2gf3FooEED2Ev"),
                         "_ZN2mm3mtl12PtrSingletonIN2gf3FooEED1Ev")
        self.assertIsNone(nxlink.structor_partner("_ZN3Foo3setEv"))
        self.assertIsNone(nxlink.structor_partner("_Z6helperi"))
        (self.root / "symbols.txt").write_text(SYMBOLS.replace("foo_set = ", "_ZN3FooD1Ev = ").replace(
            "foo_data = ", "_ZN3BarC2Ev = ").replace("numbers = ", "_ZN3BazD2Ev = ") +
            "_ZN3BazD1Ev = .text:0x00000148; // type:function size:0x4 scope:global\n", encoding="utf-8")
        linker = nxlink.Linker(self.project, "t")
        self.assertEqual(linker.by_name("_ZN3FooD2Ev", None, []), 0x100)
        self.assertEqual(linker.by_name("_ZN3BarC1Ev", None, []), 0x120)
        self.assertEqual(linker.by_name("_ZN3BazD1Ev", None, []), 0x148)    # named apart: its own
        self.assertIsNone(linker.by_name("_ZN3QuxD2Ev", None, []))

    def test_a_link_points_a_table_slot_at_an_import_the_original_imports_there(self):
        """A class table's slot holds an import (`__cxa_pure_virtual`): the compiled table points at it by name, and
        the link keeps the original's word where the module's dynamic relocation names that import."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Symbol
        linker = nxlink.Linker(self.project, "t")
        name, slots = next(iter(linker.imported.items()))
        imported = Symbol(1, name, 0, 0, "notype", "global", 0)
        relocation = SimpleNamespace(type=nxlink.ABS64, addend=0, offset=0)
        value, _ = nxlink._value(linker, SimpleNamespace(elf=None, ranges=[]), imported, relocation, slots[0], None,
                                 [], {}, None)
        self.assertEqual(value, -1)
        item = nxlink.Placed(None, slots[0], bytearray(8), "a.cpp", "name")
        nxlink._apply(linker, item, relocation, value, imported)
        self.assertEqual(bytes(item.data), linker.original[slots[0]:slots[0] + 8])
        other = Symbol(2, name + "_other", 0, 0, "notype", "global", 0)
        with self.assertRaises(ValueError):
            nxlink._value(linker, SimpleNamespace(elf=None, ranges=[]), other, relocation, slots[0], None, [], {},
                          None)

    def test_a_table_slot_reaches_an_inline_the_link_kept_elsewhere_by_its_pointer(self):
        """A class table's slot points at an inline virtual the object emits as its own COMDAT copy, which no name
        places. The module's pointer in that slot says where it goes: another unit's identical copy (the one the
        link kept, or folded with identical code) is used, not placed; a copy whose bytes differ is a problem; a
        pointer inside the unit places it there."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Section, Symbol
        from zkit.platform import Switch
        ret = bytes.fromhex("c0035fd6")
        original = bytearray(0x100)
        original[0x40:0x44] = ret
        original[0x80:0x84] = ret
        slot, outside, inside = 0xC0, 0x40, 0x80
        linker = SimpleNamespace(original=bytes(original), platform=Switch(), module=SimpleNamespace(pointers={}),
                                 by_name=lambda name, hint, ranges: None)   # no name places it
        section = Section(1, ".text._ZN3Foo2vfEv", 1, nxlink.SHF_ALLOC | nxlink.SHF_EXECINSTR | nxlink.SHF_GROUP,
                          0, 0, 4, 0, 0, 0)
        elf = SimpleNamespace(sections=[None, section], relocations=lambda s: [], data=lambda s: ret)
        symbol = Symbol(1, "_ZN3Foo2vfEv", 0, 4, "func", "weak", 1)
        relocation = SimpleNamespace(type=nxlink.ABS64, addend=0, offset=0)
        obj = SimpleNamespace(elf=elf, ranges=[(0x80, 0x90), (0xC0, 0xC8)], whole=True, unit="u", discarded={})

        def value(pointee, data=ret):
            elf.data = lambda s: data
            result, placed = nxlink.UnitLink("u", True), {}
            address, new = nxlink._value(linker, obj, symbol, relocation, slot, ("address", pointee), [], placed,
                                         result)
            return address, new, placed, result

        address, new, placed, result = value(outside)
        self.assertEqual((address, new, placed, result.folded), (outside, [], {}, ["_ZN3Foo2vfEv"]))
        with self.assertRaises(ValueError):
            value(outside, bytes.fromhex("1f2003d5"))
        address, new, placed, result = value(inside)
        self.assertEqual((address, new, result.folded), (inside, [("u", 1)], []))
        self.assertEqual(placed[("u", 1)].address, inside)

    def test_a_section_reached_outside_the_unit_is_a_problem_not_a_placement(self):
        """A function no name places, reached from placed code where the original's word there reaches outside the
        unit (the candidate's code differs there, or a symbol names another function at this one's address): the
        link reports it instead of placing the section there (past the image, the comparison would crash)."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Section, Symbol
        from zkit.platform import Switch
        ret = bytes.fromhex("c0035fd6")
        linker = SimpleNamespace(original=bytes(0x100), platform=Switch(),
                                 module=SimpleNamespace(pointers={}), by_name=lambda name, hint, ranges: None)
        section = Section(1, ".text._ZN3Foo3fn_Ev", 1, nxlink.SHF_ALLOC | nxlink.SHF_EXECINSTR, 0, 0, 4, 0, 0, 0)
        elf = SimpleNamespace(sections=[None, section], relocations=lambda s: [], data=lambda s: ret)
        symbol = Symbol(1, "_ZN3Foo3fn_Ev", 0, 4, "func", "global", 1)
        relocation = SimpleNamespace(type=nxlink.ABS64, addend=0, offset=0)
        obj = SimpleNamespace(elf=elf, ranges=[(0x80, 0x90), (0xC0, 0xC8)], whole=True, unit="u", discarded={})
        for pointee, placed_at in ((0x4393E0, None), (0x80, 0x80)):
            result, placed = nxlink.UnitLink("u", True), {}
            if placed_at is None:
                with self.assertRaisesRegex(ValueError, "outside the unit"):
                    nxlink._value(linker, obj, symbol, relocation, 0xC0, ("address", pointee), [], placed, result)
                self.assertEqual(placed, {})
            else:
                nxlink._value(linker, obj, symbol, relocation, 0xC0, ("address", pointee), [], placed, result)
                self.assertEqual(placed[("u", 1)].address, placed_at)

    def test_a_section_reached_where_a_named_one_stands_is_refused_and_leaves_the_original(self):
        """A derived destructor that only runs its base's, reached from a table slot whose original word holds the
        base destructor's address (clang aliased the two there): placed by that reference, it would overwrite the
        base destructor placed by name. It is refused, both its unit's problem and the original's bytes stay, and
        two sections names put on the same bytes (folded copies) both stand."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.platform import Switch
        original = bytes.fromhex("fd7bbfa9" "fd030091" "fd7bc1a8" "c0035fd6")
        linker = SimpleNamespace(original=original, image=bytearray(original), platform=Switch(),
                                 segment=lambda at: None)
        code = lambda name, size: SimpleNamespace(name=name, size=size, type=1, flags=nxlink.SHF_EXECINSTR)
        base = nxlink.Placed(code(".text._ZN4BaseD2Ev", 16), 0, bytearray(original), "u", "name")
        derived = nxlink.Placed(code(".text._ZN7DerivedD2Ev", 4), 0, bytearray.fromhex("00000014"), "u",
                                "reference")
        folded = nxlink.Placed(code(".text._ZN5OtherD2Ev", 16), 0, bytearray(original), "v", "name")
        placed = {("u", 1): base, ("u", 2): derived, ("v", 1): folded}
        results = {"u": nxlink.UnitLink("u", True), "v": nxlink.UnitLink("v", True)}
        nxlink._refuse_overlaps(linker, placed, results)
        for item in placed.values():
            nxlink._compare(linker, item, results[item.unit])
        self.assertEqual(bytes(linker.image), original)
        self.assertFalse(derived.resolved)
        self.assertTrue(base.resolved and folded.resolved)
        self.assertTrue(any("_ZN7DerivedD2Ev would go at" in p for p in results["u"].problems))
        self.assertEqual(results["v"].problems, [])

    def test_a_recursive_call_the_split_object_resolved_in_place_is_the_same_call(self):
        """A weak function calling itself: the compiled object relocates the `bl` against its own symbol, while
        the original's split object resolved it in place (`bl` back to the function's start). The same call."""
        from types import SimpleNamespace
        from zkit import objects
        from zkit.elf import Symbol
        function = SimpleNamespace(section=3, value=0x40)
        elf = SimpleNamespace(machine="aarch64", symbols=[None, Symbol(1, "_Z4walki", 0x40, 0x20, "func", "weak", 3)])
        relocated = (0x94000000).to_bytes(4, "little")                  # bl 0, CALL26 -> _Z4walki
        resolved = (0x94000000 | (-0x10 // 4 & 0x03FFFFFF)).to_bytes(4, "little")   # bl -0x10, at +0x10
        reloc = ((283,), ("_Z4walki",), (0,), (1,))
        self.assertTrue(objects._same_branch(elf, function, 0x10, relocated, reloc, resolved))
        elsewhere = (0x94000000 | (-0xC // 4 & 0x03FFFFFF)).to_bytes(4, "little")
        self.assertFalse(objects._same_branch(elf, function, 0x10, relocated, reloc, elsewhere))
        self.assertIsNone(objects._branch(bytes(4), "aarch64"))
        self.assertIsNone(objects._branch(relocated, "mips"))

    def test_a_comdat_group_the_link_kept_from_another_unit_is_dropped_whole(self):
        """A template's static with a dynamic initializer: clang puts the static, its guard, the initializer and
        its .init_array entry in one COMDAT group keyed on the static. Where the original holds the static outside
        the unit, the link kept another unit's group: none of the group's sections is placed."""
        import struct
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Section, Symbol
        group = Section(1, ".group", nxlink.SHT_GROUP, 0, 0, 0, 12, 9, 1, 4)
        elf = SimpleNamespace(sections=[group], symbols=[None, Symbol(1, "_ZN1TIiE1sE", 0, 8, "object",
                                                                             "weak", 3)],
                              data=lambda s: struct.pack("<3I", nxlink.GRP_COMDAT, 2, 5))
        where = {"_ZN1TIiE1sE": 0x900}
        linker = SimpleNamespace(by_name=lambda name, hint, ranges: where.get(name))
        obj = SimpleNamespace(elf=elf, ranges=[(0x100, 0x200), (0x800, 0x880)])
        self.assertEqual(nxlink._discarded(linker, obj), {2: "_ZN1TIiE1sE", 5: "_ZN1TIiE1sE"})
        where["_ZN1TIiE1sE"] = 0x840                                    # the unit's own copy: kept
        self.assertEqual(nxlink._discarded(linker, obj), {})

    def test_a_file_static_named_like_another_files_is_not_placed_at_that_one(self):
        """Internal names are per file: two files may each define `static T s_table`. When the symbols name only the
        other file's object, this file's section is not placed there (it stays for its references to place)."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Section, Symbol
        data = Section(1, ".data._ZN2nsL6s_tabsE", 1, nxlink.SHF_ALLOC | 1, 0, 0, 16, 0, 0, 0, 8)
        elf = SimpleNamespace(sections=[data], symbols=[Symbol(1, "_ZN2nsL6s_tabsE", 0, 16, "object", "local", 1)],
                              data=lambda s: bytes(16))
        where = {"_ZN2nsL6s_tabsE": 0x900}
        linker = SimpleNamespace(by_name=lambda name, hint, ranges: where.get(name))
        obj = SimpleNamespace(elf=elf, unit="u.cpp", whole=True, exact=set(), ranges=[(0x100, 0x200), (0x800, 0x880)])
        placed, result = {}, nxlink.UnitLink("u.cpp", True)
        nxlink._place_named(linker, obj, placed, result)
        self.assertEqual((placed, result.problems), ({}, []))
        self.assertEqual(result.unnamed, {1: "_ZN2nsL6s_tabsE"})
        where["_ZN2nsL6s_tabsE"] = 0x840                                # the symbols name this file's own: placed
        placed, result = {}, nxlink.UnitLink("u.cpp", True)
        nxlink._place_named(linker, obj, placed, result)
        self.assertEqual({k[1]: v.address for k, v in placed.items()}, {1: 0x840})

    def test_each_init_array_section_of_an_object_follows_the_last_in_the_units_range(self):
        """A file whose template statics have dynamic initializers has one .init_array section per COMDAT group (and
        one for its own initializer): a link concatenates them in object order into the unit's one range."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Section
        arrays = [Section(i, ".init_array", 14, nxlink.SHF_ALLOC | 3, 0, 0, 8, 0, 0, 0, 8) for i in (3, 5)]
        elf = SimpleNamespace(sections=arrays, symbols=[], data=lambda s: bytes(8))
        linker = SimpleNamespace(module=SimpleNamespace(tables={".init_array": (0x900, 0x940)}),
                                 by_name=lambda name, hint, ranges: None)
        obj = SimpleNamespace(elf=elf, unit="u.cpp", whole=True, exact=set(), ranges=[(0x100, 0x200), (0x910, 0x920)])
        placed, result = {}, nxlink.UnitLink("u.cpp", True)
        nxlink._place_named(linker, obj, placed, result)
        self.assertEqual(result.problems, [])
        self.assertEqual({k[1]: v.address for k, v in placed.items()}, {3: 0x910, 5: 0x918})
        obj.ranges = [(0x100, 0x200), (0x910, 0x918)]                  # room for one: the second is a problem
        placed, result = {}, nxlink.UnitLink("u.cpp", True)
        nxlink._place_named(linker, obj, placed, result)
        self.assertEqual(len(placed), 1)
        self.assertIn("after the 8 bytes before it", result.problems[0])

    def test_zero_bytes_up_to_a_placed_sections_alignment_are_padding_not_a_gap(self):
        """Zero bytes before a placed section, up to the alignment its object asks of it (32 for a function whose loop
        is aligned to 32), are the padding the link put there: no gap, however many there are. The same run is a gap
        before a section that asks less, or where a name of the original starts (an object the unit lacks)."""
        from types import SimpleNamespace
        from zkit import nxlink
        from zkit.elf import Section
        code = nxlink.SHF_ALLOC | nxlink.SHF_EXECINSTR
        first = Section(1, ".text.a", 1, code, 0, 0, 0x0C, 0, 0, 0, 16)
        original = bytes([1] * 0x0C + [0] * 0x14 + [1] * 0x10)          # a at 0x100, 20 zero bytes, b at 0x120
        image = bytearray(0x100) + bytearray(original)

        def cover(starts, align):
            second = Section(2, ".text.b", 1, code, 0, 0, 0x10, 0, 0, 0, align)
            elf = SimpleNamespace(sections=[Section(0, "", 0, 0, 0, 0, 0, 0, 0, 0), first, second], symbols=[],
                                  relocations=lambda s: [])
            linker = SimpleNamespace(original=image, segment=lambda a: SimpleNamespace(name="text"),
                                     platform=SimpleNamespace(text=hex), module=SimpleNamespace(tables={}),
                                     named=lambda low, high: any(low <= a < high for a in starts))
            obj = SimpleNamespace(elf=elf, unit="u.cpp", whole=True, ranges=[(0x100, 0x130)], discarded={})
            placed = {("u.cpp", 1): nxlink.Placed(first, 0x100, bytearray(), "u.cpp", "name"),
                      ("u.cpp", 2): nxlink.Placed(second, 0x120, bytearray(), "u.cpp", "name")}
            result = nxlink.UnitLink("u.cpp", True, covered=[(0x100, 0x10C), (0x120, 0x130)])
            nxlink._cover(linker, obj, result, placed)
            return result.gaps

        self.assertEqual(cover([0x100, 0x120], 32), [])
        self.assertIn("(20 bytes) not from the compiled object", cover([0x100, 0x120], 16)[0])
        self.assertTrue(cover([0x100, 0x110, 0x120], 32))

    def read(self, address, kind=None, **options):
        from zkit.inspect_dol import read_data
        return read_data(self.project, "t", address, kind, **options)

    @unittest.skipUnless(shutil.which("llvm-objdump"), "needs llvm-objdump")
    def test_asm_names_a_branch_target_by_its_current_name(self):
        """The disassembler reads a cached ELF of the module, written with the names of its time; a rename since
        must still name the branch target."""
        from zkit.inspect_dol import disasm
        caller = "caller = .text:0x00000160; // type:function size:0x8 scope:global\n"
        (self.root / "symbols.txt").write_text(SYMBOLS + caller, encoding="utf-8")
        self.assertIn("<foo_set>", disasm(self.project, "t", 0x160)["text"])
        (self.root / "symbols.txt").write_text(SYMBOLS.replace("foo_set", "foo_renamed") + caller, encoding="utf-8")
        self.assertIn("<foo_renamed>", disasm(self.project, "t", 0x160)["text"])

    def _with_assert_call(self):
        """A function at 0x180 that branches inside itself and forms the address of an ASCII string at 0x1040."""
        image = bytearray(module())
        words = [0x34000060, adrp(0, 0x184, RODATA + 0x40), add(0, 0, (RODATA + 0x40) & 0xFFF), RET]  # cbz w0, +0xC
        struct.pack_into("<4I", image, 0x100 + 0x180, *words)
        image[0x100 + RODATA + 0x40:0x100 + RODATA + 0x4E] = b"index < size\0\0"
        (self.root / "main").write_bytes(bytes(image))
        assert_call = "assert_call = .text:0x00000180; // type:function size:0x10 scope:global\n"
        (self.root / "symbols.txt").write_text(SYMBOLS + assert_call, encoding="utf-8")

    @unittest.skipUnless(shutil.which("llvm-objdump"), "needs llvm-objdump")
    def test_asm_shows_a_branch_inside_the_function_as_an_offset_and_a_string_as_its_text(self):
        """Output every agent turn re-reads: a branch target inside the function is its offset, not the function's
        mangled name again; an address of text carries the text, which saves a `zkit data` call."""
        from zkit.inspect_dol import disasm
        self._with_assert_call()
        text = disasm(self.project, "t", 0x180)["text"]
        self.assertIn("<+0xc>", text)
        self.assertNotIn("<assert_call+", text)
        self.assertIn('"index < size"', text)
        self.assertNotIn("34000060", text)  # the word only when asked for
        self.assertIn("34000060", disasm(self.project, "t", 0x180, words=True)["text"])

    def test_decompiler_names_an_address_of_text_by_the_text(self):
        """&UNK_x / s_..._x become the literal; DAT_x (the value stored there) is never replaced by one."""
        from zkit.decompile import _namer
        from zkit.index import connect, refresh
        self._with_assert_call()
        refresh(self.project)
        name = _namer(self.project, "t", connect(self.project))
        out = name("f(&UNK_7100001040,s_index___size_7100001040,DAT_7100001040,&UNK_7100002020);")
        self.assertEqual(out, 'f("index < size","index < size",DAT_7100001040,&UNK_7100002020);')

    def test_link_problems_at_several_offsets_of_one_symbol_read_as_one_line(self):
        from zkit.render import grouped_problems
        rows = grouped_problems(["f+0x13C: no GOT slot holding x", "f+0x140: no GOT slot holding x",
                                 "g+0x8: no copy of the literal", ".data: outside the unit"])
        self.assertEqual(rows, ["f: no GOT slot holding x (at +0x13C, +0x140)", "g: no copy of the literal (at +0x8)",
                                ".data: outside the unit"])

    def test_a_placeholder_the_symbols_carry_is_found_by_its_full_address(self):
        """A Switch placeholder spells the full address (fn_7100000160); the index keys functions by module
        offset."""
        from zkit import quality
        from zkit.candidate import symbol_placeholders
        from zkit.index import connect, refresh
        placeholder = "_ZN3Foo13fn_7100000160Ev = .text:0x00000160; // type:function size:0x8 scope:global\n"
        (self.root / "symbols.txt").write_text(SYMBOLS + placeholder, encoding="utf-8")
        refresh(self.project)
        text = "void f() {\n    Foo::fn_7100000160();\n    fn_7100000100();\n}\n"
        debt, carried = symbol_placeholders(connect(self.project), "t", quality.findings(text, quality.patterns()))
        self.assertEqual(carried, ["fn_7100000160"])
        self.assertEqual([item["text"] for item in debt], ["fn_7100000100"])  # foo_set, not this name

    def test_words_are_pointer_sized_where_the_module_relocates_them(self):
        table = self.read(VTABLE)
        self.assertEqual(table["kind"], "ptr")                         # a vtable: four slots, not eight halves
        self.assertEqual([r["values"][0] for r in table["rows"]],
                         ["0x0", "0x0", "0x7100000100 (foo_set)", "0x7100000120 (foo_data)"])
        self.assertEqual(self.read(SJIS)["kind"], "u32")              # nothing relocated: words

    def test_a_word_is_a_pointer_only_where_the_module_says_so(self):
        rows = [r["values"][0] for r in self.read(NUMBERS, "ptr", count=3)["rows"]]
        self.assertEqual(rows, ["0x3", "0xA", "0x7100001000 (lbl_7100001000)"])
        self.assertEqual(self.read(GOT + 16, "ptr", count=1)["rows"][0]["values"], ["ext_data (import)"])

    def test_strings_in_the_encoding_their_bytes_are(self):
        texts = [self.read(a, "str")["rows"][0]["values"][0] for a in (SJIS, UTF8, LATIN)]
        self.assertEqual(texts, ["キャラツリー", "武器モーション", "\\x80Caf\xe9"])

    def test_vtable_slots_count_from_the_first_virtual_in_both_views(self):
        from zkit.bridge import lookup
        from zkit.render import lookup as render
        table = render(lookup(self.project, "_ZTV3Foo"))
        self.assertIn("+0x10 (slot 0) -> 0x7100000100 foo_set", table)   # after offset-to-top and typeinfo
        self.assertIn("+0x18 (slot 1) -> 0x7100000120 foo_data", table)
        self.assertIn("vtable slot +0x18 (slot 1) in 1 table(s): _ZTV3Foo", render(lookup(self.project, "foo_data")))
        self.assertIn("+0x10 (slot 2) -> 0x7100001000", render(lookup(self.project, "lbl_7100002020")))  # 8-byte words

    def test_the_got_is_found_beside_got_plt(self):
        (self.root / "gnu").write_bytes(module(GNU_GOT))
        nintendo, gnu = nx.load(self.root / "main"), nx.load(self.root / "gnu")
        self.assertEqual(nintendo.tables[".got.plt"], (GOT_PLT, GOT_PLT + 32))   # three reserved words, one jump slot
        self.assertEqual(nintendo.tables[".got"], (GOT, INIT))                   # after .got.plt, up to .init_array
        self.assertEqual(gnu.tables[".got"], (GNU_GOT, GOT_PLT))                 # before it, past spare dynamic entries

    def test_code_reaching_through_the_got_refers_to_what_it_holds(self):
        from zkit.bridge import lookup, xrefs
        from zkit.render import lookup as render
        from zkit.structure import unit
        refs = xrefs(self.project, "_ZTV3Foo")
        self.assertEqual((refs["kinds"], refs["data_total"]), ({"addr": 2}, 0))   # foo_set's; the GOT slot is no data
        self.assertEqual(xrefs(self.project, "lbl_7100002220")["total"], 0)
        self.assertNotIn("pointed to from", render(lookup(self.project, "_ZTV3Foo")))
        view = unit(self.project, "a.cpp")
        self.assertEqual([(d["name"], d["refs_outside"]) for d in view["data"]], [("_ZTV3Foo", [])])
        self.assertEqual(view["outgoing"], [])                                    # the GOT is nobody's data
        self.assertIn("adrp/add", view["limits"])


if __name__ == "__main__":
    unittest.main()


class StringPieceTests(unittest.TestCase):
    def test_a_wide_string_ends_at_a_zero_entry_not_a_zero_byte(self):
        """A string section's entries are sh_entsize wide: a UTF-16 string (.rodata.str2.2) has a zero high byte
        in every ASCII character, and ends only at a zero character."""
        from types import SimpleNamespace
        from zkit import nxlink
        SHF_STRINGS = nxlink.SHF_STRINGS
        wide = "Init".encode("utf-16-le") + b"\0\0" + "x".encode("utf-16-le") + b"\0\0"
        elf = SimpleNamespace(data=lambda section: wide)
        section = SimpleNamespace(flags=SHF_STRINGS, entsize=2)
        self.assertEqual(nxlink._piece(elf, section, 0), "Init".encode("utf-16-le") + b"\0\0")
        self.assertEqual(nxlink._piece(elf, section, 10), b"x\0\0\0")
        narrow = SimpleNamespace(flags=SHF_STRINGS, entsize=1)
        elf = SimpleNamespace(data=lambda section: b"ab\0c\0")
        self.assertEqual(nxlink._piece(elf, narrow, 0), b"ab\0")
        self.assertEqual(nxlink._piece(elf, narrow, 3), b"c\0")

