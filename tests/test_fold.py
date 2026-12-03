import support  # noqa: F401  (isolates config, cache and state)
import unittest

from zkit import fold

SPLITS = """Sections:
\t.text       type:code align:4
\t.data       type:data align:8

game/a.cpp:
\t.text       start:0x80001000 end:0x80001100
\t.data       start:0x80100000 end:0x80100010

game/TFoo_80001100.cpp: comment:0
\t.text       start:0x80001100 end:0x80001180
\t.data       start:0x80100010 end:0x80100020

game/TFoo.cpp:
\t.text       start:0x80001180 end:0x80001200
\t.sdata2     start:0x80200000 end:0x80200008

game/b.cpp:
\t.text       start:0x80001200 end:0x80001300
\t.data       start:0x80100030 end:0x80100040
"""


class SplitsTests(unittest.TestCase):
    def test_stanzas_read_units_and_ranges_in_order(self):
        units = fold.stanzas(SPLITS)
        self.assertEqual([s.unit for s in units], ["game/a.cpp", "game/TFoo_80001100.cpp", "game/TFoo.cpp",
                                                   "game/b.cpp"])
        self.assertEqual(units[1].ranges, {".text": (0x80001100, 0x80001180), ".data": (0x80100010, 0x80100020)})

    def test_fold_writes_the_union_at_the_first_part_and_keeps_its_attributes(self):
        text = fold.fold_text(SPLITS, ["game/TFoo_80001100.cpp", "game/TFoo.cpp"], "game/TFoo.cpp")
        units = fold.stanzas(text)
        self.assertEqual([s.unit for s in units], ["game/a.cpp", "game/TFoo.cpp", "game/b.cpp"])
        self.assertEqual(units[1].ranges, {".text": (0x80001100, 0x80001200), ".data": (0x80100010, 0x80100020),
                                           ".sdata2": (0x80200000, 0x80200008)})
        self.assertIn("game/TFoo.cpp:\n\t.text", text)
        self.assertNotIn("\n\n\n", text)

    def test_fold_extends_over_unclaimed_data(self):
        text = fold.fold_text(SPLITS, ["game/TFoo_80001100.cpp", "game/TFoo.cpp"], "game/TFoo.cpp",
                              {".data": (0x80100010, 0x80100028)})
        self.assertEqual(fold.stanzas(text)[1].ranges[".data"], (0x80100010, 0x80100028))

    def test_fold_refuses_another_unit_inside_the_union(self):
        with self.assertRaisesRegex(fold.FoldError, "game/TFoo_80001100.cpp claims .text"):
            fold.fold_text(SPLITS, ["game/a.cpp", "game/b.cpp"], "game/a.cpp")

    def test_fold_refuses_a_unit_the_splits_lack(self):
        with self.assertRaisesRegex(fold.FoldError, "no unit game/c.cpp"):
            fold.fold_text(SPLITS, ["game/a.cpp", "game/c.cpp"], "game/a.cpp")

    def test_pick_into_prefers_a_real_name(self):
        self.assertEqual(fold.pick_into(["game/TFoo_80001100.cpp", "game/TFoo.cpp"]), "game/TFoo.cpp")
        self.assertEqual(fold.pick_into(["game/text_80001100.cpp", "game/TFoo_80001180.cpp"]),
                         "game/text_80001100.cpp")


class ListTests(unittest.TestCase):
    def test_unit_list_puts_the_fold_where_the_first_part_was(self):
        text = "game/a.cpp\ngame/TFoo_80001100.cpp\ngame/x.cpp\ngame/TFoo.cpp\n"
        out = fold.fold_unit_list(text, ["game/TFoo_80001100.cpp", "game/TFoo.cpp"], "game/TFoo.cpp", True)
        self.assertEqual(out, "game/a.cpp\ngame/TFoo.cpp\ngame/x.cpp\n")
        out = fold.fold_unit_list(text, ["game/TFoo_80001100.cpp", "game/TFoo.cpp"], "game/TFoo.cpp", False)
        self.assertEqual(out, "game/a.cpp\ngame/x.cpp\n")

    def test_settings_rename_the_flags_part_and_drop_the_others_with_their_comments(self):
        text = ('EXCEPTIONS = {\n'
                '    # needs the older compiler\n'
                '    "game/TFoo_80001100.cpp": {"cflags": "-O4"},\n'
                '    "game/TFoo.cpp": {"cflags": "-O4"},\n'
                '    "game/b.cpp": {},\n'
                '}\n')
        out = fold.fold_settings(text, ["game/TFoo_80001100.cpp", "game/TFoo.cpp"], "game/TFoo.cpp",
                                 "game/TFoo_80001100.cpp")
        self.assertEqual(out, 'EXCEPTIONS = {\n'
                              '    # needs the older compiler\n'
                              '    "game/TFoo.cpp": {"cflags": "-O4"},\n'
                              '    "game/b.cpp": {},\n'
                              '}\n')

    def test_settings_refuse_an_entry_over_several_lines(self):
        text = '    "game/TFoo.cpp": {\n        "cflags": "-O4"},\n'
        with self.assertRaisesRegex(fold.FoldError, "several lines"):
            fold.fold_settings(text, ["game/TFoo.cpp", "game/b.cpp"], "game/TFoo.cpp", "game/TFoo.cpp")


FIRST = """#include "types.h"
#include "foo.h"

// the first part
static int counter;

void TFoo::a() {
    counter++;
}
"""

SECOND = """#include "types.h"
#include "bar.h"

static int counter;
extern void helper(int);

void TFoo::b() {
    helper(counter);
}

void TFoo::c() {
}
"""


class MergeTests(unittest.TestCase):
    def test_merge_is_verbatim_with_includes_joined_and_repeats_dropped(self):
        text, dropped = fold.merge_sources([FIRST, SECOND])
        self.assertEqual(text.count('#include "types.h"'), 1)
        self.assertLess(text.index('#include "foo.h"'), text.index('#include "bar.h"'))
        self.assertLess(text.index('#include "bar.h"'), text.index("// the first part"))
        self.assertEqual(text.count("static int counter;"), 1)
        self.assertEqual(dropped, ["static int counter;"])
        _, dropped = fold.merge_sources(["struct S {\n    int x;\n};\n", "struct S {\n    int x;\n};\n"])
        self.assertEqual(dropped, ["struct S {"])
        self.assertLess(text.index("TFoo::a"), text.index("TFoo::b"))
        self.assertLess(text.index("TFoo::b"), text.index("TFoo::c"))

    def test_merge_writes_deferred_units_last_to_first(self):
        text, _ = fold.merge_sources([FIRST, SECOND], reverse=True)
        self.assertLess(text.index("extern void helper"), text.index("TFoo::c"))
        self.assertLess(text.index("TFoo::c"), text.index("TFoo::b"))
        self.assertLess(text.index("TFoo::b"), text.index("TFoo::a"))

    def test_merge_reopens_extern_c_blocks(self):
        part = 'extern "C" {\nvoid f(void) {\n}\n}\n'
        text, _ = fold.merge_sources(['#include "a.h"\n' + part, '#include "a.h"\nvoid g() {\n}\n'], reverse=True)
        self.assertIn('extern "C" {\nvoid f(void) {\n}', text)
        self.assertEqual(text.count("{"), text.count("}"))

    def test_items_tell_functions_declarations_types_and_data_apart(self):
        kinds = [i["kind"] for i in fold.items(
            "#include \"a.h\"\nstruct S { int x; };\nint f(int);\nstatic int t[2] = {1, 2};\nint f(int a) {\n"
            "    return a;\n}\n")]
        self.assertEqual(kinds, ["pp", "type", "decl", "data", "func"])


class RepairTests(unittest.TestCase):
    MWCC = ("### mwcceppc.exe Compiler:\n#    File: src/game/TFoo.cpp\n# -----------------------\n"
            "#       3: extern int helper(char);\n#   Error:                    ^\n"
            "#   function has already been defined with a different return type 'helper'\n")

    def test_parse_codewarrior_and_gnu_errors(self):
        self.assertEqual(fold.parse_error(self.MWCC)["line"], 3)
        self.assertEqual(fold.parse_error(self.MWCC)["file"], "TFoo.cpp")
        gnu = fold.parse_error("x/TFoo.cpp:7:5: error: conflicting types for 'helper'\n")
        self.assertEqual((gnu["file"], gnu["line"]), ("TFoo.cpp", 7))

    def test_repair_drops_the_conflicting_prototype_and_compiles(self):
        text = "#include \"a.h\"\nvoid helper(int);\nextern int helper(char);\nvoid f() {\n}\n"
        seen = []

        def compile_text(source):
            seen.append(source)
            if "extern int helper(char);" in source:
                return None, self.MWCC
            return "object", ""
        out, built, error, fixes = fold.repair(text, "TFoo.cpp", compile_text)
        self.assertEqual(built, "object")
        self.assertIsNone(error)
        self.assertNotIn("extern int helper(char);", out)
        self.assertIn("void helper(int);", out)
        self.assertEqual(len(fixes), 1)

    def test_repair_hands_back_a_type_disagreement_instead_of_breaking_the_use(self):
        text = "extern Pair offset;\nvoid f() {\n    use(&offset.value);\n}\nvoid *offset[3];\n"
        redeclared = "x/TFoo.cpp:5:7: error: identifier 'offset' redeclared\n"
        undefined = "x/TFoo.cpp:3:10: error: undefined identifier 'offset'\n"

        def compile_text(source):
            return None, redeclared if "extern Pair offset;" in source else undefined
        out, built, error, fixes = fold.repair(text, "TFoo.cpp", compile_text)
        self.assertIsNone(built)
        self.assertEqual(out, text)
        self.assertEqual(fixes, [])
        self.assertIn("disagree on the type of offset", error["message"])

    def test_repair_stops_at_an_error_it_cannot_place(self):
        def compile_text(source):
            return None, "#    File: src/game/other.h\n#       3: x\n#   Error: ^\n#   undefined identifier 'y'\n"
        _, built, error, fixes = fold.repair("void f() {\n}\n", "TFoo.cpp", compile_text)
        self.assertIsNone(built)
        self.assertEqual(error["file"], "other.h")
        self.assertEqual(fixes, [])


class ExtensionTests(unittest.TestCase):
    class Owners:
        def __init__(self, claimed):
            self.claimed = claimed

        def at(self, address):
            return next((u for u, (lo, hi) in self.claimed.items() if lo <= address < hi), None)

    class Object:
        def __init__(self, address, size):
            self.address, self.size = address, size

    def extend(self, objects, ranges, claimed, word=4):
        users = {o: {0} for o in objects}
        return fold._extension(None, ranges, self.Owners(claimed), {".rodata": objects}, users, {0}, word)

    def test_an_end_is_padded_to_a_word_or_not_taken(self):
        string = self.Object(0x100, 0x9)            # ends at 0x109: padded to 0x10C
        self.assertEqual(self.extend([string], {".rodata": (0xF0, 0x100)}, {}), {".rodata": (0xF0, 0x10C)})
        claimed = {"next.cpp": (0x10A, 0x120)}       # the padding is someone's: no extension
        self.assertEqual(self.extend([string], {".rodata": (0xF0, 0x100)}, claimed), {})

    def test_a_start_keeps_the_old_starts_alignment(self):
        word, double = self.Object(0x134, 4), self.Object(0x130, 4)
        self.assertEqual(self.extend([word], {".rodata": (0x138, 0x150)}, {}), {})
        self.assertEqual(self.extend([double, word], {".rodata": (0x138, 0x150)}, {}), {".rodata": (0x130, 0x150)})

    def test_an_extension_is_cut_to_what_the_merge_emits(self):
        ranges = {".data": (0x1580, 0x15B4)}
        planned = {".data": (0x1568, 0x15B4)}       # a class table in front that no source defines yet
        self.assertEqual(fold._fit_extension(ranges, planned, {".data": 0x34}), {})
        self.assertEqual(fold._fit_extension(ranges, planned, {".data": 0x4C}), {".data": (0x1568, 0x15B4)})
        planned = {".data": (0x1570, 0x15C0)}       # both ends; the merge fills only the end's constant
        self.assertEqual(fold._fit_extension(ranges, planned, {".data": 0x3C}), {".data": (0x1580, 0x15C0)})

    def test_an_extension_never_takes_an_object_the_merge_only_references(self):
        ranges = {".data": (0x1580, 0x15B4)}
        planned = {".data": (0x1568, 0x15D0)}
        objects = {".data": [["0x1568", 0x18, "__vt__4Equip"], ["0x15B4", 0x8, "@12"], ["0x15BC", 0x14, "table"]]}
        fit = fold._fit_extension(ranges, planned, {".data": 0x50}, objects, emits=["table"], needs=["__vt__4Equip"])
        self.assertEqual(fit, {".data": (0x1580, 0x15D0)})       # the table is the merge's, the class table is not
        fit = fold._fit_extension(ranges, planned, {".data": 0x3C}, objects, needs=["__vt__4Equip", "table"])
        self.assertEqual(fit, {".data": (0x1580, 0x15BC)})      # stops before what the merge references


class FailureTextTests(unittest.TestCase):
    def test_errors_are_kept_and_warnings_dropped(self):
        output = "\n".join(["### mwldeppc.exe Linker Warning:", "#   FORCEACTIVE symbol 'ErrorTable' doesn't exist.",
                            "### mwldeppc.exe Linker Error:", "#   Undefined : \"foo\"", "#   Referenced from bar",
                            *(f"### mwldeppc.exe Linker Warning:\n#   noise {i}" for i in range(200)),
                            "### mwldeppc.exe Linker Alert:", "#   Link failed."])
        text = fold._failure_text(output)
        self.assertIn('Undefined : "foo"', text)
        self.assertIn("Referenced from bar", text)
        self.assertNotIn("FORCEACTIVE", text)
        self.assertLess(len(text), 3000)


class DataTests(unittest.TestCase):
    class Section:
        def __init__(self, name, raw, nobits=False, relocations=()):
            self.name, self.raw, self.size = name, raw, len(raw)
            self.type, self.relocs = (8 if nobits else 1), [type("R", (), {"offset": o}) for o in relocations]

    class Elf:
        bits = 32

        def __init__(self, *sections):
            self.sections = list(sections)

        def data(self, section):
            return section.raw

        def relocations(self, section):
            return section.relocs

    ORIGINAL = {0x100 + i: b for i, b in enumerate(b"\x3f\x80\x00\x00\x40\x00\x00\x00\x80\x40\x12\x34")}

    def read(self, address, size):
        return bytes(self.ORIGINAL[a] for a in range(address, address + size))

    def test_the_merge_data_is_the_originals(self):
        same = self.Section(".sdata2", b"\x3f\x80\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00", relocations=[8])
        self.assertEqual(fold._data_differences(self.Elf(same), {".sdata2": (0x100, 0x10C)}, self.read), [])

    def test_another_constant_order_or_size_is_named(self):
        swapped = self.Section(".sdata2", b"\x40\x00\x00\x00\x3f\x80\x00\x00")
        self.assertEqual(fold._data_differences(self.Elf(swapped), {".sdata2": (0x100, 0x108)}, self.read),
                         [".sdata2: differs from the original at 0x100"])
        big = self.Section(".data", bytes(0x20))
        self.assertIn("do not fit", fold._data_differences(self.Elf(big), {".data": (0x100, 0x110)}, self.read)[0])
        self.assertIn("emits none", fold._data_differences(self.Elf(), {".rodata": (0x100, 0x120)}, self.read)[0])


class ImageTests(unittest.TestCase):
    @staticmethod
    def dol(text: bytes, data: bytes):
        import struct
        from zkit.gc import Dol
        header = bytearray(0x100)
        struct.pack_into(">I", header, 0x00, 0x100)                      # text0 offset, address, size
        struct.pack_into(">I", header, 0x48, 0x80003100)
        struct.pack_into(">I", header, 0x90, len(text))
        struct.pack_into(">I", header, 0x1C, 0x100 + len(text))          # data0
        struct.pack_into(">I", header, 0x64, 0x80400000)
        struct.pack_into(">I", header, 0xAC, len(data))
        return Dol(bytes(header) + text + data)

    def test_the_first_difference_of_each_section(self):
        original = self.dol(bytes(range(32)), bytes(16))
        built = self.dol(bytes(range(8)) + b"\xff" + bytes(range(9, 32)), bytes(16))
        self.assertEqual(fold._first_differences(built, original), [0x80003108])
        row = {"ranges": {".text": (0x80003100, 0x80003110)}, "extend": {}}
        self.assertTrue(fold._holds(row, [(0x80003108, 0x80003109)]))
        self.assertFalse(fold._holds(row, [(0x80003110, 0x80003111)]))

    def test_the_gap_where_symbols_start_to_move(self):
        from types import SimpleNamespace as N
        from zkit.gc import Symbol
        original = [Symbol(n, ".text", a, "function", 0x10, "global") for n, a in
                    (("a", 0x100), ("b", 0x110), ("c", 0x120), ("d", 0x130))]
        moved = {"a": 0x100, "b": 0x110, "c": 0x124, "d": 0x134}
        elf = N(symbols=[N(name=n, value=v, section=1, kind="func") for n, v in moved.items()])
        self.assertEqual(fold._shifts(elf, original), [(0x110, 0x121)])
        grew = {"ranges": {".text": (0x110, 0x120)}, "extend": {}}       # its object grew and pushed c
        after = {"ranges": {".text": (0x130, 0x140)}, "extend": {}}
        self.assertTrue(fold._holds(grew, fold._shifts(elf, original)))
        self.assertFalse(fold._holds(after, fold._shifts(elf, original)))


class BlameTests(unittest.TestCase):
    ROWS = [{"name": "a", "parts": ["game/a.cpp", "game/b.cpp"], "into": "game/a.cpp", "extend": {},
             "ranges": {".text": (0x80001000, 0x80001200)}},
            {"name": "c", "parts": ["game/c.cpp", "game/d.cpp"], "into": "game/c.cpp",
             "extend": {".rodata": (0x8043F168, 0x8043F1D1)}, "ranges": {}}]

    def test_a_failed_build_names_its_fold_by_path_or_address(self):
        named = fold._blame("WARN Alignment for game/b.cpp .rodata expected 8", self.ROWS)
        self.assertEqual([r["name"] for r in named], ["a"])
        named = fold._blame("Invalid alignment for split: auto_06_8043F1D1_rodata .rodata", self.ROWS)
        self.assertEqual([r["name"] for r in named], ["c"])
        self.assertEqual(fold._blame("ninja: error: something else", self.ROWS), [])

    def test_a_failed_link_names_its_fold_by_object_file_or_lost_symbol(self):
        rows = [{**self.ROWS[0], "extend_objects": {".data": [["0x804D1568", 24, "__vt__4Base"]]}}, self.ROWS[1]]
        output = ("### mwldeppc.exe Linker Error:\n#   undefined: 'thing'\n#   Referenced from 'f' in \n#   d.o\n"
                  "### mwldeppc.exe Linker Error:\n#   undefined: '__vt__4Base'\n#   Referenced from 'g' in x.o\n")
        self.assertEqual([r["name"] for r in fold._blame(output, rows)], ["a", "c"])
        self.assertEqual(fold._blame("Referenced from 'f' in bad.o", rows), [])
        self.assertIn("undefined: '__vt__4Base'", fold._blame_line(output, rows[0]))


class SignatureTests(unittest.TestCase):
    def test_signature_ignores_source_output_and_dependencies(self):
        a = ["mwcc", "-O4", "-c", "src/a.cpp", "-o", "build/a.o", "-MMD", "-MF", "build/a.d"]
        b = ["mwcc", "-O4", "-c", "src/b.cpp", "-o", "build/b.o", "-MMD", "-MF", "build/b.d"]
        self.assertEqual(fold._signature(a, "src/a.cpp"), fold._signature(b, "src/b.cpp"))
        self.assertNotEqual(fold._signature(a, "src/a.cpp"), fold._signature(a[:1] + ["-O2"] + a[2:], "src/a.cpp"))

    def test_deferred_inlining_is_read_from_the_command(self):
        self.assertTrue(fold._deferred(["mwcc", "-inline", "auto,deferred", "-c", "a.cpp"]))
        self.assertTrue(fold._deferred(["mwcc", "-inline=auto,deferred"]))
        self.assertFalse(fold._deferred(["mwcc", "-inline", "auto", "-c", "a.cpp"]))


if __name__ == "__main__":
    unittest.main()
