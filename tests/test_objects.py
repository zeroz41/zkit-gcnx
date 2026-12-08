import support  # noqa: F401  (isolates config, cache and state)
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from zkit import objects
from zkit.elf import Elf, Recent

CLANG = shutil.which("clang")
TARGETS = {"aarch64": "aarch64-none-elf", "ppc": "powerpc-unknown-eabi"}
SOURCE = """
int g;
int h;
static float k = 1.5f;
int add(int a, int b) { return a + b + g; }
float scale(float x) { return x * k; }
"""


def build(folder: Path, name: str, source: str, triple: str) -> Path:
    c, o = folder / f"{name}.c", folder / f"{name}.o"
    c.write_text(source, encoding="utf-8")
    subprocess.run([CLANG, f"--target={triple}", "-O2", "-c", str(c), "-o", str(o)], check=True,
                   capture_output=True)
    return o


@unittest.skipUnless(CLANG, "needs clang to build PowerPC and AArch64 objects")
class ObjectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_reads_both_machines(self):
        for machine, triple in TARGETS.items():
            elf = Elf.load(build(self.root, machine, SOURCE, triple))
            self.assertEqual(elf.machine, machine)
            self.assertEqual(set(elf.functions()), {"add", "scale"})
            self.assertEqual(elf.bits, 64 if machine == "aarch64" else 32)

    def test_identical_and_renamed(self):
        for machine, triple in TARGETS.items():
            a = build(self.root, f"{machine}-a", SOURCE, triple)
            b = build(self.root, f"{machine}-b", SOURCE, triple)
            self.assertEqual(objects.identical(a, b), [])
            c = build(self.root, f"{machine}-c", SOURCE.replace("add(", "sum("), triple)
            self.assertTrue(objects.identical(a, c))
            self.assertEqual(objects.identical(a, c, {"add": "sum"}), [], machine)

    def test_loaded_objects_are_reused_until_they_change(self):
        path = build(self.root, "cached", SOURCE, TARGETS["aarch64"])
        first = Elf.load(path)
        self.assertIs(Elf.load(path), first)
        self.assertIs(first.functions(), first.functions())
        section = first.sections[first.functions()["add"].section]
        self.assertIs(first.relocations(section), first.relocations(section))
        build(self.root, "cached", SOURCE.replace("add(", "sum("), TARGETS["aarch64"])
        self.assertEqual(set(Elf.load(path).functions()), {"sum", "scale"})

    def test_unit_a_worktree_moved_is_found_by_its_object(self):
        import json

        class _Project:
            def __init__(self, root):
                self.base = root

            def target(self, name):
                return {"repository": "decomp"}

            def root(self, repo):
                return self.base

            def file(self, repo, name):
                return self.base / name

        (self.root / "obj").mkdir()
        build(self.root / "obj", "Enemy", SOURCE, TARGETS["ppc"])
        build(self.root / "obj", "Other", "int other(void) { return 1; }\n", TARGETS["ppc"])
        units = [{"name": "game/enemy/kind/Enemy", "target_path": "obj/Enemy.o"},
                 {"name": "game/misc/Other", "target_path": "obj/Other.o"}]
        (self.root / "objdiff.json").write_text(json.dumps({"units": units}), encoding="utf-8")
        project = _Project(self.root)
        moved = objects.unit_holding(project, "t", {"unit": "game/enemy/Enemy", "name": "add"})
        self.assertEqual(moved["name"], "game/enemy/kind/Enemy")
        renamed = objects.unit_holding(project, "t", {"unit": "game/Gone", "name": "other"})
        self.assertEqual(renamed["name"], "game/misc/Other")
        self.assertIsNone(objects.unit_holding(project, "t", {"unit": "game/Gone", "name": "absent"}))
        self.assertEqual(objects.unit_holding(project, "t", {"unit": "game/misc/Other", "name": "x"})["name"],
                         "game/misc/Other")

    def test_saved_objects_are_kept_per_worktree(self):
        class _Project:
            config = {"id": "objects-test"}

            def __init__(self, tree):
                self.tree = tree

            def target(self, name):
                return {"repository": "decomp"}

            def worktree(self, repo):
                return self.tree

        main, one, two = (objects._store(_Project(t), "t") for t in (None, str(self.root / "a"), str(self.root / "b")))
        self.assertEqual(main.name, "t")
        self.assertEqual(len({main, one, two}), 3)
        self.assertEqual(one, objects._store(_Project(str(self.root / "a")), "t"))

    def test_tree_delta_lists_gains_and_losses(self):
        from zkit.candidate import _tree_delta
        for machine, triple in TARGETS.items():
            folder = self.root / machine
            folder.mkdir()
            build(folder, "orig", SOURCE, triple)
            build(folder, "tree", SOURCE.replace("x * k", "x + k"), triple)   # the tree's build: scale differs
            unit = {"target_path": "orig.o", "base_path": "tree.o"}
            rows = [{"function": "add", "exact": False, "differences": 2, "reloc_only": False},
                    {"function": "scale", "exact": True}]
            delta = _tree_delta(folder, unit, rows, None)
            self.assertEqual([r["function"] for r in delta["gained"]], ["scale"], machine)
            self.assertEqual(delta["lost"], [{"function": "add", "now": "2 word(s)"}], machine)
            self.assertIsNone(_tree_delta(folder, {"target_path": "orig.o", "base_path": "none.o"}, rows, None))

    def test_function_diff_code_and_relocation_only(self):
        for machine, triple in TARGETS.items():
            original = build(self.root, f"{machine}-o", SOURCE, triple)
            same = objects.function_diff(original, build(self.root, f"{machine}-s", SOURCE, triple), "add")
            self.assertTrue(same["exact"], machine)
            other_global = build(self.root, f"{machine}-g", SOURCE.replace("+ g;", "+ h;"), triple)
            diff = objects.function_diff(original, other_global, "add")
            self.assertFalse(diff["exact"])
            self.assertTrue(diff["reloc_only"], (machine, diff["rows"]))
            changed = build(self.root, f"{machine}-x", SOURCE.replace("a + b + g", "a * b + g"), triple)
            diff = objects.function_diff(original, changed, "add")
            self.assertFalse(diff["exact"] or diff["reloc_only"])
            unit = objects.unit_diff(original, changed)
            self.assertEqual((unit["exact"], unit["total"]), (1, 2))

    def test_a_structor_called_by_its_other_variant_is_the_same_call(self):
        """A destructor calls its base's D2, the original module names that function D1: the same function under
        the ABI's two names. Another class's destructor is not."""
        call = "void {0}(void);\nvoid fin(void) {{ {0}(); }}\n"
        original = build(self.root, "dtor-o", call.format("_ZN4BaseD1Ev"), TARGETS["aarch64"])
        same = objects.function_diff(original, build(self.root, "dtor-s", call.format("_ZN4BaseD2Ev"),
                                                     TARGETS["aarch64"]), "fin")
        self.assertTrue(same["exact"], same)
        other = objects.function_diff(original, build(self.root, "dtor-x", call.format("_ZN5OtherD2Ev"),
                                                      TARGETS["aarch64"]), "fin")
        self.assertTrue(other["reloc_only"] and not other["exact"], other)

    def test_literals_compare_by_value(self):
        # A writable .sdata2 (MWCC marks it so) still holds constants, compared by bytes when one side is unnamed;
        # relocations spelled alike (a merge section + 0) to different constants are a difference.
        literal = ('volatile float {0} __attribute__((section(".sdata2"))) = {1};\n'
                   'float scale(float x) {{ return x * {0}; }}\n')
        triple = TARGETS["ppc"]
        named = lambda name, tag, value="1.5f": build(self.root, f"lit-{tag}", literal.format(name, value), triple)
        original = named("lbl_80001000", "o")
        self.assertTrue(objects.function_diff(original, named("k", "b"), "scale")["exact"])
        self.assertFalse(objects.function_diff(original, named("k", "c", "2.5f"), "scale")["exact"])
        folded = lambda tag, value: build(self.root, f"fold-{tag}", f"float scale(float x) {{ return x * {value}; }}\n",
                                          triple)
        self.assertTrue(objects.function_diff(folded("a", "1.5f"), folded("b", "1.5f"), "scale")["exact"])
        self.assertFalse(objects.function_diff(folded("a", "1.5f"), folded("c", "2.5f"), "scale")["exact"])

    def test_a_variable_in_its_own_section_is_the_split_lbl_at_the_same_offset(self):
        """The split object's sized lbl_ in .bss and the compiled object's variable in a section of its own (data
        sections, clang's merged globals) at the same offset into each are one variable; another offset or a
        variable of another size is not."""
        triple = TARGETS["aarch64"]
        original = build(self.root, "own-o", "int lbl_80001000[2];\nint get(void) { return lbl_80001000[1]; }\n",
                         triple)
        own = 'static int t[{0}] __attribute__((section(".bss.t"), used));\nint get(void) {{ return t[{1}]; }}\n'
        built = lambda tag, count, index: build(self.root, f"own-{tag}", own.format(count, index), triple)
        self.assertTrue(objects.function_diff(original, built("s", 2, 1), "get")["exact"])
        self.assertFalse(objects.function_diff(original, built("x", 2, 0), "get")["exact"])
        self.assertFalse(objects.function_diff(original, built("z", 3, 1), "get")["exact"])
        padded = build(self.root, "own-p", "int lbl_80001000[4];\nint get(void) { return lbl_80001000[1]; }\n", triple)
        self.assertTrue(objects.function_diff(padded, built("s", 2, 1), "get")["exact"])   # label holds the padding
        self.assertFalse(objects.function_diff(padded, built("y", 1, 0), "get")["exact"])

    def test_a_named_variable_is_the_compiled_one_of_that_name_in_its_own_section(self):
        """The split object names a file static (`s_table+0x8` in its .bss); the compiled object reaches its
        variable of that name through its own section's symbol (`<.bss.s_table>+0x8`) or inside a block of
        several (clang's merged globals): one variable at the same offset into each. Another name, another
        offset or another size is not."""
        triple = TARGETS["aarch64"]
        original = build(self.root, "named-o", "int s_table[4];\nint get(void) { return s_table[2]; }\n", triple)
        own = ('static int {0}[{1}] __attribute__((section("{2}"), used));\n'
               'static int s_before[2] __attribute__((section(".bss.block"), used));\n'
               'int get(void) {{ return {0}[{3}]; }}\n')
        built = lambda tag, name, count, index, section=".bss.s_table": build(
            self.root, f"named-{tag}", own.format(name, count, section, index), triple)
        same = objects.function_diff(original, built("s", "s_table", 4, 2), "get")
        self.assertTrue(same["exact"], same)
        block = objects.function_diff(original, built("b", "s_table", 4, 2, ".bss.block"), "get")
        self.assertTrue(block["exact"], block)     # after s_before in the block: the name finds it
        for tag, name, count, index in (("n", "s_other", 4, 2), ("i", "s_table", 4, 1), ("z", "s_table", 8, 2)):
            diff = objects.function_diff(original, built(tag, name, count, index), "get")
            self.assertTrue(diff["reloc_only"] and not diff["exact"], (tag, diff))



def header_only(path: Path) -> Path:
    """A 64-bit little-endian AArch64 relocatable object with no sections."""
    path.write_bytes(b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
                     + struct.pack("<HHIQQQIHHHHHH", 1, 183, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0))
    return path


class SharedCacheTests(unittest.TestCase):
    def test_recent_keeps_the_most_recently_used(self):
        recent = Recent(2)
        recent.put("a", 1), recent.put("b", 2)
        self.assertEqual(recent.get("a"), 1)          # now newer than b
        recent.put("c", 3)
        self.assertEqual((recent.get("a"), recent.get("b"), recent.get("c"), len(recent)), (1, None, 3, 2))

    def test_objects_load_from_parallel_jobs(self):
        """`sweep --jobs N` scores candidates in threads, each reading its own object through the shared caches of
        `Elf.load` and `objects.as_linked`: more objects than either keeps, read by threads switching as often
        as they can, never fail (an eviction racing a look-up raised KeyError or 'dictionary changed size during
        iteration')."""
        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as temp:
            paths = [header_only(Path(temp) / f"o{i}.o") for i in range(32)]

            def job(first: int) -> None:
                try:
                    for _ in range(100):
                        for path in paths[first::4]:
                            for elf in (objects.as_linked(path, {"imported"}), Elf.load(path)):
                                if elf.path != str(path):
                                    errors.append(f"{elf.path} read for {path}")
                except Exception as error:   # noqa: BLE001  (the failure under test)
                    errors.append(repr(error))
            try:
                threads = [threading.Thread(target=job, args=(k,)) for k in range(8)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            finally:
                sys.setswitchinterval(interval)
        self.assertEqual(errors, [])


class CandidateCommandTests(unittest.TestCase):
    def test_restage_mwcc_and_clang(self):
        from zkit.candidate import _restage
        root = Path("/repo")
        mwcc = ["build/tools/wibo", "build/compilers/GC/2.6/mwcceppc.exe", "-O4,p", "-i", "include", "-MMD",
                "-c", "src/game/a.cpp", "-o", "build/G/src/game"]
        argv, expected = _restage(mwcc, "src/game/a.cpp", root / "build/t/a.cpp", root / "build/t",
                                  root / "src/game", root)
        self.assertEqual(argv[:4], ["build/tools/wibo", "build/compilers/GC/2.6/mwcceppc.exe", "-i", "src/game"])
        self.assertIn("build/t/a.cpp", argv)
        self.assertEqual(argv[argv.index("-o") + 1], "build/t")
        self.assertNotIn("-MMD", argv)
        clang = ["clang++", "-O3", "-MD", "-MF", "a.d", "-c", "/repo/src/a.cpp", "-o", "obj/a.o"]
        argv, expected = _restage(clang, "/repo/src/a.cpp", root / "build/t/a.cpp", root / "build/t",
                                  root / "src", root)
        self.assertEqual(argv[:2], ["clang++", "-Isrc"])
        self.assertEqual(argv[argv.index("-o") + 1], "build/t/a.o")
        self.assertNotIn("-MF", argv)

    def test_header_copies_are_searched_first(self):
        from zkit.candidate import _restage
        root = Path("/repo")
        mwcc = ["wibo", "mwcceppc.exe", "-i", "include", "-c", "src/a.cpp", "-o", "build/G/src"]
        argv, _ = _restage(mwcc, "src/a.cpp", root / "build/t/a.cpp", root / "build/t", root / "src", root,
                           includes=[Path("/work/include"), root / "build/w/include"])
        self.assertEqual(argv[:8], ["wibo", "mwcceppc.exe", "-i", "/work/include", "-i", "build/w/include", "-i",
                                    "src"])
        clang = ["clang++", "-Iinclude", "-c", "src/a.cpp", "-o", "obj/a.o"]
        argv, _ = _restage(clang, "src/a.cpp", root / "build/t/a.cpp", root / "build/t", root / "src", root,
                           includes=[Path("/work/include")])
        self.assertEqual(argv[:4], ["clang++", "-I/work/include", "-Isrc", "-Iinclude"])

    def test_brief_disassembly_keeps_every_name(self):
        from zkit.inspect_dol import brief_text
        aarch64 = ("10000000  str x19, [sp, #-0x20]!\n10000004  bl 0x10000400 <_ZN2ns1A4stepEv>\n"
                   "10000008  cbz x0, 0x10000010 <+0x10>\n1000000C  ldr x9, [x9, #0x8a0]  ; =0x10002000 _ZN2ns5tableE\n"
                   "10000010  adrp x9, 0x10002000\n10000014  bl 0x10000500")
        self.assertEqual(brief_text(aarch64, 0x10000000, 0x18).splitlines(),
                         ["+0  str x19, [sp, #-0x20]!", "+4  bl _ZN2ns1A4stepEv", "+8  cbz x0, +0x10",
                          "+c  ldr x9, [x9, #0x8a0]  ; _ZN2ns5tableE", "+10  adrp x9, 0x10002000",
                          "+14  bl 0x10000500"])      # a target nothing names keeps its address
        ppc = ("8007ED00  bge- 0x8007ed08\n8007ED04  bl 0x8007f4b8  ; fn_8007F4B8\n"
               "8007ED08  lfs f0,-27240(r2)  ; =0x805D9298 lbl_805D9298 = 0.0\n8007ED0C  blr")
        self.assertEqual(brief_text(ppc, 0x8007ED00, 0x10).splitlines(),
                         ["+0  bge- +0x8", "+4  bl fn_8007F4B8", "+8  lfs f0,-27240(r2)  ; lbl_805D9298 = 0.0",
                          "+c  blr"])

    def test_compact_disassembly(self):
        from zkit.candidate import compact_disassembly
        aarch64 = ["       0:      \tcmp\tw1, #0x4",
                   "       4:      \tb.lt\t0x10 <_Z1fPii+0x10>",
                   "       8:      \tbl\t0x8 <_Z1fPii+0x8>",
                   "\t\t0000000000000008:  R_AARCH64_CALL26\t_Z1hi",
                   "       c:      \tadrp\tx8, 0x0 <_Z1fPii>",
                   "\t\t000000000000000c:  R_AARCH64_ADR_PREL_PG_HI21\tg",
                   "      10:      \tldr\tx8, [x8]",
                   "\t\t0000000000000010:  R_AARCH64_LDST64_ABS_LO12_NC\tg"]
        self.assertEqual(compact_disassembly(aarch64, "_Z1fPii"),
                         ["+0  cmp w1, #0x4", "+4  b.lt +0x10", "+8  bl _Z1hi", "+c  adrp x8, g",
                          "+10  ldr x8, [x8]  ; g"])
        ppc = ["  40:\tc0 02 00 00 \tlfs     f0,0(r2)", "\t\t\t42: R_PPC_EMB_SDA21\t@11",
               "  44:\t4b ff ff fd \tbl      40 <fd__Ff>", "\t\t\t44: R_PPC_REL24\th__Fi",
               "  48:\t4e 80 00 20 \tblr"]
        self.assertEqual(compact_disassembly(ppc, "fd__Ff", 0x40),
                         ["+0  lfs f0,0(r2)  ; @11", "+4  bl h__Fi", "+8  blr"])


if __name__ == "__main__":
    unittest.main()
