import support  # noqa: F401  (isolates config, cache and state)
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_delink import CLANG, LLD
from test_key_function_tails import COMPILE
from zkit import nx, nxdata, units
from zkit.elf import Elf
from zkit.gc import Symbol
from zkit.platform import Switch
from zkit.program import Program

# Two files, each with statics one function uses together (clang merges them into one block it places after the
# file's other globals) and a global of default visibility (reached through the GOT, never merged), defined
# before and after the statics in the source. Mixed sizes: each member stored alone, never as a pair.
FILES = {name: f"""
static long s_{name}0; static int s_{name}1; static long s_{name}2; static short s_{name}3;
long g_{name};
long refresh_{name}(long x) {{ s_{name}0 = x; s_{name}1 = x + 1; s_{name}2 = x * 3; s_{name}3 = g_{name}; return x; }}
long get_{name}0() {{ return s_{name}0; }}
long get_{name}1() {{ return s_{name}1 + g_{name}; }}
long get_{name}2() {{ return s_{name}2; }}
long get_{name}3() {{ return s_{name}3 + s_{name}1; }}
""" for name in ("a", "b")}


def module(root: Path):
    objects = []
    for name, text in FILES.items():
        (root / f"{name}.cpp").write_text(text, encoding="utf-8")
        objects.append(str(root / f"{name}.o"))
        subprocess.run([CLANG, *COMPILE, "-O3", str(root / f"{name}.cpp"), "-o", objects[-1]],
                       check=True, capture_output=True)
    link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all", *objects]
    subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
    subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
    at = {s.name: s.value for s in Elf.load(root / "full.elf").symbols if s.name}
    image = nx.load(root / "main.elf")
    functions = image.functions()
    symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", size, "global") for a, size in functions]
    symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                for a, size, section in nxdata.objects(image, functions)]
    program = Program.from_symbol_list(Switch(), image, symbols)     # no names: the rule reads only the code
    program.cflags = COMPILE
    return at, program


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class MergedBlocksTests(unittest.TestCase):
    def test_a_global_after_a_files_merged_statics_is_the_next_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            at, program = module(Path(tmp))
            self.assertLess(at["g_a"], at["_ZL4s_a0"])         # the block comes after the file's global
            text = [f.address for f in program.functions]
            lo, hi, end = min(text), at["_Z9refresh_bl"], max(f.address + f.size for f in program.functions)
            data = sorted(o.address for o in program.objects if o.section == ".bss")
            bss = (data[0], max(o.address + o.size for o in program.objects if o.section == ".bss"))
            one = [("ab.cpp", ".text", lo, end), ("ab.cpp", ".bss", *bss)]
            two = [("a.cpp", ".text", lo, hi), ("b.cpp", ".text", hi, end),
                   ("a.cpp", ".bss", bss[0], at["g_b"]), ("b.cpp", ".bss", at["g_b"], bss[1])]
            found = units.check(program, one)["splits"]
            self.assertEqual([r["unit"] for r in found], ["ab.cpp"])
            self.assertIn("reached through the GOT", found[0]["example"])
            base = int(program.platform.text(0), 16)
            window = [int(a, 16) - base for a in found[0]["window"]]   # the block's last user, the next file's first
            self.assertTrue(at["_Z9refresh_al"] <= window[0] < at["_Z9refresh_bl"])
            self.assertEqual(window[1], at["_Z9refresh_bl"])
            self.assertEqual(units.check(program, two)["splits"], [])

    def test_the_next_files_start_in_a_unit_moves_the_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            at, program = module(Path(tmp))
            text = [f.address for f in program.functions]
            lo, hi, end = min(text), at["_Z9refresh_bl"], max(f.address + f.size for f in program.functions)
            bss = (min(o.address for o in program.objects if o.section == ".bss"),
                   max(o.address + o.size for o in program.objects if o.section == ".bss"))
            cut = at["_Z6get_b1v"]                              # b's first functions and all its data in a's unit
            off = [("a.cpp", ".text", lo, cut), ("b.cpp", ".text", cut, end), ("a.cpp", ".bss", *bss)]
            found = units.check(program, off)
            self.assertEqual(found["splits"], [])
            base = int(program.platform.text(0), 16)
            moves = {(m["unit"], m["from"], m["section"], int(m["start"], 16) - base, int(m["end"], 16) - base)
                     for m in found["moves"]}
            self.assertEqual(moves, {("b.cpp", "a.cpp", ".text", hi, cut), ("b.cpp", "a.cpp", ".bss", at["g_b"], bss[1])})
            self.assertEqual(found["folds"], [])
            right = [("a.cpp", ".text", lo, hi), ("b.cpp", ".text", hi, end),
                     ("a.cpp", ".bss", bss[0], at["g_b"]), ("b.cpp", ".bss", at["g_b"], bss[1])]
            self.assertEqual(units.check(program, right)["moves"], [])


if __name__ == "__main__":
    unittest.main()
