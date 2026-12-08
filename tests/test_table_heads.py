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

# Two files: a's last function is a helper only a's code calls; b's first function is the constructor installing
# b's class table, the first data b defines. Hidden: calls between them are direct, as in a module linked whole.
FILES = {
    "a": """
void note(int n);
#pragma GCC visibility push(hidden)
int tail_a(int x);
__attribute__((noinline)) int helper_a(int x) { note(x); return x * 5 + 1; }
int run_a(int x) { return helper_a(x) + helper_a(x + 2); }
int use_a(int x) { return tail_a(x) + run_a(x); }
__attribute__((noinline)) int tail_a(int x) { note(x * 3); return x - 7; }
""",
    "b": """
void note(int n);
#pragma GCC visibility push(hidden)
struct B { int n; B(int x); virtual ~B(); virtual int get() const; };
__attribute__((noinline)) B::B(int x) : n(x * 2) {}
B::~B() { note(n); }
int B::get() const { return n + 4; }
B *make_b(int x) { return new B(x); }
""",
}
ALSO_B = "int tail_a(int x);\nint also_b(int x) { return tail_a(x) * 9; }\n"   # b's code calling a's last function


def module(root: Path, also: str = ""):
    objects = []
    for name, text in FILES.items():
        text += also if name == "b" else ""
        (root / f"{name}.cpp").write_text(text, encoding="utf-8")
        objects.append(str(root / f"{name}.o"))
        subprocess.run([CLANG, *COMPILE, "-O3", "-ffunction-sections", str(root / f"{name}.cpp"), "-o", objects[-1]],
                       check=True, capture_output=True)
    link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all", *objects]
    subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
    subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
    full = [s for s in Elf.load(root / "full.elf").symbols if s.name]
    at = {s.name: s.value for s in full}
    image = nx.load(root / "main.elf")
    functions = image.functions()
    symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", size, "global") for a, size in functions]
    tables = [s for s in full if s.name.startswith("_ZTV")]      # the tables' extents, under no name
    symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                for a, size, section in nxdata.objects(image, functions)
                if not any(t.value <= a < t.value + t.size for t in tables)]
    symbols += [Symbol(f"lbl_{t.value:08X}", ".data", t.value, "object", t.size, "global") for t in tables]
    program = Program.from_symbol_list(Switch(), image, symbols)     # no names: the rule reads only the code
    program.cflags = COMPILE
    return at, program


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class TableHeadsTests(unittest.TestCase):
    def test_code_before_the_constructor_of_a_units_first_table_is_the_previous_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            at, program = module(Path(tmp))
            lo, end = min(f.address for f in program.functions), max(f.address + f.size for f in program.functions)
            table = at["_ZTV1B"]
            data = (table, table + max(o.size for o in program.objects if o.address == table))
            ctor, tail, run = at["_ZN1BC1Ei"], at["_Z6tail_ai"], at["_Z5run_ai"]
            self.assertTrue(run < tail < ctor)
            base = int(program.platform.text(0), 16)

            def moves(rows):
                return {(m["unit"], m["from"], m["section"], int(m["start"], 16) - base, int(m["end"], 16) - base)
                        for m in units.check(program, rows)["moves"]}
            off = [("a.cpp", ".text", lo, tail), ("b.cpp", ".text", tail, end), ("b.cpp", ".data", *data)]
            # tail_a: called only by a's code, reaching nothing of b's: a's, and b's code starts at its constructor
            self.assertEqual(moves(off), {("a.cpp", "b.cpp", ".text", tail, ctor)})
            right = [("a.cpp", ".text", lo, ctor), ("b.cpp", ".text", ctor, end), ("b.cpp", ".data", *data)]
            self.assertEqual(moves(right), set())
            with tempfile.TemporaryDirectory() as tmp2:
                at, program = module(Path(tmp2), ALSO_B)           # b's code calls tail_a too: no move
                tail, ctor = at["_Z6tail_ai"], at["_ZN1BC1Ei"]
                lo, end = min(f.address for f in program.functions), max(f.address + f.size for f in program.functions)
                table = at["_ZTV1B"]
                data = (table, table + max(o.size for o in program.objects if o.address == table))
                self.assertEqual(moves([("a.cpp", ".text", lo, tail), ("b.cpp", ".text", tail, end),
                                        ("b.cpp", ".data", *data)]), set())


if __name__ == "__main__":
    unittest.main()
