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

# A compiler that keeps a file's out-of-line constructors and destructors as calls (stood in for by `noinline` on
# them): each deleting destructor calls its cheap complete one, and each factory calls its class's cheap constructor,
# all within one file. Those calls say nothing about files; a cheap plain function's call still does.
KEEP = "__attribute__((noinline)) "
CLASSES = "".join(f"""
namespace lib {{
struct Part{i} {{ int n; Part{i}(int x); virtual ~Part{i}(); virtual int get() const; }};
{KEEP}Part{i}::Part{i}(int x) : n(x * {i + 2}) {{}}
{KEEP}Part{i}::~Part{i}() {{ note(n); }}
int Part{i}::get() const {{ return n + {i}; }}
Part{i} *make{i}(int x) {{ return new Part{i}(x + {i}); }}
}}
""" for i in range(6))
SOURCE = "void note(int n);\n#pragma GCC visibility push(hidden)\nint tick(int n) { return n <= 0 ? 1 : tick(n - 1) * 3 + tick(n - 2); }\n" \
    + CLASSES + """
__attribute__((noinline)) int cheap(int x) { return x * 7 + 3; }
int user(int x) { return cheap(x) + tick(x); }
"""


def module(root: Path):
    (root / "a.cpp").write_text(SOURCE, encoding="utf-8")
    subprocess.run([CLANG, *COMPILE, "-ffunction-sections", str(root / "a.cpp"), "-o", str(root / "a.o")],
                   check=True, capture_output=True)
    link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all", str(root / "a.o")]
    subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
    subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
    full = [s for s in Elf.load(root / "full.elf").symbols if s.name]
    at = {s.name: s.value for s in full}
    name = {a: n for n, a in sorted(at.items()) if n.startswith("_Z")}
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
    return at, name, program


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class StructorsKeptTests(unittest.TestCase):
    def test_calls_to_structors_a_compiler_keeps_out_of_line_say_nothing_of_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            at, name, program = module(Path(tmp))
            cheap = units.INLINED * units.inline_threshold(program.cflags)
            kept = {program.functions[i].address for i in units._structors_kept(program, cheap)}
            ev = units.evidence(program)
        index = {f.address: i for i, f in enumerate(program.functions)}
        self.assertIn(at["_ZN3lib5Part0C1Ei"], kept)
        self.assertIn(at["_ZN3lib5Part0D1Ev"], kept)
        self.assertNotIn(at["_ZN3lib5Part0D0Ev"], kept)          # installs no table: it calls the one that does
        apart = {(lo, hi) for lo, hi, _ in ev.apart}
        ctor, make = index[at["_ZN3lib5Part0C1Ei"]], index[at["_ZN3lib5make0Ei"]]
        self.assertNotIn((min(ctor, make) + 1, max(ctor, make)), apart)
        plain, user = index[at["_Z5cheapi"]], index[at["_Z4useri"]]
        self.assertIn((min(plain, user) + 1, max(plain, user)), apart)


if __name__ == "__main__":
    unittest.main()
