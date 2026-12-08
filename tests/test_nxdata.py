import support  # noqa: F401  (isolates config, cache and state)
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_delink import CLANG, LLD
from zkit import nx, nxdata, units
from zkit.elf import Elf
from zkit.platform import Switch
from zkit.program import Program
from zkit.gc import Symbol

FLAGS = ["--target=aarch64-none-elf", "-fPIC", "-fvisibility=hidden", "-O2", "-fno-exceptions", "-fno-rtti",
         "-ffreestanding", "-fasynchronous-unwind-tables", "-c"]
# Two files that cite themselves, and between them the copy of an inline's static that the first one's code
# and the second one's both use (the linker keeps one copy of it, from whichever file comes first).
SOURCES = {
    "a.cpp": """void report(const char *file, int line);
inline int &shared() { static int s_shared; return s_shared; }
const char *g_names[] = {"alpha", "beta", "gamma"};
int g_count;
const char *pick(int i) { if (i < 0) report("C:/proj/src/game/a.cpp", 4); g_count++; return g_names[i % 3]; }
void rename(int i, const char *name) { g_names[i % 3] = name; }
int seed(int v);
int g_seeded = seed(1);
int touchA(int v) { if (v > 99) report("C:/proj/src/game/a.cpp", 5); return shared() += v; }
""",
    "b.cpp": """void report(const char *file, int line);
inline int &shared() { static int s_shared; return s_shared; }
int touchB(int v) { if (v < -99) report("C:/proj/src/game/b.cpp", 3); return shared() -= v * 3; }
int other(int v) { if (v == 7) report("b.cpp", 4); return v * 11 + 2; }
int seed(int v);
int g_later = seed(2);
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class ModuleDataTests(unittest.TestCase):
    """A stripped module's data, found from its code and pointers, and the units its code cites."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        for name, text in SOURCES.items():
            (root / name).write_text(text, encoding="utf-8")
            subprocess.run([CLANG, *FLAGS, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                           check=True, capture_output=True)
        link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                str(root / "a.o"), str(root / "b.o")]
        subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
        subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
        cls.at = {s.name: s for s in Elf.load(root / "full.elf").symbols}
        cls.module = nx.load(root / "main.elf")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_objects_from_code_and_pointers(self):
        found = {a: (size, section) for a, size, section in
                 nxdata.objects(self.module, self.module.functions())}
        self.assertEqual(found[self.at["g_count"].value], (4, ".bss"))         # loaded and stored at one width
        table = self.at["g_names"].value
        self.assertEqual(found[table][1], ".data")                              # pointers: relocated, writable
        self.assertGreaterEqual(found[table][0], 24)
        strings = {self.module.read(a, size): a for a, (size, section) in found.items() if section == ".rodata"}
        self.assertIn(b"alpha\0", strings)                                      # a string ends at its NUL
        self.assertIn(b"C:/proj/src/game/a.cpp\0", strings)
        tables = {section: (a, a + size) for a, size, section, _ in nxdata.linker_tables(self.module)}
        self.assertTrue({".eh_frame_hdr", ".eh_frame", ".dynsym", ".dynstr", ".dynamic", ".rela.dyn"} <= set(tables))
        self.assertFalse([a for a in found for start, end in tables.values() if start <= a < end])  # none of ours

    def test_units_follow_the_files_the_code_cites(self):
        """The inline's static joins the first file's code to the second's, but each file cites itself: two
        units, and the second file's relative citation is the same file as its full one."""
        functions = self.module.functions()
        symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
        symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                     for a, size, section in nxdata.objects(self.module, functions)]
        symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                    for a, size, section, name in nxdata.linker_tables(self.module)]
        program = Program.from_symbol_list(Switch(), self.module, symbols)
        proposal = units.propose(program)
        owner = {}
        for unit in proposal["units"]:
            for index in range(unit["first"], unit["end"]):
                owner[program.functions[index].address] = unit["unit"]
        self.assertEqual(owner[self.at["_Z4picki"].value], "game/a.cpp")
        self.assertEqual(owner[self.at["_Z6touchAi"].value], "game/a.cpp")
        self.assertEqual(owner[self.at["_Z6touchBi"].value], "game/b.cpp")
        self.assertEqual(owner[self.at["_Z5otheri"].value], "game/b.cpp")
        arrays = sorted((row["start_key"], unit["unit"]) for unit in proposal["units"] for row in unit["data"]
                        if row["section"] == ".init_array")
        self.assertEqual([unit for _, unit in arrays], ["game/a.cpp", "game/b.cpp"])   # each file's initializer
        self.assertFalse([row for unit in proposal["units"] for row in unit["data"]
                          if row["section"] in (".dynamic", ".eh_frame", ".dynsym")])  # the linker's, nobody's


# a global one file constructs and both files' code reads
CONSTRUCTED = {
    "a.cpp": """void report(const char *file, int line);
struct Info { const char *name; const Info *base; int count; };
const char *label(int v);
Info g_info = {label(1), nullptr, 3};
int countA(int v) { if (v > 99) report("C:/proj/src/game/a.cpp", 4); return g_info.count + v; }
""",
    "b.cpp": """void report(const char *file, int line);
struct Info { const char *name; const Info *base; int count; };
extern Info g_info;
const char *nameB(int v) { if (v < 0) report("C:/proj/src/game/b.cpp", 3); return v ? g_info.name : "none"; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class ConstructedDataTests(unittest.TestCase):
    def test_a_global_belongs_to_the_unit_whose_initializer_constructs_it(self):
        """Both files' code reads `g_info`, so its users say nothing; the first file's static initializer stores
        into it, so it is that file's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in CONSTRUCTED.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                               check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    str(root / "a.o"), str(root / "b.o")]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            proposal = units.propose(Program.from_symbol_list(Switch(), module, symbols))
            info = at["g_info"].value
            owners = [unit["unit"] for unit in proposal["units"] for row in unit["data"]
                      if row["section"] == ".bss" and int(row["start_key"]) <= info < int(row["end_key"])]
            self.assertEqual(owners, ["game/a.cpp"])


GOT_SOURCE = """extern int g_ext;
int g_local = 3;
void report();
void *g_table[] = {(void *)&report, (void *)&g_local};
int use() { report(); return g_ext + g_local; }
"""


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class GotTests(unittest.TestCase):
    def test_the_got_holds_no_data_and_code_reaching_through_it_refers_to_what_it_holds(self):
        """Default visibility: lld writes a .got right after .dynamic, and use() loads g_local's address from it."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "got.cpp").write_text(GOT_SOURCE, encoding="utf-8")
            flags = [f for f in FLAGS if f != "-fvisibility=hidden"]
            subprocess.run([CLANG, *flags, str(root / "got.cpp"), "-o", str(root / "got.o")], check=True,
                           capture_output=True)
            subprocess.run([LLD, "-shared", "--no-relax", "--unresolved-symbols=ignore-all", str(root / "got.o"),
                            "-o", str(root / "got.elf")], check=True, capture_output=True)
            elf, module = Elf.load(root / "got.elf"), nx.load(root / "got.elf")
        sections = {s.name: (s.address, s.address + s.size) for s in elf.sections if s.name}
        self.assertEqual((module.tables[".got"], module.tables[".got.plt"]), (sections[".got"], sections[".got.plt"]))
        at = {s.name: s for s in elf.symbols if s.name}
        got = range(*sections[".got"])
        pointers = list(Switch(0).data_pointers(module))
        self.assertFalse([h for h, _ in pointers if h in got])
        self.assertIn((at["g_table"].value + 8, at["g_local"].value), pointers)   # a table's pointer is still data
        refs = Switch(0).addresses(module, at["_Z3usev"].value, at["_Z3usev"].size, {})
        self.assertIn(at["g_local"].value, [a for _, a, _ in refs])
        self.assertFalse([a for _, a, _ in refs if a in got])
        self.assertIn(".got", {section for _, _, section, _ in nxdata.linker_tables(module)})


if __name__ == "__main__":
    unittest.main()


# a file whose static initializer builds a global, then a file of one class's methods
INITIALIZED = {
    "a.cpp": """void report(const char *file, int line);
struct Info { const char *name; const Info *base; int count;
              Info(const char *n, const Info *b) : name(n), base(b), count(0) {} };
extern Info g_base;
const char *label(int v);
Info g_a(label(1), &g_base);
int countA(int v) { if (v > 99) report("C:/proj/src/game/a.cpp", 4); return g_a.count + v; }
""",
    "b.cpp": """void report(const char *file, int line);
struct B { int v; B(); int get() const; int put(int x); };
B::B() : v(0) {}
int B::get() const { if (v < 0) report("C:/proj/src/game/b.cpp", 3); return v; }
int B::put(int x) { if (x == 7) report("C:/proj/src/game/b.cpp", 4); v = x; return v * 3; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class InitializerNameTests(unittest.TestCase):
    def test_an_initializer_takes_its_files_name_not_a_constructors(self):
        """`.init_array` calls the first file's static initializer, which the symbols misname as the next file's
        class's constructor: the analysis withdraws that name, keeps the initializer with its file and names it
        as clang did."""
        from zkit import analyze
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in INITIALIZED.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                               check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    str(root / "a.o"), str(root / "b.o")]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            initializer = at["_GLOBAL__sub_I_a.cpp"].value
            named = {at[n].value: n for n in ("_ZN1BC2Ev", "_ZNK1B3getEv", "_ZN1B3putEi")}
            named[initializer] = "_ZN1BC1Ev"                    # what a wrong donor name would say
            symbols = [Symbol(named.get(a, f"fn_{a:08X}"), ".text", a, "function", s, "global")
                       for a, s in module.functions()]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, module.functions())]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            result = analyze.analyze(program)
            self.assertEqual(result["symbols"][initializer], ("_GLOBAL__sub_I_a.cpp", "function", 0))
            self.assertIn(initializer, result["local"])
            owner = {program.functions[i].address: u["unit"] for u in result["units"]["units"]
                     for i in range(u["first"], u["end"])}
            self.assertEqual(owner[initializer], "game/a.cpp")
            self.assertEqual(owner[at["_ZN1BC2Ev"].value], "game/b.cpp")


# a class whose key function is in the first file, built only by a template instance the second file uses
KEYED = {
    "a.cpp": """void report(const char *file, int line);
struct Node { virtual ~Node(); virtual int run(int v); int m_count; };
Node::~Node() {}
int Node::run(int v) { if (v > 99) report("C:/proj/src/game/a.cpp", 4); return m_count += v; }
int touchA(int v) { if (v < -5) report("C:/proj/src/game/a.cpp", 6); return v * 7; }
""",
    "b.cpp": """void report(const char *file, int line);
struct Node { virtual ~Node(); virtual int run(int v); int m_count; };
template <class T> T *make(void *where) { return new (where) T(); }
inline void *operator new(unsigned long, void *where) { return where; }
Node *build(void *where) { if (!where) report("C:/proj/src/game/b.cpp", 5); return make<Node>(where); }
int touchB(int v) { if (v == 3) report("C:/proj/src/game/b.cpp", 7); return v + 1; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class KeyFunctionTableTests(unittest.TestCase):
    def test_a_table_is_its_key_functions_units_whatever_builds_it(self):
        """Only the second file's code (a template instance constructing the class) refers to `Node`'s table,
        but clang emits a table with its key function, in the first file: the table is that file's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in KEYED.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                               check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    str(root / "a.o"), str(root / "b.o")]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            named = {at[n].value: n for n in ("_ZN4NodeD2Ev", "_ZN4NodeD0Ev", "_ZN4Node3runEi")
                     if n in at}
            weak = {at[n].value for n in at if n.startswith("_Z4makeI4NodeEPT_Pv")}
            symbols = [Symbol(named.get(a, f"fn_{a:08X}"), ".text", a, "function", s,
                              "weak" if a in weak else "global") for a, s in module.functions()]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, module.functions())
                        if a != at["_ZTV4Node"].value]
            symbols.append(Symbol("_ZTV4Node", ".data", at["_ZTV4Node"].value, "object", at["_ZTV4Node"].size,
                                  "global"))
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            proposal = units.propose(program)
            table = at["_ZTV4Node"].value
            owners = [unit["unit"] for unit in proposal["units"] for row in unit["data"]
                      if row["start_key"] <= table < row["end_key"]]
            self.assertEqual(owners, ["game/a.cpp"])

    def test_an_unnamed_table_is_its_own_functions_unit(self):
        """No name ties `Node`'s table to a class; the functions only it holds (its virtuals) are in the first
        file, and clang emits the table with its key function there, though only the second file builds it."""
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(KEYED, Path(temp))
            weak = {at[n].value: (f"fn_{at[n].value:08X}", "weak") for n in at if n.startswith("_Z4makeI4NodeEPT_Pv")}
            proposal = units.propose(_program(module, weak))
            table = at["_ZTV4Node"].value
            owners = [unit["unit"] for unit in proposal["units"] for row in unit["data"]
                      if row["start_key"] <= table < row["end_key"]]
            self.assertEqual(owners, ["game/a.cpp"])


def _module(sources: dict[str, str], root: Path):
    """A stripped module linked from `sources` (a.cpp first), its full ELF's symbols, and the module."""
    for name, text in sources.items():
        (root / name).write_text(text, encoding="utf-8")
        subprocess.run([CLANG, *FLAGS, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                       check=True, capture_output=True)
    link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
            *[str(root / name.replace(".cpp", ".o")) for name in sources]]
    subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
    subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
    return {s.name: s for s in Elf.load(root / "full.elf").symbols}, nx.load(root / "main.elf")


def _program(module, names: dict[int, tuple[str, str]] = {}, objects: dict[int, tuple[str, int]] = {}):
    symbols = [Symbol(names.get(a, (f"fn_{a:08X}",))[0], ".text", a, "function", s,
                      names.get(a, ("", "global"))[1]) for a, s in module.functions()]
    symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                for a, size, section in nxdata.objects(module, module.functions()) if a not in objects]
    symbols += [Symbol(name, ".data" if a not in () else ".data", a, "object", size, "global")
                for a, (name, size) in objects.items()]
    symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                for a, size, section, name in nxdata.linker_tables(module)]
    return Program.from_symbol_list(Switch(), module, symbols)


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class DonorInitializerTests(unittest.TestCase):
    def test_a_donors_initializer_takes_its_units_file_name(self):
        """A donor's unnamed static initializer is named after the unit its splits put it in, so another build's
        copy of that initializer can carry the file over."""
        from zkit import signatures
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(INITIALIZED, Path(temp))
            program = _program(module)
            init = at["_GLOBAL__sub_I_a.cpp"].value
            unit_of = lambda address: "game/a.cpp" if address <= init else "game/b.cpp"
            named = signatures._named_initializers(program, unit_of)
            self.assertEqual(next(f.name for f in named.functions if f.address == init), "_GLOBAL__sub_I_a.cpp")


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class TableSizeTests(unittest.TestCase):
    def test_an_unsized_table_is_read_from_its_slots_and_takes_its_labels(self):
        """A class table no donor sizes is as long as its two header words and its function slots; a placeholder
        label inside it goes and one running into it ends at its start."""
        from zkit import analyze
        from zkit.program import DataObject
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(KEYED, Path(temp))
            table = at["_ZTV4Node"]
            program = _program(module)
            self.assertEqual(analyze._table_size(program, table.value), table.size)
            labels = Program(program.platform, program.image, program.functions,
                             [DataObject(table.value - 8, 16, f"lbl_{table.value - 8:08X}", ".data", "global"),
                              DataObject(table.value + 16, 8, f"lbl_{table.value + 16:08X}", ".data", "global")], program.sda)
            absorbed, resized = analyze._room_for(labels, {table.value: table.size})
            self.assertEqual((absorbed, resized), ({table.value + 16}, {table.value - 8: 8}))


# a class no code constructs: its static object is constant-initialized, so only that object's vptr (a word the
# loader relocates) points to the table, and the object before it is a named one the gap to the next start oversizes
STATIC_OBJECT = {
    "a.cpp": """struct Curve { constexpr Curve() {} virtual float eval(float t); virtual float span(); };
float Curve::eval(float t) { return t * 2.0f; }
float Curve::span() { return 1.0f; }
Curve s_curve;
Curve *curve() { return &s_curve; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class DataOnlyTableTests(unittest.TestCase):
    def test_a_table_only_a_static_objects_vptr_points_to_is_found(self):
        """No code forms `Curve`'s address point; the static object's vptr does, so the table is still found."""
        from zkit import signatures
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(STATIC_OBJECT, Path(temp))
            matcher = signatures.Matcher(_program(module), [])
            matcher.tables["_ZTV5Curve"].append(["_ZN5Curve4evalEf", "_ZN5Curve4spanEv"])
            self.assertIn(at["_ZTV5Curve"].value, matcher.itanium_tables())

    def test_a_named_object_running_into_a_table_ends_at_its_start(self):
        """A named object the gap to the next start sized takes in a table's header: it ends where the table
        starts, as a placeholder label does."""
        from zkit import analyze
        from zkit.program import DataObject
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(STATIC_OBJECT, Path(temp))
            table = at["_ZTV5Curve"]
            program = _program(module)
            named = Program(program.platform, program.image, program.functions,
                            [DataObject(table.value - 8, 24, "s_dir", ".data", "global")], program.sda)
            self.assertEqual(analyze._room_for(named, {table.value: table.size}), (set(), {table.value - 8: 8}))


# a pool the code reads a member of at a fixed offset: a base that made a label of every address the code forms
# cut the pool's symbol short at that member
POOL = {
    "a.cpp": """struct Pool { int head; int slots[63]; };
Pool s_pool;
int pick(int i) { return s_pool.slots[i] + s_pool.slots[40] + s_pool.head; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class CutShortObjectTests(unittest.TestCase):
    def _cut(self, program, address, size, labels):
        from zkit.program import DataObject
        objects = [DataObject(address, size, "s_obj", ".data", "global")]
        objects += [DataObject(a, n, name or f"lbl_{a:08X}", ".data", "global") for a, n, name in labels]
        return Program(program.platform, program.image, program.functions, objects, program.sda)

    def test_a_named_object_cut_short_by_labels_grows_to_its_donors_size(self):
        """The donors' size of a named object the base cut at a member label: it grows over the label."""
        from zkit import analyze, signatures
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(POOL, Path(temp))
            pool = at["s_pool"]
            program = self._cut(_program(module), pool.value, 8, [(pool.value + 8, pool.size - 8, "")])
            proposal = signatures.Proposal(pool.value, "s_obj", "object", "shape", pool.size)
            self.assertEqual(analyze._grown(program, [proposal], set()), ({pool.value + 8}, {pool.value: pool.size}))

    def test_a_named_object_or_a_label_running_past_the_donors_size_keeps_it_short(self):
        """A named object inside the donors' extent, or a label inside that runs past it, is another object."""
        from zkit import analyze, signatures
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(POOL, Path(temp))
            pool = at["s_pool"]
            proposal = signatures.Proposal(pool.value, "s_obj", "object", "shape", pool.size)
            for label in ((pool.value + 8, 8, "s_other"), (pool.value + 8, pool.size, "")):
                program = self._cut(_program(module), pool.value, 8, [label])
                self.assertEqual(analyze._grown(program, [proposal], set()), (set(), {}))

    def test_a_table_grows_only_as_far_as_its_slots_reach(self):
        """A donor's table that has more slots than this module's words hold is not this table's size."""
        from zkit import analyze, signatures
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(STATIC_OBJECT, Path(temp))
            table = at["_ZTV5Curve"]
            program = self._cut(_program(module), table.value, 8, [(table.value + 8, 8, "")])
            program = Program(program.platform, program.image, program.functions,
                              [o if o.name != "s_obj" else type(o)(o.address, 8, "_ZTV5Curve", o.section, o.scope)
                               for o in program.objects], program.sda)
            for size, grown in ((table.size, ({table.value + 8}, {table.value: table.size})),
                                (table.size + 8, (set(), {}))):
                proposal = signatures.Proposal(table.value, "_ZTV5Curve", "object", "table", size)
                self.assertEqual(analyze._grown(program, [proposal], set()), grown)

    def test_a_names_copy_the_donors_place_elsewhere_goes_back_to_a_label(self):
        """Two base objects with one external name: the one the donors do not place is a label again; with no
        donor placing it, or the donors placing both, or a name of internal linkage, nothing changes."""
        from zkit import analyze, signatures
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(POOL, Path(temp))
            pool = at["s_pool"]
            copy = pool.value + 8
            label = {a: f"lbl_{_program(module).platform.text(a)[2:]}" for a in (pool.value, copy)}
            for name, placed, expected in (("_ZN2ns5s_objE", [pool.value], {copy: label[copy]}),
                                           ("_ZN2ns5s_objE", [copy], {pool.value: label[pool.value]}),
                                           ("_ZN2ns5s_objE", [], {}),
                                           ("_ZN2ns5s_objE", [pool.value, copy], {}),
                                           ("_ZN2nsL5s_objE", [pool.value], {})):
                program = self._cut(_program(module), pool.value, 8, [(copy, 8, name)])
                program = program.derived(objects=[type(o)(o.address, o.size, name, o.section, o.scope)
                                                   for o in program.objects])
                proposals = [signatures.Proposal(a, name, "object", "shape", 8) for a in placed]
                self.assertEqual(analyze._misplaced(program, proposals), expected)


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class ExternalDataTests(unittest.TestCase):
    def test_a_global_one_files_initializer_constructs_joins_no_users(self):
        """Both files' code reads `g_info`, which the first file's static initializer constructs: a global that
        file defines and the other reaches through the GOT, so no join makes the users one unit."""
        with tempfile.TemporaryDirectory() as temp:
            at, module = _module(CONSTRUCTED, Path(temp))
            program = _program(module)
            g = at["g_info"].value
            self.assertIn(g, units._initialized(program))
            self.assertFalse([why for _, _, why in units.evidence(program).joins if f"{g:08X}" in why])


# b.cpp's code the linker dropped left its literals (written here as the object would carry them: a string c.cpp
# uses too, its path, a string only it used); b.cpp's kept code cites itself by its relative path
DROPPED = {
    "a.cpp": """void report(const char *file, int line);
int fa(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 1); return v + 1; }
""",
    "b.cpp": """void report(const char *file, int line);
__asm__(".pushsection .rodata.str1.1,\\"aMS\\",@progbits,1\\n.asciz \\"child == nullptr\\"\\n"
        ".asciz \\"C:/proj/src/game/b.cpp\\"\\n.asciz \\"b gone\\"\\n.popsection");
int fb(int v) { if (v > 9) report("b.cpp", 2); return v * 2; }
""",
    "c.cpp": """void report(const char *file, int line);
int fc(int v) { if (v > 9) report("C:/proj/src/game/c.cpp", 3); if (v < 0) report("child == nullptr", 4);
                return v - 1; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class DroppedCodeTests(unittest.TestCase):
    def test_a_dropped_files_literals_are_its_own(self):
        """Strings no code refers to are objects of their own, not the tail of the string before them, and the
        path among them is its file's (the unit its kept code names by a shorter path): b.cpp's range holds it,
        and c.cpp's starts after b.cpp's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in DROPPED.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                               check=True, capture_output=True)
            # -O0: each object's strings in link order, as the original's linker keeps them (lld's merging
            # orders them by hash)
            subprocess.run([LLD, "-O0", "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                            "--strip-all", *(str(root / n.replace(".cpp", ".o")) for n in DROPPED), "-o",
                            str(root / "main.elf")], check=True, capture_output=True)
            module = nx.load(root / "main.elf")
            functions = module.functions()
            found = nxdata.objects(module, functions)
            texts = {module.read(a, size): a for a, size, section in found if section == ".rodata"}
            for text in (b"child == nullptr\0", b"C:/proj/src/game/b.cpp\0", b"b gone\0"):
                self.assertIn(text, texts)                                  # each its own object
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global") for a, size, section in found]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            ranges = {unit["unit"]: (row["start_key"], row["end_key"]) for unit in units.propose(program)["units"]
                      for row in unit["data"] if row["section"] == ".rodata"}
            path = texts[b"C:/proj/src/game/b.cpp\0"]
            self.assertLessEqual(ranges["b.cpp"][0], path)
            self.assertLess(path, ranges["b.cpp"][1])
            self.assertGreaterEqual(ranges["game/c.cpp"][0], ranges["b.cpp"][1])


# a class whose table no symbol names (the module is stripped): only its second virtual cites its file, the three
# after it cite nothing, and the next file's code follows
CLASSES = {
    "a.cpp": """void report(const char *file, int line);
int fa(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 1); return v + 1; }
struct A { virtual ~A(); virtual int f(int); virtual int g(int); virtual int h(int); int x; };
A::~A() {}
int A::f(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 5); return v + x; }
int A::g(int v) { return v * x + 3; }
int A::h(int v) { return v - x * 7; }
inline void *operator new(__SIZE_TYPE__, void *at) { return at; }
A *makeA(void *at) { return new (at) A(); }
""",
    "b.cpp": """void report(const char *file, int line);
int fb(int v) { if (v > 9) report("C:/proj/src/game/b.cpp", 2); return v * 2; }
int fb2(int v) { if (v < 0) report("C:/proj/src/game/b.cpp", 3); return v - 2; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class UnnamedClassTests(unittest.TestCase):
    def test_an_unnamed_tables_own_functions_are_one_units(self):
        """Only A::f cites a.cpp, and nothing ties A::g and A::h to it but A's table: the functions only that
        table holds are one unit's, so they are a.cpp's, not the next file's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in CLASSES.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *[f for f in FLAGS if f != "-fno-rtti"], "-fno-rtti", "-ffunction-sections",
                                str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                               check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in CLASSES)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s.value for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            self.assertEqual(owner[at["_ZN1A1fEi"]], "game/a.cpp")
            self.assertEqual(owner[at["_ZN1A1gEi"]], "game/a.cpp")
            self.assertEqual(owner[at["_ZN1A1hEi"]], "game/a.cpp")
            self.assertEqual(owner[at["_Z2fbi"]], "game/b.cpp")


# a class's nested listener: the class's code installs the listener's table, and the listener's one own virtual
# (its others are its base's) comes after the class's code with nothing citing a file, then the next file's code
LISTENERS = {
    "base.cpp": """struct Listener { Listener(); virtual ~Listener(); virtual int hear(int) = 0; int heard; };
Listener::Listener() : heard(0) {}
Listener::~Listener() {}
""",
    "a.cpp": """void report(const char *file, int line);
struct Listener { Listener(); virtual ~Listener(); virtual int hear(int) = 0; int heard; };
inline void *operator new(__SIZE_TYPE__, void *at) { return at; }
struct Outer {
    struct Ear : Listener { int hear(int v); int gain; };
    int init(int v);
    Listener *ear;
    char room[16];
};
int Outer::init(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 1); ear = new (room) Ear(); return v; }
int fa(int v) { if (v < 0) report("C:/proj/src/game/a.cpp", 2); return v + 4; }
int Outer::Ear::hear(int v) { return v * gain + 7; }
""",
    "b.cpp": """void report(const char *file, int line);
int fb(int v) { if (v > 9) report("C:/proj/src/game/b.cpp", 2); return v * 2; }
int fb2(int v) { if (v < 0) report("C:/proj/src/game/b.cpp", 3); return v - 2; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class TableUserTests(unittest.TestCase):
    def test_a_tables_own_functions_are_the_unit_of_the_code_installing_it(self):
        """Ear's table holds its base's destructor and Ear::hear, which cites nothing; only Outer::init, which
        cites a.cpp, installs that table. Clang emits the table, with the functions only it holds, in one unit,
        and the code forming its address is there too: Ear::hear is a.cpp's, not b.cpp's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in LISTENERS.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in LISTENERS)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            full = Elf.load(root / "full.elf").symbols
            at = {s.name: s.value for s in full}
            weak = {s.value for s in full if s.bind == "weak"}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "weak" if a in weak else "global")
                       for a, s in functions]
            tables = {s.value: s for s in full if s.name.startswith("_ZTV")}    # the tables' extents, as a
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")   # symbols.txt has them
                        for a, size, section in nxdata.objects(module, functions)
                        if not any(t.value <= a < t.value + t.size for t in tables.values())]
            symbols += [Symbol(f"lbl_{t.value:08X}", ".data", t.value, "object", t.size, "global")
                        for t in tables.values()]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            self.assertEqual(owner[at["_ZN5Outer4initEi"]], "game/a.cpp")
            self.assertEqual(owner[at["_ZN5Outer3Ear4hearEi"]], "game/a.cpp")
            self.assertEqual(owner[at["_Z2fbi"]], "game/b.cpp")


# a template instance whose address a.cpp's code takes (a callback), emitted after a.cpp's own code; the module
# keeps no symbol that marks it weak
CALLBACKS = {
    "a.cpp": """void report(const char *file, int line);
typedef int (*Tick)(int);
void store(Tick tick);
template <int N> int tick(int v) { return v * N + 1; }
int fa(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 1); store(&tick<3>); return v + 4; }
""",
    "b.cpp": """void report(const char *file, int line);
int fb(int v) { if (v > 9) report("C:/proj/src/game/b.cpp", 2); return v * 2; }
int fb2(int v) { if (v < 0) report("C:/proj/src/game/b.cpp", 3); return v - 2; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class CallbackTests(unittest.TestCase):
    def test_a_function_whose_address_the_code_takes_stays_beside_that_code(self):
        """tick<3> cites nothing and nothing calls it; fa, which cites a.cpp, takes its address. Like a static
        helper beside its callers, it is a.cpp's: the boundary goes after it, not before."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in CALLBACKS.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in CALLBACKS)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s.value for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            self.assertLess(at["_Z2fai"], at["_Z4tickILi3EEii"])
            self.assertLess(at["_Z4tickILi3EEii"], at["_Z2fbi"])
            self.assertEqual(owner[at["_Z4tickILi3EEii"]], "game/a.cpp")
            self.assertEqual(owner[at["_Z2fbi"]], "game/b.cpp")


# an inline virtual of a base two classes share, each class with its own key function in its own file: both files
# emit a copy and the link keeps the first file's, after that file's code
SHARED_INLINE = {
    "a.cpp": """void report(const char *file, int line);
struct Cond { virtual int test(int) = 0; virtual int arg() const { return kind * 3; } int kind; };
struct A : Cond { int test(int v); };
int A::test(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 1); return v + kind; }
inline void *operator new(__SIZE_TYPE__, void *at) { return at; }
Cond *makeA(void *at) { return new (at) A(); }
""",
    "b.cpp": """void report(const char *file, int line);
struct Cond { virtual int test(int) = 0; virtual int arg() const { return kind * 3; } int kind; };
struct B : Cond { int test(int v); };
int B::test(int v) { if (v > 9) report("C:/proj/src/game/b.cpp", 2); return v - kind; }
inline void *operator new(__SIZE_TYPE__, void *at) { return at; }
Cond *makeB(void *at) { return new (at) B(); }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class SharedInlineTests(unittest.TestCase):
    def test_an_inline_several_tables_hold_is_the_first_emitting_units(self):
        """Cond::arg is inline and held by A's table and B's: a.cpp and b.cpp each emit a copy, the link keeps
        a.cpp's, after a.cpp's code. It is a.cpp's, though it sits right before b.cpp's code."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in SHARED_INLINE.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in SHARED_INLINE)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            full = Elf.load(root / "full.elf").symbols
            at = {s.name: s.value for s in full}
            inline = {s.name for n in SHARED_INLINE for s in Elf.load(root / n.replace(".cpp", ".o")).symbols
                      if s.bind == "weak"}                        # hidden: the link made them local
            weak = {s.value for s in full if s.name in inline and s.kind == "func"}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "weak" if a in weak else "global")
                       for a, s in functions]
            tables = [s for s in full if s.name.startswith("_ZTV")]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)
                        if not any(t.value <= a < t.value + t.size for t in tables)]
            symbols += [Symbol(f"lbl_{t.value:08X}", ".data", t.value, "object", t.size, "global") for t in tables]
            symbols += [Symbol(name or f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section, name in nxdata.linker_tables(module)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            self.assertLess(at["_ZNK4Cond3argEv"], at["_ZN1B4testEi"])
            self.assertEqual(owner[at["_ZNK4Cond3argEv"]], "game/a.cpp")
            self.assertEqual(owner[at["_ZN1B4testEi"]], "game/b.cpp")


# timer.cpp's cheap Timer::update, called out of line by manager.cpp's code; manager.cpp's own helper makes too
# many calls to be inlined, so its call stays within the file
OUT_OF_LINE = {
    "other.cpp": """void report(const char *file, int line);
int fo(int v) { if (v > 9) report("C:/proj/src/game/other.cpp", 1); return v + 3; }
""",
    "timer.cpp": """struct Timer { float t; void update(float d); };
void Timer::update(float d) { t += d; }
""",
    "manager.cpp": """void report(const char *file, int line);
void ping(int);
struct Timer { float t; void update(float d); };
__attribute__((noinline)) void helper(int v) { ping(v); ping(v + 1); ping(v + 2); ping(v + 3); ping(v + 4);
    ping(v + 5); ping(v + 6); ping(v + 7); }
void tick(Timer *timers, int n, float d) {
    if (n > 99) report("C:/proj/src/game/manager.cpp", 2);
    for (int i = 0; i < n; i++) timers[i].update(d);
    helper(n);
}
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class OutOfLineCallTests(unittest.TestCase):
    def test_a_cheap_function_called_out_of_line_is_another_files(self):
        """Nothing cites timer.cpp; between other.cpp's and manager.cpp's citations only the call manager.cpp's
        tick makes to Timer::update, which -O2 would have inlined from the same file, separates it from tick.
        helper's eight calls make it too dear to inline, so its call says nothing and it stays tick's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in OUT_OF_LINE.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in OUT_OF_LINE)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s.value for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            program.cflags = FLAGS
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            update, tick, helper = at["_ZN5Timer6updateEf"], at["_Z4tickP5Timerif"], at["_Z6helperi"]
            self.assertLess(at["_Z2foi"], update)
            self.assertLess(update, helper)
            self.assertEqual(owner[tick], "game/manager.cpp")
            self.assertEqual(owner[helper], "game/manager.cpp")
            self.assertNotIn(owner[update], ("game/manager.cpp", "game/other.cpp"))

    def test_a_cheap_call_separates_however_far_apart(self):
        """manager.cpp's tick calls Timer::update out of line across 80 more of manager.cpp's functions, further
        than one unit's data is shared (`TIGHT`): between other.cpp's citation and manager.cpp's first, the boundary
        crossing no reference is before update, and only the call parts timer.cpp from manager.cpp."""
        fillers = "".join(f"int fill{i}(int v) {{ return v * {i + 2} + {i}; }}\n" for i in range(80))
        first = 'void first(int v) { if (v > 5) report("C:/proj/src/game/manager.cpp", 3); }\n'
        sources = dict(OUT_OF_LINE, **{"manager.cpp": OUT_OF_LINE["manager.cpp"].replace(
            "__attribute__", first + fillers + "__attribute__")})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in sources.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in sources)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s.value for s in Elf.load(root / "full.elf").symbols}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            program.cflags = FLAGS
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            update, tick, first = at["_ZN5Timer6updateEf"], at["_Z4tickP5Timerif"], at["_Z5firsti"]
            self.assertLess(update, first)
            self.assertGreater(program.function_index[tick] - program.function_index[update], units.TIGHT)
            self.assertEqual(owner[first], "game/manager.cpp")
            self.assertNotIn(owner[update], ("game/manager.cpp", "game/other.cpp"))

    def test_a_call_below_the_threshold_separates_and_a_recursive_one_does_not(self):
        """Mixer::mix (29 instructions, no call) costs more than a C function's cutoff but, being C++ (a mangled
        name), less than -O2's threshold: within its file it would have been inlined, so tick's call to it parts
        mixer.cpp from manager.cpp. manager.cpp's own count calls itself: the inliner never inlines a recursive
        function, so tick's call to it says nothing and count stays tick's."""
        sources = {
            "other.cpp": OUT_OF_LINE["other.cpp"],
            "mixer.cpp": """struct Mixer { int a, b, c, d, e, f, g, h; int mix(int v); };
int Mixer::mix(int v) { a ^= v; b += a * 3; c -= b >> 2; d ^= c * 5; e += d >> 3; f -= e * 7; g ^= f >> 1;
    h += g * 9; return a + b + c + d + e + f + g + h; }
""",
            "manager.cpp": """void report(const char *file, int line);
struct Mixer { int a, b, c, d, e, f, g, h; int mix(int v); };
struct Node { Node *l, *r; };
int count(Node *n) { return n ? 1 + count(n->l) + count(n->r) : 0; }
int tick(Mixer *m, Node *n, int v) {
    if (v > 99) report("C:/proj/src/game/manager.cpp", 2);
    return m->mix(v) + count(n);
}
""",
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in sources.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in sources)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
            at = {s.name: s.value for s in Elf.load(root / "full.elf").symbols}
            names = {a: n for n, a in at.items()}
            module = nx.load(root / "main.elf")
            functions = module.functions()
            symbols = [Symbol(names.get(a, f"fn_{a:08X}"), ".text", a, "function", s, "global")
                       for a, s in functions]
            symbols += [Symbol(f"lbl_{a:08X}", section, a, "object", size, "global")
                        for a, size, section in nxdata.objects(module, functions)]
            program = Program.from_symbol_list(Switch(), module, symbols)
            program.cflags = FLAGS
            owner = {}
            for unit in units.propose(program)["units"]:
                for index in range(unit["first"], unit["end"]):
                    owner[program.functions[index].address] = unit["unit"]
            mix, count, tick = at["_ZN5Mixer3mixEi"], at["_Z5countP4Node"], at["_Z4tickP5MixerP4Nodei"]
            size = program.functions[program.function_index[mix]].size // 4
            threshold = units.inline_threshold(FLAGS)
            self.assertGreater(units.INLINE_INSTRUCTION * size, 0.6 * threshold)   # dearer than the old cutoff
            self.assertLess(units.INLINE_INSTRUCTION * size, threshold)
            self.assertLess(at["_Z2foi"], mix)
            self.assertLess(mix, count)
            self.assertLess(count, tick)
            self.assertEqual(owner[tick], "game/manager.cpp")
            self.assertEqual(owner[count], "game/manager.cpp")
            self.assertNotIn(owner[mix], ("game/manager.cpp", "game/other.cpp"))


# beta.cpp's Beta::s_size, which only user.cpp's code reads (linked first), lies between first.cpp's data and
# beta.cpp's own
GAP = {
    "user.cpp": """void report(const char *file, int line);
struct Beta { static int s_size; };
int user_data[2] = {5, 6};
int user(int v) { if (v > 9) report("C:/proj/src/game/user.cpp", 3); return Beta::s_size + user_data[v & 1]; }
""",
    "first.cpp": """void report(const char *file, int line);
int first_data[4] = {1, 2, 3, 4};
int first_more[2] = {7, 8};
int first(int i) { if (i > 3) report("C:/proj/src/game/first.cpp", 1); return first_data[i] + first_more[i & 1]; }
""",
    "beta.cpp": """void report(const char *file, int line);
struct Beta { static int s_size; static int s_own; Beta(); void set(int v); };
int Beta::s_size = 7;
int Beta::s_own = 3;
Beta::Beta() { s_own = 1; }
void Beta::set(int v) { if (v > 9) report("C:/proj/src/game/beta.cpp", 2); s_own = v; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class GapOwnerTests(unittest.TestCase):
    def test_data_between_two_units_is_the_one_its_qualifier_names(self):
        """No claim places Beta::s_size: only user.cpp's code uses it, against link order. Between first.cpp's
        range and beta.cpp's, its qualifier Beta names beta.cpp's code, so beta.cpp's range starts with it."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in GAP.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", "-fdata-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in GAP)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            elf = Elf.load(root / "full.elf")
            at = {s.name: s.value for s in elf.symbols}
            module = nx.load(root / "full.elf")
            functions = module.functions()
            names = {s.value: s.name for s in elf.symbols if s.kind == "func"}
            symbols = [Symbol(names.get(a, f"fn_{a:08X}"), ".text", a, "function", s, "global")
                       for a, s in functions]
            symbols += [Symbol(s.name, "." + module.segment_at(s.value).name, s.value, "object", s.size, "global")
                        for s in elf.symbols if s.kind == "object" and s.size]
            program = Program.from_symbol_list(Switch(), module, symbols)
            proposed = units.propose(program)["units"]
            size, own = at["_ZN4Beta6s_sizeE"], at["_ZN4Beta5s_ownE"]
            self.assertLess(at["first_data"], size)
            self.assertLess(size, own)
            holder = [u["unit"] for u in proposed for row in u["data"]
                      if row["start_key"] <= size < row["end_key"]]
            self.assertEqual(holder, ["game/beta.cpp"])


# Util::ADJ, which two other files' code reads, points at two byte tables nothing else refers to; they follow
# table.cpp's own read-only data (each file has its own data and read-only data)
THROUGH = {
    "early.cpp": """void report(const char *file, int line);
struct Util { static const unsigned char *ADJ[2]; };
extern const int early_rows[4] = {11, 12, 13, 14};
int early_state[2] = {1, 2};
int early(int v) {
    if (v > 9) report("C:/proj/src/game/early.cpp", 1);
    return Util::ADJ[v & 1][0] + early_rows[v & 3] + early_state[v & 1]++;
}
""",
    "table.cpp": """void report(const char *file, int line);
struct Util { static const unsigned char *ADJ[2]; static int pick(int v); };
extern const int table_rows[4] = {21, 22, 23, 24};
static const unsigned char s_three[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
static const unsigned char s_four[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 2, 3, 4, 5, 6, 7, 8};
const unsigned char *Util::ADJ[2] = {s_three, s_four};
int table_state[2] = {3, 4};
int Util::pick(int v) {
    if (v > 9) report("C:/proj/src/game/table.cpp", 2);
    return table_rows[v & 3] * v + table_state[v & 1]++;
}
""",
    "late.cpp": """void report(const char *file, int line);
struct Util { static const unsigned char *ADJ[2]; };
extern const int late_rows[4] = {31, 32, 33, 34};
int late_state[2] = {5, 6};
int late(int v) {
    if (v > 9) report("C:/proj/src/game/late.cpp", 3);
    return Util::ADJ[v & 1][1] + late_rows[v & 3] + late_state[v & 1]++;
}
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class ThroughGapTests(unittest.TestCase):
    def test_data_only_a_gap_placed_tables_points_to_is_that_tables_unit(self):
        """Util::ADJ is read by early.cpp's and late.cpp's code, so no claim places it; its qualifier puts it in
        table.cpp's range. The byte tables only it points to lie after table.cpp's read-only data: table.cpp's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in THROUGH.items():
                (root / name).write_text(text, encoding="utf-8")
                subprocess.run([CLANG, *FLAGS, "-ffunction-sections", "-fdata-sections", str(root / name), "-o",
                                str(root / name.replace(".cpp", ".o"))], check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in THROUGH)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            elf = Elf.load(root / "full.elf")
            at = {s.name: s.value for s in elf.symbols}
            module = nx.load(root / "full.elf")
            functions = module.functions()
            names = {s.value: s.name for s in elf.symbols if s.kind == "func"}
            symbols = [Symbol(names.get(a, f"fn_{a:08X}"), ".text", a, "function", s, "global")
                       for a, s in functions]
            symbols += [Symbol(s.name, "." + module.segment_at(s.value).name, s.value, "object", s.size, "global")
                        for s in elf.symbols if s.kind == "object" and s.size]
            program = Program.from_symbol_list(Switch(), module, symbols)
            proposed = units.propose(program)["units"]

            def holder(address):
                return [u["unit"] for u in proposed for row in u["data"] if row["start_key"] <= address < row["end_key"]]
            three, four = at["_ZL7s_three"], at["_ZL6s_four"]
            self.assertLess(at["table_rows"], three)
            self.assertLess(four, at["late_rows"])
            self.assertEqual(holder(at["_ZN4Util3ADJE"]), ["game/table.cpp"])
            self.assertEqual(holder(three), ["game/table.cpp"])
            self.assertEqual(holder(four), ["game/table.cpp"])


# a function's static whose code reaches it only through its guard's address plus an offset (clang -O3 keeps the
# guard's address in one register and stores the static's members through it)
REACHED = {
    "a.cpp": """void report(const char *file, int line);
struct Name { Name() { text[0] = 0; len = 0; } char text[128]; int len; };
const char *name(int i) {
    if (i < 0) report("C:/proj/src/game/a.cpp", 4);
    static Name s_missing;
    return s_missing.text + i;
}
""",
    "b.cpp": """void report(const char *file, int line);
int g_second;
int other(int v) { if (v == 7) report("C:/proj/src/game/b.cpp", 3); return g_second += v * 11 + 2; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class ReachedDataTests(unittest.TestCase):
    def test_data_reached_through_a_neighbours_address_is_that_codes_unit(self):
        """No code forms the static's own address: name() reaches it through its guard's plus an offset. One base
        serves two objects only within one object file, so the static is the first file's."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in REACHED.items():
                (root / name).write_text(text, encoding="utf-8")
                flags = [f if f != "-O2" else "-O3" for f in FLAGS]
                subprocess.run([CLANG, *flags, str(root / name), "-o", str(root / name.replace(".cpp", ".o"))],
                               check=True, capture_output=True)
            link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                    *(str(root / n.replace(".cpp", ".o")) for n in REACHED)]
            subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
            elf = Elf.load(root / "full.elf")
            module = nx.load(root / "full.elf")
            symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", s, "global") for a, s in module.functions()]
            symbols += [Symbol(f"lbl_{s.value:08X}", "." + module.segment_at(s.value).name, s.value, "object",
                               s.size, "global") for s in elf.symbols if s.kind == "object" and s.size]
            program = Program.from_symbol_list(Switch(), module, symbols)
            static = next(s.value for s in elf.symbols if s.name == "_ZZ4nameiE9s_missing")
            self.assertFalse(any(program.object_at(a) == program.object_at(static)
                                 for rows in program.refs.values() for _, a, _ in rows))
            proposed = units.propose(program)["units"]
            holder = [u["unit"] for u in proposed for row in u["data"]
                      if row["start_key"] <= static < row["end_key"]]
            self.assertEqual(holder, ["game/a.cpp"])


# a file calling functions another module defines: lld makes a PLT stub for each, in .plt
PLT_SOURCES = {
    "a.cpp": """void report(const char *file, int line);
extern "C" __attribute__((visibility("default"))) int imported_one(int);
extern "C" __attribute__((visibility("default"))) int imported_two(int);
extern "C" __attribute__((visibility("default"))) int imported_three(int);
int first(int v) { if (v > 9) report("C:/proj/src/game/a.cpp", 4); return imported_one(v) + imported_two(v + 1); }
int second(int v) { if (v < 0) report("C:/proj/src/game/a.cpp", 5); return imported_three(v) * 3; }
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class PltTests(unittest.TestCase):
    def test_the_plt_is_found_from_its_stubs_and_is_no_units_code(self):
        """lld's .plt (a 32-byte header, then a 16-byte stub per .got.plt jump slot) is found from the stubs alone,
        stays out of the data tables, and no unit is proposed for it; a splits file holding it says so."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, module = _module(PLT_SOURCES, root)
            elf = Elf.load(root / "full.elf")
        sections = {s.name: (s.address, s.address + s.size) for s in elf.sections if s.name}
        self.assertEqual(module.tables[".plt"], sections[".plt"])
        slots = (sections[".got.plt"][1] - sections[".got.plt"][0]) // 8 - 3      # report() and the three imports
        self.assertEqual((slots, sections[".plt"][1] - sections[".plt"][0]), (4, 32 + 4 * 16))
        self.assertNotIn(".plt", {section for _, _, section, _ in nxdata.linker_tables(module)})
        plt = range(*sections[".plt"])
        stubs = sorted(module.stubs())
        self.assertEqual(len(stubs), 4)
        self.assertTrue(all(a in plt for a in stubs))
        program = _program(module)
        self.assertEqual({program.functions[i].address for i in units.linker_code(program)}, set(stubs))
        proposed = units.propose(program)["units"]
        self.assertTrue(proposed)
        self.assertFalse([u for u in proposed if any(u["start_key"] <= a < u["end_key"] for a in stubs)])
        code = [f for f in program.functions if f.address not in plt]
        covered = lambda a: any(u["start_key"] <= a < u["end_key"] for u in proposed)
        self.assertTrue(all(covered(f.address) for f in code))
        whole = [("all.cpp", ".text", program.functions[0].address, sections[".plt"][1])]
        self.assertEqual(units.check(program, whole)["linker"], [{"unit": "all.cpp", "functions": 4}])

    def test_stub_shaped_code_outside_the_jump_slots_is_no_plt(self):
        """Without stubs for every jump slot in one run there is no .plt: the module keeps its code."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, module = _module(PLT_SOURCES, root)
        start, end = module.tables[".plt"]
        del module.tables[".plt"]
        module.image[end - 4:end] = (0xD503201F).to_bytes(4, "little")   # the last stub's br x17 is gone
        nx._plt(module)
        self.assertNotIn(".plt", module.tables)


# A switch's lookup table of addresses, as clang (LLVM 19) emits it for position-independent code: int32 offsets
# from the table's own address (`.Lswitch.table.*.rel`), read by `ldrsw` and added back to the table. b.s's static
# is reached only through that table, and lies right after the strings in .rodata.
RELATIVE = {
    "a.s": """	.text
	.globl	_Z5leveli
	.p2align	2
	.type	_Z5leveli,@function
_Z5leveli:
	.cfi_startproc
	cmp	w0, #3
	b.gt	.LBB0_2
	adrp	x8, _ZZ5leveliE8s_levels
	add	x8, x8, :lo12:_ZZ5leveliE8s_levels
	ldr	w0, [x8, w0, sxtw #2]
	ret
.LBB0_2:
	adrp	x0, .L.str
	add	x0, x0, :lo12:.L.str
	mov	w1, #4
	b	_Z6reportPKci
	.cfi_endproc
	.size	_Z5leveli, .-_Z5leveli
	.section	.rodata,"a",@progbits
	.p2align	2, 0x0
_ZZ5leveliE8s_levels:
	.word	3, 5, 7, 9
	.section	.rodata.str1.1,"aMS",@progbits,1
.L.str:
	.asciz	"C:/proj/src/game/a.cpp"
""",
    "b.s": """	.text
	.globl	_Z4pickj
	.p2align	2
	.type	_Z4pickj,@function
_Z4pickj:
	.cfi_startproc
	sub	w8, w0, #1
	cmp	w8, #9
	b.hs	.LBB0_3
	mov	w9, #295
	lsr	w9, w9, w8
	tbz	w9, #0, .LBB0_3
	adrp	x9, .Lswitch.table._Z4pickj.rel
	add	x9, x9, :lo12:.Lswitch.table._Z4pickj.rel
	ldrsw	x8, [x9, w8, uxtw #2]
	add	x8, x9, x8
	ldr	w0, [x8, #4]
	b	_Z3usej
.LBB0_3:
	adrp	x0, .L.str
	add	x0, x0, :lo12:.L.str
	mov	w1, #12
	b	_Z6reportPKci
	.cfi_endproc
	.size	_Z4pickj, .-_Z4pickj
	.globl	_Z6weightj
	.p2align	2
	.type	_Z6weightj,@function
_Z6weightj:
	.cfi_startproc
	cmp	w0, #5
	b.ls	.LBB1_2
	mov	x0, xzr
	ret
.LBB1_2:
	adrp	x8, _ZZ6weightjE9s_weights
	add	x8, x8, :lo12:_ZZ6weightjE9s_weights
	ldrsw	x0, [x8, w0, uxtw #2]
	ret
	.cfi_endproc
	.size	_Z6weightj, .-_Z6weightj
	.section	.rodata,"a",@progbits
	.p2align	2, 0x0
_ZZ4pickjE7s_types:
	.word	1, 16, 2, 17, 3, 19, 9, 18, 6, 20
_ZZ6weightjE9s_weights:
	.word	4, 1, 6, 2, 8, 3
.Lswitch.table._Z4pickj.rel:
	.word	_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel
	.word	(_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel)+8
	.word	(_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel)+16
	.word	_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel
	.word	_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel
	.word	(_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel)+32
	.word	_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel
	.word	_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel
	.word	(_ZZ4pickjE7s_types-.Lswitch.table._Z4pickj.rel)+24
	.section	.rodata.str1.1,"aMS",@progbits,1
.L.str:
	.asciz	"C:/proj/src/game/b.cpp"
""",
}


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class RelativeTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        for name, text in RELATIVE.items():
            (root / name).write_text(text, encoding="utf-8")
            subprocess.run([CLANG, "--target=aarch64-none-elf", "-c", str(root / name), "-o",
                            str(root / name.replace(".s", ".o"))], check=True, capture_output=True)
        link = [LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                str(root / "a.o"), str(root / "b.o")]
        subprocess.run([*link, "-o", str(root / "full.elf")], check=True, capture_output=True)
        subprocess.run([*link, "--strip-all", "-o", str(root / "main.elf")], check=True, capture_output=True)
        cls.at = {s.name: s for s in Elf.load(root / "full.elf").symbols}
        cls.module = nx.load(root / "main.elf")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_a_relative_table_is_read_as_far_as_the_compare_bounds_its_index(self):
        from zkit import aarch64
        pick, weight = self.at["_Z4pickj"].value, self.at["_Z6weightj"].value
        tables = aarch64.relative_tables(self.module.words(pick, 0x48), pick)
        self.assertEqual([(table, count) for _, table, count in tables],
                         [(self.at["_ZZ6weightjE9s_weights"].value + 24, 9)])     # cmp #9; b.hs: 9 entries
        found = aarch64.relative_references(self.module.words(pick, 0x48), pick, nxdata.int32_reader(self.module))
        types = self.at["_ZZ4pickjE7s_types"].value
        self.assertEqual(sorted({a for _, a in found}), [types + k for k in (0, 8, 16, 24, 32)])
        self.assertEqual(aarch64.relative_tables(self.module.words(weight, 0x18), weight), [])  # added to nothing
        words = self.module.words(pick, 0x48)
        words[1] = 0xD503201F                                 # nop for the cmp: the index is checked elsewhere
        table = tables[0][1]
        self.assertEqual([count for _, _, count in aarch64.relative_tables(words, pick)], [None])
        reader = nxdata.int32_reader(self.module)
        self.assertEqual(aarch64.relative_references(words, pick, reader), [])          # no size: not read
        self.assertEqual({a for _, a in aarch64.relative_references(words, pick, reader, {table: 12}.get)},
                         {types, types + 8, types + 16})       # read over the object's size

    def test_the_static_a_relative_table_reaches_starts_an_object_and_is_its_readers_units(self):
        types = self.at["_ZZ4pickjE7s_types"].value
        found = {a: size for a, size, _ in nxdata.objects(self.module, self.module.functions())}
        self.assertFalse([a for a, size in found.items() if a < types < a + size])   # what lies before it ends
        self.assertEqual(found[types], 8)                     # at it; each element the table reaches is a start
        program = _program(self.module)
        self.assertEqual([program.functions[i].address for i in program.users()[program.object_at(types)]],
                         [self.at["_Z4pickj"].value])
        owners = [unit["unit"] for unit in units.propose(program)["units"] for row in unit["data"]
                  if row["section"] == ".rodata" and row["start_key"] <= types < row["end_key"]]
        self.assertEqual(owners, ["game/b.cpp"])

    def _merged(self, name: str = "") -> tuple[Program, int, int, int]:
        """The program with the symbols' one object covering the 8 bytes before s_types and s_types itself
        (named `name`, else for its address), and the rest of the read-only data each its own."""
        types, weights = self.at["_ZZ4pickjE7s_types"].value, self.at["_ZZ6weightjE9s_weights"].value
        table = weights + 24
        start = types - 8
        symbols = [Symbol(f"fn_{a:08X}", ".text", a, "function", size, "global") for a, size in self.module.functions()]
        symbols += [Symbol(name or f"lbl_{start:08X}", ".rodata", start, "object", types + 40 - start, "global"),
                    Symbol(f"lbl_{weights:08X}", ".rodata", weights, "object", 24, "global"),
                    Symbol(f"lbl_{table:08X}", ".rodata", table, "object", 36, "global")]
        program = Program.from_symbol_list(Switch(), self.module, symbols)
        program.cflags = ["-fPIC"]
        return program, start, types, weights

    def test_an_object_a_relative_table_reaches_only_past_its_start_is_cut_at_the_lowest_entry(self):
        program, start, types, _ = self._merged()
        cuts = units.relative_cuts(program)
        text = program.platform.text
        self.assertEqual([(c["address"], c["size"], c["inside"]) for c in cuts],
                         [(text(types), 40, f"lbl_{start:08X}")])   # one cut, the other entries are its elements
        cut = units.with_cuts(program, cuts)
        self.assertEqual((cut.object_at(start).size, cut.object_at(types).address), (8, types))
        named, *_ = self._merged("_ZN4game6s_headE")
        self.assertEqual(units.relative_cuts(named), [])           # a recovered name's size is its symbol's
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "symbols.txt"
            path.write_text(f"lbl_{start:08X} = .rodata:0x{start:08X}; // type:object size:0x30 scope:global align:8\n"
                            "other = .rodata:0x00000001; // type:object size:0x1 scope:global\n", encoding="utf-8")
            units.write_cuts(path, cuts)
            self.assertEqual(path.read_text(encoding="utf-8").splitlines(), [
                f"lbl_{start:08X} = .rodata:0x{start:08X}; // type:object size:0x8 scope:global align:8",
                f"lbl_{text(types)[2:]} = .rodata:0x{types:08X}; // type:object size:0x28 scope:global",
                "other = .rodata:0x00000001; // type:object size:0x1 scope:global"])

    def test_a_read_only_static_only_another_units_table_reaches_moves_to_that_unit(self):
        program, start, types, weights = self._merged()
        program = units.with_cuts(program, units.relative_cuts(program))
        level, pick = self.at["_Z5leveli"].value, self.at["_Z4pickj"].value
        code = sorted(a for a, _ in self.module.functions())
        end = max(a + size for a, size in self.module.functions())
        splits = [("game/a.cpp", ".text", code[0], pick), ("game/b.cpp", ".text", pick, end),
                  ("game/a.cpp", ".rodata", start, types + 40), ("game/b.cpp", ".rodata", weights, weights + 60)]
        text = program.platform.text
        result = units.check(program, splits)
        self.assertEqual([(m["section"], m["start"], m["end"], m["from"], m["unit"]) for m in result["moves"]],
                         [(".rodata", text(types), text(types + 40), "game/a.cpp", "game/b.cpp")])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "splits.txt"
            path.write_text("game/a.cpp:\n"
                            f"\t.text        start:0x{code[0]:08X} end:0x{pick:08X}\n"
                            f"\t.rodata      start:0x{start:08X} end:0x{types + 40:08X}\n\n"
                            "game/b.cpp:\n"
                            f"\t.text        start:0x{pick:08X} end:0x{end:08X}\n"
                            f"\t.rodata      start:0x{weights:08X} end:0x{weights + 60:08X}\n", encoding="utf-8")
            units.write_check(path, [], result["moves"], int(text(0), 16))
            from zkit.gc import read_splits
            self.assertEqual(sorted(r for r in read_splits(path) if r[1] == ".rodata"),
                             [("game/a.cpp", ".rodata", start, types), ("game/b.cpp", ".rodata", types, weights + 60)])
