import support  # noqa: F401  (isolates config, cache and state)
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_delink import CLANG, LLD
from zkit import itanium, nx
from zkit.elf import Elf
from zkit.gc import Symbol
from zkit.platform import Switch
from zkit.program import Program

SOURCE = """struct Base { virtual ~Base(); virtual int get() const; virtual void put(int v) = 0; int value; };
struct Mid : Base { ~Mid(); void put(int v) override; virtual void more(); };
struct Leaf : Mid { ~Leaf(); int get() const override; };
struct Iface { virtual ~Iface(); virtual void ping(); virtual void pong(); };
struct Multi : Mid, Iface { ~Multi(); void ping() override; void more() override; int extra; };
Base::~Base() {}
int Base::get() const { return value; }
Mid::~Mid() {}
void Mid::put(int v) { value = v * 3; }
void Mid::more() { value += 7; }
Leaf::~Leaf() {}
int Leaf::get() const { return value * 2; }
Iface::~Iface() {}
void Iface::ping() {}
void Iface::pong() {}
Multi::~Multi() {}
void Multi::ping() { extra = 1; }
void Multi::more() { extra = value; }
Base *make(int k) { if (k == 0) return new Mid(); if (k == 1) return new Leaf(); return new Multi(); }
void *operator new(unsigned long size);
void operator delete(void *p) noexcept;
"""
FLAGS = ["--target=aarch64-none-elf", "-fPIC", "-O2", "-fno-exceptions", "-fno-rtti", "-std=gnu++14",
         "-ffreestanding", "-fasynchronous-unwind-tables", "-c"]


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class ItaniumClassTests(unittest.TestCase):
    """Classes read back from a module's Itanium tables, without RTTI."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = cls.root = Path(cls.temp.name)
        (root / "a.cpp").write_text(SOURCE, encoding="utf-8")
        subprocess.run([CLANG, *FLAGS, str(root / "a.cpp"), "-o", str(root / "a.o")], check=True, capture_output=True)
        subprocess.run([LLD, "-shared", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                        str(root / "a.o"), "-o", str(root / "main.elf")], check=True, capture_output=True)
        module = nx.load(root / "main.elf")
        symbols = [Symbol(s.name, ".text" if s.kind == "func" else ".data", s.value, "function" if s.kind == "func"
                          else "object", s.size, "global") for s in Elf.load(root / "main.elf").symbols
                   if s.name and s.size and s.kind in ("func", "object") and 0 < s.section < 0xFF00]
        cls.program = Program.from_symbol_list(Switch(), module, symbols)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_bases_from_the_tables(self):
        classes = itanium.recover(self.program)
        self.assertEqual(classes["Mid"].bases, [(0, "Base")])            # Base::get inherited, put overridden
        self.assertEqual(classes["Leaf"].bases, [(0, "Mid")])            # the nearest of the ancestors that fit
        self.assertEqual([b for _, b in classes["Multi"].bases], ["Mid", "Iface"])   # Iface::pong inherited
        self.assertEqual(classes["Multi"].groups[1].offset, classes["Multi"].bases[1][0])

    def test_a_thunk_s_name_takes_the_module_s_offset(self):
        """A further base's group gives each thunk it holds its offset; a thunk name carried over from a build where
        the base sat elsewhere (the donor's shape match leaves the offset out) takes the module's."""
        from zkit import analyze, signatures
        thunks = {f.address: f.name for f in self.program.functions if f.name.startswith("_ZThn")}
        self.assertTrue(thunks)
        offsets = itanium.thunk_offsets(self.program)
        for address, name in thunks.items():
            self.assertEqual(f"_ZThn{offsets[address]}_", name[:len(f"_ZThn{offsets[address]}_")], name)
        address, name = next(iter(thunks.items()))
        wrong = name.replace(name.split("_")[1], "ZThn24", 1)
        named = [signatures.Proposal(address, wrong, "function", "shape")]
        self.assertEqual([p.name for p in analyze._thunk_offsets(self.program, named)], [name])
        from dataclasses import replace       # a name the symbols already carry is corrected too
        carried = self.program.derived([replace(f, name=wrong) if f.address == address else f
                                        for f in self.program.functions])
        self.assertEqual([(p.address, p.name) for p in analyze._thunk_offsets(carried, [])], [(address, name)])
        self.assertEqual(analyze._thunk_offsets(self.program, []), [])     # right names stay as they are

    def test_slots_name_the_overrides(self):
        """With Leaf::get and Multi::more unnamed, the others in their slots name them again (a const method too);
        a parameter naming the class the name moves to is left (a mangler would substitute it)."""
        from dataclasses import replace
        from zkit.program import Program
        hidden = {"_ZNK4Leaf3getEv", "_ZN5Multi4moreEv"}
        program = self.program
        anonymous = Program(program.platform, program.image,
                            [replace(f, name=f"fn_{f.address:X}") if f.name in hidden else f for f in program.functions],
                            program.objects, program.sda)
        anonymous.labels, anonymous.sections = program.labels, program.sections
        names = itanium.override_names(anonymous)
        at = {f.name: f.address for f in program.functions}
        self.assertEqual(names, {at["_ZNK4Leaf3getEv"]: "_ZNK4Leaf3getEv", at["_ZN5Multi4moreEv"]: "_ZN5Multi4moreEv"})
        self.assertEqual(itanium.override_names(program, every=True).get(at["_ZNK4Leaf3getEv"]), "_ZNK4Leaf3getEv")
        self.assertEqual(itanium._swapped("_ZN2ns4Base3setEi", ["2ns", "4Base"], ["3lib", "4Leaf"]),
                         "_ZN3lib4Leaf3setEi")
        self.assertIsNone(itanium._swapped("_ZN2ns4Base3useEPN3lib1XE", ["2ns", "4Base"], ["3lib", "4Leaf"]))

    def test_headers_compile_to_the_same_tables(self):
        def compile(source, obj, include):
            return subprocess.run([CLANG, "--target=aarch64-none-elf", "-fno-rtti", "-fno-exceptions", "-std=gnu++14",
                                   "-O0", f"-I{include}", "-c", str(source), "-o", str(obj)], capture_output=True,
                                  text=True)
        result = itanium.check(self.program, compile, self.root / "proof")
        self.assertEqual(result["differences"], [])
        self.assertEqual(sum(v for k, v in result["counts"].items() if k.startswith("table equal")), 5)
        header = (self.root / "proof" / "include" / "classes" / "Multi.h").read_text()
        self.assertIn("class Multi : public ::Mid, public ::Iface {", header)
        self.assertIn("virtual void ping();", header)
        self.assertNotIn("virtual int get", header)                      # inherited: not redeclared


def adrp(rd, pc, address):
    pages = (address >> 12) - (pc >> 12)
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 | rd
def ldr(rt, rn, offset): return 0xF9400000 | offset // 8 << 10 | rn << 5 | rt
def add(rd, rn, imm): return 0x91000000 | imm << 10 | rn << 5 | rd
def str_(rt, rn, offset): return 0xF9000000 | offset // 8 << 10 | rn << 5 | rt
def str_pre(rt, rn, offset): return 0xF8000C00 | (offset & 0x1FF) << 12 | rn << 5 | rt
def stp(rt, rt2, rn, offset): return 0xA9000000 | (offset // 8 & 0x7F) << 15 | rt2 << 10 | rn << 5 | rt
def mov(rd, rm): return 0xAA0003E0 | rm << 16 | rd
def branch(pc, target, link): return (0x94000000 if link else 0x14000000) | ((target - pc) >> 2 & 0x3FFFFFF)


class ObjectStoreTests(unittest.TestCase):
    """The address points straight-line AArch64 stores into an object, followed through moves, write-back and calls."""

    def test_stores_calls_and_write_back(self):
        from zkit.aarch64 import THIS, object_stores
        at = 0x1000
        words = [adrp(8, at, 0x2010), ldr(8, 8, 0x10), add(8, 8, 16),    # the table the GOT slot holds, + 16
                 mov(19, 0), str_(8, 19, 0),                               # this, through x19
                 add(10, 8, 0x30), str_pre(10, 0, 8),                     # a second group at this + 8; x0 moves
                 branch(at + 28, 0x5000, True),                            # x0 is this + 8; x8 and x10 forgotten
                 str_(8, 19, 0),
                 adrp(9, at + 36, 0x4020), add(9, 9, 0x20), stp(9, 31, 0, 0),   # into what the call returned
                 mov(0, 19), branch(at + 52, 0x6000, False)]               # a tail call with this
        self.assertEqual(object_stores(words, at, {0x2010: 0x3000}.get), [
            ("store", at + 16, THIS, 0, 0x3010), ("store", at + 24, THIS, 8, 0x3040),
            ("call", at + 28, 0x5000, THIS, 8), ("store", at + 44, at + 28, 0, 0x4020),
            ("call", at + 52, 0x6000, THIS, 0)])


class StoredBaseTests(unittest.TestCase):
    """Primary bases from the tables code stores, weighed against the table prefix (`itanium._bases`)."""

    @staticmethod
    def classes(tables: dict[str, list[str]]):
        """Classes from {class: its slots}, each slot `Owner::method` (a `/n` suffix: another function)."""
        functions, named, classes = {}, {}, {}
        for name, slots in tables.items():
            for slot in slots:
                if slot not in functions:
                    functions[slot] = 0x1000 + 4 * len(functions)
                    owner, method = slot.split("/")[0].split("::")
                    named[functions[slot]] = itanium.Method(owner, method, "", False, False, slot)
            classes[name] = itanium.ItClass(name, 0x8000 + 0x100 * len(classes),
                                            [itanium.Group(0, 0, [functions[s] for s in slots])])
        return classes, named, functions

    def test_a_base_no_slot_names_comes_from_the_destructor(self):
        classes, named, f = self.classes({"Single": ["Single::~Single", "Single::~Single/0"],
                                          "Fade": ["Fade::~Fade", "Fade::~Fade/0"]})
        itanium._bases(classes, named)
        self.assertEqual(classes["Fade"].bases, [])                       # destructors alone: no prefix to read
        itanium._bases(classes, named, [("Fade", ["Single"], "destructor", f["Fade::~Fade"])])
        self.assertEqual(classes["Fade"].bases, [(0, "Single")])
        self.assertEqual(classes["Fade"].evidence, {0: [("destructor", f["Fade::~Fade"])]})
        self.assertEqual(classes["Single"].bases, [])

    def test_the_nearest_proven_ancestor_wins(self):
        classes, named, f = self.classes({
            "Plugin": ["Plugin::~Plugin", "Plugin::~Plugin/0", "Plugin::reload", "Plugin::run"],
            "Disp": ["Disp::~Disp", "Disp::~Disp/0", "Plugin::reload", "Disp::run"],
            "Color": ["Color::~Color", "Color::~Color/0", "Plugin::reload", "Color::run"],
            "Node": ["Node::~Node", "Node::~Node/0", "Node::visit"],
            "Leaf": ["Leaf::~Leaf", "Leaf::~Leaf/0", "Leaf::visit"],
            "Tip": ["Tip::~Tip", "Tip::~Tip/0", "Leaf::visit"]})
        itanium._bases(classes, named, [
            ("Color", ["Plugin", "Disp"], "destructor", f["Color::~Color"]),   # nearer than the prefix's Plugin
            ("Tip", ["Node"], "destructor", f["Tip::~Tip"]),                    # Leaf's empty destructor dropped
            ("Leaf", ["Node"], "destructor", f["Leaf::~Leaf"])])
        self.assertEqual(classes["Disp"].bases, [(0, "Plugin")])
        self.assertEqual(classes["Color"].bases, [(0, "Disp")])
        self.assertEqual(classes["Color"].evidence, {0: [("destructor", f["Color::~Color"])]})
        self.assertEqual(classes["Tip"].bases, [(0, "Leaf")])
        self.assertEqual(classes["Tip"].evidence, {0: [("table prefix", None)]})
        self.assertEqual(classes["Leaf"].bases, [(0, "Node")])            # Tip derives from Leaf: not between

    def test_siblings_that_could_stand_between_prove_nothing(self):
        classes, named, f = self.classes({"Shape": ["Shape::~Shape", "Shape::~Shape/0", "Shape::draw"],
                                          "Square": ["Square::~Square", "Square::~Square/0", "Square::draw"],
                                          "Circle": ["Circle::~Circle", "Circle::~Circle/0", "Circle::draw"]})
        itanium._bases(classes, named, [("Square", ["Shape"], "destructor", f["Square::~Square"]),
                                        ("Circle", ["Shape"], "destructor", f["Circle::~Circle"])])
        self.assertEqual((classes["Square"].bases, classes["Circle"].bases), ([], []))   # Square : Circle fits too


STORED = """void hook();
void attach(void *object);
void *pool(unsigned long size);
__attribute__((noinline)) void *operator new(unsigned long size) { return pool(size); }
void operator delete(void *p) noexcept;
template <class T> struct Single { Single() { attach(this); } virtual ~Single() { hook(); } };
struct Fade : Single<Fade> { Fade(); ~Fade(); int frames; };
Fade::Fade() : frames(0) {}
Fade::~Fade() {}
Fade *makeFade() { return new Fade(); }
struct Shape { virtual ~Shape(); virtual void draw(); };
struct Square : Shape { void draw() override; };
struct Circle : Shape { void draw() override; };
Shape::~Shape() { hook(); }
void Shape::draw() {}
void Square::draw() { hook(); }
void Circle::draw() { hook(); hook(); }
Shape *makeSquare() { return new Square(); }
Shape *makeCircle() { return new Circle(); }
struct Node { virtual ~Node(); virtual void visit(); int id; };
struct Leaf : Node { void visit() override; };
struct Tip : Leaf { ~Tip(); };
Node::~Node() { hook(); }
void Node::visit() {}
void Leaf::visit() { hook(); }
Tip::~Tip() { hook(); }
Node *makeTip() { return new Tip(); }
namespace game { namespace menu { struct menu : Single<game::menu::menu> { menu(); ~menu(); int open; }; } }
game::menu::menu::menu() : open(0) {}
game::menu::menu::~menu() {}
game::menu::menu *makeMenu() { return new game::menu::menu(); }
template <class T> struct List : Single<List<T> > { List(); ~List(); T *head; };
template <class T> List<T>::List() : head(0) {}
template <class T> List<T>::~List() {}
struct Ev { int id; };
struct Se { int id; };
List<Ev> *makeEvents() { return new List<Ev>(); }
List<Se> *makeSounds() { return new List<Se>(); }
template <class T, unsigned long N> struct Box { T items[N]; };
struct Driver { virtual ~Driver(); virtual void report(Box<int, 4ul> &a, Box<char, 8ul> &b); };
Driver::~Driver() { hook(); }
void Driver::report(Box<int, 4ul> &a, Box<char, 8ul> &b) { a.items[0] = b.items[0]; }
Driver *makeDriver() { return new Driver(); }
"""


@unittest.skipUnless(CLANG and LLD, "needs clang++ and ld.lld to build an AArch64 module")
class StoredBaseModuleTests(unittest.TestCase):
    """A module whose constructors, destructors and new-expressions store their bases' tables: a singleton base
    with only destructor slots (no prefix to read), siblings, and an intermediate class with an empty destructor."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = cls.root = Path(cls.temp.name)
        (root / "a.cpp").write_text(STORED, encoding="utf-8")
        subprocess.run([CLANG, *FLAGS, str(root / "a.cpp"), "-o", str(root / "a.o")], check=True, capture_output=True)
        subprocess.run([LLD, "-shared", "-Bsymbolic", "--no-relax", "--eh-frame-hdr", "--unresolved-symbols=ignore-all",
                        str(root / "a.o"), "-o", str(root / "main.elf")], check=True, capture_output=True)
        module = nx.load(root / "main.elf")
        symbols = [Symbol(s.name, ".text" if s.kind == "func" else ".data", s.value, "function" if s.kind == "func"
                          else "object", s.size, "global") for s in Elf.load(root / "main.elf").symbols
                   if s.name and s.size and s.kind in ("func", "object") and 0 < s.section < 0xFF00]
        cls.program = Program.from_symbol_list(Switch(), module, symbols)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_bases_the_code_stores(self):
        classes = itanium.recover(self.program)
        self.assertEqual(classes["Fade"].bases, [(0, "Single<Fade>")])
        self.assertEqual({how for how, _ in classes["Fade"].evidence[0]},
                         {"constructor", "destructor", "new-expression"})
        self.assertEqual(classes["Leaf"].bases, [(0, "Node")])
        self.assertEqual(classes["Tip"].bases, [(0, "Leaf")])               # its destructor stores Node's only
        self.assertEqual([classes[n].bases for n in ("Square", "Circle", "Single<Fade>")], [[], [], []])
        row = itanium.audit(self.program, "Fade")["rows"][0]
        self.assertTrue(row["bases"][0]["evidence"][0].startswith("constructor 0x"))

    def test_destructor_slots_name_the_destructors(self):
        """With Fade's and Leaf's destructors unnamed, their tables' destructor slots (where their bases' are) name
        them again; named ones are left alone unless asked."""
        from dataclasses import replace
        from zkit.program import Program
        hidden = {"_ZN4FadeD1Ev", "_ZN4FadeD2Ev", "_ZN4FadeD0Ev"}
        program = self.program
        anonymous = Program(program.platform, program.image,
                            [replace(f, name=f"fn_{f.address:X}") if f.name in hidden else f for f in program.functions],
                            program.objects, program.sda)
        anonymous.labels, anonymous.sections = program.labels, program.sections
        names = itanium.destructor_names(anonymous)
        at = {f.name: f.address for f in program.functions}
        complete = at.get("_ZN4FadeD1Ev", at.get("_ZN4FadeD2Ev"))
        self.assertEqual(names.get(complete), "_ZN4FadeD1Ev")
        self.assertEqual(names.get(at["_ZN4FadeD0Ev"]), "_ZN4FadeD0Ev")
        self.assertNotIn(at["_ZN4NodeD0Ev"], names)                    # named already
        self.assertEqual(itanium.destructor_names(program, every=True).get(at["_ZN4NodeD0Ev"]), "_ZN4NodeD0Ev")

    def test_headers_with_those_bases_compile_to_the_same_tables(self):
        def compile(source, obj, include):
            return subprocess.run([CLANG, "--target=aarch64-none-elf", "-fno-rtti", "-fno-exceptions", "-std=gnu++14",
                                   "-O0", f"-I{include}", "-c", str(source), "-o", str(obj)], capture_output=True,
                                  text=True)
        result = itanium.check(self.program, compile, self.root / "proof")
        self.assertEqual(result["differences"], [])
        self.assertIn("class Fade : public ::Single<Fade> {",
                      (self.root / "proof" / "include" / "classes" / "Fade.h").read_text())
        # a class named like its namespace, a template whose base names its instance, two instances of one
        # template in a signature: each compiles to its table too
        self.assertIn("class menu : public ::Single< ::game::menu::menu> {",
                      (self.root / "proof" / "include" / "classes" / "game" / "menu" / "menu.h").read_text())
        self.assertIn("class List : public ::Single<List<T0>> {",
                      (self.root / "proof" / "include" / "classes" / "List.h").read_text())


class TableExtentTests(unittest.TestCase):
    def test_a_table_s_slots_stop_at_the_next_named_object(self):
        """A table of three slots (its symbol says 0x28 bytes) followed by an array of function pointers, named or
        referred to: the array is not its slots. Past a short symbol size, a label nothing refers to stops nothing."""
        from types import SimpleNamespace
        segment = SimpleNamespace(offset=0x1000, size=0x100)
        functions = {0x100: 0, 0x140: 1, 0x180: 2, 0x1C0: 3}
        pointers = {0x1010: 0x100, 0x1018: 0x140, 0x1020: 0x180, 0x1028: 0x1C0, 0x1030: 0x100}
        image = SimpleNamespace(section_at=lambda a: segment if 0x1000 <= a < 0x1100 else None, pointers=pointers,
                                imports={}, u64=lambda a: 0)
        def program(objects, used=()):
            return SimpleNamespace(image=image, function_index=functions, objects=objects, cache={},
                                   users=lambda: {o: {0} for o in objects if o.address in used})
        from zkit.program import DataObject
        table = DataObject(0x1000, 0x28, "_ZTV1A", ".data")
        array = DataObject(0x1028, 0x10, "_ZN1A7s_callsE", ".data")
        slots = itanium._groups(program([table, array]), 0x1000, 0x28)[0].slots
        self.assertEqual(slots, [0x100, 0x140, 0x180])
        label = DataObject(0x1028, 0x10, "lbl_1028", ".data")
        slots = itanium._groups(program([table, label], used={0x1028}), 0x1000, 0x28)
        self.assertEqual(slots[0].slots, [0x100, 0x140, 0x180])           # code refers to it: another object
        slots = itanium._groups(program([DataObject(0x1000, 0x18, "_ZTV1A", ".data"), label]), 0x1000, 0x18)
        self.assertEqual(slots[0].slots, [0x100, 0x140, 0x180, 0x1C0, 0x100])   # a short size, a mere label


    def test_a_table_built_with_rtti_names_one_typeinfo_in_every_group(self):
        """Built with RTTI, a table's typeinfo word points at its typeinfo object (data) in every group; a group
        naming another typeinfo is the next table's, and a word pointing into code is no typeinfo."""
        from types import SimpleNamespace
        from zkit.program import DataObject
        data = SimpleNamespace(offset=0x1000, size=0x300, kind="data")
        code = SimpleNamespace(offset=0x0, size=0x1000, kind="code")
        functions = {0x100: 0, 0x140: 1, 0x180: 2}
        top = {0x1018: (1 << 64) - 0x10}                                  # the secondary group's offset-to-top
        pointers = {0x1008: 0x1200, 0x1010: 0x100, 0x1020: 0x1200, 0x1028: 0x140,
                    0x1038: 0x1240, 0x1040: 0x180}                        # the next table: another typeinfo
        image = SimpleNamespace(section_at=lambda a: code if a < 0x1000 else data if a < 0x1300 else None,
                                pointers=pointers, imports={}, u64=lambda a: top.get(a, 0))
        program = SimpleNamespace(image=image, function_index=functions, cache={}, users=lambda: {},
                                  objects=[DataObject(0x1000, 0x30, "_ZTV1B", ".data")])
        groups = itanium._groups(program, 0x1000, 0x30)
        self.assertEqual([(g.offset, g.slots, g.typeinfo) for g in groups], [(0, [0x100], 0x1200),
                                                                              (0x10, [0x140], 0x1200)])
        self.assertEqual(itanium.typeinfo_word(image, 0x1008), 0x1200)
        pointers[0x1008] = 0x100                                          # into code: no table there
        self.assertIsNone(itanium.typeinfo_word(image, 0x1008))
        self.assertEqual(itanium._groups(program, 0x1000, 0x30), [])


class TableStartTests(unittest.TestCase):
    """Class tables a symbols file names on their address point (where code points, so where a data label was
    made) start 0x10 earlier, at their offset-to-top and typeinfo words."""

    def setUp(self):
        from types import SimpleNamespace
        data = SimpleNamespace(offset=0x1000, size=0x100, kind="data")
        code = SimpleNamespace(offset=0x0, size=0x1000, kind="code")
        self.functions = {0x100: 0, 0x140: 1, 0x180: 2}
        # 0x1010 A: header, slots 0x1020 0x1028; 0x1030 B: header, slots 0x1040 (a pure virtual at 0x1048);
        # 0x1050 C: offset-to-top, typeinfo pointer (RTTI), slot 0x1060; 0x1070 a plain word
        self.pointers = {0x1020: 0x100, 0x1028: 0x140, 0x1040: 0x180, 0x1058: 0x10A0, 0x1060: 0x100}
        self.imports = {0x1048: "__cxa_pure_virtual", 0x10A0: "_ZTVN10__cxxabiv117__class_type_infoE+16"}
        self.words = {0x1070: 5}
        self.image = SimpleNamespace(section_at=lambda a: code if a < 0x1000 else data if a < 0x1100 else None,
                                     pointers=self.pointers, imports=self.imports,
                                     u64=lambda a: self.words.get(a, 0))

    def program(self, objects):
        from types import SimpleNamespace
        from zkit.program import DataObject
        return SimpleNamespace(image=self.image, function_index=self.functions, platform=Switch(),
                               objects=[DataObject(a, size, name, ".data") for a, size, name in objects])

    LABELLED = [(0x1000, 0x20, "_ZN1x4dataE"), (0x1020, 0x20, "_ZTV1A"), (0x1040, 0x20, "lbl_7100001040"),
                (0x1060, 0x10, "lbl_7100001060"), (0x1070, 0x8, "lbl_7100001070")]

    def test_a_run_of_tables_moves_to_its_starts(self):
        """The named table moves back 0x10, the object before it ends at its start; the labels on the address
        points of the tables after it (the run) move with it, the last one keeping its end."""
        moves, resized, absorbed = itanium.table_starts(self.program(self.LABELLED))
        self.assertEqual([(m.label, m.start, m.size, m.name) for m in moves],
                         [(0x1020, 0x1010, 0x20, "_ZTV1A"), (0x1040, 0x1030, 0x20, "lbl_7100001030"),
                          (0x1060, 0x1050, 0x20, "lbl_7100001050")])
        self.assertEqual((resized, absorbed), ({0x1000: 0x10}, set()))
        lines = [f"{n} = .data:0x{a:08X}; // type:object size:0x{s:X} scope:global" for a, s, n in self.LABELLED]
        from zkit import apply
        out, changed = apply.table_start_lines(lines, moves, resized, absorbed)
        self.assertEqual(changed, 4)
        self.assertEqual(out[:4], ["_ZN1x4dataE = .data:0x00001000; // type:object size:0x10 scope:global",
                                   "_ZTV1A = .data:0x00001010; // type:object size:0x20 scope:global",
                                   "lbl_7100001030 = .data:0x00001030; // type:object size:0x20 scope:global",
                                   "lbl_7100001050 = .data:0x00001050; // type:object size:0x20 scope:global"])
        self.assertEqual(out[4], lines[4])

    def test_only_a_named_table_starts_a_run(self):
        """Placeholder labels alone stay where the code points; a run starting in the middle leaves the label
        before it on its slots."""
        objects = [o if o[0] != 0x1020 else (0x1020, 0x20, "lbl_7100001020") for o in self.LABELLED]
        self.assertEqual(itanium.table_starts(self.program(objects))[0], [])
        objects = [o if o[0] != 0x1040 else (0x1040, 0x20, "_ZTV1B") for o in objects]
        moves, resized, _ = itanium.table_starts(self.program(objects))
        self.assertEqual([(m.label, m.start, m.size) for m in moves], [(0x1040, 0x1030, 0x20), (0x1060, 0x1050, 0x20)])
        self.assertEqual(resized, {0x1020: 0x10})

    def test_no_move_without_the_header_s_evidence(self):
        """A table already named at its start, a named object in the header, an offset-to-top that is not zero
        or a typeinfo word that is no typeinfo leave the symbol where it is; a placeholder in the header goes."""
        at_start = [(0x1000, 0x10, "_ZN1x4dataE"), (0x1010, 0x20, "_ZTV1A")]
        self.assertEqual(itanium.table_starts(self.program(at_start))[0], [])
        named = self.LABELLED[:1] + [(0x1018, 0x8, "_ZN1x1yE")] + self.LABELLED[1:]
        named[0] = (0x1000, 0x18, "_ZN1x4dataE")
        self.assertEqual(itanium.table_starts(self.program(named))[0], [])
        label = [(0x1000, 0x18, "_ZN1x4dataE"), (0x1018, 0x8, "lbl_7100001018")] + self.LABELLED[1:]
        moves, resized, absorbed = itanium.table_starts(self.program(label))
        self.assertEqual((moves[0].start, resized, absorbed), (0x1010, {0x1000: 0x10}, {0x1018}))
        self.words[0x1010] = 8
        self.assertEqual(itanium.table_starts(self.program(self.LABELLED))[0], [])
        del self.words[0x1010]
        self.pointers[0x1018] = 0x1070                                   # a pointer to plain data
        self.assertEqual(itanium.table_starts(self.program(self.LABELLED))[0], [])
        self.pointers[0x1018] = 0x10A0                                   # to a typeinfo object
        self.assertEqual(len(itanium.table_starts(self.program(self.LABELLED))[0]), 3)


class HeaderDebtTests(unittest.TestCase):
    def test_a_header_declares_virtuals_a_source_file_must_not(self):
        from zkit import quality
        line = "    virtual void update(sys::UpdateInfo const&);"
        keys = {f["key"] for f in quality.findings(line, quality.DEFAULT_PATTERNS)}
        self.assertIn("local_virtual", keys)                              # in a .cpp: a stand-in class
        keys = {f["key"] for f in quality.findings(line, quality.DEFAULT_PATTERNS, header=True)}
        self.assertNotIn("local_virtual", keys)                           # in its class's header: the class


class ArgumentRegisterTests(unittest.TestCase):
    def test_the_registers_a_parameter_list_fills(self):
        """A member may take `this`; a pointer to member function is two words; a class by value up to two
        general or four SIMD/FP registers; a variadic list says nothing."""
        cases = {
            "ev::Manager::play(char const*, ns::Handle*, unsigned int, unsigned int, unsigned int, "
            "unsigned int, bool)": (8, 0),
            "lib::Character::IsPlayer() const": (1, 0),
            "void sys::PadRelay::bindAction<ns::Pad, void (ns::Pad::*)()>(char const*, ns::Pad*, void (ns::Pad::*)())":
                (5, 0),
            "Color::operator unsigned int() const": (1, 0),
            "mixing(int*, int)": (2, 0),
            "scale(math::Vec3, float)": (2, 5),
        }
        for demangled, expected in cases.items():
            self.assertEqual(itanium.argument_registers(demangled), expected, demangled)
        self.assertIsNone(itanium.argument_registers("printf(char const*, ...)"))


if __name__ == "__main__":
    unittest.main()
