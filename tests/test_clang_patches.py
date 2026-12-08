import support  # noqa: F401  (isolates config, cache and state)
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from zkit import build

# An official clang release folder (bin/clang++, or bin/clang++.exe with ZKIT_TEST_PATCH_RUNNER) that the
# no-large-offset-merge, licm-cheap-copies, no-successor-update-merge, no-ubfm-narrowing and no-mi-pl-conditions rules
# have patches for, such as LLVM 22.1.8's, and what runs it when it is a Windows program on another system (e.g.
# `wine`).
PATCH_CLANG = os.environ.get("ZKIT_TEST_PATCH_CLANG")
PATCH_RUNNER = os.environ.get("ZKIT_TEST_PATCH_RUNNER", "").split()
# An official clang release folder (bin/clang++) the no-ctor-evaluation and ctor-evaluation-stops-at-invariant-start
# rules have patches for, such as LLVM 19.1.7's for Linux x86-64.
OPTIMIZER_PATCH_CLANG = os.environ.get("ZKIT_TEST_OPTIMIZER_PATCH_CLANG")

# A field past 0x40000: stock clang 18+ adds the offset's high part to the base and loads with the low part as the
# load's immediate; without the merge the offset is built in a register and the load takes it as its index.
FAR_FIELD = """
struct Big { char pad[0x4cb58]; int value; };
int far_field(const Big *big) { return big->value; }
"""


# A static initializer stock GlobalOpt runs at compile time: the store folds into the global's initializer and the
# unit has no _GLOBAL__sub_I_ function; without the evaluation the store stays code in one.
STATIC_INIT = """
struct Counter { int value; Counter() : value(7) {} };
Counter g_counter;
"""


# Two units' static initializers: one only stores, the other also initializes a `const` object dynamically, which
# clang marks constant from then on with llvm.invariant.start. Stock GlobalOpt runs both at compile time and folds
# their stores; an evaluator that stops at llvm.invariant.start keeps the second unit's whole initializer as code.
PLAIN_INIT = STATIC_INIT
INVARIANT_INIT = STATIC_INIT + """
struct Limit { int value; Limit(int v) : value(v) {} };
const Limit g_limit(9);
const Limit *limit() { return &g_limit; }
"""

# A float constant a loop compares with: stock clang 21+ hoists its `fmov s, w` (a COPY into an FP register) out of
# the loop with the constant, keeping both live across the call; with copies counted as cheap, as SUBREG_TO_REG
# still is, the fmov stays in the loop next to its use.
LOOP_CONSTANT = """
struct Item { float *value; void touch(); };
void touch_small(Item *it, Item *end, float scale) {
    for (; it != end; ++it)
        if (it->value != nullptr && !(*it->value * scale > 10000.0f))
            it->touch();
}
"""


# A search of an array of pointers that stops at the first hit: stock clang 21+ folds the step to the next element,
# in the block at the end of the loop, into the load at its top (a post-index load); searching only the load's own
# block, as LLVM 20 and earlier did, leaves the step an add at the end of the loop.
FIRST_HIT = """
struct Entry;
void *lookup(Entry *entry, const char *name);
void use(void *data);
void find_first(Entry **it, Entry **end, const char *name) {
    for (; it != end; ++it)
        if (void *data = lookup(*it, name)) {
            use(data);
            return;
        }
}
"""


# The low 32 bits of a 64-bit value shifted right, and a byte loaded back from a 64-bit store (IR, compiled with the
# optimizer off, which would forward it): LLVM 19 and earlier extract each with a 64-bit UBFM (`ubfx x0, x0, #10,
# #22`); stock clang 20+ narrows both to the 32-bit shift (`lsr w0, w0, #10`), in the MI peephole and in the
# load/store optimizer's store-to-load forwarding.
LOW_HALF_SHIFT = """
unsigned high_bits(unsigned long value) { return (unsigned)value >> 10; }
"""
STORE_RELOAD = """
define i8 @reload(ptr %slot, i64 %value) {
  %wide = getelementptr inbounds i64, ptr %slot, i64 1
  store i64 %value, ptr %wide
  %narrow = getelementptr inbounds i8, ptr %slot, i64 11
  %byte = load i8, ptr %narrow
  ret i8 %byte
}
"""


# Tests of a value's sign: stock clang 22 tests `x < 0` against zero with MI (and its inverse with PL), which read
# only the N flag, in a select's or a set's compare (getAArch64Cmp: pick, either) and in a chain of conditional
# compares (emitConjunctionRec: any_of, both_of), and with the V flag unread folds the compare of a difference into
# the subtraction; LLVM 21 and earlier test LT and GE after `cmp w, #0` and keep the subtraction. An absolute value
# (magnitude) tests MI in both.
SIGN_TESTS = """
int pick(int x, int a, int b) { return x < 0 ? a : b; }
int either(int x, int y) { return x < 0 || y == 5; }
int any_of(int x, int y, int a, int b) { return (x < 0 || y == 5) ? a : b; }
int both_of(int x, int y, int a, int b) { return (y == 5 && x < 0) ? b : a; }
int difference(unsigned a, unsigned b, int c, int d) { return (int)(a - b) < 0 ? c : d; }
int magnitude(int x) { return x < 0 ? -x : x; }
"""

STORE_ORDER = """
struct Entry { float scale; int count; int next; short state; long link; int flags; };
void set(Entry* e, int n) { e->count = n * 3; e->scale = 1.0f; e->state = 1; e->flags = -1; e->next = -1; e->link = -1; }
struct Param { int id; char name[32]; float volume; int kind; void* owner; short mode; char pack; };
void reset(Param* p) {
    p->id = 0; p->name[0] = 0; p->volume = 1.0f; p->kind = 0; p->mode = 0; p->pack = 0;
    p->owner = reinterpret_cast<void*>(-1);
}
"""

KEPT_ARGUMENT = """
extern "C" char* strcpy(char* to, const char* from);
extern "C" char* strcat(char* to, const char* from);
extern "C" unsigned long strlen(const char* s);
struct Name { void* owner; char text[256]; int size; };
Name name;
const char* rename(const char* from) {
    name.size = strlen(from); strcpy(name.text, from); strcat(name.text, ".txt"); name.size += 4; return name.text;
}
"""

CONVERTED_STORES = """
void store_short(short* to, float from) { *to = (short)from; }
void store_int(int* to, float from) { to[1] = (int)from; }
"""

MINUS_ONE_COMPARES = """
int at_least_minus_one(int x) { return x > -1 ? x : -1; }
int below_one(int x, int a, int b) { return x < 1 ? a : b; }
"""

# A load pair of D registers whose values are stored among other stores: stock V1 gives the pair's second register
# 0 cycles, so its store comes right after the load; with the load's latency it goes after the other stores.
LOAD_PAIR = """
struct Pair { double a, b; };
struct Record { double a; long tag; double b; int count; };
void copy(Record* r, const Pair* p) { r->a = p->a; r->tag = 0; r->b = p->b; r->count = 0; }
"""


def fake_patch(data: bytes, offset: int, new: bytes) -> dict:
    patched = data[:offset] + new + data[offset + len(new):]
    return {"sha256": hashlib.sha256(data).hexdigest(), "patched_sha256": hashlib.sha256(patched).hexdigest(),
            "edits": [{"offset": hex(offset), "old": data[offset:offset + len(new)].hex(), "new": new.hex()}]}


def code_asm(cc: list[str], source: Path, *flags: str) -> str:
    run = subprocess.run([*cc, "--target=aarch64-none-elf", "-O2", *flags, "-S", str(source), "-o", "-"], check=True,
                         capture_output=True, text=True)
    return " ".join(" ".join(line.split("//")[0].split()) for line in run.stdout.splitlines()
                    if line.startswith("\t") and not line.lstrip().startswith("."))


def signed_macho(flags: int, code_limit64: int = 0) -> bytearray:
    """A thin 64-bit Mach-O of three 256-byte pages and an embedded signature with one SHA-256 CodeDirectory."""
    data = bytearray(0x300)
    data[:4] = b"\xcf\xfa\xed\xfe"
    data[16:20] = (1).to_bytes(4, "little")   # one load command: LC_CODE_SIGNATURE at 0x300
    data[32:48] = b"".join(value.to_bytes(4, "little") for value in (0x1D, 16, 0x300, 0x100))
    data[48:0x300] = bytes(range(256)) * 2 + bytes(range(208))
    directory = bytearray(64 + 3 * 32)
    for offset, value in ((0, 0xFADE0C02), (4, len(directory)), (8, 0x20400), (12, flags), (16, 64), (28, 3),
                          (32, code_limit64 and 0x2ff or 0x300)):
        directory[offset:offset + 4] = value.to_bytes(4, "big")
    directory[36:40] = bytes((32, 2, 0, 8))   # hashSize, hashType SHA-256, platform, pageSize 2^8
    directory[56:64] = code_limit64.to_bytes(8, "big")
    blob = b"".join(value.to_bytes(4, "big") for value in (0xFADE0CC0, 20 + len(directory), 1, 0, 20))
    return data + blob + directory


def code_slots(data: bytes) -> list[bytes]:
    return [bytes(data[0x314 + 64 + 32 * slot:0x314 + 64 + 32 * (slot + 1)]) for slot in range(3)]


class ClangPatchesTest(unittest.TestCase):
    def test_an_ad_hoc_signature_gets_the_changed_pages_hashes(self):
        for code_limit64 in (0, 0x300):   # codeLimit64, when set, is the limit
            with self.subTest(code_limit64=code_limit64):
                data = signed_macho(0x20002, code_limit64)
                self.assertTrue(build.refresh_code_signature(data))
                self.assertEqual(code_slots(data), [hashlib.sha256(data[page:page + 0x100]).digest()
                                                    for page in (0, 0x100, 0x200)])
                before = code_slots(data)
                data[0x150] ^= 0xFF
                self.assertTrue(build.refresh_code_signature(data))
                after = code_slots(data)
                self.assertEqual((after[0], after[2]), (before[0], before[2]))
                self.assertEqual(after[1], hashlib.sha256(data[0x100:0x200]).digest())

    def test_anything_but_an_ad_hoc_signed_thin_macho_is_left_alone(self):
        for name, data in (("certificate", signed_macho(0x20000)), ("elf", bytearray(b"\x7fELF" + bytes(60))),
                           ("pe", bytearray(b"MZ" + bytes(62))), ("unsigned", signed_macho(0x20002)[:0x300])):
            with self.subTest(name=name):
                if name == "unsigned":
                    data[16:20] = bytes(4)   # no load commands
                original = bytes(data)
                self.assertFalse(build.refresh_code_signature(data))
                self.assertEqual(bytes(data), original)

    def test_units_compile_with_the_patched_copy_on_every_system(self):
        data = bytes(range(256)) * 4
        for platform, exe in (("linux", "clang++"), ("darwin", "clang++"), ("win32", "clang++.exe")):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as temp, \
                    mock.patch("sys.platform", platform), mock.patch.object(build, "clang_plugin") as made, \
                    mock.patch.object(build, "clang_patches", return_value=[fake_patch(data, 0x40, b"\x66\x90")]):
                root = Path(temp)
                (root / "bin").mkdir()
                (root / "bin" / exe).write_bytes(data)
                config = {**build.settings({"platform": "switch", "build": {"compiler": "bin/clang++"}}),
                          "clang_patches": ["no-large-offset-merge"], "extra_cflags": ["-DX"]}
                found, notes = {}, []
                with mock.patch.object(build, "patched_clang", wraps=build.patched_clang) as patched:
                    for unit in ("a.cpp", "b.cpp"):
                        step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
                        self.assertEqual(step["flags"][-1], "-DX")
                patched.assert_called_once()  # once per build, not per unit
                made.assert_not_called()
                self.assertEqual(notes, [])
                copy = root / "bin" / exe.replace("clang++", "clang++-no_large_offset_merge")
                self.assertEqual(step["cc"], [str(copy)])
                self.assertEqual(step["implicit"], [copy.relative_to(root).as_posix()])
                self.assertEqual(copy.read_bytes(), data[:0x40] + b"\x66\x90" + data[0x42:])
                self.assertEqual((root / "bin" / exe).read_bytes(), data)  # the official one is left as it is

    def test_a_unit_without_the_rule_keeps_the_official_compiler(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "linux"):
            root = Path(temp)
            (root / "clang++").write_bytes(b"clang")
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                      "clang_patches": [], "extra_cflags": []}
            step = build._compile(root, config, "a.cpp", build.Layout("build/t"), {}, [])
            self.assertEqual(step["cc"], [str(root / "clang++")])
            self.assertEqual([path.name for path in root.iterdir()], ["clang++"])

    def test_without_a_patch_units_build_with_the_official_binary_and_say_so_once(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "linux"):
            root = Path(temp)
            (root / "clang++").write_text("")
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                      "clang_patches": ["no-large-offset-merge"], "extra_cflags": []}
            found, notes = {}, []
            for unit in ("a.cpp", "b.cpp"):
                step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
            self.assertEqual(len(notes), 1)
            self.assertIn("zkit has no patch for this clang++", notes[0])
            self.assertIn("build.clang_patches (no-large-offset-merge)", notes[0])
            self.assertIn(hashlib.sha256(b"").hexdigest(), notes[0])
            self.assertEqual(step["cc"], [str(root / "clang++")])

    def test_windows_applies_plugin_patches_then_rules_in_one_copy(self):
        data = bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "win32"), \
                mock.patch.object(build, "clang_plugin") as made:
            root = Path(temp)
            (root / "clang++.exe").write_bytes(data)
            first = fake_patch(data, 0x10, b"\xeb\x07")
            once = data[:0x10] + b"\xeb\x07" + data[0x12:]
            second = fake_patch(once, 0x80, b"\x66\x90")
            with mock.patch.object(build, "plugin_patches", return_value=[first]), \
                    mock.patch.object(build, "clang_patches", return_value=[second]):
                config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                          "clang_plugins": ["bare-return-atexit"], "clang_patches": ["no-large-offset-merge"],
                          "extra_cflags": []}
                notes = []
                step = build._compile(root, config, "a.cpp", build.Layout("build/t"), {}, notes)
            made.assert_not_called()
            self.assertEqual(notes, [])
            copy = root / "clang++-bare_return_atexit+no_large_offset_merge.exe"
            self.assertEqual(step["cc"], [str(copy)])
            self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), second["patched_sha256"])
            self.assertNotIn("-load", step["flags"])

    def test_linux_loads_plugins_and_patches_the_rules(self):
        data = bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "linux"), \
                mock.patch.object(build, "clang_plugin", return_value=Path(temp) / "p.so") as made, \
                mock.patch.object(build, "clang_patches", return_value=[fake_patch(data, 0x40, b"\x66\x90")]):
            root = Path(temp)
            (root / "clang++").write_bytes(data)
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                      "clang_plugins": ["bare-return-atexit"], "clang_patches": ["no-large-offset-merge"],
                          "extra_cflags": []}
            step = build._compile(root, config, "a.cpp", build.Layout("build/t"), {}, [])
            copy = root / "clang++-no_large_offset_merge"
            self.assertEqual(step["cc"], [str(copy)])
            made.assert_called_once_with(root, root / "clang++", "bare-return-atexit")  # built against the official
            self.assertIn("-load", step["flags"])

    def test_optimizer_patches_patch_the_optimizer_not_the_compiler(self):
        """build.optimizer_patches: the optimizer stage (the step's `cc` and argv) runs a patched copy of the
        optimizer, made once per build; the compiler (`backend`) stays the official binary."""
        data = bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "linux"), \
                mock.patch.object(build, "clang_patches", return_value=[fake_patch(data, 0x40, b"\x31\xc0\xc3")]):
            root = Path(temp)
            (root / "opt").mkdir()
            (root / "opt" / "clang++").write_bytes(data)
            (root / "cg").mkdir()
            (root / "cg" / "clang++").write_bytes(b"code generator")
            config = {**build.settings({"platform": "switch", "build": {"compiler": "cg/clang++",
                                                                        "optimizer": "opt/clang++"}}),
                      "optimizer_patches": ["no-ctor-evaluation"], "extra_cflags": []}
            found, notes = {}, []
            with mock.patch.object(build, "patched_clang", wraps=build.patched_clang) as patched:
                for unit in ("a.cpp", "b.cpp"):
                    step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
            patched.assert_called_once_with(root / "opt" / "clang++", [], ["no-ctor-evaluation"],
                                            "build.optimizer_patches")
            self.assertEqual(notes, [])
            copy = root / "opt" / "clang++-no_ctor_evaluation"
            self.assertEqual(step["cc"], [str(copy)])
            self.assertEqual(step["argv"][0], str(copy))
            self.assertEqual(step["backend"], [str(root / "cg" / "clang++")])
            self.assertIn(copy.relative_to(root).as_posix(), step["implicit"])
            self.assertEqual(copy.read_bytes(), data[:0x40] + b"\x31\xc0\xc3" + data[0x43:])
            self.assertEqual((root / "opt" / "clang++").read_bytes(), data)

    def test_without_an_optimizer_patch_units_optimize_with_the_official_binary_and_say_so_once(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "linux"):
            root = Path(temp)
            (root / "clang++").write_text("")
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++"),
                                                                        "optimizer": str(root / "clang++")}}),
                      "optimizer_patches": ["no-ctor-evaluation"], "extra_cflags": []}
            found, notes = {}, []
            for unit in ("a.cpp", "b.cpp"):
                step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
            self.assertEqual(len(notes), 1)
            self.assertIn("build.optimizer_patches (no-ctor-evaluation)", notes[0])
            self.assertIn(hashlib.sha256(b"").hexdigest(), notes[0])
            self.assertEqual(step["cc"], [str(root / "clang++")])

    def test_optimizer_patches_may_be_set_per_unit(self):
        config = build.settings({"platform": "switch", "build": {
            "compiler": "clang++", "optimizer": "clang++",
            "units": {"lib/*": {"optimizer_patches": ["no-ctor-evaluation"]}}}})
        self.assertEqual(build.unit_settings(config, "lib/a.cpp")["optimizer_patches"], ["no-ctor-evaluation"])
        self.assertFalse(build.unit_settings(config, "game/a.cpp").get("optimizer_patches"))

    def test_unknown_rule_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "clang"
            clang.write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "no rule 'nope' \\(zkit has: .*no-large-offset-merge"):
                build.patched_clang(clang, [], ["nope"])

    def test_a_patch_may_take_another_patchs_edits(self):
        edits = [{"offset": "0x10", "old": "1011", "new": "6690", "why": "a nop"}]
        table = {"about": ["a rule"], "patches": [
            {"release": "official", "sha256": "a" * 64, "patched_sha256": "b" * 64, "edits": edits},
            {"release": "after another rule", "sha256": "c" * 64, "patched_sha256": "d" * 64, "edits_as": "a" * 64}]}
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(build, "PATCHES", Path(temp)):
            (Path(temp) / "some_rule.json").write_text(json.dumps(table), encoding="utf-8")
            first, second = build.clang_patches("some-rule")
            self.assertEqual(first, table["patches"][0])
            self.assertEqual(second["edits"], edits)
            self.assertEqual((second["sha256"], second["patched_sha256"]), ("c" * 64, "d" * 64))

    def test_patched_clang_checks_the_binary_the_edits_and_the_result(self):
        data = bytes(range(256)) * 2
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "clang"
            clang.write_bytes(data)
            good = fake_patch(data, 0x10, b"\x66\x90")
            with mock.patch.object(build, "clang_patches", return_value=[]):
                self.assertIsNone(build.patched_clang(clang, [], ["no-large-offset-merge"]))
            for wrong, message in (({**good, "edits": [{**good["edits"][0], "old": "0000"}]}, "does not fit"),
                                   ({**good, "patched_sha256": "0" * 64}, "gave SHA-256")):
                with self.subTest(message=message), mock.patch.object(build, "clang_patches", return_value=[wrong]), \
                        self.assertRaisesRegex(ValueError, f"build.clang_patches: .*{message}"):
                    build.patched_clang(clang, [], ["no-large-offset-merge"])
            with mock.patch.object(build, "clang_patches", return_value=[good]):
                copy = build.patched_clang(clang, [], ["no-large-offset-merge"])
                self.assertEqual(copy, Path(temp) / "clang-no_large_offset_merge")
                self.assertEqual(copy.stat().st_mode, clang.stat().st_mode)

    def test_shipped_rules_are_well_formed(self):
        tables = sorted(build.PATCHES.glob("*.json"))
        self.assertTrue(tables)
        for table in tables:
            with self.subTest(table=table.name):
                name = table.stem.replace("_", "-")
                content = json.loads(table.read_text(encoding="utf-8"))
                self.assertTrue(content["about"])
                written = {patch["sha256"]: patch["edits"] for patch in content["patches"] if "edits" in patch}
                patches = build.clang_patches(name)
                self.assertEqual(len(patches), len(content["patches"]))
                for patch, made in zip(content["patches"], patches):
                    self.assertNotEqual("edits" in patch, "edits_as" in patch)   # its own edits or another's
                    self.assertEqual(made["edits"], written[patch.get("edits_as", patch["sha256"])])
                self.assertEqual(len({patch["sha256"] for patch in patches}), len(patches))
                for patch in patches:
                    self.assertTrue(patch["release"])
                    for key in ("sha256", "patched_sha256"):
                        self.assertRegex(patch[key], r"^[0-9a-f]{64}$")
                    end = 0
                    for edit in patch["edits"]:
                        offset = int(edit["offset"], 16)
                        old, new = bytes.fromhex(edit["old"]), bytes.fromhex(edit["new"])
                        self.assertGreaterEqual(offset, end)  # in order, none overlapping
                        self.assertEqual(len(old), len(new))
                        self.assertNotEqual(old, new)
                        self.assertTrue(edit["why"])
                        end = offset + len(old)

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "no-large-offset-merge rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_no_large_offset_merge_keeps_the_register_offset(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "far.cpp"
            source.write_text(FAR_FIELD, encoding="utf-8")
            copy = build.patched_clang(clang, [], ["no-large-offset-merge"])
            self.assertIsNotNone(copy, f"no patch for this {exe}")
            self.assertEqual(code_asm([*PATCH_RUNNER, str(clang)], source),
                             "add x8, x0, #76, lsl #12 ldr w0, [x8, #2904] ret")
            self.assertEqual(code_asm([*PATCH_RUNNER, str(copy)], source),
                             "mov w8, #52056 movk w8, #4, lsl #16 ldr w0, [x0, x8] ret")

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "licm-cheap-copies rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_licm_cheap_copies_keeps_the_copy_in_the_loop_alone_and_after_another_rule(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "loop.cpp"
            source.write_text(LOOP_CONSTANT, encoding="utf-8")
            self.assertIn("ldr s0, [x8] fmul s0, s8, s0 fcmp s0, s9", code_asm([*PATCH_RUNNER, str(clang)], source))
            for rules in (["licm-cheap-copies"], ["no-large-offset-merge", "licm-cheap-copies"]):
                with self.subTest(rules=rules):
                    copy = build.patched_clang(clang, [], rules)
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    self.assertIn("ldr s0, [x8] fmov s1, w21 fmul s0, s8, s0 fcmp s0, s1",
                                  code_asm([*PATCH_RUNNER, str(copy)], source))

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "no-successor-update-merge rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. "
                                      "wine)")
    def test_no_successor_update_merge_keeps_the_add_alone_and_after_other_rules(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "first.cpp"
            source.write_text(FIRST_HIT, encoding="utf-8")
            stock = code_asm([*PATCH_RUNNER, str(clang)], source)
            self.assertIn("ldr x0, [x20], #8 mov x1, x21 bl", stock)
            self.assertNotIn("add x20, x20, #8", stock)
            for earlier in ([], ["no-large-offset-merge"], ["licm-cheap-copies"],
                            ["no-large-offset-merge", "licm-cheap-copies"]):
                with self.subTest(earlier=earlier):
                    copy = build.patched_clang(clang, [], [*earlier, "no-successor-update-merge"])
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    patched = code_asm([*PATCH_RUNNER, str(copy)], source)
                    self.assertIn("ldr x0, [x20] mov x1, x21 bl", patched)
                    self.assertIn("add x20, x20, #8 cmp x20, x19", patched)

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "no-ubfm-narrowing rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_no_ubfm_narrowing_keeps_the_64_bit_extract_alone_and_after_other_rules(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            shift, reload = Path(temp) / "shift.cpp", Path(temp) / "reload.ll"
            shift.write_text(LOW_HALF_SHIFT, encoding="utf-8")
            reload.write_text(STORE_RELOAD, encoding="utf-8")

            def extracts(cc: Path) -> tuple[str, str]:
                return (code_asm([*PATCH_RUNNER, str(cc)], shift),
                        code_asm([*PATCH_RUNNER, str(cc)], reload, "-Xclang", "-disable-llvm-passes"))
            shifted, reloaded = extracts(clang)
            self.assertIn("lsr w0, w0, #10", shifted)          # the peephole's narrowing
            self.assertIn("str x1, [x0, #8] lsr w0, w1, #24", reloaded)   # the forwarding's
            for earlier in ([], ["no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge"]):
                with self.subTest(earlier=earlier):
                    copy = build.patched_clang(clang, [], [*earlier, "no-ubfm-narrowing"])
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    shifted, reloaded = extracts(copy)
                    self.assertIn("ubfx x0, x0, #10, #22", shifted)
                    self.assertIn("str x1, [x0, #8] ubfx x0, x1, #24, #8", reloaded)

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "no-mi-pl-conditions rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_no_mi_pl_conditions_tests_the_sign_with_lt_and_ge_alone_and_after_other_rules(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "sign.cpp"
            source.write_text(SIGN_TESTS, encoding="utf-8")
            stock = code_asm([*PATCH_RUNNER, str(clang)], source)
            for code in ("cmp w0, #0 csel w0, w1, w2, mi", "cmp w0, #0 ccmp w1, #5, #4, pl",
                         "ccmp w0, #0, #8, ne csel w0, w2, w3, mi", "ccmp w0, #0, #0, eq csel w0, w3, w2, mi",
                         "cmp w0, w1 csel w0, w2, w3, mi", "cmp w0, #0 cneg w0, w0, mi"):
                self.assertIn(code, stock)
            for earlier in ([], ["no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge",
                                 "no-ubfm-narrowing"]):
                with self.subTest(earlier=earlier):
                    copy = build.patched_clang(clang, [], [*earlier, "no-mi-pl-conditions"])
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    patched = code_asm([*PATCH_RUNNER, str(copy)], source)
                    self.assertIn("cmp w0, #0 csel w0, w1, w2, lt", patched)              # pick: SETLT
                    self.assertIn("cmp w0, #0 ccmp w1, #5, #4, ge", patched)              # either: SETGE
                    self.assertIn("ccmp w0, #0, #8, ne csel w0, w2, w3, lt", patched)     # any_of: chain's SETGE
                    self.assertIn("ccmp w0, #0, #0, eq csel w0, w3, w2, lt", patched)     # both_of: chain's SETLT
                    self.assertIn("sub w8, w0, w1 cmp w8, #0 csel w0, w2, w3, lt", patched)
                    self.assertIn("cmp w0, #0 cneg w0, w0, mi", patched)                  # magnitude: as before

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "v1-width12-store-uops rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_v1_width12_store_uops_orders_stores_alone_and_after_other_rules(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        tune = ("-mcpu=cortex-a78c", "-mtune=cortex-x1")   # the Neoverse V1 model
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "stores.cpp"
            source.write_text(STORE_ORDER, encoding="utf-8")
            stock = code_asm([*PATCH_RUNNER, str(clang)], source, *tune)
            self.assertIn("mov w8, #1 add w9, w1, w1, lsl #1 strh w8, [x0, #12] mov w8, #1065353216 "
                          "stp w8, w9, [x0]", stock)
            self.assertIn("stur x8, [x0, #36] mov x8, #-1 strb wzr, [x0, #58] str x8, [x0, #48]", stock)
            for earlier in ([], ["no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge",
                                 "no-ubfm-narrowing", "no-mi-pl-conditions"]):
                with self.subTest(earlier=earlier):
                    copy = build.patched_clang(clang, [], [*earlier, "v1-width12-store-uops"])
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    patched = code_asm([*PATCH_RUNNER, str(copy)], source, *tune)
                    # set: width 12 alone, or the store counts alone, give `mov w8, #1065353216; add w9, ...`
                    self.assertIn("add w8, w1, w1, lsl #1 mov w9, #1065353216 stp w9, w8, [x0] mov w8, #1 "
                                  "strh w8, [x0, #12]", patched)
                    self.assertIn("strh wzr, [x0, #56] strb wzr, [x0, #58] stur x8, [x0, #36] mov x8, #-1 "
                                  "str x8, [x0, #48]", patched)                           # reset
                    plain = build.patched_clang(clang, [], earlier) if earlier else clang
                    self.assertEqual(code_asm([*PATCH_RUNNER, str(copy)], source),     # the default model's:
                                     code_asm([*PATCH_RUNNER, str(plain)], source))   # as without the rule

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "no-vreg-use-remat rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_no_vreg_use_remat_keeps_a_value_read_from_a_register_alone_and_after_other_rules(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "kept.cpp"
            source.write_text(KEPT_ARGUMENT, encoding="utf-8")
            stock = code_asm([*PATCH_RUNNER, str(clang)], source, "-fPIC")
            # the address of name.text computed again for each use, also around strcpy (which returns it)
            self.assertIn("add x0, x20, #8 add x19, x20, #8 bl strcpy add x0, x20, #8 bl strlen", stock)
            for earlier in ([], ["no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge",
                                 "no-ubfm-narrowing", "no-mi-pl-conditions", "v1-width12-store-uops"]):
                with self.subTest(earlier=earlier):
                    copy = build.patched_clang(clang, [], [*earlier, "no-vreg-use-remat"])
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    patched = code_asm([*PATCH_RUNNER, str(copy)], source, "-fPIC")
                    self.assertIn("add x20, x21, #8", patched)                   # computed once, kept in x20
                    self.assertIn("mov x0, x20 bl strcpy bl strlen", patched)    # x0 kept across strcpy

    def rule_asm(self, rule: str, earlier_rules: list[str], code: str) -> tuple[str, list[tuple[list[str], str]]]:
        """`code` compiled by the official clang of PATCH_CLANG and by its copies with `rule` alone and after
        `earlier_rules`."""
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "code.cpp"
            source.write_text(code, encoding="utf-8")
            stock = code_asm([*PATCH_RUNNER, str(clang)], source)
            made = []
            for earlier in ([], earlier_rules):
                copy = build.patched_clang(clang, [], [*earlier, rule])
                self.assertIsNotNone(copy, f"no patch for this {exe} after {earlier}")
                made.append((earlier, code_asm([*PATCH_RUNNER, str(copy)], source)))
            return stock, made

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "no-fpr-int-stores rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. wine)")
    def test_no_fpr_int_stores_converts_in_a_general_register_alone_and_after_other_rules(self):
        stock, made = self.rule_asm("no-fpr-int-stores", [
            "no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge", "no-ubfm-narrowing",
            "no-mi-pl-conditions", "v1-width12-store-uops", "no-vreg-use-remat"], CONVERTED_STORES)
        self.assertIn("fcvtzs s0, s0 str h0, [x0] ret fcvtzs s0, s0 str s0, [x0, #4]", stock)   # in s0
        for earlier, patched in made:
            with self.subTest(earlier=earlier):
                self.assertIn("fcvtzs w8, s0 strh w8, [x0] ret fcvtzs w8, s0 str w8, [x0, #4]", patched)

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "ge-zero-for-gt-minus-one rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. "
                                      "wine)")
    def test_ge_zero_for_gt_minus_one_compares_with_zero_alone_and_after_other_rules(self):
        stock, made = self.rule_asm("ge-zero-for-gt-minus-one", [
            "no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge", "no-ubfm-narrowing",
            "no-mi-pl-conditions", "v1-width12-store-uops", "no-vreg-use-remat", "no-fpr-int-stores"],
            MINUS_ONE_COMPARES)
        self.assertIn("cmn w0, #1 csinv w0, w0, wzr, gt", stock)
        self.assertIn("cmp w0, #1 csel w0, w1, w2, lt", stock)
        for earlier, patched in made:
            with self.subTest(earlier=earlier):
                # x > -1 as x >= 0, tested with PL alone, GE after no-mi-pl-conditions
                self.assertIn("cmp w0, #0 csinv w0, w0, wzr, " + ("ge" if earlier else "pl"), patched)
                self.assertIn("cmp w0, #1 csel w0, w1, w2, lt", patched)     # x < 1 as before

    @unittest.skipUnless(PATCH_CLANG, "set ZKIT_TEST_PATCH_CLANG to an official clang release folder the "
                                      "v1-ldp-second-result-latency rule has a patch for (ZKIT_TEST_PATCH_RUNNER: e.g. "
                                      "wine)")
    def test_v1_ldp_second_result_latency_keeps_its_store_away_alone_and_after_other_rules(self):
        exe = "clang++.exe" if PATCH_RUNNER else "clang++"
        tune = ("-mcpu=cortex-a78c", "-mtune=cortex-x1")   # the Neoverse V1 model
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / exe
            clang.parent.mkdir()
            shutil.copyfile(Path(PATCH_CLANG) / "bin" / exe, clang)
            shutil.copymode(Path(PATCH_CLANG) / "bin" / exe, clang)
            source = Path(temp) / "pair.cpp"
            source.write_text(LOAD_PAIR, encoding="utf-8")
            stock = code_asm([*PATCH_RUNNER, str(clang)], source, *tune)
            self.assertIn("ldp d0, d1, [x1] str xzr, [x0, #8] str d1, [x0, #16] str wzr, [x0, #24] str d0, [x0]",
                          stock)                                          # d1's store right after the load
            for earlier in ([], ["no-large-offset-merge", "licm-cheap-copies", "no-successor-update-merge",
                                 "no-ubfm-narrowing", "no-mi-pl-conditions", "v1-width12-store-uops",
                                 "no-vreg-use-remat", "no-fpr-int-stores", "ge-zero-for-gt-minus-one"]):
                with self.subTest(earlier=earlier):
                    copy = build.patched_clang(clang, [], [*earlier, "v1-ldp-second-result-latency"])
                    self.assertIsNotNone(copy, f"no patch for this {exe}")
                    patched = code_asm([*PATCH_RUNNER, str(copy)], source, *tune)
                    self.assertIn("ldp d0, d1, [x1] str xzr, [x0, #8] str wzr, [x0, #24] str d0, [x0] "
                                  "str d1, [x0, #16]", patched)                  # d1's store last, as d0's would be
                    plain = build.patched_clang(clang, [], earlier) if earlier else clang
                    self.assertEqual(code_asm([*PATCH_RUNNER, str(copy)], source),     # the default model's:
                                     code_asm([*PATCH_RUNNER, str(plain)], source))   # as without the rule

    @unittest.skipUnless(OPTIMIZER_PATCH_CLANG, "set ZKIT_TEST_OPTIMIZER_PATCH_CLANG to an official clang release "
                                                "folder the no-ctor-evaluation rule has a patch for")
    def test_no_ctor_evaluation_keeps_the_static_initializer(self):
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / "clang++"
            clang.parent.mkdir()
            shutil.copyfile(Path(OPTIMIZER_PATCH_CLANG) / "bin" / "clang++", clang)
            shutil.copymode(Path(OPTIMIZER_PATCH_CLANG) / "bin" / "clang++", clang)
            source = Path(temp) / "init.cpp"
            source.write_text(STATIC_INIT, encoding="utf-8")
            copy = build.patched_clang(clang, [], ["no-ctor-evaluation"], "build.optimizer_patches")
            self.assertIsNotNone(copy, "no patch for this clang++")

            def ir(cc: Path) -> str:
                return subprocess.run([str(cc), "--target=aarch64-none-elf", "-O2", "-S", "-emit-llvm",
                                       str(source), "-o", "-"], check=True, capture_output=True, text=True).stdout
            stock, patched = ir(clang), ir(copy)
            self.assertIn("global %struct.Counter { i32 7 }", stock)   # evaluated: the store folded
            self.assertNotIn("_GLOBAL__sub_I_", stock)
            self.assertIn("_GLOBAL__sub_I_", patched)   # kept: the store stays code
            self.assertIn("store i32 7", patched)

    @unittest.skipUnless(OPTIMIZER_PATCH_CLANG, "set ZKIT_TEST_OPTIMIZER_PATCH_CLANG to an official clang release "
                                                "folder the ctor-evaluation-stops-at-invariant-start rule has a "
                                                "patch for")
    def test_ctor_evaluation_stops_at_invariant_start_keeps_only_that_units_initializer(self):
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / "clang++"
            clang.parent.mkdir()
            shutil.copyfile(Path(OPTIMIZER_PATCH_CLANG) / "bin" / "clang++", clang)
            shutil.copymode(Path(OPTIMIZER_PATCH_CLANG) / "bin" / "clang++", clang)
            copy = build.patched_clang(clang, [], ["ctor-evaluation-stops-at-invariant-start"],
                                       "build.optimizer_patches")
            self.assertIsNotNone(copy, "no patch for this clang++")

            def ir(cc: Path, text: str) -> str:
                source = Path(temp) / "init.cpp"
                source.write_text(text, encoding="utf-8")
                return subprocess.run([str(cc), "--target=aarch64-none-elf", "-O2", "-S", "-emit-llvm",
                                       str(source), "-o", "-"], check=True, capture_output=True, text=True).stdout
            for cc in (clang, copy):   # only stores: evaluated and folded, stock and patched
                with self.subTest(clang=cc.name):
                    plain = ir(cc, PLAIN_INIT)
                    self.assertIn("global %struct.Counter { i32 7 }", plain)
                    self.assertNotIn("_GLOBAL__sub_I_", plain)
            stock, patched = ir(clang, INVARIANT_INIT), ir(copy, INVARIANT_INIT)
            self.assertIn("global %struct.Counter { i32 7 }", stock)   # stock steps over llvm.invariant.start
            self.assertNotIn("_GLOBAL__sub_I_", stock)
            self.assertIn("_GLOBAL__sub_I_", patched)   # stopped there: every store of the unit stays code
            self.assertIn("global %struct.Counter zeroinitializer", patched)
            self.assertIn("store i32 7", patched)
            self.assertIn("store i32 9", patched)


if __name__ == "__main__":
    unittest.main()
