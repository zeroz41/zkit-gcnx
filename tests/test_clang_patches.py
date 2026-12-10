import support  # noqa: F401  (isolates config, cache and state)
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from zkit import build



def write_rule(root: Path, name: str, patches: list[dict]) -> str:
    """A project rule file at `name` (a path from the project root) holding `patches`; returns `name`."""
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(json.dumps({"about": ["a rule"], "patches": patches}), encoding="utf-8")
    return name


def fake_patch(data: bytes, offset: int, new: bytes) -> dict:
    patched = data[:offset] + new + data[offset + len(new):]
    return {"sha256": hashlib.sha256(data).hexdigest(), "patched_sha256": hashlib.sha256(patched).hexdigest(),
            "edits": [{"offset": hex(offset), "old": data[offset:offset + len(new)].hex(), "new": new.hex()}]}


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
                          "clang_patches": ["rules/first_rule.json"], "extra_cflags": ["-DX"]}
                found, notes = {}, []
                with mock.patch.object(build, "patched_clang", wraps=build.patched_clang) as patched:
                    for unit in ("a.cpp", "b.cpp"):
                        step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
                        self.assertEqual(step["flags"][-1], "-DX")
                patched.assert_called_once()  # once per build, not per unit
                made.assert_not_called()
                self.assertEqual(notes, [])
                copy = root / "bin" / exe.replace("clang++", "clang++-first_rule")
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
            rule = write_rule(root, "rules/first_rule.json", [fake_patch(b"another clang", 0, b"x")])
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                      "clang_patches": [rule], "extra_cflags": []}
            found, notes = {}, []
            for unit in ("a.cpp", "b.cpp"):
                step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
            self.assertEqual(len(notes), 1)
            self.assertIn("the rules have no patch for this clang++", notes[0])
            self.assertIn("build.clang_patches (rules/first_rule.json)", notes[0])
            self.assertIn(hashlib.sha256(b"").hexdigest(), notes[0])
            self.assertEqual(step["cc"], [str(root / "clang++")])

    def test_windows_applies_plugin_patches_then_rules_in_one_copy(self):
        data = bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "win32"), \
                mock.patch.object(build, "clang_plugin") as made:
            root = Path(temp)
            (root / "plugins").mkdir()
            (root / "plugins" / "a_plugin.cpp").write_text("// a plugin")
            (root / "clang++.exe").write_bytes(data)
            first = fake_patch(data, 0x10, b"\xeb\x07")
            once = data[:0x10] + b"\xeb\x07" + data[0x12:]
            second = fake_patch(once, 0x80, b"\x66\x90")
            with mock.patch.object(build, "plugin_patches", return_value=[first]), \
                    mock.patch.object(build, "clang_patches", return_value=[second]):
                config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                          "clang_plugins": ["plugins/a_plugin.cpp"], "clang_patches": ["rules/first_rule.json"],
                          "extra_cflags": []}
                notes = []
                step = build._compile(root, config, "a.cpp", build.Layout("build/t"), {}, notes)
            made.assert_not_called()
            self.assertEqual(notes, [])
            copy = root / "clang++-a_plugin+first_rule.exe"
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
                      "clang_plugins": ["plugins/a_plugin.cpp"], "clang_patches": ["rules/first_rule.json"],
                      "extra_cflags": []}
            step = build._compile(root, config, "a.cpp", build.Layout("build/t"), {}, [])
            copy = root / "clang++-first_rule"
            self.assertEqual(step["cc"], [str(copy)])
            made.assert_called_once_with(root, root / "clang++", "plugins/a_plugin.cpp")  # built against the official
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
                      "optimizer_patches": ["rules/opt_rule.json"], "extra_cflags": []}
            found, notes = {}, []
            with mock.patch.object(build, "patched_clang", wraps=build.patched_clang) as patched:
                for unit in ("a.cpp", "b.cpp"):
                    step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
            patched.assert_called_once_with(root, root / "opt" / "clang++", [], ["rules/opt_rule.json"],
                                            "build.optimizer_patches")
            self.assertEqual(notes, [])
            copy = root / "opt" / "clang++-opt_rule"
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
            rule = write_rule(root, "rules/opt_rule.json", [fake_patch(b"another clang", 0, b"x")])
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++"),
                                                                        "optimizer": str(root / "clang++")}}),
                      "optimizer_patches": [rule], "extra_cflags": []}
            found, notes = {}, []
            for unit in ("a.cpp", "b.cpp"):
                step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
            self.assertEqual(len(notes), 1)
            self.assertIn("build.optimizer_patches (rules/opt_rule.json)", notes[0])
            self.assertIn(hashlib.sha256(b"").hexdigest(), notes[0])
            self.assertEqual(step["cc"], [str(root / "clang++")])

    def test_optimizer_patches_may_be_set_per_unit(self):
        config = build.settings({"platform": "switch", "build": {
            "compiler": "clang++", "optimizer": "clang++",
            "units": {"lib/*": {"optimizer_patches": ["rules/opt_rule.json"]}}}})
        self.assertEqual(build.unit_settings(config, "lib/a.cpp")["optimizer_patches"], ["rules/opt_rule.json"])
        self.assertFalse(build.unit_settings(config, "game/a.cpp").get("optimizer_patches"))

    def test_a_rule_is_a_file_in_the_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clang = root / "clang"
            clang.write_bytes(b"x")
            (root / "rules").mkdir()
            (root / "rules" / "named.txt").write_text("{}")
            for name in ("nope", "rules/missing.json", "rules/named.txt"):
                with self.subTest(name=name), self.assertRaisesRegex(
                        ValueError, f"build.clang_patches: no .json file '{name}' in the project"):
                    build.patched_clang(root, clang, [], [name])
            with self.assertRaisesRegex(ValueError, "build.optimizer_patches: no .json file 'nope'"):
                build.patched_clang(root, clang, [], ["nope"], "build.optimizer_patches")
            with self.assertRaisesRegex(ValueError, "build.clang_plugins: no .cpp file 'rules/named.txt'"):
                build.patched_clang(root, clang, ["rules/named.txt"])

    def test_a_copy_named_by_a_long_list_of_rules_still_fits_a_file_name(self):
        data = bytes(range(256)) * 2
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clang = root / "clang++.exe"
            clang.write_bytes(data)
            rules, current = [], data
            for index in range(13):
                patch = fake_patch(current, 0x10 + 2 * index, b"\x66\x90")
                rules.append(write_rule(root, f"rules/a_rather_long_rule_name_number_{index:02}.json", [patch]))
                current = current[:0x10 + 2 * index] + b"\x66\x90" + current[0x12 + 2 * index:]
            joined = "+".join(Path(rule).stem for rule in rules)
            self.assertGreater(len(f"clang++-{joined}.exe"), build.NAME_MAX)
            copy = build.patched_clang(root, clang, [], rules)
            digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
            self.assertEqual(copy, root / f"clang++-13rules_{digest}.exe")
            self.assertEqual(copy.read_bytes(), current)
            self.assertEqual(build.patched_clang(root, clang, [], rules[:2]),
                             root / "clang++-a_rather_long_rule_name_number_00+a_rather_long_rule_name_number_01.exe")

    def test_a_patch_may_take_another_patchs_edits(self):
        edits = [{"offset": "0x10", "old": "1011", "new": "6690", "why": "a nop"}]
        patches = [{"release": "official", "sha256": "a" * 64, "patched_sha256": "b" * 64, "edits": edits},
                   {"release": "after another rule", "sha256": "c" * 64, "patched_sha256": "d" * 64,
                    "edits_as": "a" * 64}]
        with tempfile.TemporaryDirectory() as temp:
            rule = write_rule(Path(temp), "rules/some_rule.json", patches)
            first, second = build.clang_patches(Path(temp), rule)
            self.assertEqual(first, patches[0])
            self.assertEqual(second["edits"], edits)
            self.assertEqual((second["sha256"], second["patched_sha256"]), ("c" * 64, "d" * 64))

    def test_patched_clang_checks_the_binary_the_edits_and_the_result(self):
        data = bytes(range(256)) * 2
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clang = root / "clang"
            clang.write_bytes(data)
            good = fake_patch(data, 0x10, b"\x66\x90")
            rule = write_rule(root, "rules/first_rule.json", [])
            self.assertIsNone(build.patched_clang(root, clang, [], [rule]))
            for wrong, message in (({**good, "edits": [{**good["edits"][0], "old": "0000"}]}, "does not fit"),
                                   ({**good, "patched_sha256": "0" * 64}, "gave SHA-256")):
                write_rule(root, rule, [wrong])
                with self.subTest(message=message), \
                        self.assertRaisesRegex(ValueError, f"build.clang_patches: .*{message}"):
                    build.patched_clang(root, clang, [], [rule])
            write_rule(root, rule, [good])
            copy = build.patched_clang(root, clang, [], [rule])
            self.assertEqual(copy, root / "clang-first_rule")
            self.assertEqual(copy.stat().st_mode, clang.stat().st_mode)
            self.assertEqual(copy.read_bytes(), data[:0x10] + b"\x66\x90" + data[0x12:])
