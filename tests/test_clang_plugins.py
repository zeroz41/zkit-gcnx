import support  # noqa: F401  (isolates config, cache and state)
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from zkit import build


def fake_patch(data: bytes, offset: int, new: bytes) -> dict:
    patched = data[:offset] + new + data[offset + len(new):]
    return {"sha256": hashlib.sha256(data).hexdigest(), "patched_sha256": hashlib.sha256(patched).hexdigest(),
            "edits": [{"offset": hex(offset), "old": data[offset:offset + len(new)].hex(), "new": new.hex()}]}


def write_plugin(root: Path, patches: list[dict] | None = None) -> str:
    """A project plugin's source at plugins/a_plugin.cpp and, with `patches`, its byte patches beside it; returns its path."""
    source = root / "plugins/a_plugin.cpp"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("// a plugin\n")
    if patches is not None:
        source.with_suffix(".patches.json").write_text(json.dumps({"patches": patches}), encoding="utf-8")
    return "plugins/a_plugin.cpp"


class ClangPluginTests(unittest.TestCase):
    def test_unknown_plugin_and_missing_headers_are_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            clang = Path(temp) / "bin" / "clang++"
            with self.assertRaisesRegex(ValueError, "build.clang_plugins: no .cpp file 'nope' in the project"):
                build.clang_plugin(Path(temp), clang, "nope")
            plugin = write_plugin(Path(temp))
            with self.assertRaisesRegex(ValueError, "has no LLVM headers"):
                build.clang_plugin(Path(temp), clang, plugin)

    def test_units_load_their_plugins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clang, plugin = root / "clang++", root / "build/tools/clang-plugins/p.so"
            clang.write_text("")
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(clang)}}),
                      "clang_plugins": ["plugins/a_plugin.cpp"], "extra_cflags": ["-DX"]}
            with mock.patch.object(build, "clang_plugin", return_value=plugin) as made:
                step = build._compile(root, config, "a.cpp", build.Layout("build/t"), {}, [])
            made.assert_called_once_with(root, clang, "plugins/a_plugin.cpp")
            self.assertEqual(step["flags"][-5:], ["-DX", "-Xclang", "-load", "-Xclang", plugin.as_posix()])
            self.assertIn("build/tools/clang-plugins/p.so", step["implicit"])

    def test_windows_compiles_with_the_patched_copy(self):
        data = b"MZ" + bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "win32"), \
                mock.patch.object(build, "clang_plugin") as made, \
                mock.patch.object(build, "plugin_patches", return_value=[fake_patch(data, 0x40, b"\xeb\x07")]):
            root = Path(temp)
            write_plugin(root)
            (root / "bin").mkdir()
            (root / "bin/clang++.exe").write_bytes(data)
            config = {**build.settings({"platform": "switch", "build": {"compiler": "bin/clang++"}}),
                      "clang_plugins": ["plugins/a_plugin.cpp"], "extra_cflags": ["-DX"]}
            found, notes = {}, []
            with mock.patch.object(build, "patched_clang", wraps=build.patched_clang) as patched:
                for unit in ("a.cpp", "b.cpp"):
                    step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
                    self.assertEqual(step["flags"][-1], "-DX")
            patched.assert_called_once()  # once per build, not per unit
            made.assert_not_called()
            self.assertEqual(notes, [])
            copy = root / "bin/clang++-a_plugin.exe"
            self.assertEqual(step["cc"], [str(copy)])
            self.assertEqual(step["implicit"], ["bin/clang++-a_plugin.exe"])
            self.assertEqual(copy.read_bytes(), data[:0x40] + b"\xeb\x07" + data[0x42:])
            self.assertEqual((root / "bin/clang++.exe").read_bytes(), data)  # the official one is left as it is

    def test_windows_without_a_patch_builds_without_plugins_and_says_so_once(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch("sys.platform", "win32"), \
                mock.patch.object(build, "clang_plugin") as made:
            root = Path(temp)
            write_plugin(root)
            (root / "clang++.exe").write_text("")
            config = {**build.settings({"platform": "switch", "build": {"compiler": str(root / "clang++")}}),
                      "clang_plugins": ["plugins/a_plugin.cpp"], "extra_cflags": ["-DX"]}
            found, notes = {}, []
            for unit in ("a.cpp", "b.cpp"):
                step = build._compile(root, config, unit, build.Layout("build/t"), found, notes)
                self.assertEqual(step["flags"][-1], "-DX")
            made.assert_not_called()
            self.assertEqual(len(notes), 1)
            self.assertIn("cannot load plugins, and the plugins have no patch for this clang++.exe", notes[0])
            self.assertIn(hashlib.sha256(b"").hexdigest(), notes[0])
            self.assertEqual(step["cc"], [str(root / "clang++.exe")])  # .exe left off in the project file

    def test_patched_clang_checks_the_binary_the_edits_and_the_result(self):
        data = bytes(range(256)) * 2
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clang = root / "clang.exe"
            clang.write_bytes(data)
            plugin = write_plugin(root)
            good = fake_patch(data, 0x10, b"\x90\x90")
            self.assertIsNone(build.patched_clang(root, clang, [plugin]))  # no patches beside it
            write_plugin(root, [])
            self.assertIsNone(build.patched_clang(root, clang, [plugin]))  # no patch for this binary
            with self.assertRaisesRegex(ValueError, "no .cpp file 'nope'"):
                build.patched_clang(root, clang, ["nope"])
            for wrong, message in (({**good, "edits": [{**good["edits"][0], "old": "0000"}]}, "does not fit"),
                                   ({**good, "edits": [{**good["edits"][0], "new": "90"}]}, "does not fit"),
                                   ({**good, "patched_sha256": "0" * 64}, "gave SHA-256")):
                write_plugin(root, [wrong])
                with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                    build.patched_clang(root, clang, [plugin])
            write_plugin(root, [good])
            copy = build.patched_clang(root, clang, [plugin])
            self.assertEqual(copy, root / "clang-a_plugin.exe")
            made = copy.stat().st_mtime_ns
            self.assertEqual(build.patched_clang(root, clang, [plugin]), copy)
            self.assertEqual(copy.stat().st_mtime_ns, made)  # a good copy is kept
            copy.write_bytes(data)
            build.patched_clang(root, clang, [plugin])
            self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), good["patched_sha256"])  # remade
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["clang-a_plugin.exe", "clang.exe", "plugins"])

    def test_macos_leaves_llvm_symbols_to_clang(self):
        for platform, expected in (("darwin", True), ("linux", False)):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as temp, \
                    mock.patch("sys.platform", platform), mock.patch.dict(os.environ, {"CXX": "c++"}), \
                    mock.patch.object(build.subprocess, "run") as run:
                clang = Path(temp) / "llvm/bin/clang++"
                plugin = write_plugin(Path(temp))
                config = Path(temp) / "llvm/include/llvm/Config/llvm-config.h"
                config.parent.mkdir(parents=True)
                config.write_text("#define LLVM_VERSION_MAJOR 3\n")
                run.return_value = subprocess.CompletedProcess([], 0, "", "")
                with mock.patch.object(Path, "replace"):
                    build.clang_plugin(Path(temp), clang, plugin)
                argv = run.call_args[0][0]
                self.assertEqual("dynamic_lookup" in argv and argv[argv.index("dynamic_lookup") - 1] == "-undefined",
                                 expected)

    def test_macos_builds_the_plugin_for_the_clang_architecture(self):
        # an x86-64 clang (Rosetta 2 on an Arm Mac) needs an x86-64 plugin; another format adds nothing
        for head, expected in ((b"\xcf\xfa\xed\xfe\x07\x00\x00\x01", ["-arch", "x86_64"]),
                               (b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01", ["-arch", "arm64"]),
                               (b"\x7fELF\x02\x01\x01\x00", [])):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as temp, \
                    mock.patch("sys.platform", "darwin"), mock.patch.dict(os.environ, {"CXX": "c++"}), \
                    mock.patch.object(build.subprocess, "run") as run:
                clang = Path(temp) / "llvm/bin/clang++"
                clang.parent.mkdir(parents=True)
                clang.write_bytes(head + bytes(24))
                plugin = write_plugin(Path(temp))
                config = Path(temp) / "llvm/include/llvm/Config/llvm-config.h"
                config.parent.mkdir(parents=True)
                config.write_text("#define LLVM_VERSION_MAJOR 3\n")
                run.return_value = subprocess.CompletedProcess([], 0, "", "")
                with mock.patch.object(Path, "replace"):
                    build.clang_plugin(Path(temp), clang, plugin)
                argv = run.call_args[0][0]
                self.assertEqual(argv[argv.index("-arch"):argv.index("-arch") + 2] if "-arch" in argv else [],
                                 expected)
