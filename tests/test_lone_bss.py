import support  # noqa: F401  (isolates config, cache and state)
import json
import tempfile
import unittest
from pathlib import Path

from zkit import delink, progress

NOBITS = 8


def obj(path: Path, sections: list[tuple[str, int]], symbols: list[tuple[str, str, int, int]]) -> Path:
    """A relocatable AArch64 object with zero-initialized sections (name, size) and object symbols
    (name, section, value, size)."""
    rows = [{"name": n, "section": s, "value": v, "size": z, "kind": "object", "bind": "global", "address": 0}
            for n, s, v, z in symbols]
    delink.write_object(delink.AARCH64, [(name, NOBITS, size, 8) for name, size in sections], rows, {}, path)
    return path


def report(path: Path, percent: float | None) -> Path:
    section = {"name": ".bss", "size": "8", "metadata": {"virtual_address": "4096"}}
    if percent is not None:
        section["fuzzy_match_percent"] = percent
    unit = {"name": "u", "sections": [section], "measures": {"total_data": "8"}}
    path.write_text(json.dumps({"units": [unit], "measures": {}}), encoding="utf-8")
    return path


class LoneBssTests(unittest.TestCase):
    def test_lone_section_scores_as_paired(self):
        """One per-symbol `.bss.<symbol>` in the compiled object: objdiff does not combine it into `.bss`, so the
        report leaves the target's `.bss` at 0; laid out alike, it is scored 100 and counted as matched data."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = obj(root / "t.o", [(".bss", 8)], [("guard", ".bss", 0, 8)])
            base = obj(root / "b.o", [(".bss.guard", 8)], [("guard", ".bss.guard", 0, 8)])
            self.assertEqual(progress.lone_bss_score(target, base, ".bss"), 100.0)
            path = report(root / "r.json", None)
            self.assertTrue(progress.apply_link(path, [], objects={"u": (target, base)}))
            unit = progress.load(path)["units"][0]
            self.assertEqual(unit["sections"][0]["fuzzy_match_percent"], 100.0)
            self.assertEqual(unit["measures"]["matched_data"], "8")
            self.assertFalse(progress.apply_link(path, [], objects={"u": (target, base)}))   # once only

    def test_other_layouts_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = obj(root / "t.o", [(".bss", 8)], [("guard", ".bss", 0, 8)])
            wider = obj(root / "w.o", [(".bss.guard", 16)], [("guard", ".bss.guard", 0, 16)])
            self.assertIsNone(progress.lone_bss_score(target, wider, ".bss"))          # sizes differ
            two = obj(root / "2.o", [(".bss.a", 8), (".bss.guard", 8)],
                      [("a", ".bss.a", 0, 8), ("guard", ".bss.guard", 0, 8)])
            self.assertIsNone(progress.lone_bss_score(target, two, ".bss"))            # objdiff combines these
            same = obj(root / "s.o", [(".bss", 8)], [("guard", ".bss", 0, 8)])
            self.assertIsNone(progress.lone_bss_score(target, same, ".bss"))           # objdiff pairs by name
            path = report(root / "r.json", None)
            progress.apply_link(path, [], objects={"u": (target, wider)})
            unit = progress.load(path)["units"][0]
            self.assertNotIn("fuzzy_match_percent", unit["sections"][0])
            self.assertEqual(unit["measures"].get("matched_data", "0"), "0")


if __name__ == "__main__":
    unittest.main()
