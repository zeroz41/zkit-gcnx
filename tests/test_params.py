"""Params: argument registers the original's callers fill and the compiled callers do not, on hand-assembled
AArch64 words and a stand-in object. No game assets."""
import support  # noqa: F401  (isolates config, cache and state)
import struct
import unittest
from types import SimpleNamespace

from zkit import params
from zkit.aarch64 import V
from zkit.elf import Relocation, Symbol
from zkit.platform import SWITCH_BASE

MOV_W1_5, MOV_W2_1, MOV_W0_0 = 0x528000A1, 0x52800022, 0x52800000
MOV_W0_W19 = 0x2A1303E0
FMOV_S0_1 = 0x1E2E1000                                                      # fmov s0, #1.0
STR_S0_SP = 0xBD0003E0                                                      # str s0, [sp]
BL, RET = 0x94000000, 0xD65F03C0
CBZ_W0_8 = 0x34000040                                                       # cbz w0, +8
TBZ_W2_8 = 0x36000042                                                       # tbz w2, #0, +8


def bl(offset: int) -> int:
    return BL | (offset // 4 & 0x3FFFFFF)


class CallSiteTests(unittest.TestCase):
    def sites(self, words):
        return params.call_sites(words, 0x1000, lambda i, w: 0x1000 + i * 4 + params._sign(w & 0x3FFFFFF, 26) * 4)

    def test_a_call_fills_what_its_block_writes_before_it(self):
        words = [MOV_W1_5, MOV_W2_1, FMOV_S0_1, bl(0x100), CBZ_W0_8, MOV_W0_W19, bl(0x200), RET]
        self.assertEqual(self.sites(words), [(0x110C, frozenset({1, 2, V})), (0x1218, frozenset({0}))])

    def test_a_register_read_again_before_the_call_is_a_temporary(self):
        words = [FMOV_S0_1, STR_S0_SP, MOV_W1_5, bl(0x100), RET]
        self.assertEqual(self.sites(words), [(0x110C, frozenset({1}))])

    def test_a_branch_target_starts_the_block(self):
        # mov w2, #1; mov w0, #0 (a later branch comes back here); bl; b back
        words = [MOV_W2_1, MOV_W0_0, bl(0x100), 0x14000000 | (-2 & 0x3FFFFFF), RET]
        self.assertEqual(self.sites(words), [(0x1108, frozenset({0}))])

    def test_a_call_the_namer_skips_is_left_out(self):
        self.assertEqual(params.call_sites([MOV_W0_0, BL, RET], 0, lambda i, w: None), [])


def calls(sites: int, filled: dict[int, int]) -> params.Calls:
    c = params.Calls()
    c.sites = sites
    c.filled.update(filled)
    return c


def table(**callers) -> dict:
    """{callee 0x2000: {caller: Calls}} from caller_<hex>=(sites, {register: filled})"""
    return {0x2000: {int(k.split("_")[1], 16): calls(*v) for k, v in callers.items()}}


class DisagreementTests(unittest.TestCase):
    def test_a_register_the_original_callers_pass_and_the_callee_reads_is_a_parameter_the_declaration_lacks(self):
        original = table(c_1000=(2, {0: 2, 2: 2}), c_1100=(1, {0: 1, 2: 1}), c_1200=(1, {0: 1, 2: 1}))
        ours = table(c_1000=(2, {0: 2}), c_1100=(1, {0: 1}), c_1200=(1, {0: 1}))
        found = params.disagreements(original, ours, lambda callee: {0, 2})
        self.assertEqual([(f["register"], f["kind"], f["callers"], f["original"], f["ours"]) for f in found],
                         [("x2", "lacks", [0x1000, 0x1100, 0x1200], [4, 4], [0, 4])])

    def test_an_unread_register_is_not_a_missing_parameter(self):
        original = table(c_1000=(1, {0: 1, 2: 1}), c_1100=(1, {0: 1, 2: 1}))
        ours = table(c_1000=(1, {0: 1}), c_1100=(1, {0: 1}))
        self.assertEqual(params.disagreements(original, ours, lambda callee: {0}), [])

    def test_one_caller_alone_or_a_minority_is_codegen(self):
        original = table(c_1000=(1, {0: 1}), c_1100=(1, {0: 1}), c_1200=(1, {0: 1}))
        ours = table(c_1000=(1, {}), c_1100=(1, {0: 1}), c_1200=(1, {0: 1}))    # one caller has x0 in place
        self.assertEqual(params.disagreements(original, ours, lambda callee: {0}), [])
        self.assertEqual(params.disagreements(table(c_1000=(1, {2: 1})), table(c_1000=(1, {})), lambda c: {2}), [])

    def test_callers_only_one_side_has_are_not_compared(self):
        original = table(c_1000=(1, {2: 1}), c_1100=(1, {2: 1}))
        ours = table(c_3000=(1, {}), c_3100=(1, {}))
        self.assertEqual(params.disagreements(original, ours, lambda callee: {2}), [])

    def test_a_register_only_the_compiled_callers_fill_and_the_original_never_reads_is_extra(self):
        original = table(c_1000=(1, {0: 1}), c_1100=(1, {0: 1}))
        ours = table(c_1000=(1, {0: 1, V + 1: 1}), c_1100=(1, {0: 1, V + 1: 1}))
        found = params.disagreements(original, ours, lambda callee: {0})
        self.assertEqual([(f["register"], f["kind"]) for f in found], [("v1", "extra")])


class ObjectTests(unittest.TestCase):
    def test_calls_of_a_compiled_object_resolve_through_its_relocations(self):
        code = struct.pack("<4I", MOV_W0_0, MOV_W2_1, BL, RET)
        text = SimpleNamespace(flags=0x6)
        symbols = [Symbol(0, "", 0, 0, "notype", "local", 0),
                   Symbol(1, "_Z6callerv", 0, len(code), "func", "global", 1),
                   Symbol(2, "_Z6calleeii", 0, 0, "notype", "global", 0),
                   Symbol(3, "_Z5otherv", 0, 0, "notype", "global", 0)]
        elf = SimpleNamespace(sections=[None, text], symbols=symbols, functions=lambda: {"_Z6callerv": symbols[1]},
                              data=lambda section: code,
                              relocations=lambda section: [Relocation(8, params.R_AARCH64_CALL26, 2, 0)])
        ours = {}
        self.assertEqual(params._object_calls(elf, {"_Z6callerv": 0x1000, "_Z6calleeii": 0x2000}, ours), (1, 0))
        self.assertEqual(list(ours[0x2000]), [0x1000])
        self.assertEqual((ours[0x2000][0x1000].sites, dict(ours[0x2000][0x1000].filled)), (1, {0: 1, 2: 1}))
        ours = {}
        self.assertEqual(params._object_calls(elf, {"_Z6callerv": 0x1000}, ours), (1, 1))      # callee unnamed
        self.assertEqual(ours, {})


class ReportTests(unittest.TestCase):
    def test_the_main_modules_functions_come_from_the_report_by_module_address(self):
        function = lambda name, address, size, match: {"name": name, "size": str(size), "fuzzy_match_percent": match,
                                                       "metadata": {"virtual_address": str(address)}}
        report = {"units": [
            {"name": "a", "metadata": {}, "functions": [function("_Z1fv", SWITCH_BASE + 0x1000, 8, 100.0),
                                                        function("_Z1gv", SWITCH_BASE + 0x2000, 6, None)]},
            {"name": "r", "metadata": {"module_id": 1}, "functions": [function("_Z1hv", 0x100, 8, 50.0)]}]}
        rows = params._functions(report, SimpleNamespace(base=SWITCH_BASE), None)
        self.assertEqual(rows, {0x1000: {"name": "_Z1fv", "size": 8, "demangled": None, "match": 100.0}})


if __name__ == "__main__":
    unittest.main()
