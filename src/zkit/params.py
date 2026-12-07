"""Parameters a decomp's declarations lack, or have and the original lacks, read from call sites (Switch).

A call passes its arguments in x0-x7 and v0-v7 (AAPCS64), written by the code just before the `bl`. A caller the
decomp has compiled is compared with itself in the original: its calls to one function, there and here. When at nearly
every call (`PASSED`) the original fills an argument register the compiled caller almost never fills (`MISSED`), in
most of the callers both have (`PASSED` of them, at least `MINIMUM_CALLERS`), and the original function reads that
register before writing it (`aarch64.argument_reads`), the declaration lacks a parameter: an update added one, or the
callers pass it as another type. The reverse, compiled callers filling a register the original's never fill and the
function never reads, is a parameter the declaration has and the original lacks. One caller alone is codegen (a
value already in place); every caller of a wrong declaration misses, so one header change moves all of them.

A call fills the argument registers some instruction writes between it and the start of its block (a branch,
another call, or the target of a branch), at most `WINDOW` instructions back, and nothing reads again before the
call: a value written and then stored or used is the caller's temporary. The original's callees are the `bl`
targets; the compiled objects' are their call relocations, named by the project's symbols.
"""

from __future__ import annotations

import collections
import struct
from typing import Any, Callable

from .aarch64 import V, _sign, argument_reads, register_use

WINDOW = 16
PASSED, MISSED = 0.8, 0.2
MINIMUM_CALLERS = 2                   # callers that must disagree: one alone is its own codegen
ARGUMENTS = frozenset(range(8)) | frozenset(range(V, V + 8))
R_AARCH64_JUMP26, R_AARCH64_CALL26 = 282, 283


def _local_target(word: int, site: int) -> int | None:
    if word & 0xFC000000 == 0x14000000:                                      # b
        return site + _sign(word & 0x3FFFFFF, 26) * 4
    if word & 0xFF000010 == 0x54000000 or word & 0x7E000000 == 0x34000000:   # b.cond, cbz, cbnz
        return site + _sign(word >> 5 & 0x7FFFF, 19) * 4
    if word & 0x7E000000 == 0x36000000:                                      # tbz, tbnz
        return site + _sign(word >> 5 & 0x3FFF, 14) * 4
    return None


def _ends_block(word: int) -> bool:
    return (word & 0x7C000000 == 0x14000000                                  # b, bl
            or word & 0xFF000010 == 0x54000000                               # b.cond
            or word & 0x7C000000 == 0x34000000                               # cbz, cbnz, tbz, tbnz
            or word & 0xFE000000 == 0xD6000000)                              # br, blr, ret


def call_sites(words: list[int], start: int, callee_at: Callable[[int, int], Any]) -> list[tuple[Any, frozenset]]:
    """(callee, argument registers the call fills) for every `bl` of a function; `callee_at(index, word)` names
    the callee, None to skip the call."""
    leaders = set()
    for index, word in enumerate(words):
        target = _local_target(word, start + index * 4)
        if target is not None and start <= target < start + len(words) * 4:
            leaders.add((target - start) // 4)
    out = []
    for index, word in enumerate(words):
        if word & 0xFC000000 != 0x94000000:
            continue
        callee = callee_at(index, word)
        if callee is None:
            continue
        filled: set[int] = set()
        written: set[int] = set()
        consumed: set[int] = set()
        for j in range(index - 1, max(-1, index - 1 - WINDOW), -1):
            if _ends_block(words[j]):
                break
            reads, writes = register_use(words[j])
            filled |= ARGUMENTS.intersection(writes) - written - consumed
            written.update(writes)
            consumed.update(reads)
            if j in leaders:                                                 # a branch comes in here: what runs
                break                                                        # before it may not reach the call
        out.append((callee, frozenset(filled)))
    return out


class Calls:
    """Calls of one function by one caller: how many, and how many fill each argument register."""
    __slots__ = ("sites", "filled")

    def __init__(self) -> None:
        self.sites = 0
        self.filled: collections.Counter = collections.Counter()

    def add(self, filled: frozenset) -> None:
        self.sites += 1
        self.filled.update(filled)

    def rate(self, register: int) -> float:
        return self.filled[register] / self.sites


def record(table: dict, callee, caller, filled: frozenset) -> None:
    table.setdefault(callee, {}).setdefault(caller, Calls()).add(filled)


def register_name(register: int) -> str:
    return f"v{register - V}" if register >= V else f"x{register}"


def disagreements(original: dict, ours: dict, reads: Callable[[int], set[int]]) -> list[dict]:
    """Callee and argument register where the callers the original and the compiled objects share disagree
    ({callee: {caller: Calls}} each side), each direction confirmed by whether the original callee reads the register
    (`reads(callee)`)."""
    out = []
    for callee, theirs in original.items():
        mine = ours.get(callee, {})
        shared = sorted(set(theirs) & set(mine), key=str)
        if len(shared) < MINIMUM_CALLERS:
            continue
        for register in sorted({r for c in shared for r in (*theirs[c].filled, *mine[c].filled)}):
            lacks = [c for c in shared if theirs[c].rate(register) >= PASSED and mine[c].rate(register) <= MISSED]
            extra = [c for c in shared if mine[c].rate(register) >= PASSED and theirs[c].rate(register) <= MISSED]
            for kind, callers in (("lacks", lacks), ("extra", extra)):
                if (len(callers) < max(MINIMUM_CALLERS, PASSED * len(shared))
                        or (register in reads(callee)) != (kind == "lacks")):
                    continue
                out.append({"callee": callee, "register": register_name(register), "kind": kind,
                            "shared_callers": len(shared), "callers": callers,
                            "original": [sum(theirs[c].filled[register] for c in shared),
                                         sum(theirs[c].sites for c in shared)],
                            "ours": [sum(mine[c].filled[register] for c in shared),
                                     sum(mine[c].sites for c in shared)]})
    return out


def _object_calls(elf, by_name: dict[str, int], ours: dict) -> tuple[int, int]:
    """Add a compiled object's calls to `ours`: (calls, calls to a function the symbols do not name)."""
    from .elf import SHF_EXECINSTR
    at = {(s.section, s.value): s.name for s in elf.symbols if s.kind == "func"}
    calls = unresolved = 0
    for symbol in elf.functions().values():
        section = elf.sections[symbol.section]
        if not section.flags & SHF_EXECINSTR or symbol.size < 4:
            continue
        code = elf.data(section)[symbol.value:symbol.value + symbol.size]
        words = list(struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4]))
        names = {}
        for reloc in elf.relocations(section):
            if reloc.type in (R_AARCH64_CALL26, R_AARCH64_JUMP26):
                target = elf.symbols[reloc.symbol]
                names[reloc.offset] = (target.name if target.kind != "section"
                                       else at.get((target.section, reloc.addend)))
        caller = by_name.get(symbol.name, symbol.name)

        def callee_at(index: int, _word: int, base=symbol.value, names=names):
            nonlocal calls, unresolved
            calls += 1
            address = by_name.get(names.get(base + index * 4) or "")
            unresolved += address is None
            return address

        for callee, filled in call_sites(words, symbol.value, callee_at):
            record(ours, callee, caller, filled)
    return calls, unresolved


def _functions(report: dict, platform, module: str | None) -> dict[int, dict]:
    """The main module's functions in a report by address: name, size, demangled name, match."""
    from .index import is_dol_unit
    rows: dict[int, dict] = {}
    for unit in report.get("units", []):
        if not is_dol_unit(unit.get("metadata") or {}, module):
            continue
        for function in unit.get("functions") or []:
            info = function.get("metadata") or {}
            size = int(function.get("size", 0))
            if info.get("virtual_address") is None or not size or size % 4:
                continue
            address = int(info["virtual_address"])
            if platform.base and address >= platform.base:
                address -= platform.base
            rows.setdefault(address, {"name": function["name"], "size": size, "demangled": info.get("demangled_name"),
                                      "match": function.get("fuzzy_match_percent")})
    return rows


def find(project, target: str, limit: int = 40) -> dict[str, Any]:
    from . import objects
    from .elf import Elf
    from .inspect_dol import _dol
    from .platform import for_target
    from .progress import load, report_path
    config = project.target(target)
    platform = for_target(config)
    if platform.name != "switch":
        raise ValueError("zkit params reads AArch64 argument registers: Switch targets only")
    image = _dol(project, target)
    # The report of the tree being read (a worktree's own), not the index: its names are the ones its objects call.
    report = report_path(project, target)
    if not report.is_file():
        raise ValueError(f"No report at {report}: build first (params compares the built objects with the original)")
    rows = _functions(load(report), platform, config.get("module"))
    by_name = {r["name"]: a for a, r in rows.items()}
    words_of: dict[int, list[int]] = {}

    def words(address: int) -> list[int]:
        if address not in words_of:
            try:
                words_of[address] = platform.words(image, address, rows[address]["size"])
            except (ValueError, KeyError):
                words_of[address] = []
        return words_of[address]

    original: dict = {}
    original_calls = 0
    for address in rows:
        found = call_sites(words(address), address,
                           lambda i, w, a=address: a + i * 4 + _sign(w & 0x3FFFFFF, 26) * 4)
        words_of.pop(address, None)
        original_calls += len(found)
        for callee, filled in found:
            record(original, callee, address, filled)

    ours: dict = {}
    root = project.root(project.target(target)["repository"])
    our_calls = unresolved = built = 0
    for unit in objects.objdiff_units(project, target).values():
        path = root / unit["base_path"] if unit.get("base_path") else None
        if path is None or not path.is_file():
            continue
        built += 1
        calls, missing = _object_calls(Elf.load(path), by_name, ours)
        our_calls, unresolved = our_calls + calls, unresolved + missing

    reads: dict[int, set[int]] = {}

    def read(callee: int) -> set[int]:
        if callee not in reads:
            reads[callee] = argument_reads(words(callee), callee) if callee in rows else set()
        return reads[callee]

    findings = []
    for row in disagreements(original, ours, read):
        callee = rows.get(row["callee"], {})
        callers = [rows[c]["match"] if c in rows else None for c in row.pop("callers")]
        findings.append({**row, "callee": f"0x{row['callee']:X}", "name": callee.get("demangled") or callee.get("name"),
                         "match": callee.get("match"), "disagreeing_callers": len(callers),
                         "near_miss_callers": sum(m is not None and 90 <= m < 100 for m in callers)})
    findings.sort(key=lambda f: (f["kind"] != "lacks", -f["disagreeing_callers"], -f["near_miss_callers"]))
    return {"target": target, "objects": built, "original_calls": original_calls, "our_calls": our_calls,
            "our_unresolved_calls": unresolved, "count": len(findings),
            "findings": findings[:limit] if limit else findings}


def text(data: dict) -> str:
    lines = [f"{data['target']}: {data['original_calls']:,} original calls, {data['our_calls']:,} compiled calls in "
             f"{data['objects']} objects ({data['our_unresolved_calls']:,} to functions the symbols do not name); "
             f"{data['count']} disagreement(s)"]
    for f in data["findings"]:
        match = "unmatched" if f["match"] is None else f"{f['match']:.1f}%"
        what = ("the original reads it: an argument the declaration lacks (a parameter, or a by-value type the "
                "original passes in more registers)" if f["kind"] == "lacks" else
                "the original never reads it: an argument the original lacks")
        lines.append(f"  {f['callee']} {f['name']} [{match}]: {f['register']} filled by {f['original'][0]}/"
                     f"{f['original'][1]} original calls, {f['ours'][0]}/{f['ours'][1]} compiled, "
                     f"{f['disagreeing_callers']} of {f['shared_callers']} shared callers disagree "
                     f"({f['near_miss_callers']} near-miss); {what}")
    return "\n".join(lines)
