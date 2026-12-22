"""Fold split units that are one source file: plan the folds the original's evidence proposes, merge the parts'
sources into one candidate and check it with the unit's own compile command, then apply the folds that hold to the
splits, the sources and the project's unit lists, rebuild once and keep only the folds the build proves.

A fold is right when two adjacent units hold one file's data: a literal pool, a static, a switch table, an inline
copy, a class table (`units --check`). Every unit whose code lies between two parts of a fold is part of it too: a
file's code is contiguous in the link. Three things say two units are two files whatever data they share, and a group
carrying one is never applied: a pooled constant present in two parts (a compiler pools a literal once per file), two
static initializers (one per file), and padding no object explains between two parts' data (one file's data is
packed).

Merging keeps each part's text verbatim where it can: the first part's includes extended by the others', the later
parts' leading includes and their items the earlier parts already define cut. A unit built with deferred inlining
(`-inline ...,deferred`) emits its functions last to first, so its merge is written in that order. A declaration the
merge makes conflict (a part's private prototype of a function another part defines) is dropped and the compile
retried. The merge compiles under the folded unit's own file name: a static initializer is named after the file.

Applying writes the splits (the union of the parts' ranges, extended over adjacent data no unit claims that only the
group's code uses, as far as the checked merge emits it: never over an object the merge only references, which the
link would then lose), the merged source in place of the parts' files, and the project's `fold` settings:
`unit_lists` (a list of units, such as the linked ones, where the folded unit takes the first part's line when every
part was listed) and `unit_settings` (files whose one-line entries name a unit's build flags: the flags' part's entry
is renamed, the others dropped). One rebuild proves the batch. A build that fails on a fold (its paths, an object of
its extension, an address at its ends, or where the linked image starts to differ from the original inside its
range: the first differing byte, or the gap where the linked ELF's symbols start to move) sets that fold aside and rebuilds; a fold that lost a matched function, lost matched data, or whose parts
were all complete (linked) but is not complete and exact itself is undone and the rest rebuilt.
"""

from __future__ import annotations

import collections
import contextlib
import json
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

SECTION_ORDER = (".init", ".text", ".ctors", ".dtors", "extab", "extabindex", ".rodata", ".data", ".bss", ".sdata",
                 ".sbss", ".sdata2", ".sbss2")
PLACEHOLDER = re.compile(r"(^|_)[0-9A-Fa-f]{8}$|^(auto|text|file|unk|data|rodata|bss|sdata2?|sbss2?)_")
_RANGE = re.compile(r"^(?P<indent>\s+)(?P<section>[.\w$]+)(?P<pad>\s+)start:0x(?P<start>[0-9A-Fa-f]+)"
                    r"\s+end:0x(?P<end>[0-9A-Fa-f]+)(?P<rest>.*)$")
_HEADER = re.compile(r"^(?P<unit>\S[^:]*):(?P<attrs>.*)$")
SOURCE_SUFFIXES = (".c", ".cpp", ".cp", ".cc", ".cxx", ".C")


class FoldError(ValueError):
    pass


# Splits text

@dataclass
class Stanza:
    unit: str
    header: str                     # the unit's line as written (attributes kept)
    start: int                      # line index of the header
    end: int                        # line index after the stanza's last range line
    ranges: dict[str, tuple[int, int]] = field(default_factory=dict)
    indent: str = "\t"


def stanzas(text: str) -> list[Stanza]:
    """The units of a splits.txt in file order, with the lines each occupies."""
    lines = text.split("\n")
    out: list[Stanza] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        match = _HEADER.match(line) if line and not line[0].isspace() and not line.startswith("//") else None
        if not match or match["unit"] == "Sections":
            i += 1
            continue
        stanza = Stanza(match["unit"], line, i, i + 1)
        j = i + 1
        while j < len(lines) and lines[j][:1].isspace() and lines[j].strip():
            found = _RANGE.match(lines[j])
            if found:
                stanza.ranges[found["section"]] = (int(found["start"], 16), int(found["end"], 16))
                stanza.indent = found["indent"]
            j += 1
        stanza.end = j
        out.append(stanza)
        i = j
    return out


def _section_key(section: str) -> tuple[int, str]:
    return (SECTION_ORDER.index(section) if section in SECTION_ORDER else len(SECTION_ORDER), section)


def union(parts: list[Stanza], extend: dict[str, tuple[int, int]] | None = None) -> dict[str, tuple[int, int]]:
    """Each section's range covering every part's (and `extend`'s)."""
    out: dict[str, tuple[int, int]] = {}
    for part in parts:
        for section, (lo, hi) in part.ranges.items():
            a, b = out.get(section, (lo, hi))
            out[section] = (min(a, lo), max(b, hi))
    for section, (lo, hi) in (extend or {}).items():
        a, b = out.get(section, (lo, hi))
        out[section] = (min(a, lo), max(b, hi))
    return out


def fold_text(text: str, parts: list[str], into: str, extend: dict[str, tuple[int, int]] | None = None) -> str:
    """splits.txt text with `parts` replaced by one unit `into` holding the union of their ranges, written where the
    first part was. Refuses when another unit claims anything inside the union."""
    all_stanzas = stanzas(text)
    mine = [s for s in all_stanzas if s.unit in parts]
    if len(mine) != len(set(parts)):
        missing = sorted(set(parts) - {s.unit for s in mine})
        raise FoldError(f"the splits have no unit {', '.join(missing)}")
    ranges = union(mine, extend)
    for other in all_stanzas:
        if other.unit in parts:
            continue
        for section, (a, b) in other.ranges.items():
            if section in ranges and a < ranges[section][1] and b > ranges[section][0]:
                raise FoldError(f"{other.unit} claims {section} 0x{a:08X}-0x{b:08X} inside the folded range")
    keep = next((s for s in mine if s.unit == into), mine[0])
    header = into + ":" + _HEADER.match(keep.header)["attrs"]
    width = max(len(s) for s in ranges) + 1 if ranges else 0
    body = [header] + [f"{keep.indent}{s:<{max(width, 11)}} start:0x{ranges[s][0]:08X} end:0x{ranges[s][1]:08X}"
                       for s in sorted(ranges, key=_section_key)]
    lines = text.split("\n")
    drop: set[int] = set()
    for stanza in mine:
        drop.update(range(stanza.start, stanza.end))
        if stanza.end < len(lines) and not lines[stanza.end].strip():
            drop.add(stanza.end)
    first = min(s.start for s in mine)
    out: list[str] = []
    for i, line in enumerate(lines):
        if i == first:
            out += body + [""]
        if i not in drop:
            out.append(line)
    return "\n".join(out)


# Unit lists and settings

def fold_unit_list(text: str, parts: list[str], into: str, listed: bool) -> str:
    """A list of units (one per line): the parts' lines dropped; `into` written where the first was when `listed`."""
    lines = text.split("\n")
    at = next((i for i, line in enumerate(lines) if line.strip() in parts), None)
    out = [line for i, line in enumerate(lines) if line.strip() not in parts or (listed and i == at)]
    if listed and at is not None:
        index = sum(1 for i in range(at) if lines[i].strip() not in parts)
        out[index] = lines[at].replace(lines[at].strip(), into)
    return "\n".join(out)


def _entries(lines: list[str], unit: str) -> list[tuple[int, int]]:
    """(first, end) line spans of the one-line entries naming `unit` in quotes, comment lines just above included."""
    quoted = re.compile(r"""(["'])""" + re.escape(unit) + r"\1")
    spans = []
    for i, line in enumerate(lines):
        if quoted.search(line):
            code = re.sub(r"""(["']).*?\1""", "", line)
            if code.count("{") != code.count("}") or code.count("(") != code.count(")") \
                    or code.count("[") != code.count("]"):
                raise FoldError(f"the entry naming {unit} spans several lines: edit it by hand")
            j = i
            while j > 0 and lines[j - 1].lstrip().startswith(("#", "//")) and lines[j - 1].strip():
                j -= 1
            spans.append((j, i + 1))
    return spans


def fold_settings(text: str, parts: list[str], into: str, flags_of: str) -> str:
    """A settings file whose one-line entries name units in quotes: `flags_of`'s entries renamed to `into`, the other
    parts' entries dropped."""
    lines = text.split("\n")
    replace: dict[int, tuple[int, list[str]]] = {}
    for part in parts:
        for first, end in _entries(lines, part):
            block = lines[first:end]
            if part == flags_of:
                block[-1] = re.sub(r"""(["'])""" + re.escape(part) + r"\1", lambda m: m[1] + into + m[1], block[-1])
            replace[first] = (end, block if part == flags_of else [])
    out, i = [], 0
    while i < len(lines):
        if i in replace:
            end, block = replace[i]
            out += block
            i = end
        else:
            out.append(lines[i])
            i += 1
    return "\n".join(out)


# Source merge

def _code(line: str, state: dict) -> str:
    """`line` with strings, characters and comments blanked; state carries an open `/* */`."""
    out, i, in_comment = [], 0, state["c"]
    while i < len(line):
        if in_comment:
            j = line.find("*/", i)
            if j < 0:
                break
            i, in_comment = j + 2, False
            continue
        ch = line[i]
        if line.startswith("//", i):
            break
        if line.startswith("/*", i):
            in_comment, i = True, i + 2
            continue
        if ch in "\"'":
            j = i + 1
            while j < len(line) and line[j] != ch:
                j += 2 if line[j] == "\\" else 1
            out.append(ch + ch)
            i = j + 1
            continue
        out.append(ch)
        i += 1
    state["c"] = in_comment
    return "".join(out)


_WRAP = re.compile(r'^\s*(extern\s+"C(\+\+)?"|namespace(\s+\w+)?)\s*\{\s*(//.*)?$')


def items(text: str) -> list[dict]:
    """A file's top-level items with their leading comments: {kind, lines, wrap, start, code}. Kinds: pp (a
    preprocessor line), open/close (an `extern "C" {` or `namespace {` block), func, type, decl (a prototype or an
    extern), data."""
    lines = text.split("\n")
    out: list[dict] = []
    lead: list[str] = []
    current: list[str] | None = None
    body: list[str] = []
    depth = 0
    wraps: list[str] = []
    state = {"c": False}
    for number, line in enumerate(lines):
        in_comment = state["c"]
        code = _code(line, state)
        stripped = code.strip()
        if current is None:
            if in_comment or not stripped:
                if line.strip() or lead:
                    lead.append(line)
                continue
            if stripped.startswith("#"):
                out.append({"kind": "pp", "lines": lead + [line], "wrap": tuple(wraps), "start": number - len(lead)})
                lead = []
                continue
            if _WRAP.match(line):
                out.append({"kind": "open", "lines": lead + [line], "wrap": tuple(wraps), "start": number - len(lead)})
                wraps.append(line)
                lead = []
                continue
            if stripped == "}" and wraps:
                wraps.pop()
                out.append({"kind": "close", "lines": lead + [line], "wrap": tuple(wraps),
                            "start": number - len(lead)})
                lead = []
                continue
            current, lead, body = lead + [line], [], [code]
            depth = code.count("{") - code.count("}")
        else:
            current.append(line)
            body.append(code)
            depth += code.count("{") - code.count("}")
        if depth <= 0 and (stripped.endswith(";") or stripped.endswith("}")):
            flat = " ".join(body)
            out.append({"kind": _kind(flat), "lines": current, "wrap": tuple(wraps), "code": flat,
                        "start": number - len(current) + 1})
            current = None
    if current:
        out.append({"kind": "other", "lines": current, "wrap": tuple(wraps), "code": " ".join(body),
                    "start": len(lines) - len(current)})
    if lead:
        out.append({"kind": "other", "lines": lead, "wrap": tuple(wraps), "code": "", "start": len(lines) - len(lead)})
    return out


def _kind(flat: str) -> str:
    text = flat.strip()
    head = text.split("{")[0] if "{" in text else text
    if re.match(r"(template\s*<[^>]*>\s*)?(typedef|struct|class|union|enum)\b", text) \
            and not re.search(r"\)\s*(const\s*)?$", head.strip()) \
            and not re.match(r"(struct|class|union|enum)\s+\w+\s*\*?\s*\w+\s*(\[.*\])?\s*(=|;)", text):
        return "type"
    if "{" in text and "(" in head and ")" in head and "=" not in head.split("(")[0]:
        return "func"
    if text.endswith(";") and "(" in head and "=" not in head.split("(")[0] and "{" not in text:
        return "decl"
    if text.startswith("extern"):
        return "decl"
    return "data"


def _key(item: dict) -> str | None:
    """What makes two items one: an include's line, any other item's code with its spacing folded."""
    if item["kind"] == "pp":
        line = item["lines"][-1].strip()
        return line if line.startswith("#include") else None
    if item["kind"] in ("open", "close"):
        return None
    return re.sub(r"\s+", " ", item.get("code", "")).strip() or None


def _emit(seq: list[dict]) -> str:
    """Items back to text, reopening their `extern "C"` and namespace blocks as needed."""
    out: list[str] = []
    opened: tuple = ()
    for item in seq:
        if item["kind"] in ("open", "close"):
            continue
        wrap = item["wrap"]
        if wrap != opened:
            k = 0
            while k < min(len(wrap), len(opened)) and wrap[k] == opened[k]:
                k += 1
            out += ["}", ""] * len(opened[k:])
            out += list(wrap[k:])
            opened = wrap
        out.extend(item["lines"])
        if item["kind"] in ("func", "type") or len(item["lines"]) > 1:
            out.append("")
    out += ["}"] * len(opened)
    return "\n".join(out).rstrip("\n") + "\n"


def merge_sources(texts: list[str], reverse: bool = False, deferred: list[bool] | None = None
                  ) -> tuple[str, list[str]]:
    """One file from the parts' sources (address order): (text, items dropped as already defined by an earlier
    part). `reverse`: the merged unit emits its functions last to first (deferred inlining), so they are written in
    that order. `deferred[i]`: part i's own file is already written last to first."""
    deferred = deferred or [False] * len(texts)
    seen: set[str] = set()
    head: list[dict] = []
    bodies: list[list[dict]] = []
    dropped: list[str] = []
    parsed = [items(t) for t in texts]
    for its in parsed:
        k = 0
        while k < len(its) and its[k]["kind"] == "pp":
            k += 1
        for item in its[:k]:
            key = item["lines"][-1].strip()
            if key not in seen:
                seen.add(key)
                head.append(item)
        body = []
        for item in its[k:]:
            key = _key(item)
            if key and key in seen:
                code = [line.strip() for line in item["lines"] if line.strip() and not line.strip().startswith("//")]
                dropped.append((code[0] if code else "")[:100])
                continue
            if key:
                seen.add(key)
            body.append(item)
        bodies.append(body)
    if not reverse and not any(deferred):
        # Verbatim: each part's own text in address order; the first part's includes extended by the later parts',
        # the later parts' leading includes and their duplicate items cut.
        out: list[str] = []
        for i, (text, its) in enumerate(zip(texts, parsed)):
            lines = text.rstrip("\n").split("\n")
            k = 0
            while k < len(its) and its[k]["kind"] == "pp":
                k += 1
            if i == 0:
                end = its[k - 1]["start"] + len(its[k - 1]["lines"]) if k else 0
                added = [item["lines"][-1] for item in head if item["lines"][-1] not in lines[:end]]
                out += lines[:end] + added + lines[end:]
                continue
            kept = {id(item) for item in bodies[i]}
            cut: set[int] = set()
            for j, item in enumerate(its):
                if j < k or (item["kind"] not in ("open", "close") and _key(item) and id(item) not in kept):
                    cut.update(range(item["start"], item["start"] + len(item["lines"])))
            body = [line for j, line in enumerate(lines) if j not in cut]
            while body and not body[0].strip():
                body.pop(0)
            out += [""] + body
        return "\n".join(out) + "\n", dropped
    if not reverse:
        seq = []
        for i, body in enumerate(bodies):
            if deferred[i]:
                body = [x for x in body if x["kind"] != "func"] + [x for x in reversed(body) if x["kind"] == "func"]
            seq += body
    else:
        decls, funcs = [], []
        for i, body in enumerate(bodies):
            own = [x for x in body if x["kind"] == "func"]
            decls += [x for x in body if x["kind"] != "func"]
            funcs.append(own if deferred[i] else list(reversed(own)))
        seq = decls + [f for own in reversed(funcs) for f in own]
    return "\n".join(line for item in head for line in item["lines"]) + "\n\n" + _emit(seq), dropped


_CONFLICT = re.compile(r"overload|redecl|redefin|already|conflict|declared|ambiguous|incomplete|type mismatch",
                       re.I)


def parse_error(message: str) -> dict | None:
    """The first error of a compile: {file, line, text, message}. Reads CodeWarrior's `#  File:` blocks and the
    `file:line:col: error:` form of GCC and clang."""
    found = re.search(r"#\s+(?:File|In):\s*(.*)", message)
    line = re.search(r"^#\s+(\d+):\s?(.*)$", message, re.M)
    error = re.search(r"#\s+Error:.*\n#\s+(.*)", message)
    if found and line and error:
        return {"file": found[1].strip().replace("\\", "/").rsplit("/", 1)[-1], "line": int(line[1]),
                "text": line[2].strip(), "message": error[1].strip()}
    gnu = re.search(r"^(?P<file>[^:\n]+):(?P<line>\d+):(?:\d+:)?\s*(?:fatal )?error:\s*(?P<msg>.*)$", message, re.M)
    if gnu:
        return {"file": gnu["file"].replace("\\", "/").rsplit("/", 1)[-1], "line": int(gnu["line"]), "text": "",
                "message": gnu["msg"].strip()}
    return None


def _decl_name(item: dict) -> str | None:
    code = re.sub(r"\s+", " ", item.get("code", "")).strip()
    code = re.sub(r'^extern( "C")? ', "", code)
    head = code.split("{")[0].split("=")[0]
    if "(" in head and not re.match(r"[^(]*\(\s*\*", head):
        match = re.search(r"([A-Za-z_][\w:~]*)\s*$", head.split("(")[0])
        return match[1] if match else None
    match = re.search(r"([A-Za-z_]\w*)\s*(\[[^\]]*\]\s*)*;?\s*$", head.rstrip(";").strip())
    return match[1] if match else None


def repair(text: str, name: str, compile_text: Callable[[str], tuple[Any, str]], tries: int = 80
           ) -> tuple[str, Any, dict | None, list[str]]:
    """Compile `text` (staged as `name`); while the first error is a conflict at a prototype or extern the merge
    duplicated, drop that declaration and compile again: (text, object or None, error, fixes). When a later error
    names a declaration it dropped, the parts disagree on that name's type: the text and error from before that drop
    come back, since no drop resolves it."""
    fixes: list[str] = []
    error = None
    undo: dict[str, tuple[str, dict, int]] = {}
    for _ in range(tries + 1):
        built, message = compile_text(text)
        if built is not None:
            return text, built, None, fixes
        error = parse_error(message) or {"file": "", "line": 0, "text": "", "message": message.strip()[-300:]}
        named = set(re.findall(r"[A-Za-z_]\w*", error["message"] + " " + error["text"]))
        broken = next((n for n in undo if n in named), None) if not _CONFLICT.search(error["message"]) else None
        if broken is not None:
            text, error, kept = undo[broken]
            del fixes[kept:]
            error = dict(error, message=f"{error['message']} (the parts disagree on the type of {broken}: "
                                        "make them agree by hand)")
            return text, None, error, fixes
        if Path(error["file"]).name != Path(name).name or not _CONFLICT.search(error["message"]):
            return text, None, error, fixes
        its = items(text)
        index = error["line"] - 1
        at = next((x for x in its if x["start"] <= index < x["start"] + len(x["lines"])), None)
        quoted = re.search(r"'([A-Za-z_][\w:~]*)", error["message"])
        wanted = quoted[1].rsplit("::", 1)[-1] if quoted else (_decl_name(at) if at else None)
        hit = at if at is not None and at["kind"] == "decl" else None
        if hit is None and at is not None and wanted:
            earlier = [x for x in its if x["kind"] == "decl" and x["start"] < at["start"]
                       and (_decl_name(x) or "").rsplit("::", 1)[-1] == wanted]
            hit = earlier[-1] if earlier else None
        if hit is None:
            return text, None, error, fixes
        lines = text.split("\n")
        code = [i for i in range(hit["start"], hit["start"] + len(hit["lines"]))
                if lines[i].strip() and not lines[i].lstrip().startswith(("//", "/*", "*"))]
        dropped_name = (_decl_name(hit) or "").rsplit("::", 1)[-1] or wanted
        if dropped_name and dropped_name not in undo:
            undo[dropped_name] = (text, error, len(fixes))
        fixes.append(f"{error['message'][:80]}: dropped `{' '.join(lines[i].strip() for i in code)[:120]}`")
        text = "\n".join(line for i, line in enumerate(lines) if i not in set(code))
    return text, None, error, fixes


# Plan

def _is_placeholder(unit: str) -> bool:
    return bool(PLACEHOLDER.search(Path(unit).stem))


def pick_into(parts: list[str]) -> str:
    """The folded unit's name: the first part not named after an address, else the first part."""
    named = [p for p in parts if not _is_placeholder(p)]
    return (named or parts)[0]


def _family(unit: str) -> str | None:
    """A unit's name without its address (`TFoo_80012345` -> `TFoo`), None for a generic placeholder."""
    stem = re.sub(r"_[0-9A-Fa-f]{8}$", "", Path(unit).stem)
    return None if _GENERIC.match(Path(unit).stem) or re.fullmatch(r"[0-9A-Fa-f]{8}", stem) else stem


def _slug(parts: list[str], into: str) -> str:
    return f"{Path(into).stem}+{len(parts) - 1}"


def _report_units(project, target: str) -> dict[str, dict]:
    config = project.target(target)
    if not config.get("report"):
        return {}
    path = project.file(config["repository"], config["report"])
    if not path.is_file():
        return {}
    return {u["name"]: u for u in json.loads(path.read_text(encoding="utf-8")).get("units", [])}


def _objdiff_for(project, target: str) -> dict[str, dict]:
    """{split unit: objdiff unit}, joined by the unit's source file (`src/<unit>`), else by its name."""
    from . import objects
    try:
        units = objects.objdiff_units(project, target)
    except ValueError:
        return {}
    out: dict[str, dict] = {}
    for unit in units.values():
        source = (unit.get("metadata") or {}).get("source_path") or ""
        if source.startswith("src/"):
            out.setdefault(source[len("src/"):], unit)
    return _Lookup(out, units)


class _Lookup(dict):
    """{split unit: objdiff unit}: by source path, falling back to the objdiff name ending in the unit's stem."""

    def __init__(self, by_source: dict, by_name: dict):
        super().__init__(by_source)
        self.by_stem = {}
        for name, unit in by_name.items():
            self.by_stem.setdefault(name, unit)
            if "/" in name:
                self.by_stem.setdefault(name.split("/", 1)[1], unit)

    def get(self, key, default=None):
        found = super().get(key)
        if found is None:
            stem = key.rsplit(".", 1)[0]
            found = self.by_stem.get(stem)
        return found if found is not None else default


def _state(report: dict[str, dict], unit: dict | None) -> dict[str, Any]:
    row = report.get(unit["name"]) if unit else None
    if row is None:
        return {"built": False}
    functions = row.get("functions") or []
    exact = sum(1 for f in functions if (f.get("fuzzy_match_percent") or 0) >= 100)
    measures = row.get("measures") or {}
    return {"built": True, "functions": len(functions), "exact": exact,
            "complete": bool((row.get("metadata") or {}).get("complete")),
            "matched_data": int(measures.get("matched_data", 0) or 0)}


def plan(project, target: str, only: Iterable[str] | None = None, limit: int = 0) -> dict[str, Any]:
    """The fold groups `units --check` proposes for the target's splits, each with what it needs: the units between
    its parts, any unit claiming data inside it, two-file evidence, data to extend over, the parts' match state."""
    from .gc import read_splits
    from .program import Program
    from . import units as units_mod
    from .bridge import library_units
    config = project.target(target)
    splits_path = project.file(config["repository"], config["splits"])
    text = splits_path.read_text(encoding="utf-8", errors="replace")
    program = Program.from_project(project, target)
    rows = read_splits(splits_path)
    checked = units_mod.check(program, rows, limit=1 << 30)
    all_stanzas = stanzas(text)
    by_unit = {s.unit: s for s in all_stanzas}
    order = sorted((s.ranges[".text"][0], s.unit) for s in all_stanzas if ".text" in s.ranges)
    position = {unit: i for i, (_, unit) in enumerate(order)}
    owners = units_mod.Units([(lo, hi, s.unit, section) for s in all_stanzas
                              for section, (lo, hi) in s.ranges.items()])
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    because: dict[frozenset, list[str]] = {}
    strength: dict[frozenset, int] = collections.defaultdict(int)
    for row in checked["folds"]:
        pair = [u for u in row["units"] if u in position]
        if len(pair) != 2:
            continue
        parent[find(pair[1])] = find(pair[0])
        because[frozenset(pair)] = row["examples"] or [f"{row['shared']} data object(s) only the two use"]
        strength[frozenset(pair)] += 2
    for pair, why in _neighbour_pairs(program, order, owners).items():
        parent[find(pair[1])] = find(pair[0])
        because.setdefault(frozenset(pair), []).extend(why)
        strength[frozenset(pair)] += min(len(why), 4)
    for pair in strength:                          # a tie-break when cutting: two pieces named for one class
        a, b = sorted(pair)
        if _family(a) and _family(a) == _family(b):
            strength[pair] += 2
    groups: dict[str, list[str]] = collections.defaultdict(list)
    for unit in list(parent):
        groups[find(unit)].append(unit)
    objdiff = _objdiff_for(project, target)
    report = _report_units(project, target)
    library = library_units(project, target)
    users = program.users()
    initializers = units_mod._static_initializers(program, [owners.at(f.address) for f in program.functions])
    objects_in = collections.defaultdict(list)
    for o in sorted(program.objects, key=lambda o: o.address):
        objects_in[o.section].append(o)
    pooled = units_mod._pooled_literals(program, {o for o in program.objects
                                                  if o.section in units_mod.LITERAL_SECTIONS})
    root = project.root(config["repository"])
    copies_cache: dict[str, set[str]] = {}

    def copies(unit: str) -> set[str]:
        """The inline copies the unit's own build emits (its weak functions)."""
        if unit not in copies_cache:
            from .elf import Elf
            base = (objdiff.get(unit) or {}).get("base_path")
            path = root / base if base else None
            copies_cache[unit] = {y.name for y in Elf.load(path).symbols if y.kind == "func" and y.bind == "weak"} \
                if path and path.is_file() else set()
        return copies_cache[unit]
    wanted = set(only or ())
    out = []
    for members in groups.values():
        first, last = min(position[u] for u in members), max(position[u] for u in members)
        parts = [unit for _, unit in order[first:last + 1]]        # a file's code is contiguous: all between too
        if wanted and not wanted & set(parts):
            continue
        def settle(parts: list[str]) -> list[dict]:
            """The group, or when two of its parts are two files, the pieces left by cutting the weakest link
            between each such pair (a run of parts no evidence joins is dropped)."""
            group = _group(program, parts, set(members), by_unit, owners, objects_in, users, initializers, pooled,
                           because, copies)
            conflicts = group.pop("conflicts")
            if not conflicts:
                return [group]
            index = {p: i for i, p in enumerate(parts)}
            link = [strength.get(frozenset(pair), 0) for pair in zip(parts, parts[1:])]
            cuts: set[int] = set()
            for x, y in sorted(conflicts, key=lambda c: abs(index[c[0]] - index[c[1]])):
                i, j = sorted((index[x], index[y]))
                if i == j or cuts & set(range(i, j)):
                    continue
                cuts.add(min(range(i, j), key=lambda b: (link[b], b)))
            pieces, start = [], 0
            for b in sorted(cuts) + [len(parts) - 1]:
                pieces.append(parts[start:b + 1])
                start = b + 1
            pieces = [piece for piece in pieces if len(piece) > 1
                      and any(link[index[piece[k]]] for k in range(len(piece) - 1))]
            if not cuts or pieces == [parts]:
                return [group]
            settled = [g for piece in pieces for g in settle(piece)]
            for g in settled:
                g.setdefault("cut_from", group["name"])
                g.setdefault("cut_because", group["two_files"][:2] + group["foreign"][:2])
            return settled or [group]
        for group in settle(parts):
            group["library"] = sorted(p for p in group["parts"] if (objdiff.get(p) or {}).get("name") in library)
            group["state"] = {p: _state(report, objdiff.get(p)) for p in group["parts"]}
            group["status"] = _plan_status(group)
            out.append(group)
    out.sort(key=lambda g: by_unit[g["parts"][0]].ranges[".text"][0])
    counts = collections.Counter(g["status"] for g in out)
    return {"target": target, "groups": out[:limit] if limit else out, "total": len(out), "statuses": dict(counts),
            "limits": "Groups join the pairs `units --check` reports (shared data no global explains) and adjacent "
                      "units one of whose symbols only the other references (tied by a class, a file-local symbol or "
                      "two placeholder names) with every unit whose code lies between them; a group two of whose "
                      "parts are two files is cut at its weakest link. READY groups still need a merge that compiles "
                      "to the parts' code (`zkit fold check`), and the build decides (`zkit fold apply`)."}


_GENERIC = re.compile(r"^(auto|text|file|unk|fn|func|code)_[0-9A-Fa-f]{8}$")


def _neighbour_pairs(program, order: list[tuple[int, str]], owners) -> dict[tuple[str, str], list[str]]:
    """Adjacent units (in code order) one of whose functions or data objects only the other references, tied by a
    class both hold members of, a file-local symbol, or two placeholder names: a class's members, a static helper,
    a constructor only its create function calls, a virtual only its class table lists."""
    from .bridge import class_of
    from .platform import demangle_itanium
    unit_of = [owners.at(f.address) for f in program.functions]
    names = [f.name for f in program.functions]
    mangled = [n for n in names if n.startswith("_Z")]
    demangled = dict(zip(mangled, demangle_itanium(mangled))) if mangled else {}
    classes: dict[str, set[str]] = collections.defaultdict(set)
    for i, name in enumerate(names):
        found = class_of(name, demangled.get(name))
        if found and unit_of[i]:
            classes[unit_of[i]].add(found)
    referrers: dict[int, set[str | None]] = collections.defaultdict(set)
    for i, callees in program.calls.items():
        for j in callees:
            if j != i:
                referrers[j].add(unit_of[i])
    for i, rows in program.refs.items():
        for _, address, _ in rows:
            j = program.function_index.get(address)
            if j is not None and j != i:
                referrers[j].add(unit_of[i])
    for holder, pointee in program.pointers:
        j = program.function_index.get(pointee)
        if j is not None:
            referrers[j].add(owners.at(holder))
    data_users = {o: {unit_of[i] for i in fs} for o, fs in program.users().items()}
    by_unit_data: dict[str, list] = collections.defaultdict(list)
    for o in program.objects:
        unit = owners.at(o.address)
        if unit:
            by_unit_data[unit].append(o)
    by_unit_code: dict[str, list[int]] = collections.defaultdict(list)
    for i, unit in enumerate(unit_of):
        if unit:
            by_unit_code[unit].append(i)
    out: dict[tuple[str, str], list[str]] = {}
    units = [u for _, u in order]
    for a, b in zip(units, units[1:]):
        tied_by_class = classes[a] & classes[b]
        generic = _GENERIC.match(Path(a).stem) and _GENERIC.match(Path(b).stem)
        why = []
        for x, y in ((a, b), (b, a)):
            for i in by_unit_code[x]:
                if referrers.get(i) == {y} and (tied_by_class or generic or program.functions[i].scope == "local"):
                    why.append(f"{names[i]} ({Path(x).name}) is referenced only by {Path(y).name}")
            for o in by_unit_data[x]:
                if data_users.get(o) == {y} and (tied_by_class or generic or o.scope == "local"):
                    why.append(f"{o.name} ({Path(x).name} {o.section}) is used only by {Path(y).name}")
        if why:
            out[(a, b)] = why[:6]
    return out


def _vtable_cuts(parts: list[Stanza], objects_in, text) -> list[tuple[str, str, str]]:
    """A file's class tables come after its other data: a part whose .data ends in a class table, followed straight
    away by another part's data that is not one, is two files."""
    def is_table(o) -> bool:
        return o.name.startswith(("__vt__", "_ZTV")) or o.data == "vtable"
    held = sorted((p.ranges[".data"], p.unit) for p in parts if ".data" in p.ranges)
    out = []
    data = objects_in.get(".data", [])
    for ((_, end), first), ((start, _), second) in zip(held, held[1:]):
        if start != end:
            continue
        before = [o for o in data if o.address < end and o.address + max(o.size, 1) <= end][-1:]
        after = [o for o in data if o.address >= start][:1]
        if before and after and is_table(before[0]) and not is_table(after[0]):
            out.append((first, second, f".data: {Path(first).name} ends with class table {before[0].name}, then "
                                       f"{Path(second).name}'s {after[0].name} at {text(after[0].address)}"))
    return out


def _claimed(owners, section: str, lo: int, hi: int, parts: list[str]) -> list[str]:
    """The units other than `parts` holding any of `section` lo..hi."""
    return sorted({unit for a, b, unit, s in owners.ranges if s == section and a < hi and b > lo
                   and unit not in parts})


def _group(program, parts: list[str], paired: set[str], by_unit, owners, objects_in, users, initializers, pooled,
           because, copies: Callable[[str], set[str]] = lambda unit: set()) -> dict[str, Any]:
    text = program.platform.text
    mine = [by_unit[p] for p in parts]
    ranges = union(mine)
    foreign, unclaimed, pads = [], [], []
    conflicts: list[tuple[str, str]] = []      # two parts that are two files
    for section, (lo, hi) in sorted(ranges.items(), key=lambda kv: _section_key(kv[0])):
        held = sorted((p.ranges[section], p.unit) for p in mine if section in p.ranges)
        for ((_, b0), left), ((a1, _), right) in zip(held, held[1:]):
            if a1 <= b0:
                continue
            claimed = _claimed(owners, section, b0, a1, parts)
            if claimed:
                foreign.append(f"{section} {text(b0)}-{text(a1)} is {', '.join(claimed)}'s")
                conflicts.append((left, right))
                continue
            inside = [o for o in objects_in.get(section, ()) if b0 <= o.address < a1]
            if inside:
                unclaimed.append(f"{section} {text(b0)}-{text(a1)}: {', '.join(o.name for o in inside[:4])}")
            elif a1 - b0 < 8:
                after = next((o for o in objects_in.get(section, ()) if o.address == a1), None)
                if after is None or a1 % 8 or after.size % 8 and after.size > 4:
                    pads.append(f"{section} {text(b0)}-{text(a1)}: padding before a 4-aligned object (one file's "
                                "data is packed)")
                    conflicts.append((left, right))
    code = {i for i, f in enumerate(program.functions) if ".text" in ranges
            and ranges[".text"][0] <= f.address < ranges[".text"][1]}
    extend = _extension(program, ranges, owners, objects_in, users, code,
                        4 if program.platform.name == "gamecube" else 1)
    extend_objects = {}
    for section, (new_lo, new_hi) in extend.items():
        lo, hi = ranges.get(section, (new_hi, new_hi))
        extend_objects[section] = [[text(o.address), o.size, o.name] for o in objects_in.get(section, ())
                                   if new_lo <= o.address < new_hi and not lo <= o.address < hi]
    duplicates = []
    if pooled is not None:
        seen: dict[tuple[str, bytes], tuple[str, Any]] = {}
        for part in mine:
            for section, (lo, hi) in part.ranges.items():
                for o in objects_in.get(section, ()):
                    if lo <= o.address < hi and o in pooled and o.size in (4, 8):
                        try:
                            value = program.read(o.address, o.size)
                        except ValueError:
                            continue
                        other = seen.setdefault((section, value), (part.unit, o))
                        if other[0] != part.unit:
                            conflicts.append((other[0], part.unit))
                            duplicates.append(f"{section} {value.hex()} at {text(other[1].address)} "
                                              f"({Path(other[0]).name}) and {text(o.address)} ({Path(part.unit).name})")
    cuts = _vtable_cuts(mine, objects_in, text)
    conflicts += [(first, second) for first, second, _ in cuts]
    two_files = [f"pooled constant in two parts: {d}" for d in duplicates[:6]] + pads + [why for _, _, why in cuts]
    with_init = [p for p in parts if initializers.get(p)]
    if program.platform.name == "gamecube":      # CodeWarrior writes a file's static initializer after its code
        for part, after in zip(parts, parts[1:]):
            last = max((f for f in program.functions if owners.at(f.address) == part
                        and not CW_GENERATED.search(f.name or "")), key=lambda f: f.address, default=None)
            if last is not None and program.function_index.get(last.address) in initializers.get(part, ()):
                two_files.append(f"{Path(part).name} ends with its static initializer {last.name}: the file ends "
                                 f"there, before {Path(after).name}")
                conflicts.append((part, after))
            elif last is not None and last.name in copies(part):
                two_files.append(f"{Path(part).name} ends with an inline copy it emits, {last.name}: a file emits "
                                 f"its copies at its end, before {Path(after).name}")
                conflicts.append((part, after))
    if len(with_init) > 1:
        two_files.append(f"two static initializers: {', '.join(Path(p).name for p in with_init)}")
        conflicts += list(zip(with_init, with_init[1:]))
    into = pick_into(parts)
    return {"name": _slug(parts, into), "parts": parts, "into": into,
            "between": [p for p in parts if p not in paired],
            "evidence": [e for a, b in zip(parts, parts[1:]) for e in because.get(frozenset((a, b)), [])][:6],
            "ranges": {s: [text(a), text(b)]
                       for s, (a, b) in sorted(ranges.items(), key=lambda kv: _section_key(kv[0]))},
            "part_ranges": {u.unit: {sec: [text(a), text(b)] for sec, (a, b) in u.ranges.items()} for u in mine},
            "foreign": foreign, "unclaimed": unclaimed, "two_files": two_files, "conflicts": conflicts,
            "extend": {s: [text(a), text(b)] for s, (a, b) in extend.items()}, "extend_objects": extend_objects}


def _extension(program, ranges, owners, objects_in, users, code: set[int], word: int = 1
               ) -> dict[str, tuple[int, int]]:
    """Per section, the run of objects right after (or before) the union that no unit claims and that only the
    group's code uses: the parts' data the splits left out (a pool's last constant, a table). A new end is padded to
    `word` (CodeWarrior pads every object's sections so) and a new start keeps the old start's alignment (up to 8),
    or the run stops short: a unit's section never starts or ends where the linker could not put it."""
    out: dict[str, tuple[int, int]] = {}
    for section, (lo, hi) in ranges.items():
        if section == ".text":
            continue
        objects = objects_in.get(section, [])
        starts = {o.address for o in objects}
        new_lo, new_hi = lo, hi
        reach = hi
        for o in (o for o in objects if o.address >= hi):
            if o.address - reach >= 8 or owners.at(o.address) is not None:
                break
            used = users.get(o)
            if not used or not used <= code:
                break
            reach = o.address + max(o.size, 1)
            padded = -(-reach // word) * word
            if all(owners.at(a) is None and a not in starts for a in range(reach, padded)):
                new_hi = padded
        align = min(8, lo & -lo) if lo else 8
        reach = lo
        for o in (o for o in reversed(objects) if o.address + max(o.size, 1) <= lo):
            if reach - (o.address + max(o.size, 1)) >= 8 or owners.at(o.address) is not None:
                break
            used = users.get(o)
            if not used or not used <= code:
                break
            reach = o.address
            if reach % align == 0:
                new_lo = reach
        if (new_lo, new_hi) != (lo, hi):
            out[section] = (new_lo, new_hi)
    return out


def _section_sizes(elf) -> dict[str, int]:
    """An object's allocated section sizes by name (several sections of one name summed)."""
    out: dict[str, int] = collections.defaultdict(int)
    for section in elf.sections:
        if section.name in SECTION_ORDER and section.name != ".text":
            out[section.name] += section.size
    return dict(out)


# what CodeWarrior generates after a static initializer for it (`__arraydtor$17`, the array destructor it registers)
CW_GENERATED = re.compile(r"\$\d+$")
DTK_GAP = re.compile(r"gap_[0-9A-Fa-f]{2}_[0-9A-Fa-f]{8}_")
DATA_SECTIONS = (".rodata", ".data", ".bss", ".sdata", ".sbss", ".sdata2", ".sbss2")


def _original_reader(project, target: str) -> Callable[[int, int], bytes] | None:
    from .inspect_dol import _dol
    from .platform import for_target
    try:
        image, platform = _dol(project, target), for_target(project.target(target))
    except ValueError:
        return None
    return lambda address, size: platform.read(image, address, size)


def _data_differences(elf, ranges: dict[str, tuple[int, int]], read: Callable[[int, int], bytes] | None,
                      slack: int = 8) -> list[str]:
    """Where a merged object's data is not the original's over the folded ranges: a section bigger than its range
    (the link would shift everything after it), smaller by `slack` or more (data the merge leaves to someone else),
    or with other bytes than the original's outside its relocations (another order of pooled constants)."""
    from .elf import SHT_NOBITS
    out, seen = [], set()
    word = 8 if elf.bits == 64 else 4
    for section in elf.sections:
        name = section.name
        if name not in DATA_SECTIONS or not section.size:
            continue
        seen.add(name)
        lo, hi = ranges.get(name, (0, 0))
        if section.size > hi - lo:
            out.append(f"{name}: the merge's 0x{section.size:X} bytes do not fit the folded 0x{hi - lo:X}")
            continue
        if hi - lo - section.size >= slack:
            out.append(f"{name}: the merge emits 0x{section.size:X} of the folded 0x{hi - lo:X} bytes")
            continue
        if section.type == SHT_NOBITS or read is None:
            continue
        try:
            theirs = bytearray(read(lo, section.size))
        except ValueError:
            continue
        mine = bytearray(elf.data(section))
        for relocation in elf.relocations(section):
            for at in range(relocation.offset, min(relocation.offset + word, len(mine))):
                mine[at] = theirs[at] = 0
        if mine != theirs:
            at = next(i for i, (x, y) in enumerate(zip(mine, theirs)) if x != y)
            out.append(f"{name}: differs from the original at 0x{lo + at:X}")
    for name, (lo, hi) in ranges.items():
        if name in DATA_SECTIONS and name not in seen and hi - lo >= slack:
            out.append(f"{name}: the merge emits none of the folded 0x{hi - lo:X} bytes")
    return out


def _misplaced(elf, parts: list[str], part_ranges: dict, ranges: dict[str, tuple[int, int]],
               originals: dict[str, Path]) -> list[str]:
    """Where the merge puts a named data object at another offset than the original: the bytes may agree while
    the objects swap (two vtables, all relocations, emitted in the other order), and the link then moves every
    reference to them. Named in address order, the first per section."""
    from .elf import Elf
    placed = {(elf.sections[y.section].name, y.name): y.value for y in elf.symbols
              if 0 < y.section < len(elf.sections) and y.kind == "object" and y.name}
    found: dict[str, tuple[int, str]] = {}
    for part in parts:
        path = originals.get(part)
        if not path or not path.is_file():
            continue
        original = Elf.load(path)
        for y in original.symbols:
            if not (0 < y.section < len(original.sections)) or y.kind != "object" or not y.name \
                    or y.name.startswith(("@", "...")) or DTK_GAP.match(y.name):
                continue
            name = original.sections[y.section].name
            held = (part_ranges.get(part) or {}).get(name)
            if name not in DATA_SECTIONS or not held or name not in ranges or (name, y.name) not in placed:
                continue
            at = int(held[0], 16) + y.value
            want, got = at - ranges[name][0], placed[(name, y.name)]
            if got != want and (name not in found or at < found[name][0]):
                found[name] = (at, f"{name}: the merge puts {y.name} at +0x{got:X}; the original has it at "
                                   f"+0x{want:X} (0x{at:X})")
    return [message for _, message in sorted(found.values())]


def _packed(elf, parts: list[str], part_ranges: dict, originals: dict[str, Path],
            read: Callable[[int, int], bytes] | None) -> list[str]:
    """Where the original pads between two parts' data and the merge does not: the original has fewer than 32 zero
    bytes between the left part's last object and the right part's first, and either the merge puts that first
    object right after all of the left part's, or the merge emits exactly the parts' objects less those pads (it
    ordered them otherwise). A file's sections are padded at its end, so the parts were two object files."""
    from .elf import SHT_NOBITS, Elf

    def objects(path: Path, name: str) -> list[tuple[int, int, str]]:
        found = Elf.load(path)
        return sorted((y.value, y.size, y.name) for y in found.symbols if 0 < y.section < len(found.sections)
                      and found.sections[y.section].name == name and y.kind == "object" and y.name
                      and not DTK_GAP.match(y.name))     # dtk names the padding it delinks: not an object

    sections = {s.name: s for s in elf.sections}
    emitted = _section_sizes(elf)
    placed = {(elf.sections[y.section].name, y.name): y.value for y in elf.symbols
              if 0 < y.section < len(elf.sections) and y.kind == "object"}
    out = []
    for name in DATA_SECTIONS:
        held = sorted((tuple(int(v, 16) for v in (part_ranges.get(p) or {})[name]), p) for p in parts
                      if name in (part_ranges.get(p) or {}))
        if len(held) < 2 or name not in sections:
            continue
        lo = held[0][0][0]
        pads, found = [], None
        for ((a0, _), left), ((a1, _), right) in zip(held, held[1:]):
            if not all(originals.get(p) and originals[p].is_file() for p in (left, right)):
                continue
            mine, theirs = objects(originals[left], name), objects(originals[right], name)
            first = next(((at, n) for at, _, n in theirs if not n.startswith(("@", "..."))), None)
            if not mine or first is None or first[0] or (name, first[1]) not in placed:
                continue
            end = a0 + max(at + size for at, size, _ in mine)
            if not 0 < a1 - end < 32:
                continue
            if sections[name].type != SHT_NOBITS and read is not None:
                try:
                    if any(read(end, a1 - end)):
                        continue
                except ValueError:
                    continue
            pads.append((end, a1, left, first[1]))
            at = placed[(name, first[1])]
            if found is None and end - lo <= at < a1 - lo:     # the merge kept all of the left part, then did not pad
                found = (f"{name}: the merge packs {first[1]} at +0x{at:X}; the original pads it to "
                         f"+0x{a1 - lo:X}, past the end of {Path(left).name}: two object files")
        (b0, _), last = held[-1]
        if found is None and pads and originals.get(last) and originals[last].is_file():
            tail = objects(originals[last], name)
            if tail:
                packed = b0 + max(at + size for at, size, _ in tail) - lo - sum(a1 - end for end, a1, _, _ in pads)
                if emitted.get(name) == packed:     # every object, none of the pads: another order, same files
                    end, a1, left, first = pads[0]
                    found = (f"{name}: the merge emits 0x{packed:X} bytes, the parts' objects without the "
                             f"0x{a1 - end:X} the original pads after {Path(left).name} before {first}: "
                             f"two object files")
        if found:
            out.append(found)
    return out


def _fit_extension(ranges: dict[str, tuple[int, int]], extend: dict[str, tuple[int, int]],
                   built: dict[str, int], objects: dict[str, list] | None = None, emits: Iterable[str] = (),
                   needs: Iterable[str] = ()) -> dict[str, tuple[int, int]]:
    """The part of the planned extension the merged object fills. An object the merge only references (a class
    table no unit defines yet) stays out, or the link loses it; one the merge defines goes in; between those cuts,
    per section, the smallest range that holds the merge's section wins. `objects` are the extension's objects
    ([address, size, name]) per section, by which the run may stop early."""
    emits, needs = set(emits), set(needs)
    out = {}
    for section, (new_lo, new_hi) in extend.items():
        lo, hi = ranges.get(section, (new_hi, new_hi))
        size = built.get(section, 0)
        rows = sorted((int(str(a), 16) if isinstance(a, str) else a, n, name)
                      for a, n, name in (objects or {}).get(section, ()))
        if not rows:
            his, los, must_hi, must_lo = [hi, new_hi], [lo, new_lo], hi, lo
        else:
            above = [r for r in rows if r[0] >= hi]
            below = [r for r in reversed(rows) if r[0] < lo]
            his, must_hi = [hi], hi
            for k, (address, _, name) in enumerate(above):
                if name in needs:
                    break
                end = above[k + 1][0] if k + 1 < len(above) else new_hi
                his.append(end)
                if name in emits:
                    must_hi = end
            align = min(8, lo & -lo) if lo else 8
            los, must_lo = [lo], lo
            for address, _, name in below:
                if name in needs:
                    break
                if address % align == 0:
                    los.append(address)
                if name in emits:
                    must_lo = min(must_lo, address - address % align)
        options = {(a, b) for a in los for b in his if a <= must_lo and b >= must_hi} or {(lo, hi)}
        best = sorted(options, key=lambda r: (r[1] - r[0] < size, abs((r[1] - r[0]) - size), r[1] - r[0]))[0]
        if best != (lo, hi):
            out[section] = best
    return out


def _plan_status(group: dict) -> str:
    if group["library"]:
        return "LIBRARY"
    if group["foreign"]:
        return "FOREIGN"
    if group["two_files"]:
        return "TWO-FILES"
    if any(not s.get("built") for s in group["state"].values()):
        return "NO-SOURCE"
    return "READY"


# Check

def _signature(argv: list[str], source: str) -> tuple[str, ...]:
    """A compile command without its source, output and dependency arguments: the unit's flags."""
    out, skip = [], False
    for arg in argv:
        if skip:
            skip = False
            continue
        if arg in ("-o", "-MF", "-MT", "-MQ"):
            skip = True
            continue
        if arg in ("-MMD", "-MD", "-MP") or arg == source or arg.startswith("-o") and len(arg) > 2 \
                or arg.endswith(SOURCE_SUFFIXES):
            continue
        out.append(arg)
    return tuple(out)


def _deferred(argv: list[str]) -> bool:
    return any("deferred" in a for i, a in enumerate(argv) if i and argv[i - 1] == "-inline" or a.startswith("-inline")
               and "deferred" in a)


def check(project, target: str, only: Iterable[str] | None = None, out: Path | None = None,
          groups: list[dict] | None = None, every: bool = False) -> dict[str, Any]:
    """Merge each READY group's sources and compile the merge with each distinct command its parts build with, under
    the folded unit's file name; compare every function of every part's original object with the merge's. A variant
    is CLEAN when it loses no function the tree has exact and drops none. The best variant's source is kept in
    `out` (default build/zkit-fold/<group>/) for `apply`."""
    from . import candidate, objects
    from .elf import Elf
    from .nxlink import placeholder_partner, structor_partner
    config = project.target(target)
    root = project.root(config["repository"])
    work_root = out or root / "build" / "zkit-fold"
    work_root.mkdir(parents=True, exist_ok=True)
    if groups is None:
        groups = plan(project, target, only)["groups"]
    objdiff = _objdiff_for(project, target)
    report = _report_units(project, target)
    labels = objects.label_reader(project, target)
    imports = objects.relaxed_imports(project, target)
    read = _original_reader(project, target)
    results = []
    started = time.monotonic()
    for group in groups:
        if group["status"] != "READY" and not every:
            results.append({**group, "check": group["status"]})
            continue
        t0 = time.monotonic()
        parts = group["parts"]
        units = {p: objdiff.get(p) for p in parts}
        sources = {p: root / ((units[p].get("metadata") or {}).get("source_path") or f"src/{p}") for p in parts}
        commands = {}
        for p in parts:
            argv, _, source_arg = candidate.compile_command(project, target, units[p])
            commands[p] = (argv, _signature(argv, source_arg))
        texts = [sources[p].read_text(encoding="utf-8", errors="replace") for p in parts]
        deferred = [_deferred(commands[p][0]) for p in parts]
        into = group["into"]
        before = {}
        for p in parts:
            row = report.get(units[p]["name"]) or {}
            before.update({f["name"]: (f.get("fuzzy_match_percent") or 0) >= 100 for f in row.get("functions") or []})
        ranges0 = {s: (int(a, 16), int(b, 16)) for s, (a, b) in (group.get("ranges") or {}).items()}
        planned0 = {s: (int(a, 16), int(b, 16)) for s, (a, b) in (group.get("extend") or {}).items()}
        extended = group.get("extend_objects") or {}
        spelled = {int(v, 16): v for pair in [*(group.get("ranges") or {}).values(),
                                              *(group.get("extend") or {}).values()] for v in pair}
        spelled.update({int(a, 16): a for rows in extended.values() for a, _, _ in rows})
        linked = all((group.get("state") or {}).get(p, {}).get("complete") for p in parts)
        variants = []
        signatures_seen = []
        for p in parts:
            if commands[p][1] in signatures_seen:
                continue
            signatures_seen.append(commands[p][1])
            reverse = _deferred(commands[p][0])
            text, dropped = merge_sources(texts, reverse, deferred)
            folder = work_root / group["name"] / f"{parts.index(p)}{'r' if reverse else 'f'}"
            if folder.exists():
                shutil.rmtree(folder)
            folder.mkdir(parents=True)
            name = Path(into).name

            def compile_text(source: str, unit=units[p], folder=folder, name=name):
                scratch = Path(tempfile.mkdtemp(prefix="c", dir=folder))
                built, _, message = candidate._compile(project, target, unit, source, scratch, name=name)
                if built is None:
                    shutil.rmtree(scratch, ignore_errors=True)
                return built, message
            text, built, error, fixes = repair(text, name, compile_text)
            (folder / name).write_text(text, encoding="utf-8")
            variant: dict[str, Any] = {"flags_of": p, "reverse": reverse, "file": str(folder / name),
                                       "dropped": dropped, "fixes": fixes}
            if built is None:
                variant.update(status="COMPILE", error=error)
            else:
                built_elf = Elf.load(built)
                variant["sizes"] = _section_sizes(built_elf)
                wanted = {row[2] for rows in (group.get("extend_objects") or {}).values() for row in rows}
                variant["emits"] = sorted({s.name for s in built_elf.symbols if s.section and s.name in wanted})
                variant["needs"] = sorted({s.name for s in built_elf.symbols if not s.section and s.name in wanted})
                fit = _fit_extension(ranges0, planned0, variant["sizes"], extended, variant["emits"],
                                     variant["needs"]) if planned0 else {}
                variant["extend"] = {s: [spelled[a], spelled[b]] for s, (a, b) in fit.items()}
                variant["data"] = _data_differences(built_elf, {**ranges0, **fit}, read)
                if not variant["data"]:
                    variant["data"] = _misplaced(built_elf, parts, group.get("part_ranges") or {},
                                                 {**ranges0, **fit},
                                                 {p: root / units[p]["target_path"] for p in parts})
                names = {s.name for s in built_elf.symbols if s.kind == "func"}
                gained, lost, missing, exact, total = [], [], [], 0, 0
                for part in parts:
                    original = root / units[part]["target_path"]
                    for symbol in Elf.load(original).symbols:
                        if symbol.kind != "func" or not symbol.size:
                            continue
                        total += 1
                        base = symbol.name if symbol.name in names else (structor_partner(symbol.name)
                                                                         or placeholder_partner(symbol.name, names))
                        if base not in names:
                            if before.get(symbol.name):
                                missing.append(symbol.name)
                            continue
                        diff = objects.function_diff(original, built, symbol.name, base_name=base, labels=labels,
                                                     imports=imports)
                        if diff.get("exact"):
                            exact += 1
                            if not before.get(symbol.name):
                                gained.append(symbol.name)
                        elif before.get(symbol.name):
                            lost.append(f"{symbol.name} ({diff.get('differences')} word(s))")
                variant["packed"] = _packed(built_elf, parts, group.get("part_ranges") or {},
                                            {p: root / units[p]["target_path"] for p in parts}, read)
                clean = "DATA" if linked and variant["data"] else "CLEAN"
                variant.update(status=clean if not lost and not missing else "REGRESSED", exact=exact,
                               total=total, gained=gained, lost=lost, missing=missing)
                shutil.rmtree(built.parent, ignore_errors=True)
            variants.append(variant)
        best = sorted(variants, key=lambda v: (v["status"] != "CLEAN", v["status"] != "DATA",
                                               v["status"] == "COMPILE", -(v.get("exact") or 0)))[0]
        status = best["status"] if best["status"] != "REGRESSED" or len(signatures_seen) == 1 or \
            any(v["status"] == "CLEAN" for v in variants) else "FLAGS"
        if status != "COMPILE" and best.get("packed"):
            status = "TWO-FILES"
            group = {**group, "two_files": list(group.get("two_files") or []) + best["packed"]}
        fitted = best["extend"] if "extend" in best else group.get("extend") or {}
        results.append({**group, "extend": fitted, "planned_extend": group.get("extend") or {},
                        "check": status, "best": best, "variants": variants,
                        "flags_agree": len(signatures_seen) == 1, "seconds": round(time.monotonic() - t0, 2)})
    data = {"target": target, "groups": results, "seconds": round(time.monotonic() - started, 1),
            "checks": dict(collections.Counter(r["check"] for r in results)), "folder": str(work_root)}
    (work_root / "check.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    return data


# Apply

def settings(project, target: str) -> dict[str, Any]:
    """The target's `fold` settings with their defaults: `rebuild` (argv run in the repository; default `zkit build`
    for a zkit build, else ninja), `unit_lists`, `unit_settings` (repository-relative files)."""
    from . import build
    config = project.target(target)
    own = dict(config.get("fold") or {})
    root = project.root(config["repository"])
    if not own.get("rebuild"):
        own["rebuild"] = None if build.settings(config) is not None else (["ninja"] if (root / "build.ninja").is_file()
                                                                           else None)
    own.setdefault("unit_lists", [])
    own.setdefault("unit_settings", [])
    return own


@contextlib.contextmanager
def _locked(project, repository: str, root: Path):
    """The repository's first build lock (`locks`), held for the whole apply."""
    import fcntl
    locks = project.config["repositories"][repository].get("locks") or []
    if not locks:
        yield
        return
    path = root / locks[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FoldError(f"another build holds {locks[0]}: wait for it (`zkit wait`)") from None
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _rebuild(project, target: str, root: Path, fold_settings: dict) -> str | None:
    """Rebuild the repository; None when it built, else the end of its output."""
    command = fold_settings["rebuild"]
    if command is None:
        from . import build
        repository = project.target(target)["repository"]
        data = build.build(project, repository, target, [], None, None, False, quiet=True, analysis=False)
        return None if data.get("ok", data.get("returncode", 0) == 0) else json.dumps(data)[-3000:]
    argv = shlex.split(command) if isinstance(command, str) else list(command)
    result = subprocess.run(argv, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return None if result.returncode == 0 else _failure_text(result.stdout + result.stderr)


ERROR_LINE = re.compile(r"error|undefined|unsplit|multiply|\bfailed\b|did not match|cannot|not found|traceback",
                        re.I)


def _failure_text(output: str, limit: int = 3000) -> str:
    """A failed build's errors: each line that reads as one with the indented lines under it (a linker's
    `#   ...` detail), warnings left out, then the output's last lines; at most `limit` characters."""
    lines = output.splitlines()
    kept: list[str] = []
    i = 0
    warning = False
    while i < len(lines) and len("\n".join(kept)) < limit:
        line = lines[i]
        i += 1
        if not re.match(r"#?[ \t]+\S", line):     # a block's first line: a warning's detail lines go with it
            warning = "warning" in line.lower()
        if warning or not ERROR_LINE.search(line):
            continue
        kept.append(line)
        while i < len(lines) and re.match(r"#?[ \t]+\S", lines[i]) and len(kept) < 400:
            kept.append(lines[i])
            i += 1
    tail = "\n".join(lines[-6:])
    text = "\n".join(kept)
    return (text[:limit - len(tail) - 5] + "\n...\n" + tail) if kept else output[-limit:]


def _exact_names(report: dict[str, dict]) -> set[tuple[str, str]]:
    out = set()
    for unit in report.values():
        for f in unit.get("functions") or []:
            if (f.get("fuzzy_match_percent") or 0) >= 100:
                out.add((f["name"], str((f.get("metadata") or {}).get("virtual_address", ""))))
    return out


def _fully_exact(row: dict) -> list[str]:
    """Why a unit is not wholly exact in a report (nothing when it is)."""
    why = [f"{f['name']} {f.get('fuzzy_match_percent', 0):.1f}%" for f in row.get("functions") or []
           if (f.get("fuzzy_match_percent") or 0) < 100]
    why += [f"{s['name']} {s.get('fuzzy_match_percent', 0):.1f}%" for s in row.get("sections") or []
            if int(s.get("size") or 0) and (s.get("fuzzy_match_percent") or 0) < 100]
    if not (row.get("metadata") or {}).get("complete"):
        why.append("not complete (not linked)")
    return why


def apply(project, target: str, chosen: list[dict], force: bool = False) -> dict[str, Any]:
    """Apply checked groups (`check` results, or {parts, into, file} written by hand) in one batch: write the splits,
    sources and unit lists, rebuild, keep the folds the build proves and undo the rest."""
    config = project.target(target)
    repository = config["repository"]
    root = project.root(repository)
    own = settings(project, target)
    splits_path = project.file(repository, config["splits"])
    objdiff = _objdiff_for(project, target)
    plan_rows, skipped = [], []
    for group in chosen:
        status = group.get("check", "CLEAN")
        if status != "CLEAN" and not (force and status in ("REGRESSED", "FLAGS")):
            skipped.append({"name": group.get("name"), "why": status})
            continue
        if group.get("two_files") or group.get("foreign"):
            skipped.append({"name": group.get("name"), "why": (group.get("two_files") or group["foreign"])[0]})
            continue
        best = group.get("best") or {}
        source = Path(group.get("file") or best["file"])
        flags_of = group.get("flags_of") or best.get("flags_of") or group["parts"][0]
        extend = {s: (int(a, 16), int(b, 16)) for s, (a, b) in (group.get("extend") or {}).items()}
        plan_rows.append({"name": group.get("name") or _slug(group["parts"], group["into"]),
                          "parts": group["parts"], "into": group["into"], "source": source.read_text(encoding="utf-8"),
                          "flags_of": flags_of, "extend": extend, "extend_objects": group.get("extend_objects") or {},
                          "ranges": {s: (int(a, 16), int(b, 16)) for s, (a, b) in (group.get("ranges") or {}).items()}})
    files = {splits_path: None}
    for path in own["unit_lists"] + own["unit_settings"]:
        files[root / path] = None
    for row in plan_rows:
        for p in row["parts"] + [row["into"]]:
            unit = objdiff.get(p)
            row.setdefault("paths", {})[p] = root / ((unit or {}).get("metadata", {}).get("source_path")
                                                     or f"src/{p}")
            files[row["paths"][p]] = None
    for path in files:
        files[path] = path.read_bytes() if path.is_file() else None
    report_path = project.file(repository, config["report"]) if config.get("report") else None
    listed_before = {path: {l.strip() for l in (files[root / path] or b"").decode("utf-8", "replace").splitlines()}
                     for path in own["unit_lists"]}

    def write(folds: list[dict], listed: set[str]) -> list[dict]:
        """The tree with `folds` applied (a fold in `listed` takes its parts' place in the unit lists)."""
        for path, data in files.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(data)
        text = splits_path.read_text(encoding="utf-8")
        written = []
        for row in folds:
            try:
                text = fold_text(text, row["parts"], row["into"], row["extend"])
            except FoldError as error:
                row["refused"] = str(error)
                continue
            written.append(row)
        splits_path.write_text(text, encoding="utf-8")
        for path in own["unit_lists"]:
            body = (root / path).read_text(encoding="utf-8")
            for row in written:
                body = fold_unit_list(body, row["parts"], row["into"], row["name"] in listed and listed_in(row, path))
            (root / path).write_text(body, encoding="utf-8")
        for path in own["unit_settings"]:
            body = (root / path).read_text(encoding="utf-8")
            for row in written:
                body = fold_settings(body, row["parts"], row["into"], row["flags_of"])
            (root / path).write_text(body, encoding="utf-8")
        for row in written:
            for p in row["parts"]:
                row["paths"][p].unlink(missing_ok=True)
            target_path = row["paths"][row["into"]]
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(row["source"], encoding="utf-8")
        return written

    def listed_in(row, path) -> bool:
        """Every part was in this unit list: the fold takes their place in it."""
        return all(p in listed_before[path] for p in row["parts"])

    def listed_all(row) -> bool:
        """The fold goes into some unit list (each list keeps it only where it had every part)."""
        return any(listed_in(row, path) for path in own["unit_lists"])

    started = time.monotonic()
    builds = 0
    with _locked(project, repository, root):
        report0 = json.loads(report_path.read_text(encoding="utf-8")) if report_path and report_path.is_file() else {}
        units0 = {u["name"]: u for u in report0.get("units", [])}
        exact0 = _exact_names(units0)
        pending = list(plan_rows)
        set_aside: list[dict] = []
        link_failed = None
        rounds: list[dict] = []
        while True:
            listed = {row["name"] for row in pending if listed_all(row)}
            written = write(pending, listed)
            builds += 1
            failed = _rebuild(project, target, root, own)
            if failed and listed:
                named = _blame(failed, [r for r in written if r["name"] in listed])
                differences = []
                if not named:      # linked but not identical: the folds holding the image's first differences
                    differences = _image_differences(project, target, root, failed)
                    named = [r for r in written if r["name"] in listed and _holds(r, differences)]
                    for row in named:
                        row["why_link"] = "the linked image differs from the original in " + ", ".join(
                            _window(w) for w in differences if _holds(row, [w]))
                rounds.append({"listed": len(listed), "named": [r["name"] for r in named],
                               "differences": [_window(w) for w in differences]})
                if named and len(named) < len(written):     # the link names these folds: retry without them
                    set_aside += [{"name": r["name"], "parts": r["parts"], "into": r["into"],
                                   "why": [r.pop("why_link", None) or "the link failed on it: "
                                           + _blame_line(failed, r)]} for r in named]
                    pending = [r for r in written if r not in named]
                    continue
            if failed and listed:      # a folded unit that does not link yet may fail the whole link: try unlisted
                link_failed = failed
                listed = set()
                written = write(pending, listed)
                builds += 1
                failed = _rebuild(project, target, root, own)
            if not failed:
                break
            blamed = _blame(failed, written)
            if blamed and len(blamed) < len(written):
                why = "the batch's build failed on it: " + _blame_line(failed, blamed[0])
            elif len(written) > 1:
                blamed = written[len(written) // 2:]
                why = "set aside: the batch's build failed and the error names no fold; apply it again"
            else:
                blamed = written
                why = "the build failed on it: " + _blame_line(failed, written[0])
            set_aside += [{"name": r["name"], "parts": r["parts"], "into": r["into"], "why": [why]} for r in blamed]
            pending = [r for r in written if r not in blamed]
            if not pending:
                write([], set())
                builds += 1
                restored = _rebuild(project, target, root, own)
                return {"target": target, "applied": [], "skipped": skipped, "rejected": set_aside,
                        "build_failed": failed, "restored": restored is None, "builds": builds,
                        "seconds": round(time.monotonic() - started, 1)}
        units1 = _report_units(project, target)
        exact1 = _exact_names(units1)
        lost = exact0 - exact1
        objdiff1 = _objdiff_for(project, target)
        kept, rejected = [], []
        for row in written:
            unit = objdiff1.get(row["into"])
            now = units1.get(unit["name"]) if unit else None
            names = {f["name"] for f in (now or {}).get("functions") or []}
            reasons = [f"lost {name}" for name, _ in sorted(lost) if name in names][:6]
            if now is None:
                reasons.append("the build made no unit for it")
            else:
                data0 = sum(_state(units0, objdiff.get(p)).get("matched_data", 0) for p in row["parts"])
                data1 = int((now.get("measures") or {}).get("matched_data", 0) or 0)
                if data1 < data0:
                    reasons.append(f"matched data {data0} -> {data1}")
                complete0 = all(_state(units0, objdiff.get(p)).get("complete") for p in row["parts"])
                if complete0 or row["name"] in listed:
                    reasons += _fully_exact(now)[:6]
            if reasons:
                rejected.append({"name": row["name"], "parts": row["parts"], "into": row["into"], "why": reasons})
            else:
                kept.append(row)
        refused = [{"name": r["name"], "why": [r["refused"]]} for r in plan_rows if r.get("refused")]
        relink = {row["name"] for row in kept if listed_all(row)}
        if rejected or relink != listed & {row["name"] for row in kept}:
            write(kept, relink)
            builds += 1
            failed = _rebuild(project, target, root, own)
            if failed and relink:
                write(kept, set())
                builds += 1
                failed = _rebuild(project, target, root, own)
                relink = set()
            if failed:
                write([], set())
                builds += 1
                _rebuild(project, target, root, own)
                return {"target": target, "applied": [], "skipped": skipped, "rejected": set_aside + rejected,
                        "build_failed": failed, "restored": True, "builds": builds,
                        "seconds": round(time.monotonic() - started, 1)}
        exact2 = _exact_names(_report_units(project, target))
    return {"target": target, "applied": [{"name": r["name"], "into": r["into"], "parts": r["parts"],
                                           "listed": r["name"] in relink} for r in kept],
            "rejected": set_aside + rejected + refused, "skipped": skipped, "builds": builds,
            "link_failed": link_failed if not relink else None, "rounds": rounds,
            "exact_before": len(exact0), "exact_after": len(exact2), "lost": sorted(n for n, _ in exact0 - exact2),
            "seconds": round(time.monotonic() - started, 1)}


def _names(row: dict) -> tuple[list[str], list[str]]:
    """What a build's output calls a fold: its units' paths and object files, and its extension's objects."""
    units = row["parts"] + [row["into"]]
    files = [Path(u).stem + ".o" for u in units]
    symbols = [name for rows in (row.get("extend_objects") or {}).values() for _, _, name in rows]
    return units + files, symbols


def _names_in(text: str, paths: list[str]) -> bool:
    return any(p in text if "/" in p else re.search(r"(?<![\w.])" + re.escape(p) + r"\b", text) for p in paths)


def _image_differences(project, target: str, root: Path, failed: str) -> list[tuple[int, int]]:
    """When a build's checksum step names its image (`path.dol: FAILED`), where it starts to differ from the
    original, as address windows: the first differing byte of each section, and, from the linked ELF next to the
    image, the gap between the last symbol still at its original address and the first one that moved. A fold
    whose object grew or shrank holds the second even when the first byte that differs is a reference to it."""
    from .gc import Dol
    from .inspect_dol import _dol
    named = re.search(r"(\S+\.dol): FAILED", failed)
    path = root / named.group(1) if named else None
    if path is None or not path.is_file():
        return []
    try:
        windows = [(a, a + 1) for a in _first_differences(Dol.load(path), _dol(project, target))]
    except (OSError, ValueError):
        return []
    linked = path.with_suffix(".elf")
    if linked.is_file():
        from .bridge import _symbol_table
        from .elf import Elf
        try:
            windows += _shifts(Elf.load(linked), _symbol_table(project, target)[0])
        except (OSError, ValueError):
            pass
    return windows


def _window(window: tuple[int, int]) -> str:
    lo, hi = window
    return f"0x{lo:08X}" if hi == lo + 1 else f"0x{lo:08X}-0x{hi - 1:08X}"


def _shifts(elf, original) -> list[tuple[int, int]]:
    """Per section of the original, the window from the last symbol the link left at its original address to the
    first one it moved (both by name, in original address order)."""
    built = {}
    for symbol in elf.symbols:
        if symbol.name and 0 < symbol.section < 0xFF00 and symbol.kind in ("func", "object"):
            built.setdefault(symbol.name, set()).add(symbol.value)
    windows, last, moved = [], {}, set()
    for symbol in sorted(original, key=lambda s: s.address):
        at = built.get(symbol.name)
        if at is None or len(at) > 1 or symbol.section in moved:
            continue
        if symbol.address in at:
            last[symbol.section] = symbol.address
        else:
            moved.add(symbol.section)
            windows.append((last.get(symbol.section, symbol.address), symbol.address + 1))
    return windows


def _first_differences(built, original) -> list[int]:
    """Per section of two DOLs, the original's address of the first byte where they differ."""
    out = []
    for mine, theirs in zip(built.sections, getattr(original, "sections", [])):
        a = built.raw[mine.offset:mine.offset + mine.size]
        b = original.raw[theirs.offset:theirs.offset + theirs.size]
        if a != b:
            at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            out.append(theirs.address + at)
    return out


def _holds(row: dict, windows: Iterable[tuple[int, int]]) -> bool:
    ranges = list((row.get("ranges") or {}).values()) + list(row["extend"].values())
    return any(lo < b and a < hi for a, b in windows for lo, hi in ranges)


def _blame(failed: str, rows: list[dict]) -> list[dict]:
    """The folds a failed build's output names: by a part's or the folded unit's path or object file, by an object
    of its extension (a symbol the link lost), or by an address within 0x40 of an end of one of its ranges."""
    addresses = {int(a, 16) for a in re.findall(r"0x([0-9A-Fa-f]{8,16})", failed)}
    addresses |= {int(a, 16) for a in re.findall(r"_([0-9A-Fa-f]{8})_", failed)}
    quoted = set(re.findall(r"'([^']+)'|\"([^\"]+)\"|`([^`]+)`", failed))
    quoted = {q for groups in quoted for q in groups if q}
    out = []
    for row in rows:
        paths, symbols = _names(row)
        if _names_in(failed, paths) or quoted & set(symbols):
            out.append(row)
            continue
        ranges = list((row.get("ranges") or {}).values()) + list(row["extend"].values())
        if any(abs(a - end) <= 0x40 for a in addresses for lo, hi in ranges for end in (lo, hi)):
            out.append(row)
    return out


def _blame_line(failed: str, row: dict) -> str:
    lines = [line.strip() for line in failed.splitlines() if line.strip()]
    paths, symbols = _names(row)
    named = [i for i, line in enumerate(lines) if _names_in(line, paths) or any(f"'{n}'" in line for n in symbols)]
    if named:     # a linker's detail line with the error line above it
        k = named[0]
        line = lines[k]
        if k and lines[k].startswith("#") and re.search(r"error|undefined", lines[k - 1] + line, re.I):
            line = " ".join(l.lstrip("#").strip() for l in lines[max(0, k - 1):k + 1])
        return line[:200]
    return ([line for line in lines if re.search(r"error|invalid|failed", line, re.I)] or lines or [""])[-1][:200]


def load_checked(path: Path, only: Iterable[str] | None = None) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    wanted = set(only or ())
    return [g for g in data["groups"] if not wanted or wanted & ({g["name"], g["into"]} | set(g["parts"]))]


# Output

def render_plan(data: dict, limit: int = 40) -> str:
    lines = [f"{data['total']} fold groups: " + ", ".join(f"{n} {s}" for s, n in sorted(data["statuses"].items()))]
    for group in data["groups"][:limit]:
        lines.append(f"{group['status']:9} {group['into']}  <= {len(group['parts'])} parts")
        for part in group["parts"]:
            state = group["state"].get(part, {})
            mark = "*" if part in group["between"] else " "
            lines.append(f"   {mark} {part}  " + (f"{state['exact']}/{state['functions']} exact"
                                                   + (", linked" if state.get("complete") else "")
                                                   if state.get("built") else "no source"))
        for key in ("foreign", "two_files", "unclaimed"):
            for row in group[key][:3]:
                lines.append(f"     {key.replace('_', ' ')}: {row}")
        if group["extend"]:
            lines.append("     extend: " + ", ".join(f"{s} to {a}-{b}" for s, (a, b) in group["extend"].items()))
        if group["evidence"]:
            lines.append(f"     because: {group['evidence'][0]}")
    if len(data["groups"]) > limit:
        lines.append(f"... {len(data['groups']) - limit} more (--limit, --json)")
    lines.append("* a unit between two paired parts (one file's code is contiguous)")
    return "\n".join(lines)


def render_check(data: dict, limit: int = 60) -> str:
    lines = [f"checked in {data['seconds']}s: " + ", ".join(f"{n} {s}" for s, n in sorted(data["checks"].items())),
             f"merged sources in {data['folder']}"]
    for group in data["groups"][:limit]:
        best = group.get("best") or {}
        detail = ""
        if best.get("status") == "COMPILE":
            error = best.get("error") or {}
            detail = f"{error.get('message', '')[:80]} @ `{error.get('text', '')[:50]}`"
        elif best:
            detail = f"{best.get('exact')}/{best.get('total')} exact, +{len(best.get('gained', []))}"
            if best.get("lost") or best.get("missing"):
                detail += f", lost {', '.join((best.get('lost') or []) + (best.get('missing') or []))[:100]}"
            if best.get("fixes"):
                detail += f", {len(best['fixes'])} declaration(s) dropped"
            if best.get("packed") and group["check"] == "TWO-FILES":
                detail += f"; {best['packed'][0][:140]}"
            elif best.get("data"):
                detail += f"; data: {'; '.join(best['data'])[:120]}"
        lines.append(f"{group['check']:9} {group['name']:44} {detail}")
    return "\n".join(lines)


def render_apply(data: dict) -> str:
    lines = [f"applied {len(data.get('applied', []))} fold(s) in {data.get('builds')} build(s), "
             f"{data.get('seconds')}s"]
    if data.get("link_failed"):
        lines.append("with the folds in the unit lists the build failed, so they were tried unlisted:\n"
                     + data["link_failed"][-1500:])
    if data.get("build_failed"):
        lines.append("the build failed with the batch; everything was restored:\n" + data["build_failed"][-1500:])
    if "exact_before" in data:
        lines.append(f"exact functions {data['exact_before']} -> {data['exact_after']}"
                     + (f"; lost {', '.join(data['lost'][:10])}" if data["lost"] else ""))
    for row in data.get("applied", []):
        lines.append(f"kept     {row['into']} <= {len(row['parts'])} parts" + (" (listed)" if row["listed"] else ""))
    for row in data.get("rejected", []):
        lines.append(f"undone   {row['name']}: {'; '.join(row['why'][:4])}")
    for row in data.get("skipped", []):
        lines.append(f"skipped  {row['name']}: {row['why']}")
    return "\n".join(lines)
