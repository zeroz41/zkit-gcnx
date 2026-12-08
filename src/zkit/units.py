"""Translation units from evidence in the original's code and data, proposed fresh or checked against a decomp's
existing splits. Each kind of evidence states the compiler or format fact it rests on, and applies only where
that fact holds:

- **file strings** (every platform): code citing one source path (`__FILE__` in asserts and logs) belongs to that
  file's unit; functions between two of the same file belong to it too; a function only one unit calls, placed
  beside it, is that unit's static helper. A header path is an inline compiled into its user, never an anchor.
- **classes** (a module whose symbol table marks inlines and template instances weak): a class's strong functions
  are compiled in the one file its cited functions cite, so they count like that file's string beside its
  citations.
- **another build** (the signatures of a build of the same code with units): a function matched there is in the
  unit that build put it in, where it cites no file itself, and counts like a file string. The linker keeps one
  order, so its units come out as runs here too. Its boundaries yield to the code's own between the same two
  files, never where it puts a third file between them; its unit for a function yields where the code joins that
  function to another file's.
- **reach**: a file's evidence reaches through the data its code shares and a short way past it; a longer run tied
  to neither of two files is a unit of its own (a library no string names), not either file's.
- **separation** (compilers that give every unit its own literals: CodeWarrior): two copies of one constant are
  in two units, so a boundary lies between the functions using them.
- **join**: data only a tight run of functions uses belongs to one unit, so no boundary falls inside that run.
  Writable statics count everywhere; literals only where they are per unit (clang shares them across units).
  A global holds its users together wrongly where several files use it: two functions citing different files
  themselves are in different units whatever data joins them, unless the files' citations interleave (one file
  includes the other).
- **merged literals** (a linker keeping one copy of each literal for the module: clang's strings and constants):
  each kind is one block, the first unit's copy of each literal in it, so a literal is its first user's and a
  unit owns a range in each block (strings, constants, other read-only data).
- **first use** (an ELF module marking inlines and template instances weak): every unit using one compiles it
  after its first use there and the linker keeps the first unit's copy, so it is in its earliest user's unit.
- **order**: a boundary between functions is one in each data section too, so it goes where the fewest
  references would land on the wrong side; among equal places, where it splits the fewest classes' own
  functions and the fewest short calls (a static helper sits beside its callers).
- **names**: a unit with no file string is named after the class its functions belong to.
On a decomp in progress, the same evidence finds folds (two units using one copy of a unit's data), splits (one
unit holding two copies of one literal) and claims (data in no unit that one unit's code alone uses, a class's
table whose constructors are in one unit). Everything is a proposal with its evidence.
"""

from __future__ import annotations

import bisect
import collections
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .program import CODE_SECTIONS, DataObject, Program

TIGHT = 60          # functions: data used across a wider run is shared (a global), not one unit's
POOL_REACH = 24     # functions: a pool out of code order farther than this is a cited constant, not one unit's
POOL_BYTES = 0x400  # bytes: and the two literals no farther apart than one unit's pool
LITERAL_SIZES = range(1, 65)
LITERAL_SECTIONS = (".sdata2", ".rodata", ".data")
WRITABLE_SECTIONS = (".data", ".bss", ".sdata", ".sbss")
READ_ONLY_SECTIONS = (".rodata",)   # a Switch module's read-only data: a file's static, when it is not a string
WINDOW = 24         # functions on each side of a boundary whose references decide where it goes
FILL_FUNCTIONS, FILL_BYTES = 48, 0x8000  # between two functions of one file, fill only a gap this small
SOURCE = re.compile(r"\.(c|cc|cp|cpp|cxx|h|hh|hpp|inl|inc)$", re.I)
HEADER = re.compile(r"\.(h|hh|hpp|inl|inc)$", re.I)
BARE_SOURCE = re.compile(r"^[A-Za-z_][\w.+-]*\.(c|cc|cp|cpp|cxx)$", re.I)   # `__FILE__` compiled from its folder
SIGNATURE = re.compile(r"^(?P<name>(?:[A-Za-z_][\w<>,*& ]*::)+~?[A-Za-z_]\w*)\s*\(")


# Evidence

@dataclass
class Evidence:
    local: dict[DataObject, list[int]]                 # data a tight run of functions uses -> those functions
    joins: list[tuple[int, int, str]]                  # (first, last) function index that one unit holds, why
    separations: list[tuple[int, int, str]]            # a boundary lies before a function index in [lo, hi], why
    files: dict[int, str] = field(default_factory=dict)        # function index -> source file it cites
    cited: list[tuple[int, int, str]] = field(default_factory=list)   # joins of runs whose code cites one file
    firsts: list[tuple[int, int, str]] = field(default_factory=list)  # joins of a weak function and its first user
    direct: set[tuple[int, int, str]] = field(default_factory=set)    # separations the code itself states
    borrowed: set[tuple[int, int, str]] = field(default_factory=set)  # separations only another build gives
    reach: list[tuple[int, int, str]] = field(default_factory=list)   # a unit-local object's users (`_direct_reach`)
    static_users: dict = field(default_factory=dict)   # an object every user forms directly -> its users (`_direct_reach`)
    names: dict[int, str] = field(default_factory=dict)        # function index -> `Class::method` it cites
    placed: set[int] = field(default_factory=set)              # function indexes whose file is another build's unit
    tabled: set[tuple[int, int, str]] = field(default_factory=set)   # the joins class tables give (`_table_joins`)
    classed: set[int] = field(default_factory=set)             # function indexes whose file is their class's
    pairs: dict[tuple[int, int, str], tuple[str, str]] = field(default_factory=dict)  # separation -> its files
    edges: dict[tuple[int, int, str], int] = field(default_factory=dict)   # where a file's evidence ends or
                                                                           # starts -> the side it is on
    roots: list[str] = field(default_factory=list)
    apart: list[tuple[int, int, str]] = field(default_factory=list)   # separations placed after all the others:
                                                                      # only where those left none
    tails: list[tuple[int, int, str]] = field(default_factory=list)   # separations placed after the stated ones,
                                                                      # before `apart`: only where those left none
    beyond: list[tuple[int, int, str]] = field(default_factory=list)  # `apart` for a callee cheap only below the
                                                                      # threshold itself: placed after `languages`
    languages: list[tuple[int, int, str]] = field(default_factory=list)   # separations placed last, after `apart`:
                                                                          # only where all the others left none
    globals: set[tuple[int, int, str]] = field(default_factory=set)   # joins only a global's near users make
    inlined: set[tuple[int, int, str]] = field(default_factory=set)   # joins only another class's constructor
                                                                      # forming a table's address makes
    ordered: list[tuple[int, int, str]] = field(default_factory=list)  # joins a pool out of code order makes
    sources: set[str] = field(default_factory=set)     # another build's units that are files of the sources
                                                       # (compiled objects'): a name, never a piece or placeholder
    toward: dict[tuple[int, int, str], int] = field(default_factory=dict)   # separation -> the place its
                                                                            # boundary takes among equal ones

    def joined(self, count: int, joins: list[tuple[int, int, str]] | None = None) -> list[bool]:
        """joined[p]: a boundary before function p would split one unit (by `joins`, default all of them)."""
        cover = [0] * (count + 2)
        for lo, hi, _ in self.joins if joins is None else joins:
            if hi > lo:
                cover[lo + 1] += 1
                cover[hi + 1] -= 1
        out, running = [False] * (count + 1), 0
        for p in range(1, count + 1):
            running += cover[p]
            out[p] = running > 0
        return out


def _shared_data(program: Program) -> set[int]:
    """Switch (ELF): data the module marks weak (a template's or an inline class's table, an inline function's
    static, its guard) is compiled into every unit using it and kept from the first: the functions using it are
    no one unit's for it."""
    if program.platform.name != "switch":
        return set()
    weak = set(getattr(program.image, "weak", ()))
    return {o.address for o in getattr(program, "objects", ()) if o.scope == "weak" or o.address in weak}


def _initialized(program: Program) -> set[int]:
    """Switch: the data objects some unit's own static initializer stores into (`_initializers`): globals that unit
    defines (a class's static type descriptor), which other units' code (their initializers' parent tables, a type test)
    reaches through the GOT, so the functions near each other that use one are no one unit's for it."""
    from .aarch64 import global_stores
    out: set[int] = set()
    initializers = _initializers(program)
    load64 = program.image.pointers.get if initializers else None
    for index in initializers:
        function = program.functions[index]
        words = program.platform.words(program.image, function.address, function.size)
        for address in global_stores(words, function.address, load64):
            found = program.object_at(address)
            if found is not None:
                out.add(found.address)
    return out


def evidence(program: Program, placed: dict[int, str] | None = None, sources: Iterable[str] = ()) -> Evidence:
    users = program.users()
    local = {o: sorted(fs) for o, fs in users.items() if fs and max(fs) - min(fs) <= TIGHT}
    initialized = _initialized(program)
    per_unit = program.platform.literals_per_unit
    text = program.platform.text
    shared = _shared_data(program)
    tight = [(o, fs) for o, fs in local.items()
             if fs[-1] > fs[0] and (o.section in WRITABLE_SECTIONS or per_unit) and o.address not in initialized
             and o.address not in shared]
    joins = [(fs[0], fs[-1], f"{o.name} ({o.section}) is one unit's") for o, fs in tight]
    separations = []
    if per_unit:
        pooled = _pooled_literals(program, local)
        copies: dict[tuple[str, bytes], list[DataObject]] = collections.defaultdict(list)
        for o in local:
            if o.section in LITERAL_SECTIONS and o.size in LITERAL_SIZES and (pooled is None or o in pooled):
                try:
                    copies[(o.section, program.read(o.address, o.size))].append(o)
                except ValueError:
                    continue
        for group in copies.values():
            group.sort(key=lambda o: local[o][0])
            for a, b in zip(group, group[1:]):
                if local[b][0] > local[a][-1]:
                    separations.append((local[a][-1] + 1, local[b][0],
                                        f"two copies of one constant: {text(a.address)} and {text(b.address)}"))
    copies = list(separations)
    firsts = _first_users(program)
    ev = Evidence(local, joins + firsts, separations, firsts=firsts)
    ev.globals = {row for row, (o, fs) in zip(joins, tight) if _through_got(program, o, fs)}
    ev.reach = _direct_reach(program, users, shared | initialized, _merged_users(program), ev.static_users)
    ev.sources = set(sources)
    _file_evidence(program, ev, placed)
    ev.reach = _cited_reach(ev)
    tabled = _table_joins(program, ev)
    ev.joins += tabled
    ev.tabled = set(tabled)
    out_of_order = _tables_out_of_order(program)       # as sure as one file's citations around another's
    ev.joins += out_of_order
    ev.cited += out_of_order
    tails = _key_function_tails(program, ev)          # as sure as a citation: the link order states it
    ev.joins += tails
    ev.cited += tails
    ev.joins += _held_statics(program, ev)
    _out_of_line_calls(program, ev)
    _language_runs(program, ev)
    _deferred_tails(program, ev)
    _initializer_ends(program, ev)
    _initializers_apart(program, ev)
    _start_up_object(program, ev)
    ev.ordered = _pools_out_of_order(program, local, copies + [r for r in ev.separations if r in ev.direct])
    ev.joins += ev.ordered
    return ev


def _pooled_literals(program: Program, objects) -> set[DataObject] | None:
    """GameCube (CodeWarrior): the objects that are a unit's pooled literals, kept once per unit: a scalar constant
    every access loads into a float register (`lfs`/`lfd`). A local aggregate's initializer (a `Vec v = {0, 0, 0}`,
    a `char name[] = "..."` padded to 16 bytes, a table copied word by word with `lwz` or formed with `addi`) is
    emitted once per use, so two copies of one in a unit say nothing of a boundary. None where accesses carry no
    kind."""
    if program.platform.name != "gamecube":
        return None
    kinds: dict[DataObject, set[str]] = collections.defaultdict(set)
    for rows in program.refs.values():
        for _, address, kind in rows:
            found = program.object_at(address)
            if found is not None and found in objects:
                kinds[found].add(kind)
    return {o for o, k in kinds.items() if k and k <= {"f32", "f64"}}


def _through_got(program: Program, o: DataObject, fs) -> bool:
    """Switch, built -fPIC with default visibility (`got_globals`): whether some code in fs loads o's address from
    a `.got` slot, as every unit's code reaches a global of default visibility (a class's static member, a file's
    exported variable), its defining unit's too: the next file's code reaches it the same way as its own file's."""
    if program.platform.name != "switch" or not got_globals(program.cflags):
        return False
    from .aarch64 import track_addresses
    from .platform import _got
    slots = _got(program.image)
    load64 = program.image.pointers.get
    for i in fs:
        f = program.functions[i]
        for a, kind in track_addresses(program.platform.words(program.image, f.address, f.size), f.address,
                                       None).values():
            if kind == "load" and any(lo <= a < hi for lo, hi in slots):
                value = load64(a)
                if value is not None and o.address <= value < o.address + max(o.size, 1):
                    return True
    return False


def _direct_reach(program: Program, users, skip: set[int], merged=None, found=None) -> list[tuple[int, int, str]]:
    """Switch, built -fPIC with default visibility (`got_globals`): code reaches a global through its `.got` slot,
    its own unit's too; a writable object every user forms the address of directly (adrp, no slot) is a file's static (or
    hidden): all its users are the unit defining it, however far apart. Another build's placements do not cut them
    apart (`boundaries`) where the code in the span cites its file (`_cited_reach`); its own citations still do.
    `merged` (`_merged_users`): the functions reaching an object at an offset from another one's address they form,
    one block of a file's statics: its users too. `found` gets every object so formed (however near its users) and
    its functions. Read-only data (a constant object no data points to and not a string, whose address the code
    forms itself, or reaches as a relative table's entry) goes to `found` only: such a file's static.
    """
    if program.platform.name != "switch" or not got_globals(program.cflags):
        return []
    merged = merged or {}
    from .aarch64 import track_addresses, relative_references
    from .nxdata import int32_reader
    read32 = int32_reader(program.image)
    formed: dict[int, list[int]] = {}             # function index -> the addresses its code forms itself

    def direct(o: DataObject, fs) -> bool:        # `_formed_directly`, each function's code read once
        for i in fs:
            if i not in formed:
                f = program.functions[i]
                words = program.platform.words(program.image, f.address, f.size)
                formed[i] = [a for a, _ in track_addresses(words, f.address, None).values()]
                formed[i] += [a for _, a in relative_references(words, f.address, read32, getattr(program, "_extent", None))]
            if not any(o.address <= a < o.address + max(o.size, 1) for a in formed[i]):
                return False
        return True
    pointed: set[int] | None = None               # read-only objects data points to (a table's entries)

    def held(o: DataObject) -> bool:
        nonlocal pointed
        if pointed is None:
            pointed = {o.address for o in map(program.object_at, (t for _, t in program.pointers)) if o is not None}
        return o.address in pointed
    out = []
    for o in set(users) | set(merged):
        fs = users.get(o, set())
        every = fs | merged.get(o, set())
        if o.address in skip or not every:
            continue
        if o.section not in WRITABLE_SECTIONS:
            if found is not None and o.section in READ_ONLY_SECTIONS and not held(o) \
                    and not _string(program, o) and direct(o, fs):
                found[o] = every
            continue
        wide = len(every) >= 2 and max(every) - min(every) > TIGHT
        if (wide or found is not None) and direct(o, fs):
            if wide:
                out.append((min(every), max(every), f"{o.name} ({o.section}) is formed directly, never through the GOT"))
            if found is not None:
                found[o] = every
    return sorted(out)


def _string(program: Program, o: DataObject) -> bool:
    """A NUL-terminated run of printable bytes (a literal the linker may merge with another unit's)."""
    try:
        raw = program.read(o.address, max(o.size, 1))
    except ValueError:
        return False
    text = raw.rstrip(b"\0")
    return o.data == "string" or (bool(text) and len(text) < len(raw) and all(0x20 <= b < 0x7F or b in (9, 10, 13)
                                                                            for b in text))


def _merged_users(program: Program) -> dict[DataObject, set[int]]:
    """Switch (clang): a file's statics merged into one block (`.L_MergedGlobals`) are reached from one base
    address: the code forms the first one's address (adrp, add) and loads or stores the others at offsets from it
    (`aarch64.track_bases`). {object: the functions reaching it so}, for the writable objects such an offset lands
    in other than the base's own, in the base's section. Only the functions forming a writable object's whole
    address are read."""
    if program.platform.name != "switch":
        return {}
    from .aarch64 import track_bases
    out: dict[DataObject, set[int]] = collections.defaultdict(set)
    for i, rows in program.refs.items():
        if not any(kind == "addr" and (o := program.object_at(a)) is not None and o.section in WRITABLE_SECTIONS
                   for _, a, kind in rows):
            continue
        f = program.functions[i]
        for base, address, _ in track_bases(program.platform.words(program.image, f.address, f.size),
                                            f.address).values():
            held, found = program.object_at(base), program.object_at(address)
            if held is not None and found is not None and found is not held and found.section == held.section \
                    and held.section in WRITABLE_SECTIONS:
                out[found].add(i)
    return out


def _merged_blocks(program: Program) -> list[tuple[list[DataObject], set[int]]]:
    """Switch (clang): the blocks of a file's statics merged into one (`.L_MergedGlobals`): objects some function
    reaches at offsets from another one's address it formed (`aarch64.track_bases`), joined while they share an
    object or overlap. [(members by address, the functions reaching them so)], blocks of two or more objects."""
    if program.platform.name != "switch":
        return []
    from .aarch64 import track_bases
    parent: dict[int, int] = {}

    def root(a: int) -> int:
        while parent.get(a, a) != a:
            parent[a] = parent.get(parent[a], parent[a])
            a = parent[a]
        return a
    objects: dict[int, DataObject] = {}
    users: dict[int, set[int]] = collections.defaultdict(set)
    for i, rows in program.refs.items():
        if not any(kind == "addr" and (o := program.object_at(a)) is not None and o.section in WRITABLE_SECTIONS
                   for _, a, kind in rows):
            continue
        f = program.functions[i]
        for base, address, _ in track_bases(program.platform.words(program.image, f.address, f.size),
                                            f.address).values():
            held, found = program.object_at(base), program.object_at(address)
            if held is None or found is None or found is held or found.section != held.section \
                    or held.section not in WRITABLE_SECTIONS:
                continue
            objects[held.address], objects[found.address] = held, found
            parent[root(found.address)] = root(held.address)
            users[held.address].add(i)
            users[found.address].add(i)
    groups: dict[int, list[int]] = collections.defaultdict(list)
    for a in objects:
        groups[root(a)].append(a)
    spans = sorted((min(m), max(a + max(objects[a].size, 1) for a in m), m) for m in groups.values())
    out: list[list[int]] = []
    end = None
    for lo, hi, members in spans:                 # overlapping blocks are one (a member's fields reached apart)
        if out and lo < end and objects[out[-1][0]].section == objects[lo].section:
            out[-1] += members
            end = max(end, hi)
        else:
            out.append(list(members))
            end = hi
    return [(sorted((objects[a] for a in m), key=lambda o: o.address), set().union(*(users[a] for a in m)))
            for m in out]


def _blocks_before_globals(program: Program, ev: Evidence, units: Units, unit_of: list,
                           detail: list | None = None) -> list[tuple[str, tuple[int, int, str]]]:
    """Switch, built -fPIC with default visibility (`got_globals`): clang merges a file's statics used together into
    one block (`_merged_blocks`) it creates after all the file's other globals, so in a section nothing the file
    defines follows its block. A global reached through the GOT (default visibility: never merged) after a block
    in one unit's range of that section is the next file's, and so is the code reaching the statics after it
    directly: the unit holds two files. [(unit, (first, last, why))]: the boundary lies after the block's last user,
    at the latest before the first function of the unit reaching such a static. `detail` gets, per row, the global
    after the block and {function: the statics after it it reaches} for every function reaching them."""
    if program.platform.name != "switch" or not got_globals(program.cflags):
        return []
    blocks = _merged_blocks(program)
    if not blocks:
        return []
    users = program.users()
    objects = sorted((o for o in program.objects if o.section in WRITABLE_SECTIONS), key=lambda o: o.address)
    starts = [o.address for o in objects]
    statics = {o.address: fs for o, fs in _file_statics(ev)}
    text = program.platform.text
    out = []
    for members, fs in blocks:
        last = max(fs)
        held = units.at(members[0].address)
        if held is None or {unit_of[i] for i in fs} != {held}:
            continue
        end = max(o.address + max(o.size, 1) for o in members)
        inside = {o.address for o in members}
        k = bisect.bisect_left(starts, end)
        after = None
        while k < len(objects) and objects[k].section == members[0].section and units.at(objects[k].address) == held:
            o = objects[k]
            if o.address not in inside and _through_got(program, o, users.get(o, ())):
                after = o
                break
            k += 1
        if after is None:
            continue
        later = []
        reach: dict[int, set[int]] = collections.defaultdict(set)
        while k < len(objects) and objects[k].section == after.section and units.at(objects[k].address) == held:
            later += [i for i in statics.get(objects[k].address, ()) if i > last and unit_of[i] == held]
            for i in statics.get(objects[k].address, ()):
                reach[i].add(objects[k].address)
            k += 1
        if not later:
            continue
        if detail is not None:
            detail.append((after, dict(reach)))
        out.append((held, (last + 1, min(later), f"{after.name} ({after.section}, reached through the GOT) follows "
                                                 f"the block of statics merged at {text(members[0].address)}")))
    return out


def _block_moves(program: Program, ev: Evidence, units: Units, unit_of: list) -> list[dict[str, Any]]:
    """Switch: a unit `_blocks_before_globals` finds holding two files, the second file's statics (after the global
    following the first's block) reached by the next unit's code too, holds the start of the next unit's file: the
    boundary is off, no file is missing. The next file's code starts at the unit's first function reaching those
    statics (`_blocks_before_globals`' latest boundary) and runs on to the next unit (a file's code is one run), its
    data at the global after the block, to the end of the unit's range there. [{unit, from, section, start, end, objects}]."""
    detail: list = []
    rows = _blocks_before_globals(program, ev, units, unit_of, detail)
    text = program.platform.text
    functions = program.functions
    out = []
    for (held, (_, first, _why)), (after, reach) in zip(rows, detail):
        start = functions[first].address
        code = next((r for r in units.ranges if r[2] == held and r[3] == ".text" and r[0] <= start < r[1]), None)
        data = next((r for r in units.ranges
                     if r[2] == held and r[3] == after.section and r[0] <= after.address < r[1]), None)
        if code is None or data is None:
            continue
        k = bisect.bisect_left([f.address for f in functions], code[1])
        following = unit_of[k] if k < len(functions) else None
        if following is None or following == held or not any(unit_of[i] == following for i in reach):
            continue
        out.append({"unit": following, "from": held, "section": ".text", "start": text(start), "end": text(code[1]),
                    "objects": k - first})
        out.append({"unit": following, "from": held, "section": after.section, "start": text(after.address),
                    "end": text(data[1]),
                    "objects": sum(1 for o in program.objects if after.address <= o.address < data[1])})
    return out


def _moved(splits: list[tuple[str, str, int, int]], moves: list[dict[str, Any]], base: int
           ) -> list[tuple[str, str, int, int]]:
    """splits with each move's [start, end) cut off the edge of the `from` unit's range and given to `unit`."""
    rows = list(splits)
    for m in moves:
        a, b = int(m["start"], 16) - base, int(m["end"], 16) - base
        for n, (unit, section, lo, hi) in enumerate(rows):
            if unit == m["from"] and section == m["section"] and lo <= a and b <= hi and (lo == a or hi == b):
                rows[n] = (unit, section, b, hi) if lo == a else (unit, section, lo, a)
                rows.append((m["unit"], section, a, b))
                break
    return [r for r in rows if r[2] < r[3]]


def _installers(program: Program, tables: Iterable[int]) -> dict[int, list[int]]:
    """Switch: each class table (its start) -> the indexes of the functions storing its address point (16 bytes in) at
    offset 0 of their object (`this`): its class's constructors and destructors, in code order. The address formed
    directly or read from the GOT (`load64`)."""
    from .aarch64 import object_stores, THIS
    starts = set(tables)
    load64 = program.image.pointers.get
    out: dict[int, list[int]] = collections.defaultdict(list)
    for i, rows in sorted(program.refs.items()):
        if not any(a in starts or a - 16 in starts for _, a, _ in rows):
            continue
        f = program.functions[i]
        found = {row[4] - 16 for row in object_stores(program.platform.words(program.image, f.address, f.size),
                                                       f.address, load64)
                 if row[0] == "store" and row[2] == THIS and row[3] == 0 and row[4] - 16 in starts}
        for table in found:
            out[table].append(i)
    return out


def _table_head_moves(program: Program, units: Units, unit_of: list) -> list[dict[str, Any]]:
    """Switch: a file's first data in a writable section is what its code first creates, and a class table is
    created by the constructor storing it: a unit whose first .data range starts with a class table, installed by
    a function of the unit's first .text range, has its file's code from that constructor on. The functions of the
    range before it are the previous unit's (the one whose code ends where the range starts) when each one reaches
    nothing of this unit (no call either way, none of its data, no member of a class its other functions are
    members of) and something only the previous unit has: every caller there, data of its range, a function only it
    calls, or a class its functions are members of. Any function before the constructor tied to neither unit keeps
    the boundary (the evidence does not reach it). [{unit, from, section, start, end, objects}], as `_static_moves`."""
    if program.platform.name != "switch":
        return []
    functions = program.functions
    tables = _class_tables(program)
    shared = _shared_data(program)
    by_unit: dict[str, list[tuple[int, int, str]]] = collections.defaultdict(list)
    for lo, hi, unit, section in units.ranges:
        by_unit[unit].append((lo, hi, section))
    objects = sorted(program.objects, key=lambda o: o.address)
    starts = [o.address for o in objects]
    heads = {}                                     # unit -> (its first .text range's start, the table, its start)
    for unit, ranges in by_unit.items():
        data = min((r for r in ranges if r[2] == ".data"), default=None)
        code = min((r for r in ranges if r[2] == ".text"), default=None)
        if data is None or code is None:
            continue
        k = bisect.bisect_left(starts, data[0])     # the range's first object (alignment padding before it)
        if k < len(objects) and objects[k].address in tables and objects[k].address < data[1]:
            heads[unit] = (code, objects[k].address)
    if not heads:
        return []
    installers = _installers(program, {table for _, table in heads.values()})
    stubs = linker_code(program)                   # a module's PLT stubs: no unit's code
    calls = {i: [j for j in targets if j not in stubs] for i, targets in program.calls.items()}
    callers: dict[int, set[int]] = collections.defaultdict(set)
    for i, targets in calls.items():
        for j in targets:
            callers[j].add(i)
    classes = _function_classes(program)
    members: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for i, cls in classes.items():
        if unit_of[i] is not None:
            members[unit_of[i]][cls] += 1
    text = program.platform.text
    addresses = [f.address for f in functions]

    def reached(i: int) -> set[str | None]:        # the units holding the data a function's code reaches
        out = set()
        for _, address, _ in program.refs.get(i, ()):
            o = program.object_at(address)
            if o is not None and o.address not in shared:
                out.add(units.at(o.address))
        return out
    out = []
    for unit, ((lo, hi, _), table) in sorted(heads.items()):
        mine = [i for i in installers.get(table, ()) if lo <= functions[i].address < hi]
        first = bisect.bisect_left(addresses, lo)
        if not mine or mine[0] == first or first == 0:
            continue
        head = range(first, mine[0])
        before = unit_of[first - 1]
        if before is None or before == unit:
            continue
        inside = set(head)
        own = members[unit].copy()
        for i in head:
            if i in classes:
                own[classes[i]] -= 1
        tied = True
        for i in head:
            near = {j for j in callers[i] | set(calls.get(i, ())) if j not in inside}
            data = reached(i)
            if unit in {unit_of[j] for j in near} or unit in data or own[classes.get(i)] > 0:
                tied = False                       # this unit's code or data: no move
                break
            outside = [j for j in callers[i] if j not in inside]
            only = [j for j in calls.get(i, ()) if j not in inside and unit_of[j] == before
                    and all(unit_of[k] == before or k in inside for k in callers[j])]
            if not (outside and all(unit_of[j] == before for j in outside) or before in data or only
                    or members[before][classes.get(i)] > 0):
                tied = False                       # nothing ties it to the previous unit either
                break
        if tied:
            out.append({"unit": before, "from": unit, "section": ".text", "start": text(lo),
                        "end": text(functions[mine[0]].address), "objects": len(head)})
    return out


def _formed_directly(program: Program, o: DataObject, fs) -> bool:
    """Whether every function in fs forms o's address itself (adrp), none loads it from a `.got` slot (a global)."""
    from .aarch64 import track_addresses
    for i in fs:
        f = program.functions[i]
        rows = track_addresses(program.platform.words(program.image, f.address, f.size), f.address, None)
        if not any(o.address <= a < o.address + max(o.size, 1) for a, _ in rows.values()):
            return False
    return True


def _cited_reach(ev: Evidence) -> list[tuple[int, int, str]]:
    """The `_direct_reach` spans whose code cites one file itself: with no citation in it, only another build's
    files are there (a library's hidden global between two of its files is formed directly too); citing two, the
    code itself shows the object is no one file's static."""
    own = {i: f for i, f in ev.files.items() if i not in ev.placed and i not in ev.classed}
    return [(lo, hi, because) for lo, hi, because in ev.reach
            if len({own[i] for i in range(lo, hi + 1) if i in own}) == 1]


def _table_joins(program: Program, ev: Evidence) -> list[tuple[int, int, str]]:
    """Itanium (Switch): the functions only one class table holds (its class's own virtuals, not a base's or an
    inline another table shares) are one unit's: the class's file defines its methods, and clang emits the table and
    the inline virtuals only it holds in one unit. For a table no symbol names (a class whose functions no name ties
    to a class either), as far as a tight run reaches, never across two files the code
    itself cites (a method defined in another file). A named class's functions go by their class (`_class_files`).
    A table with a key function is emitted with it, and the code forming its address (the class's constructors and
    destructors, or the enclosing class's code they are inlined in) is there too: with the functions only that
    table holds, inlines included, it is one unit's, as far as a tight run reaches where no file the code cites or
    another build places changes within it (a nested class's one virtual after its owner's code); its inline
    virtuals after its key function: `_key_function_tails`. Another class's constructor forming the address (not
    the table's class's, nor one enclosing it or nested in it: a member's constructor its header may define, inlined)
    says little of the table's unit: the order clang creates a unit's functions in (a deferred tail) parts it."""
    if program.platform.name != "switch":
        return []
    from .platform import demangle_itanium
    from .score import placeholder
    weak = _weak(program)
    holders = _class_tables(program)
    count = collections.Counter(s for slots in holders.values() for s in set(slots))
    index = program.function_index
    own_files = {i: f for i, f in ev.files.items() if i not in ev.placed}
    text = program.platform.text
    users = program.users()
    out = []
    # an inline virtual several tables with key functions hold: each of their units emits a copy, and the link
    # keeps the first, so it is in the earliest unit's code that forms one of those tables' addresses
    earliest: dict[int, tuple[int, int]] = {}
    for address, slots in holders.items():
        table = program.object_at(address)
        if table.scope == "weak" or table.address in weak:
            continue
        formers = set().union(*(users.get(o, ()) for o in {table, program.object_at(address + 16)} if o))
        for s in set(slots):
            if formers and s in weak and count[s] > 1 and s in index and \
                    min(formers) < earliest.get(index[s], (len(program.functions), 0))[0]:
                earliest[index[s]] = (min(formers), address)
    for target, (first, address) in sorted(earliest.items()):
        if first < target and target - first <= TIGHT and \
                len({ev.files[i] for i in range(first, target + 1) if i in ev.files}) <= 1:
            out.append((first, target, f"{program.functions[target].name} is first emitted with the table at "
                                       f"{text(address)}"))
    classes = _function_classes(program)
    names = {a: program.object_at(a).name for a in holders if program.object_at(a).name.startswith("_ZTV")}
    of_table = {a: d[len("vtable for "):].replace("::", "/") for a, d in
                zip(names, demangle_itanium(list(names.values()))) if d and d.startswith("vtable for ")}

    def related(i: int, cls: str | None) -> bool:      # code that can be the table's class's own
        own = classes.get(i)
        return own is None or cls is None or own == cls or cls.startswith(own + "/") or own.startswith(cls + "/") \
            or i not in constructors

    def constructor(text: str | None) -> bool:
        parts = _qualified(text) if text else None
        return bool(parts) and len(parts) > 1 and parts[-1] == re.sub(r"<.*>$", "", parts[-2])
    formers_of = set().union(*(users.get(o, ()) for a in holders for o in
                               {program.object_at(a), program.object_at(a + 16)} if o))
    candidates = sorted(i for i in formers_of if i in classes)
    constructors = {i for i, d in zip(candidates, demangle_itanium([program.functions[i].name for i in candidates]))
                    if constructor(d)}
    for address, slots in holders.items():
        table = program.object_at(address)
        run = set()
        if table.scope != "weak" and table.address not in weak:
            formers = set().union(*(users.get(o, ()) for o in {table, program.object_at(address + 16)} if o))
            held = {index[s] for s in slots if count[s] == 1 and s in index}
            if formers and held:
                run = formers | held
        if run and max(run) - min(run) <= TIGHT and \
                len({ev.files[i] for i in range(min(run), max(run) + 1) if i in ev.files}) <= 1:
            row = (min(run), max(run), f"the table at {text(address)}, the code forming its address and the "
                                       "functions only it holds")
            out.append(row)
            own = {i for i in run if related(i, of_table.get(address))}
            if own != run:
                ev.inlined.add(row)
                if len(own) > 1:
                    out.append((min(own), max(own), f"the table at {text(address)}, its class's code forming its "
                                                    "address and the functions only it holds"))
            continue
        if not placeholder(table.name) or \
                not placeholder(getattr(program.object_at(address + 16), "name", "lbl_")):
            continue                                   # a named class: its functions go by their class
        own = sorted({index[s] for s in slots if count[s] == 1 and s in index and s not in weak})
        if len(own) < 2 or own[-1] - own[0] > TIGHT:
            continue
        if len({own_files[i] for i in range(own[0], own[-1] + 1) if i in own_files}) > 1:
            continue
        out.append((own[0], own[-1], f"the functions only the table at {text(address)} holds"))
    return out


def _address_points_stored(program: Program, formed: set[int]) -> set[int]:
    """Switch: .data objects whose address point (16 bytes in) a function stores at offset 0 of its object without
    any instruction forming that point alone: `adrp x8, page; add x8, x8, #lo; add x8, x8, #16; str x8, [x0]`, the
    two-step way a constructor or destructor installs a table whose start it also needs."""
    if program.platform.name != "switch":
        return set()
    from .aarch64 import object_stores, THIS
    starts = {o.address for o in program.objects if o.section == ".data" and o.size >= 24
              and o.address in formed and o.address + 16 not in formed}
    out: set[int] = set()
    for i, rows in program.refs.items():
        if not any(kind == "addr" and a in starts for _, a, kind in rows):
            continue
        f = program.functions[i]
        for row in object_stores(program.platform.words(program.image, f.address, f.size), f.address):
            if row[0] == "store" and row[2] == THIS and row[3] == 0 and row[4] - 16 in starts:
                out.add(row[4] - 16)
    return out


def _class_tables(program: Program) -> dict[int, list[int]]:
    """Itanium: each class table in .data (its start) -> the function addresses its slots hold."""
    from .itanium import _groups
    formed = {address for rows in program.refs.values() for _, address, kind in rows if kind == "addr"}
    stored = _address_points_stored(program, formed)
    holders: dict[int, list[int]] = {}
    for o in program.objects:                          # a table's start: its name, or code forming its address
        if o.section != ".data":                       # point, 16 bytes in (one object, or two at that point)
            continue
        if o.name.startswith("_ZTV") or o.size >= 24 and (o.address + 16 in formed or o.address in stored):
            start, size = o.address, o.size
        elif o.address in formed and o.address - 16 not in holders and \
                (head := program.object_at(o.address - 16)) is not None and head.address == o.address - 16:
            start, size = head.address, 16 + o.size
        else:
            continue
        groups = _groups(program, start, size)
        if groups:
            holders[start] = [s for g in groups for s in g.slots if isinstance(s, int)]
    return holders


def _key_function_tails(program: Program, ev: Evidence) -> list[tuple[int, int, str]]:
    """Itanium (Switch): a table with a key function (a strong table) is emitted in that function's unit alone,
    with the inline virtuals only it holds, and the link keeps the first copy of each: one of them after the last
    of the class's own strong methods in the table is that unit's code, so the run from that method to it is one
    unit's, however long (another class's code between is that unit's too: a file defining several classes, whose
    inlines clang emits at the unit's end), unless the code between cites two files. As sure as the code's
    citations: where a file's evidence ends (`_untied`) before such an inline is no boundary."""
    if program.platform.name != "switch":
        return []
    weak = _weak(program)
    holders = _class_tables(program)
    count = collections.Counter(s for slots in holders.values() for s in set(slots))
    index = program.function_index
    own_files = {i: f for i, f in ev.files.items() if i not in ev.placed}
    text = program.platform.text
    out = []
    for address, slots in holders.items():
        table = program.object_at(address)
        if table.scope == "weak" or table.address in weak:
            continue
        own = [index[s] for s in set(slots) if count[s] == 1 and s in index]
        strong = [i for i in own if program.functions[i].address not in weak]
        inline = [i for i in own if program.functions[i].address in weak]
        if strong and inline and max(strong) < max(inline) and \
                len({own_files[i] for i in range(max(strong), max(inline) + 1) if i in own_files}) <= 1:
            out.append((max(strong), max(inline), f"the inline virtuals only the table at {text(address)} "
                                                  "holds, emitted with its key function"))
    return out


def _tables_out_of_order(program: Program) -> list[tuple[int, int, str]]:
    """Itanium (Switch): a strong class table is emitted with its key function, one of the class's own strong
    methods in it, and the link lays out each section's data in the order of the units' code. So of two strong
    tables in one section, the one at the lower address is in the same or an earlier unit: where every own method
    of the lower table comes after every own method of the higher one, the two units are one (one file compiled
    inside another), and the code from the higher table's last method to the lower table's first is one unit's."""
    if program.platform.name != "switch":
        return []
    from .itanium import methods, recover
    named = methods(program)
    weak = set(getattr(program.image, "weak", ()))
    text = program.platform.text
    by_section: dict[tuple[str, int], list[tuple[int, int, int]]] = collections.defaultdict(list)
    for cls in recover(program).values():
        table = program.object_at(cls.table) if cls.table is not None else None
        if table is None or table.address != cls.table or table.scope == "weak" or table.address in weak:
            continue
        own = set()
        for group in cls.groups:
            for slot in group.slots:
                index = program.function_index.get(slot) if isinstance(slot, int) else None
                method = named.get(slot)
                if index is None or method is None or method.thunk or method.owner != cls.name or \
                        program.functions[index].scope == "weak" or slot in weak:
                    continue
                own.add(index)
        if own:
            by_section[(table.section, _instance(program, table.address))].append((table.address, min(own), max(own)))
    out = []
    for tables in by_section.values():
        latest = None                                   # the earlier table whose own methods start latest
        for address, first, last in sorted(tables):
            if latest is not None and latest[1] > last:
                out.append((last, latest[1], f"the table at {text(latest[0])} lies before the one at "
                                             f"{text(address)}, whose methods come first: one unit"))
            if latest is None or first > latest[1]:
                latest = (address, first)
    return out


def _pools_out_of_order(program: Program, local: dict[DataObject, list[int]],
                        apart: list[tuple[int, int, str]] = ()) -> list[tuple[int, int, str]]:
    """GameCube (CodeWarrior): a unit pools its own literals (`_pooled_literals`; no other unit can name one), and
    the link lays out each section's data in the order of the units' code. So of two pooled literals in one
    section, the one at the lower address is in the same or an earlier unit: where every user of the lower one
    comes after every user of the higher one (a unit compiled `-inline deferred` pools in reverse function order),
    the code from the higher one's last user to the lower one's first is one unit's. Only within `POOL_REACH`
    functions and `POOL_BYTES` of pool: farther, a literal is more likely a named constant another file's code
    cites than one unit's. A class's named constant (a static member) loads like a literal and its other files'
    code cites it: an order no unit's pool explains where what the code states (`apart`: two copies of one
    constant, two files' static initializers) parts the code it would join is such a one, and so is a constant
    whose own users it parts, and one whose order would carry a file past its static initializer (the file's last
    code but for its weak inline copies; its constants pool where they are declared, early). One function's own
    `.rodata` copies (`_initializer_copies`) are as private as its literals."""
    if program.platform.name != "gamecube":
        return []
    pooled = (_pooled_literals(program, local) or set()) | _initializer_copies(program, local)
    ends = _initializer_indexes(program)
    text = program.platform.text
    by_section: dict[str, list[DataObject]] = collections.defaultdict(list)
    for o in pooled:                                    # not a constant whose own users two copies part
        if o.section in (".sdata2", ".rodata") and \
                not any(local[o][0] < lo and hi <= local[o][-1] for lo, hi, _ in apart):
            by_section[o.section].append(o)
    out = []
    for objects in by_section.values():
        firsts: list[int] = []                          # the lower literals' first users, in order
        lows: list[DataObject] = []
        for high in sorted(objects, key=lambda o: o.address):
            last = local[high][-1]
            at = bisect.bisect_left(ends, last)             # no farther than the file's static initializer
            end = bisect.bisect_right(firsts, min([last + POOL_REACH, *ends[at:at + 1]]))
            reach = [k for k in range(bisect.bisect_right(firsts, last), end)
                     if high.address - lows[k].address <= POOL_BYTES]
            if reach and not any(last < lo and hi <= firsts[reach[-1]] for lo, hi, _ in apart):
                low = lows[reach[-1]]
                out.append((last, firsts[reach[-1]], f"the literal {text(low.address)} lies before "
                                                   f"{text(high.address)}, whose users come first: one unit"))
            at = bisect.bisect_right(firsts, local[high][0])
            firsts.insert(at, local[high][0])
            lows.insert(at, high)
    if apart:                                           # nor where they part it together
        joined = Evidence({}, out, []).joined(max(hi for _, hi, _ in [*apart, *out]) + 1)
        for lo, hi, _ in apart:
            if all(joined[p] for p in range(lo, hi + 1)):
                out = [j for j in out if j[1] < lo or j[0] >= hi]
    return sorted(out)                                  # in code order, whatever order the sections came in


def _initializer_copies(program: Program, local: dict[DataObject, list[int]]) -> set[DataObject]:
    """GameCube (CodeWarrior): the small `.rodata` objects only one function reaches, and only by forming their
    address: a local aggregate's initializer (a `Vec v = {...}`, a `char name[] = "..."`), made once per use in
    the unit compiling that function, or a C++ file's `const` table (internal linkage: its own file's)."""
    kinds: dict[DataObject, set[str]] = collections.defaultdict(set)
    for rows in program.refs.values():
        for _, address, kind in rows:
            found = program.object_at(address)
            if found is not None and found.section == ".rodata" and found in local:
                kinds[found].add(kind)
    return {o for o, k in kinds.items() if k == {"addr"} and o.size in LITERAL_SIZES and len(local[o]) == 1}


def _held_statics(program: Program, ev: Evidence) -> list[tuple[int, int, str]]:
    """Switch: a file-local function or object (internal linkage: a function no entry in the module's symbol table
    names, `_bindings`, a name mangled `_ZL`, or, built -fPIC with default visibility (`got_globals`), a writable
    object every code user forms directly, `_formed_directly`; a literal is formed directly and merged across
    units) can be referred to only from its own unit, by its
    code or by its data's initializers. So data holding one is defined in its unit, and so is the code forming a
    file-local object's address. File-local functions no code refers to (a static table of callbacks), the data
    holding them, the file-local objects that data holds and the code forming those objects' addresses are one
    unit's: from the first of those functions to the last is one unit's, however far (within `TAIL_REACH`), where
    the code in the span cites at most one file itself. Not through a class's table (`_ZTV`, weak, or one
    `itanium._groups` reads): its virtuals are held by derived classes' tables too, which other files emit."""
    if program.platform.name != "switch" or not getattr(program, "pointers", None):
        return []
    from .itanium import _groups
    direct = got_globals(program.cflags)
    weak, local, _ = _bindings(program)
    shared = _shared_data(program)
    index, functions = program.function_index, program.functions
    referred = _code_referred(program)
    users = program.users()
    parent: dict = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def tables(o) -> bool:                                  # data whose pointers say nothing of one unit
        return o is None or o.address in shared or o.address in weak or o.name.startswith("_ZTV") or \
            o.section in INITIALIZER_SECTIONS or bool(_groups(program, o.address, o.size)) or \
            bool(_groups(program, o.address - 16, o.size + 16))

    def file_local(o) -> bool:                              # a literal is formed directly and merged across units
        return o.name.startswith("_ZL") or o.scope == "local" or \
            direct and o.section in WRITABLE_SECTIONS and bool(users.get(o)) and _formed_directly(program, o, users[o])
    excluded: dict = {}
    for holder, pointee in program.pointers:
        found = program.object_at(holder)
        if found not in excluded:
            excluded[found] = tables(found)
        if excluded[found]:
            continue
        if pointee in index:
            i = index[pointee]
            if (i in local or functions[i].name.startswith("_ZL")) and functions[i].address not in weak and \
                    i not in referred:
                parent[find(found)] = find(i)
        elif (target := program.object_at(pointee)) is not None and target != found:
            if target not in excluded:
                excluded[target] = tables(target)
            if not excluded[target] and file_local(target):
                parent[find(found)] = find(target)
    statics = {x for x in parent if isinstance(x, int)}
    for o in [x for x in parent if not isinstance(x, int)]:  # code forming a file-local object's address
        if users.get(o) and file_local(o):
            for i in users[o]:
                parent[find(i)] = find(o)
    groups: dict = collections.defaultdict(set)
    for x in parent:
        if isinstance(x, int):
            groups[find(x)].add(x)
    own = {i: f for i, f in ev.files.items() if i not in ev.placed and i not in ev.classed}
    out = []
    for members in groups.values():
        lo, hi = min(members), max(members)
        if hi > lo and hi - lo <= TAIL_REACH and members & statics and \
                len({own[i] for i in range(lo, hi + 1) if i in own}) <= 1:
            out.append((lo, hi, f"{len(members & statics)} file-local functions only data refers to, the data "
                                f"and the code forming its address ({functions[hi].name}) are one unit's"))
    return out


def _code_referred(program: Program) -> set[int]:
    """The functions some other function's code calls or forms the address of."""
    if "code referred" not in program.cache:
        index = program.function_index
        out = {c for caller, callees in program.calls.items() for c in callees if c != caller}
        out |= {index[a] for user, rows in program.refs.items() for _, a, _ in rows
                if a in index and index[a] != user}
        program.cache["code referred"] = out
    return program.cache["code referred"]


INLINE_INSTRUCTION, INLINE_CALL = 5, 25    # LLVM's inline cost of an instruction and of a call it makes
INLINE_THRESHOLD = {"-O3": 250, "-O2": 225, "-Os": 75, "-Oz": 25}   # LLVM's inliner, per optimization level
INLINED = 0.6       # of that threshold: a callee this cheap is always inlined (150 at -O3); a C++ one (mangled)
                    # calling nothing through a register, below the threshold itself (`_out_of_line_calls`)


def inline_threshold(cflags: list[str] | None) -> int | None:
    """LLVM's inline threshold for the target's optimization level (its last -O flag), None where its flags are
    unknown or do not inline (-O0, -O1 run only the always-inliner)."""
    levels = [f for f in cflags or () if f.startswith("-O")]
    return INLINE_THRESHOLD.get(levels[-1]) if levels else None


def got_globals(cflags: list[str] | None) -> bool:
    """Whether the target's code reaches a global of default visibility through its GOT slot, even its own unit's:
    built -fPIC (or -fpic) with default visibility. Under -fPIE, hidden visibility or unknown flags, a global
    formed directly says nothing about its file."""
    flags = cflags or ()
    pic = [f for f in flags if f in ("-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-pic", "-fno-PIC")]
    return bool(pic) and pic[-1] in ("-fPIC", "-fpic") and "-fvisibility=hidden" not in flags


def _out_of_line_calls(program: Program, ev: Evidence) -> None:
    """Switch (clang at a level that inlines, `inline_threshold`): a direct call to a cheap function the same file
    defines is always inlined, so a call to one that stayed a call is to another file's (a base class's
    constructor, a utility's accessor): a boundary lies between the two, placed after every other boundary and
    only where those left none. Cheap is LLVM's inline cost, not size: a short function making several calls
    stays a call within its file. Not for a function a class table holds, whose call may have been a virtual one
    the optimizer turned direct after inlining, nor for a recursive one, which the inliner never inlines.
    Cheap is `INLINED` of the threshold; and, as a weaker separation (`beyond`, placed after every other row: it
    only adds a boundary where all the others left none, never moves one), a C++ function (a mangled name)
    cheaper than the threshold itself that calls nothing through a register. Measured on a matched build (pairs
    compiled from one file and identical): C++ callees called out of line within their file cost 275 and more
    but for two in two thousand calls; below, the calls are across files. The two, and an out-of-line call
    within one file found since (a callee ending in a tail call through a member function pointer), each call
    through a register: a virtual or member pointer call is more IR than the machine code shows. A plainly
    named one may be C, whose header-only libraries define their functions weak, which the inliner never
    inlines (an interposable definition) and nothing in the image shows. However far apart the two are (within
    a unit's reach, `TAIL_REACH`): the call says nothing of the distance, and where other boundaries already
    lie between them it adds none."""
    threshold = inline_threshold(program.cflags)
    if program.platform.name != "switch" or threshold is None:
        return
    cheap = INLINED * threshold
    held = {pointee for _, pointee in program.pointers}
    functions = program.functions
    kept = _structors_kept(program, cheap)
    costs: dict[int, tuple[int, bool] | None] = {}  # (cost, only below the threshold); None: recursive
    for caller, callees in program.calls.items():
        for callee in callees:
            function = functions[callee]
            if callee not in costs:
                made = program.calls.get(callee, ())
                cost = INLINE_INSTRUCTION * max(function.size // 4 - len(made), 0) + INLINE_CALL * len(made)
                costs[callee] = None if callee in made else \
                    (cost, cheap < cost < threshold and function.name.startswith("_Z")
                     and not program.platform.indirect_calls(program.image, function.address, function.size))
            if costs[callee] is None:
                continue
            cost, beyond = costs[callee]
            if callee == caller or cost > cheap and not beyond or function.address in held \
                    or abs(callee - caller) > TAIL_REACH or callee in kept:
                continue
            lo, hi = min(caller, callee) + 1, max(caller, callee)
            (ev.beyond if beyond else ev.apart).append(
                (lo, hi, f"{functions[caller].name} calls {function.name} ({function.size} bytes) without inlining it"))


def _structors_kept(program: Program, cheap: float) -> set[int]:
    """Switch: the structors a compiler that keeps them out of line leaves as calls within their own file, as the
    functions installing a class table (storing its address point at offset 0 of their object: a constructor or
    destructor); empty when the image shows no such compiler. The sign is the deleting destructor (a table's
    second slot) calling the cheap complete one (its first) out of line: an inliner that inlines cheap callees
    leaves almost none (1 of 955 pairs in a -O3 build with no such rule), one that keeps structors out of line
    leaves hundreds (269 of 938 in another, against a probe of its compiler: an out-of-line complete-object
    constructor or destructor stays a call from any function of its file, however small)."""
    from .aarch64 import object_stores, THIS
    tables = _class_tables(program)
    index = {f.address: i for i, f in enumerate(program.functions)}
    pairs = called = 0
    for slots in tables.values():
        if len(slots) < 2 or slots[0] not in index or slots[1] not in index:
            continue
        whole, deleting = index[slots[0]], index[slots[1]]
        made = program.calls.get(whole, ())
        f = program.functions[whole]
        if f.size <= 8 or INLINE_INSTRUCTION * max(f.size // 4 - len(made), 0) + INLINE_CALL * len(made) > cheap:
            continue
        pairs += 1
        called += whole in program.calls.get(deleting, ())
    if not pairs or called * 20 < pairs:
        return set()
    points = {start + 16 for start in tables}
    out: set[int] = set()
    for i, rows in program.refs.items():
        if not any(kind == "addr" and (a in points or a + 16 in points) for _, a, kind in rows):
            continue
        f = program.functions[i]
        if any(row[0] == "store" and row[2] == THIS and row[3] == 0 and row[4] in points
               for row in object_stores(program.platform.words(program.image, f.address, f.size), f.address)):
            out.add(i)
    return out


CXX_NAMES = ("_Z", "__cxa_", "__gxx_", "_GLOBAL__", "__cxx_")   # names only C++ code defines or reaches (Itanium ABI)
FREE_MANGLED = re.compile(r"^_ZL?\d")      # a mangled function at namespace scope with a plain identifier: what a C
                                            # interface compiled as C++ gets outside its `extern "C"`


def _language_runs(program: Program, ev: Evidence) -> None:
    """Switch (Itanium C++ ABI): a C file's external functions carry plain names and its code reaches plain names
    only (no mangled function or global, none of the ABI's runtime: guards, `__cxa_atexit`). Where such a function
    meets a C++ file's own function, one whose name only C++ declares (a class's or namespace's member, an operator,
    a static initializer), with only file-local functions reaching no C++ name between the two, a boundary lies
    between them, placed after every other boundary (the calls' too, `apart`) and only where those left none: its
    window is narrow, the calls' are wide (one met first would leave a call's boundary unplaced). Neither side is
    told apart by a plainly named function whose code reaches C++ names (a C++ file's `extern "C"` function) nor by
    a mangled one at namespace scope (a C interface compiled as C++): either may share a file with both. Nor is
    a C++ file's own C interface (`extern "C"` functions reaching no C++ name) told from a C file, so a C run is
    parted from its C++ neighbour only when it holds two plain functions and one of its functions calls or takes
    the address of another of them: a lone C-callable stub, or C functions that never reach one another, stay."""
    if program.platform.name != "switch":
        return
    from .score import placeholder
    from .platform import _got
    _, local, strong = _bindings(program)
    functions = program.functions
    index = program.function_index
    slots = _got(program.image)
    load64 = program.image.pointers.get

    def name_at(address: int) -> str | None:
        if any(lo <= address < hi for lo, hi in slots):
            value = load64(address)
            if value is None:
                return None
            address = value
        j = index.get(address)
        if j is not None:
            return functions[j].name
        found = program.object_at(address)
        return found.name if found is not None else None

    language: list[str | None] = [None] * len(functions)    # "c++", "c", "either" or nothing known
    for i, f in enumerate(functions):
        reached = [functions[j].name for j in program.calls.get(i, ())] + \
            [n for _, a, _ in program.refs.get(i, ()) for n in [name_at(a)] if n]
        cxx = any(n.startswith(CXX_NAMES) for n in reached)
        if f.name.startswith(CXX_NAMES) and not FREE_MANGLED.match(f.name):
            language[i] = "c++"
        elif placeholder(f.name):
            language[i] = "either" if cxx else None
        elif f.name.startswith("_Z") or cxx:
            language[i] = "either"
        elif strong[i] and i not in local:
            language[i] = "c"
    # A C run (its plain functions and the unknown ones between, up to a function of either other kind) stands as
    # a file of its own only with two plain functions, one reaching another: a C++ file's C interface (`extern "C"`
    # functions that reach no C++ name) is told apart from a C file by nothing else.
    stands = [False] * len(functions)
    i = 0
    while i < len(functions):
        if language[i] not in ("c", None):
            i += 1
            continue
        j = i
        while j < len(functions) and language[j] in ("c", None):
            j += 1
        plain = sum(language[k] == "c" for k in range(i, j))
        linked = any(i <= t < j and t != k for k in range(i, j) for t in [*program.calls.get(k, ()),
                     *(index.get(a, -1) for _, a, _ in program.refs.get(k, ()))])
        for k in range(i, j):
            stands[k] = plain >= 2 and linked
        i = j
    last = None
    for i, kind in enumerate(language):
        if kind is None:
            continue
        if last is not None and {language[last], kind} == {"c", "c++"} and i - last <= SHORT_CALL \
                and stands[last if language[last] == "c" else i]:
            ev.languages.append((last + 1, i, f"{functions[last].name} is {language[last]} code, "
                                          f"{functions[i].name} {kind} code"))
        last = i


def _weak(program: Program) -> set[int]:
    """The addresses of the module's weak functions: its own mark, or the binding a name came with."""
    if "weak functions" not in program.cache:
        program.cache["weak functions"] = set(getattr(program.image, "weak", ())) | {
            f.address for f in program.functions if f.scope == "weak"}
    return program.cache["weak functions"]


def _bindings(program: Program) -> tuple[set[int], set[int], list[bool]]:
    """(weak addresses, file-local function indexes, strong[index]): weak is the module's mark (or the binding a
    name came with); file-local is no entry in a module whose symbol table lists its other functions; strong is
    an external definition either lists (a thunk, a compiler's own function never is). Without the module's
    listing, a name's binding is known only where it is weak, so a named function a table holds (an inline virtual
    whose weak mark did not come with its name, one the linker folded with another) is not known strong."""
    from .score import placeholder
    functions = program.functions
    weak = _weak(program)
    bound = getattr(program.image, "symbols", None) or {}
    listing = len(bound) * 2 >= len(functions)           # the module lists its external functions
    local = {i for i, f in enumerate(functions) if f.scope == "local" or listing and f.address not in bound}
    held = set() if listing else {pointee for _, pointee in getattr(program, "pointers", ())}
    strong = [f.address not in weak and i not in local
              and (f.address in bound if listing else not placeholder(f.name) and f.address not in held)
              and not f.name.startswith(("_ZTh", "_ZTv", "_ZTc", "_GLOBAL__", "__cxx_"))
              for i, f in enumerate(functions)]
    return weak, local, strong


TAIL_REACH = 400    # functions: how far after a unit's deferred tail its next external definition is looked for
INITIALIZER_SECTIONS = (".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors")


def _deferred_tails(program: Program, ev: Evidence) -> None:
    """Switch (clang): a unit's functions come out in the order their LLVM functions were created, at a function's
    definition or first reference. An external definition is created at the latest where it is defined, but an
    inline, a template instance or a file-local function only data refers to (a class's table, a static table of
    callbacks) is created when that data is emitted, after all of the unit's definitions: it is in its unit's
    tail, in the unit of the definitions before it. So is one only such functions' code refers to (an inline, a
    template instance, a file-local function): clang emits their bodies after the unit's definitions too. So an
    external definition after it is another unit's: a boundary lies between the two, through a run of a global's
    near users (`globals`) too. Code that once
    called it and inlined the call would have created it among the definitions, so not for a constructor's or a
    destructor's complete or base variant (a derived or enclosing class's destructor calls them), nor before a
    definition of the function's own class (its own methods call it). Weak is the module's mark (or the binding
    a name came with); file-local is no entry in a module whose symbol table lists its other functions. Such a
    function joins the code before it only when that code forms the address of data holding it, or of an object
    pointing to that data (a constant-initialized instance: its unit emits its class table): a unit can lose
    all its definitions to the linker's garbage collection and keep only its tail (an inline virtual of a class
    whose table later units emit too, the first copy kept) and its static initializer. A start-up list
    (`.init_array`) holds initializers, created where their variable is or after everything: no tails."""
    if program.platform.name != "switch":
        return
    from .platform import demangle_itanium
    functions, index = program.functions, program.function_index
    weak, local, strong = _bindings(program)
    if not any(strong) or not (weak or local):
        return
    tables: dict[int, set] = collections.defaultdict(set)   # function -> the data holding it, not an initializer
    for holder, pointee in program.pointers:              # list (`.init_array`: run at start-up, created where
        table = program.object_at(holder) if pointee in index else None    # its variable is, or at the very end)
        if table is not None and table.section not in INITIALIZER_SECTIONS:
            tables[index[pointee]].add(table)
    by: dict[int, set[int]] = collections.defaultdict(set)    # function -> the other functions' code referring to it
    for caller, callees in program.calls.items():
        for callee in callees:
            by[callee].add(caller)
    for user, rows in program.refs.items():
        for _, address, _ in rows:
            if address in index:
                by[index[address]].add(user)
    held = {index[pointee] for _, pointee in program.pointers if pointee in index}
    # a body clang emits after the unit's definitions: a file-local function's, or a weak one's something refers to
    # (an inline, a template instance; a weak one nothing refers to is a definition the unit emits anyway)
    deferred = [i in local or functions[i].address in weak and (bool(by[i] - {i}) or i in held)
                for i in range(len(functions))]
    late = {i for i, users in by.items() if users - {i} and all(deferred[u] for u in users - {i})}
    tails = [i for i in sorted(set(tables) | late) if (functions[i].address in weak or i in local)
             and (i in late or not by[i] - {i})]
    if not tails:
        return
    text = program.platform.text
    users = program.users()
    within: dict[DataObject, set[DataObject]] = collections.defaultdict(set)   # data -> data pointing into it (an
    for holder, pointee in program.pointers:          # object whose class table it is: its unit emits the table)
        outer, inner = program.object_at(holder), program.object_at(pointee)
        if outer is not None and inner is not None and outer is not inner:
            within[inner].add(outer)

    def emitters(table: DataObject) -> set[int]:
        return users.get(table, set()).union(*(users.get(o, set()) for o in within.get(table, ())))
    for i in tails:                     # in the unit of the code before it, when that code emits data holding it
        if i and any(i - TAIL_REACH <= user < i for table in tables[i] for user in emitters(table)):
            ev.joins.append((i - 1, i, f"{functions[i].name} ({text(functions[i].address)}) is created only by "
                                       f"data, after {functions[i - 1].name}"))
    texts = dict(zip(tails, demangle_itanium([functions[i].name for i in tails])))
    owner = _function_classes(program, qualifiers=True)
    for i in tails:
        parts = _qualified(texts[i]) if texts.get(i) else None
        if parts and len(parts) > 1 and parts[-1].lstrip("~") == re.sub(r"<.*>$", "", parts[-2]) and \
                not re.search(r"D0Ev$", functions[i].name):  # a complete or base structor variant
            continue
        after = next((k for k in range(i + 1, min(i + 1 + TAIL_REACH, len(functions))) if strong[k]), None)
        if after is None or (owner.get(i) and owner.get(i) == owner.get(after)):
            continue
        ev.tails.append((i + 1, after, f"{functions[i].name} ({text(functions[i].address)}) is created only by "
                                       f"{'deferred code' if i in late else 'data'}, at its unit's end; "
                                       f"{functions[after].name} is defined before it"))


def _first_users(program: Program) -> list[tuple[int, int, str]]:
    """An ELF module whose symbols mark inlines and template instances weak: clang compiles one into every unit
    whose code still calls it or takes its address, or that emits a weak table holding it, after the code that
    first refers to it there, and the linker keeps the copy of the unit it links first. So a weak function is in
    the unit of the earliest code referring to it: no boundary falls between the two. A table with a key function
    is emitted in that function's unit alone, and so are the inline virtuals only it holds: only weak tables
    count. Code after the function (a global's constructor run by its unit's static initializer) says nothing,
    unless that unit's own static initializer is all that refers to it and no data holds it: a namespace-scope
    global's initializer (registering its destructor with `__cxa_atexit`) creates the function where the global
    is defined, ahead of the code after it, and no other unit kept a copy; the initializer ends that unit."""
    if program.platform.name != "switch":
        return []
    functions, index = program.functions, program.function_index
    weak = _weak(program)
    if not weak:
        return []
    first: dict[int, int] = {}
    coded: dict[int, set[int]] = collections.defaultdict(set)     # weak function -> the code referring to it

    def use(target: int, user: int) -> None:
        if user < first.get(target, target) and functions[target].address in weak:
            first[target] = user
    for user, callees in program.calls.items():
        for target in callees:
            use(target, user)
            coded[target].add(user)
    for user, rows in program.refs.items():
        for _, address, _ in rows:
            target = index.get(address)
            if target is not None:
                use(target, user)
                coded[target].add(user)
    keyed = _keyed_weak_tables(program)
    held = {t: fs for t, fs in _weak_tables(program).items() if t.address not in keyed}
    if held:
        for table, users in program.users().items():
            for target in held.get(table, ()):
                for user in users:
                    use(target, user)
    text = program.platform.text
    own = _initializers(program)
    # A unit's own static initializer is its last function (`_initializer_ends`): a weak function after one that
    # lies at or past its earliest user is not in that user's unit, so the pair says nothing (a weak mark a name
    # brought from another build, on code of another function that compiles alike).
    first = {target: user for target, user in first.items()
             if not (target > user and bisect.bisect_left(own, user) < bisect.bisect_left(own, target))}
    rows = [(user, target, f"{functions[target].name} is first used by {functions[user].name} "
                           f"({text(functions[user].address)})") for target, user in sorted(first.items())]
    later: dict[int, int] = {}          # weak function -> the one initializer after it referring to it, with no
    for target, users in coded.items():     # other unit's initializer (its end) between the two
        users = users - {target}
        if len(users) == 1 and target not in first and functions[target].address in weak:
            user = next(iter(users))
            k = bisect.bisect_right(own, target)
            if k < len(own) and own[k] == user:
                later[target] = user
    if later:
        pointed = {pointee for _, pointee in program.pointers}
        rows += [(target, user, f"{functions[target].name} is used only by {functions[user].name} "
                                f"({text(functions[user].address)}), its unit's static initializer")
                 for target, user in sorted(later.items()) if functions[target].address not in pointed]
    return rows


def _weak_tables(program: Program) -> dict[DataObject, set[int]]:
    """Each table marked weak -> the weak functions it holds."""
    if "weak tables" not in program.cache:
        functions, index, weak = program.functions, program.function_index, _weak(program)
        held: dict[DataObject, set[int]] = collections.defaultdict(set)
        for holder, pointee in program.pointers:
            target = index.get(pointee)
            if target is not None and functions[target].address in weak:
                table = program.object_at(holder)
                if table is not None and (table.scope == "weak" or table.address in weak):
                    held[table].add(target)
        program.cache["weak tables"] = dict(held)
    return program.cache["weak tables"]


def _keyed_weak_tables(program: Program) -> set[int]:
    """The tables marked weak that have a key function all the same (`_keyed_tables`)."""
    if "keyed tables" not in program.cache:
        program.cache["keyed tables"] = _keyed_tables(program, _weak(program), _weak_tables(program))
    return program.cache["keyed tables"]


def _keyed_tables(program: Program, weak: set[int], held: dict[DataObject, set[int]]) -> set[int]:
    """Itanium: a class with a virtual of its own defined out of line has a key function, so a table marked weak
    holds no such definition. Where one holds a method of its own class that carries no weak mark and lies among
    the code before the class's own inline virtuals in it, apart from their run (another function between), the
    class gained its key function and the mark is another build's: the table and what it holds are emitted with
    that function, not with the code first using the table. A base's inline virtual it holds may come earlier,
    emitted for another class's table. A body other tables hold too says nothing of the class: the linker folds
    identical inline bodies of unrelated classes into one, and a derived class inherits its base's. A class
    template's tables are weak whatever their
    methods (an explicit specialization of a member is strong)."""
    from .itanium import methods
    from .platform import demangle_itanium
    tables = [t for t in held if t.name.startswith("_ZTV")]
    if not tables:
        return set()
    index = program.function_index
    holders: dict[int, set[int]] = collections.defaultdict(set)     # function -> the tables holding it
    slots: dict[int, set[int]] = collections.defaultdict(set)       # table -> the functions it holds
    for holder, pointee in program.pointers:
        found = program.object_at(holder) if pointee in index else None
        if found is not None:
            holders[index[pointee]].add(found.address)
            slots[found.address].add(index[pointee])
    classes = {t: (text or "").removeprefix("vtable for ") for t, text in
               zip(tables, demangle_itanium([t.name for t in tables]))}
    named = methods(program)
    out = set()
    for table in tables:
        name = classes[table]
        if not name or "<" in name:
            continue
        own = [k for k in held[table] if getattr(named.get(program.functions[k].address), "owner", None) == name]
        if not own:
            continue
        first = min(own)
        for i in sorted(k for k in slots[table.address] if k < first):
            method, slot = named.get(program.functions[i].address), program.functions[i].address
            if method is None or method.thunk or method.owner != name or slot in weak or \
                    program.functions[i].scope == "weak" or holders[i] != {table.address}:
                continue
            if any(table.address not in holders[k] for k in range(i + 1, first)):
                out.add(table.address)
                break
    return out


SDK_MARKER = "__nnDetailNintendoSdk"   # NintendoSDK's own objects: `__nnDetailNintendoSdkRuntimeObjectFile`, ...


def _start_up_object(program: Program, ev: Evidence) -> None:
    """A NintendoSDK module starts with the SDK's start-up object (`_init`, `_fini`, their stubs), which ends with
    the marker functions the SDK gives its objects (`__nnDetailNintendoSdkRuntimeObjectFile` and its `...Refer`):
    the game's first unit starts after them."""
    if program.platform.name != "switch":
        return
    last = None
    for index, function in enumerate(program.functions[:32]):
        if function.name.startswith(SDK_MARKER):
            last = index
        elif last is not None:
            break
    if last is not None and last + 1 < len(program.functions):
        row = (last + 1, last + 1, f"{program.functions[last].name} ends the SDK's start-up object")
        ev.separations.append(row)
        ev.direct.add(row)


def _initializer_ends(program: Program, ev: Evidence) -> None:
    """An ELF's static initializers: clang compiles a unit's own one (no guard to test) after its other code, so a
    unit ends right after it. One that tests a guard first initializes a template's static member, kept from
    whichever unit came first, and ends nothing."""
    for index in _initializers(program):
        if index + 1 >= len(program.functions):
            continue                                   # the module's last function: nothing after it to cut
        ev.separations.append((index + 1, index + 1,
                               f"{program.platform.text(program.functions[index].address)} is its unit's static "
                               "initializer"))
        ev.direct.add(ev.separations[-1])


def _initializers_apart(program: Program, ev: Evidence) -> None:
    """The functions a `.ctors` table calls: a compiler gives a file one static initializer (CodeWarrior's
    `__sinit_<file>`, GCC's `_GLOBAL__sub_I_<file>`), so a boundary lies between any two. Not where in between:
    CodeWarrior emits a file's weak inline copies after its initializer."""
    found = _initializer_indexes(program)
    for a, b in zip(found, found[1:]):
        ev.separations.append((a + 1, b, f"{program.platform.text(program.functions[a].address)} and "
                                         f"{program.platform.text(program.functions[b].address)} are two files' "
                                         "static initializers"))
        ev.direct.add(ev.separations[-1])


def _initializer_indexes(program: Program) -> list[int]:
    """The function indexes a `.ctors` table calls (each a file's static initializer), in order."""
    return sorted({i for at in _table_entries(program, ".ctors")
                   if (i := program.function_index.get(int.from_bytes(program.read(at, 4), "big"))) is not None})


def _constructed(program: Program, owner: dict[int, str]) -> dict[int, set[str]]:
    """{object address: the units whose own static initializer (`_initializers`) stores into it}."""
    from .aarch64 import global_stores
    out: dict[int, set[str]] = collections.defaultdict(set)
    initializers = _initializers(program)                # the Switch's only
    load64 = program.image.pointers.get if initializers else None
    for index in initializers:
        unit = owner.get(index)
        if unit is None:
            continue
        function = program.functions[index]
        words = program.platform.words(program.image, function.address, function.size)
        for address in global_stores(words, function.address, load64):
            found = program.object_at(address)
            if found is not None:
                out[found.address].add(unit)
    return out


def initializers(program: Program) -> dict[int, bool]:
    """{address: whether it tests a guard} for every function a Switch module's `.init_array` calls. clang names
    a file's own static initializer (no guard) `_GLOBAL__sub_I_<file>` and a template static member's
    (guarded) `__cxx_global_var_init.<n>`, both file-local: no other build exports either, and an initializer
    takes no arguments, so a donor's name on one (a constructor's, by its shape) is never its own."""
    if program.platform.name != "switch":
        return {}
    if "initializers" not in program.cache:
        from .aarch64 import guarded
        out = {}
        for address in getattr(program.image, "init_array", ()):
            index = program.function_index.get(address)
            if index is not None:
                size = program.functions[index].size
                out[address] = guarded(program.platform.words(program.image, address, min(size, 64)))
        program.cache["initializers"] = out
    return program.cache["initializers"]


def _initializers(program: Program) -> list[int]:
    """The function indexes of the units' own static initializers (no guard: `initializers`), each its unit's
    last (`_initializer_ends`)."""
    return sorted(program.function_index[a] for a, guarded in initializers(program).items() if not guarded)


PIECE = re.compile(r"_[0-9A-Fa-f]{8,16}(?=\.\w+$)")   # `file_<address>.cpp`: a later piece of one file
UNNAMED = re.compile(r"^(?:.*/)?unit_[0-9A-Fa-f]+\.\w+$")   # a placeholder: a unit no file or class names (in a
                                                           # folder its neighbours give it)


def _file_evidence(program: Program, ev: Evidence, placed: dict[int, str] | None = None) -> None:
    """Source paths and `Class::method` names the code cites, and the unit another build of the same code put
    a function in (`placed`, by address: the signatures' donor unit) where it cites no file itself; file runs
    become joins, file changes separations. A donor's piece of a file (`file_<its address>.cpp`) counts as the
    file, so the pieces here take this build's addresses."""
    strings = program.strings()
    files = {a: s for a, s in strings.items() if SOURCE.search(s) and ("/" in s or "\\" in s or BARE_SOURCE.match(s))}
    signatures = {a: m["name"] for a, s in strings.items() if (m := SIGNATURE.match(s))}
    cited: dict[int, set[str]] = collections.defaultdict(set)
    named: dict[int, set[str]] = collections.defaultdict(set)
    for index, rows in program.refs.items():
        for _, address, kind in rows:
            if kind == "addr" and address in files:
                cited[index].add(files[address])
            if kind == "addr" and address in signatures:
                named[index].add(signatures[address])
    ev.roots = _roots(list(files.values()))
    several: dict[int, set[str]] = {}               # function index -> the source files one function cites
    for index, paths in cited.items():
        sources = {p for p in paths if not HEADER.search(p)}
        if len(sources) == 1:
            ev.files[index] = _unit_name(next(iter(sources)), ev.roots)
        elif len(sources) > 1 and _compiled_alone(program):
            several[index] = {_unit_name(p, ev.roots) for p in sources}
    for index, candidates in named.items():
        if len(candidates) == 1:                       # several: an inlined callee's string, not this function's
            ev.names[index] = next(iter(candidates))
    for address, unit in (placed or {}).items():
        index = program.function_index.get(address)
        if index is not None and unit and index not in ev.files:
            # a piece's address is no piece's here; a placeholder, or a file of the sources, is that file
            ev.files[index] = unit if UNNAMED.match(unit) or unit in ev.sources else PIECE.sub("", unit)
            ev.placed.add(index)
    # One file named two ways: a path relative to an include folder (or another build's unit name) is the one
    # full path that ends in it.
    spelled, full = set(ev.files.values()), {}
    for short in spelled:
        longer = [name for name in spelled if name.casefold().endswith("/" + short.casefold())]
        if len(longer) == 1:
            full[short] = longer[0]
    ev.files = {index: full.get(name, name) for index, name in ev.files.items()}
    several = {index: {full.get(name, name) for name in names} for index, names in several.items()}
    alias = _included(ev, several)                     # files one compiles inside another: the unit's one name
    ev.files = {index: alias.get(name, name) for index, name in ev.files.items()}
    for index, names in several.items():             # a function citing the files of one compile is its
        one = {alias.get(name, name) for name in names}
        if len(one) == 1:
            ev.files[index] = one.pop()
            ev.placed.discard(index)
    _class_files(program, ev)
    # A unit's code is one run in the link: one function another build put in X between two that agree on Y is
    # no evidence for X there (an inline that build kept from X, code that moved, other code that compiles alike).
    anchors = sorted(ev.files.items())
    for (_, before), (index, unit), (_, after) in zip(anchors, anchors[1:], anchors[2:]):
        if index in ev.placed and before == after != unit:
            del ev.files[index]
            ev.placed.discard(index)
    if program.platform.name == "switch":
        _sandwiched_runs(ev)
    _joined_placements(ev)
    _wide_statics(program, ev)
    # One file's own citations around another's: that one is compiled inside it (included), and the run between
    # is one unit, whatever else says otherwise.
    own = sorted((i, f) for i, f in ev.files.items() if i not in ev.placed and i not in ev.classed)
    last: dict[str, int] = {}
    for position, (index, file) in enumerate(own):
        if file in last and own[last[file] + 1][1] != file:
            row = (own[last[file]][0], index, f"{file}'s citations around another file's: it includes it")
            ev.joins.append(row)
            ev.cited.append(row)
        last[file] = position
    anchors = sorted(ev.files.items())
    starts = [f.address for f in program.functions]
    for (a, file_a), (b, file_b) in zip(anchors, anchors[1:]):
        if file_a == file_b:
            if b - a <= FILL_FUNCTIONS and starts[b] - starts[a] <= FILL_BYTES:
                ev.joins.append((a, b, f"both cite {file_a}"))
                if a not in ev.placed and b not in ev.placed:   # the code's own citations, not another build's
                    ev.cited.append(ev.joins[-1])
        else:
            ev.separations.append((a + 1, b, f"{file_a} then {file_b}"))
            ev.pairs[ev.separations[-1]] = (file_a, file_b)
            if a not in ev.placed and b not in ev.placed:
                ev.direct.add(ev.separations[-1])
            else:
                ev.borrowed.add(ev.separations[-1])
    # Two functions citing different files themselves are in different units even where another build's units lie
    # between them: a boundary the joins of data alone do not move. Not where the two files' citations interleave:
    # one file includes the other, and both are one unit.
    own = sorted((i, f) for i, f in ev.files.items() if i not in ev.placed and i not in ev.classed)
    first_of: dict[str, int] = {}
    last_of: dict[str, int] = {}
    for i, f in own:
        first_of.setdefault(f, i)
        last_of[f] = i
    for (a, file_a), (b, file_b) in zip(own, own[1:]):
        row = (a + 1, b, f"{file_a} then {file_b}")
        if file_a != file_b and row not in ev.pairs and last_of[file_a] == a and first_of[file_b] == b:
            ev.separations.append(row)
            ev.pairs[row] = (file_a, file_b)
            ev.direct.add(row)
    _header_spellings(program, ev, files)
    _untied(program, ev, anchors)


def _header_spellings(program: Program, ev: Evidence, files: dict[int, str]) -> None:
    """Switch (clang): a compile names a file by the path it first opened it by, so one unit spells each header it
    cites one way; one header cited under two spellings (another project's include folder, another including
    file's folder) is two units, and a boundary lies between two functions citing it spelled differently. Two
    headers cited through two projects' folders (`_project_folders`) are two units the same way."""
    if program.platform.name != "switch":
        return
    citers: dict[str, set[tuple[int, str]]] = collections.defaultdict(set)
    for index, rows in program.refs.items():
        for _, address, kind in rows:
            path = files.get(address)
            if kind == "addr" and path is not None and HEADER.search(path):
                citers[_normalized(path).casefold()].add((index, path))
    rows = set()
    for cited in citers.values():
        ordered = sorted(cited)
        for (a, spelled_a), (b, spelled_b) in zip(ordered, ordered[1:]):
            if b > a and spelled_a != spelled_b:
                rows.add((a + 1, b, f"{spelled_a} then {spelled_b}: one header spelled two ways"))
    spelled = {row[:2] for row in rows}
    rows |= {row for row in _project_folders(program, files) if row[:2] not in spelled}
    if not rows:
        return
    # Two spellings are two projects' or folders' compiles: where the code between leaves the first citer's
    # namespace for another, the first's ends (among places the rest of the evidence finds equal).
    from .platform import demangle_itanium
    wanted = sorted({i for lo, hi, _ in rows for i in range(lo - 1, hi + 1)
                     if program.functions[i].name.startswith("_Z")})
    texts = demangle_itanium([program.functions[i].name for i in wanted])
    space = {i: parts[0] for i, text in zip(wanted, texts)
             if text and (parts := _qualified(text)) and len(parts) > 1}
    for row in sorted(rows):
        lo, hi, _ = row
        ev.separations.append(row)
        ev.direct.add(row)
        first, last = space.get(lo - 1), space.get(hi)
        if first and last and first != last:
            leaving = next((p for p in range(lo, hi + 1) if space.get(p, first) != first), None)
            if leaving is not None:
                ev.toward[row] = leaving


CLIMB = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")


def _project_folders(program: Program, files: dict[int, str]) -> set[tuple[int, int, str]]:
    """Separations between two functions citing headers through two projects' folders. A build whose include
    folders are given from its project's folder spells a header it reaches through one from that folder
    (`D:/lib/a/proj/../../inc/h.h`), and one unit is one project's compile: two functions citing headers through
    two such folders are in two units. A folder is a project's only where it is a full path holding none of the
    module's cited files: a climb out of one that does is an including file's own `#include "../h.h"`."""
    holding: set[str] = set()
    for path in files.values():
        folder = _normalized(path).casefold().rpartition("/")[0]
        while folder and folder not in holding:
            holding.add(folder)
            folder = folder.rpartition("/")[0]
    through: set[tuple[int, str]] = set()
    for index, rows in program.refs.items():
        for _, address, kind in rows:
            path = files.get(address)
            if kind != "addr" or path is None or not HEADER.search(path) or not (climb := CLIMB.search(path)):
                continue
            folder = _normalized(path[:climb.start()]).casefold()
            top = folder.partition("/")[0]
            if (DRIVE.match(top) or path.startswith(("/", "\\"))) and folder != top and folder not in holding:
                through.add((index, folder))
    ordered = sorted(through)
    return {(a + 1, b, f"headers cited through {folder_a} then {folder_b}: two projects' compiles")
            for (a, folder_a), (b, folder_b) in zip(ordered, ordered[1:]) if b > a and folder_a != folder_b}


def _included(ev: Evidence, several: dict[int, set[str]] | None = None) -> dict[str, str]:
    """{file: the name of the unit it is compiled in} for files whose own citations interleave with another's
    (`a.cpp`, then `b.cpp`, then `a.cpp` again), or that one function cites together (`several`: one file's
    function inlined into another's, which only one compile can do): one includes the other, and they are one
    unit, named after the one citing most (another build may name it after the other: its units take this name
    too)."""
    own = sorted((i, f) for i, f in ev.files.items() if i not in ev.placed)
    counts = collections.Counter(f for _, f in own)
    parent: dict[str, str] = {}

    def root(f: str) -> str:
        while parent.get(f, f) != f:
            f = parent[f]
        return f
    for names in (several or {}).values():
        first, *rest = sorted(names)
        for other in rest:
            a, b = root(first), root(other)
            if a != b:
                parent[b] = a
    if parent:                                         # those functions are the compile's too, under one name
        own = sorted([(i, root(f)) for i, f in own] + [(i, root(min(names))) for i, names in several.items()])
    last: dict[str, int] = {}
    for position, (_, file) in enumerate(own):
        if file in last:
            for _, other in own[last[file] + 1:position]:
                if other != file:
                    a, b = root(file), root(other)
                    if a != b:
                        parent[b] = a
        last[file] = position
    groups: dict[str, list[str]] = collections.defaultdict(list)
    for f in {f for _, f in own} | set(parent):
        groups[root(f)].append(f)
    out = {}
    for members in groups.values():
        if len(members) > 1:
            name = max(members, key=lambda f: (counts[f], f))
            out.update({f: name for f in members if f != name})
    return out


def _compiled_alone(program: Program) -> bool:
    """Switch: whether the target's flags are known and compile each unit alone (no link-time optimization), so
    a function only inlines code of the unit it is compiled in, and a `__FILE__` it cites is a file of that
    compile."""
    flags = program.cflags
    return program.platform.name == "switch" and flags is not None and not any(f.startswith("-flto") for f in flags)


def _wide_statics(program: Program, ev: Evidence) -> None:
    """A static no symbol names (a file's own, in no symbol table) whose users spread wider than a tight run, but
    over no evidence of another file than one: its users are that file's, and the run between them one unit.
    Not where the code itself states a boundary between them (two copies of one literal, each unit's own): its
    users are then two units', so it is a global no symbol names (a decomp's unnamed object), not a static."""
    from .score import placeholder
    anchors = sorted(ev.files.items())
    keys = [i for i, _ in anchors]
    stated = sorted((lo, hi) for lo, hi, _ in ev.separations)
    starts = [lo for lo, _ in stated]
    for o, fs in program.users().items():
        if o.section not in WRITABLE_SECTIONS or not placeholder(o.name) or not fs:
            continue
        lo, hi = min(fs), max(fs)
        if hi - lo <= TIGHT:
            continue                                   # a tight run's: a join already
        if any(end <= hi for _, end in stated[bisect.bisect_right(starts, lo):bisect.bisect_right(starts, hi)]):
            continue                                   # a boundary must fall between its users
        files = {f for _, f in anchors[bisect.bisect_left(keys, lo):bisect.bisect_right(keys, hi)]}
        if len(files) == 1:
            ev.joins.append((lo, hi, f"{o.name} ({o.section}) is {next(iter(files))}'s only"))


def _sandwiched_runs(ev: Evidence) -> None:
    """Switch: nor is a run of functions another build put in X, between two runs that agree on Y and each at
    least as long: X's code would be two runs, or Y's (a build whose code moved, or another compiler's code that
    looks alike, places a few functions in a neighbour's file). The shortest such runs go first, so what is left
    does not depend on where a pass starts."""
    while True:
        runs: list[tuple[str, list[int]]] = []
        for index, unit in sorted(ev.files.items()):
            if runs and runs[-1][0] == unit:
                runs[-1][1].append(index)
            else:
                runs.append((unit, [index]))
        found = [inside for (before, b), (unit, inside), (after, a) in zip(runs, runs[1:], runs[2:])
                 if before == after != unit and len(inside) <= min(len(b), len(a))
                 and all(i in ev.placed for i in inside)]
        if not found:
            return
        shortest = min(len(inside) for inside in found)
        for inside in found:
            if len(inside) == shortest:
                for i in inside:
                    del ev.files[i]
                    ev.placed.discard(i)


def _joined_placements(ev: Evidence) -> None:
    """Nor is another build's unit evidence for a function the code joins to another file's (data only that run
    of code uses, a weak function and its earliest user): the run is one unit, of the one file its own citations
    name, else of the file that build gives most of it. Where its own citations name several files (one file
    including another), the run says nothing about which. (Data several units' static initializers store into
    joins nothing: `_initialized`.)"""
    for lo, hi, _ in list(ev.joins):            # the code's joins: no file run has been joined yet
        inside = [i for i in range(lo, hi + 1) if i in ev.files]
        if len({ev.files[i] for i in inside}) < 2:
            continue
        own = {ev.files[i] for i in inside if i not in ev.placed}
        if len(own) > 1:
            continue
        votes = collections.Counter(ev.files[i] for i in inside if i in ev.placed)
        keep = next(iter(own)) if own else max(votes, key=lambda f: (votes[f], -min(i for i in inside
                                                                                if ev.files[i] == f)))
        for i in inside:
            if i in ev.placed and ev.files[i] != keep:
                del ev.files[i]
                ev.placed.discard(i)


def _untied(program: Program, ev: Evidence, anchors: list[tuple[int, str]]) -> None:
    """A file's evidence reaches through the data its code shares with the code after it, and a short way past
    that (`FILL_*`, as far as a gap between two of its citations is filled). Between two files, a longer run of
    code tied to neither is neither's: a library no string names, or files that cite nothing. It is a unit of its
    own, with a boundary within reach of each file's evidence, until evidence names it. Where the module (or the
    build a name came from) marks inlines and template instances weak, clang emits each after the code that
    first uses it, so the code before a run of them reaches over it, and over code of unknown binding (no
    symbol, a placeholder name) between two of them."""
    from .score import placeholder
    count, starts = len(program.functions), [f.address for f in program.functions]
    weak = _weak(program)
    bound = getattr(program.image, "symbols", None) or {}
    inline = [f.address in weak for f in program.functions]
    unknown = [not inline[i] and f.address not in bound and placeholder(f.name)
               for i, f in enumerate(program.functions)]
    right, left = list(range(count)), list(range(count))   # the furthest function a join reaches from each one
    for lo, hi, _ in ev.joins:
        right[lo], left[hi] = max(right[lo], hi), min(left[hi], lo)
    for p in range(1, count):
        right[p] = max(right[p], right[p - 1])
    for p in range(count - 2, -1, -1):
        left[p] = min(left[p], left[p + 1])
    if not anchors:
        return
    starts.append(program.functions[-1].address + program.functions[-1].size)
    bounded = [(-1, None), *anchors, (count, None)]     # the module's start and end bound the first and last files
    for (a, file_a), (b, file_b) in zip(bounded, bounded[1:]):
        if file_a == file_b:
            continue
        end = a                                     # the last function tied to file_a's
        while file_a is not None and end < b - 1:
            if right[end] > end:
                end = min(right[end], b - 1)
                continue
            following = end + 1
            while inline[end] and following < b - 1 and unknown[following]:
                following += 1
            if not inline[following]:
                break
            end = following
        start = b                                   # the first tied to file_b's
        while file_b is not None and left[start] < start and start > end + 1:
            start = max(left[start], end + 1)
        first = end + 1
        if start - first <= FILL_FUNCTIONS and starts[start] - starts[first] <= FILL_BYTES:
            continue
        hi = first
        while hi + 1 < start and hi + 1 - first <= FILL_FUNCTIONS and starts[hi + 1] - starts[first] <= FILL_BYTES:
            hi += 1
        lo = start
        while lo - 1 > first and start - (lo - 1) <= FILL_FUNCTIONS and starts[start] - starts[lo - 1] <= FILL_BYTES:
            lo -= 1
        for row, side in (((first, hi, f"{file_a}'s evidence ends"), first),
                          ((lo, start, f"{file_b}'s evidence starts"), start)):
            if row[0] <= 0 or row[1] >= count:       # at the module's start or end: no boundary there
                continue
            ev.separations.append(row)
            ev.pairs[row], ev.edges[row] = (file_a, file_b), side
            (ev.direct if a not in ev.placed and b not in ev.placed else ev.borrowed).add(row)


def _class_files(program: Program, ev: Evidence) -> None:
    """A class's own functions are compiled in its file: where the module marks its inlines and template
    instances weak, a strong function of a class whose cited functions cite one file is that file's, ahead of
    another build's unit, when the citation nearest it on either side is that file's too. A class can define a
    method in another file (`Actor::onHit`, among another system's code): there the citations around
    it are that other file's, and the class says nothing; nor does it across another class's functions whose own
    citations name another file (one file including another: their classes' functions alternate), nor further
    than a file's evidence reaches (`FILL_FUNCTIONS`). A class nested in another (`Menu::Listener`, any nested class) whose own
    functions cite nothing is its enclosing class's file's, on the same terms."""
    from .score import placeholder
    weak, bound = set(getattr(program.image, "weak", ())), getattr(program.image, "symbols", None) or {}
    weak |= {f.address for f in program.functions if f.scope == "weak"}
    # the module's own symbol table tells a class's own functions from the inlines other units kept, and so do the
    # bindings that came with names from a build that has one; a function neither lists is either
    strong = {f.address for f in program.functions if f.address not in weak and
              (f.address in bound or f.scope == "global" and not placeholder(f.name))}
    if not weak or not strong:
        return
    folded = _folded_destructors(program)
    members: dict[str, list[int]] = collections.defaultdict(list)
    for index, cls in _function_classes(program, qualifiers=True).items():
        if program.functions[index].address in strong and index not in folded:
            members[cls].append(index)
    cited = sorted((i, name) for i, name in ev.files.items() if i not in ev.placed)
    keys = [i for i, _ in cited]
    file_of: dict[str, str] = {}                        # class -> the one file its own functions cite
    for cls, indexes in members.items():
        files = {ev.files[i] for i in indexes if i in ev.files and i not in ev.placed}
        if len(files) == 1:
            file_of[cls] = files.pop()
    for cls, indexes in members.items():                # a nested class citing nothing: its enclosing class's
        enclosing = cls
        while cls not in file_of and "/" in enclosing and not any(i in ev.files and i not in ev.placed
                                                                   for i in indexes):
            enclosing = enclosing.rsplit("/", 1)[0]
            if enclosing in file_of:
                file_of[cls] = file_of[enclosing]
    owner = {i: file_of[cls] for cls, indexes in members.items() if cls in file_of for i in indexes}
    for cls, indexes in members.items():
        if cls not in file_of:
            continue
        file = file_of[cls]
        clear = lambda lo, hi: hi - lo <= FILL_FUNCTIONS and all(owner.get(i, file) == file for i in range(lo + 1, hi))
        for index in indexes:
            if index in ev.files and index not in ev.placed:
                continue
            at = bisect.bisect_left(keys, index)
            if (at and cited[at - 1][1] == file and clear(cited[at - 1][0], index)) or \
                    (at < len(cited) and cited[at][1] == file and clear(index, cited[at][0])):
                ev.files[index] = file
                ev.placed.discard(index)
                ev.classed.add(index)


def _folded_destructors(program: Program) -> set[int]:
    """Destructors several classes' tables hold: no class inherits another's destructor, so the linker folded
    identical ones into one function, and the name it carries is any of theirs, not its file's evidence."""
    tables: dict[int, set[str]] = collections.defaultdict(set)
    for holder, pointee in getattr(program, "pointers", ()):
        index = program.function_index.get(pointee)
        found = program.object_at(holder) if index is not None else None
        if found is not None and found.name.startswith(("_ZTV", "__vt__")):
            tables[index].add(found.name)
    return {index for index, names in tables.items() if len(names) > 1
            and re.search(r"D[012]Ev$", program.functions[index].name)}


def _roots(paths: list[str]) -> list[str]:
    """Checkout folders to drop from unit names, one per source tree: per group of paths sharing their first two
    folders (in any case: Windows paths spell one folder several ways), the longest directory prefix 80% of the
    group shares, and the one all of it shares for the paths outside that, keeping a folder of each path."""
    groups: dict[tuple, list[list[str]]] = collections.defaultdict(list)
    for path in paths:
        parts = _normalized(path).split("/")[:-1]
        if len(parts) >= 2:
            groups[tuple(p.casefold() for p in parts[:2])].append(parts)
    roots = []
    for members in groups.values():
        for share in (0.8, 1.0):
            prefix: list[str] = []
            while True:
                depth = len(prefix)
                counts = collections.Counter(tuple(q.casefold() for q in p[:depth + 1]) for p in members
                                             if len(p) > depth + 1 and [q.casefold() for q in p[:depth]] == prefix)
                if not counts:
                    break
                best, count = counts.most_common(1)[0]
                if count < share * len(members):
                    break
                prefix = list(best)
            spelled = next((p[:len(prefix)] for p in members if [q.casefold() for q in p[:len(prefix)]] == prefix),
                           [])
            if prefix and "/".join(spelled) + "/" not in roots:
                roots.append("/".join(spelled) + "/")
    return sorted(roots, key=len, reverse=True)


DRIVE = re.compile(r"^[A-Za-z]:$")


def _normalized(path: str) -> str:
    """A cited path with forward slashes and its `.` and `..` folders resolved (leading `..` kept)."""
    parts: list[str] = []
    for part in path.replace("\\", "/").split("/"):
        if part == ".." and parts and parts[-1] != ".." and not DRIVE.match(parts[-1]):
            parts.pop()
        elif part not in (".", ""):
            parts.append(part)
    return "/".join(parts)


def _unit_name(path: str, roots: list[str]) -> str:
    path = _normalized(path)
    root = next((r for r in roots if path.casefold().startswith(r.casefold())), "")
    parts = [part for part in path[len(root):].split("/") if part]
    return "/".join(parts[1:] if parts and DRIVE.match(parts[0]) else parts)   # a drive letter is never a folder


# Placing boundaries

def _minimal(intervals: list[tuple]) -> list[tuple]:
    """Intervals no other interval lies inside: a boundary in each of these is one in every interval."""
    out = []
    for row in sorted(intervals, key=lambda r: (r[1], -r[0])):
        if out and out[-1][0] >= row[0]:
            continue
        out.append(row)
    return out


def _by_function(ev: Evidence) -> dict[int, list[DataObject]]:
    cached = getattr(ev, "_by_function", None)
    if cached is None:
        cached = collections.defaultdict(list)
        for o, fs in ev.local.items():
            for index in fs:
                cached[index].append(o)
        ev._by_function = cached
    return cached


def _crossings(program: Program, ev: Evidence, p: int) -> int:
    """References that would land on the wrong side of a boundary before function p: per data section, the
    fewest misplaced references over every split point of that section."""
    refs: dict[str, list[tuple[int, bool]]] = collections.defaultdict(list)
    by_function = _by_function(ev)
    for index in range(max(0, p - WINDOW), min(len(program.functions), p + WINDOW)):
        for o in by_function.get(index, ()):
            refs[o.section].append((o.address, index < p))
    total = 0
    for rows in refs.values():
        rows.sort()
        lefts = sum(1 for _, left in rows if left)
        best, after_left, before_right = lefts, lefts, 0
        for _, left in rows:
            if left:
                after_left -= 1
            else:
                before_right += 1
            best = min(best, after_left + before_right)
        total += best
    return total


@dataclass
class Boundary:
    position: int                   # before this function index
    window: tuple[int, int]         # the positions the evidence allows
    crossings: int
    because: str


SHORT_CALL = 16     # functions: a call this close is usually to a static helper of the same unit
CLASS_SPAN = 200    # functions: a class whose own functions spread wider is split across units anyway


def _held_reach(program: Program) -> list[tuple[int, int]]:
    """Switch: a function no strong binding names that only data holds (a static table of callbacks, a class's
    table) is created when that data is, with the code using the data, and one only code takes the address of (a
    callback) with that code: like a call, the two are best not parted, however far apart (within `TAIL_REACH`).
    A class's own table (no weak mark) is emitted with the class's key function: only the class's own code counts
    for it, not a derived class's constructor storing it. One several tables hold is kept from the first unit
    emitting one: only the earliest code using any counts, and only code before it."""
    if program.platform.name != "switch" or not getattr(program, "pointers", None):
        return []
    _, _, strong = _bindings(program)
    shared = _shared_data(program)
    index = program.function_index
    held: dict[DataObject, set[int]] = collections.defaultdict(set)
    for holder, pointee in program.pointers:
        target = index.get(pointee)
        if target is not None and not strong[target]:
            found = program.object_at(holder)
            if found is not None:
                held[found].add(target)
    if not held:
        return []
    referred = set()
    for caller, callees in program.calls.items():
        referred.update(c for c in callees if c != caller)
    takers: dict[int, set[int]] = collections.defaultdict(set)   # a callback only code takes the address of
    for user, rows in program.refs.items():
        for _, address, _ in rows:
            target = index.get(address)
            if target is not None and target != user and not strong[target]:
                takers[target].add(user)
    out = [(min(i, j), max(i, j)) for j, users in takers.items() if j not in referred
           for i in users if SHORT_CALL < abs(i - j) <= TAIL_REACH]
    own = [o for o in held if o.name.startswith("_ZTV") and o.address not in shared]   # a class's own table
    if own:
        from .platform import demangle_itanium
        owner = _function_classes(program, qualifiers=True)
        classes = {o: (text or "").removeprefix("vtable for ").replace("::", "/")
                   for o, text in zip(own, demangle_itanium([o.name for o in own]))}
    first: dict[int, int] = {}                        # held function -> the earliest code using data holding it
    found = program.users()
    # data no code forms the address of (a static method table only a static descriptor points to) is emitted
    # with the data pointing into it: the code using that data is its user
    within: dict[DataObject, set[int]] = collections.defaultdict(set)
    for holder, pointee in program.pointers:
        outer, inner = program.object_at(holder), program.object_at(pointee)
        if inner in held and inner not in found and outer is not None and outer is not inner \
                and outer.address not in shared:
            within[inner].update(found.get(outer, ()))
    for o, users in list(found.items()) + [(o, users) for o, users in within.items() if users]:
        if o in held and o.name.startswith("_ZTV") and o.address not in shared:
            users = {i for i in users if owner.get(i) == classes[o]}
        for j in held.get(o, ()):
            if j not in referred and users:
                first[j] = min(first.get(j, j), min(users))
    out += [(i, j) for j, i in first.items() if 0 < j - i <= TAIL_REACH]
    return out


def boundaries(program: Program, ev: Evidence | None = None) -> list[Boundary]:
    """The boundaries the evidence requires, each where the fewest references, classes and short calls cross."""
    ev = ev or evidence(program)
    count = len(program.functions)
    joined = ev.joined(count)
    soft = ev.globals | ev.inlined
    held = ev.joined(count, [j for j in ev.joins if j not in soft]) if soft else joined
    cited = ev.joined(count, ev.cited)
    first = ev.joined(count, ev.firsts)
    reach = ev.joined(count, ev.reach)
    index = program.function_index
    taken = ((i, index[address]) for i, rows in program.refs.items() for _, address, kind in rows
             if kind == "addr" and address in index)     # a callback whose address the code takes, like a call
    calls = _cover([(min(i, j), max(i, j)) for i, j in
                    [(i, j) for i, callees in program.calls.items() for j in callees] + list(taken)
                    if 0 < abs(i - j) <= SHORT_CALL] + _held_reach(program), count)
    members: dict[str, list[int]] = collections.defaultdict(list)
    for index, cls in _function_classes(program).items():
        members[cls].append(index)
    classes = _cover(((min(f), max(f)) for f in members.values() if max(f) - min(f) <= CLASS_SPAN), count)
    crossings: dict[int, int] = {}

    def cost(p: int) -> tuple:
        if p not in crossings:
            crossings[p] = _crossings(program, ev, p)
        return crossings[p], classes[p], calls[p]
    chosen: list[Boundary] = []
    rows = _stated(ev)
    stated = _minimal(rows)             # where a file's evidence ends: met by any boundary within its reach
    # then the others, narrowest first: one an inner one did not meet (it had no place the joins allow) still
    # needs its boundary
    rest = sorted(set(rows) - set(stated), key=lambda r: (r[1] - r[0], r[0]))
    apart = sorted(set(ev.apart), key=lambda r: (r[1] - r[0], r[0]))
    beyond = sorted(set(ev.beyond) - set(apart), key=lambda r: (r[1] - r[0], r[0]))  # the weakest of all: it only
    beyond_rows = set(beyond)                                                            # adds a boundary
    apart_rows = set(apart) | beyond_rows
    tails = sorted(set(ev.tails) - set(rows), key=lambda r: (r[1] - r[0], r[0]))
    tail_rows = set(tails)
    languages = [r for r in sorted(set(ev.languages), key=lambda r: (r[1] - r[0], r[0])) if r not in apart_rows]
    owner = _function_classes(program, qualifiers=True) if apart_rows else {}
    near: dict[int, list[int]] = collections.defaultdict(list)   # calls either way, for `_call_affinity`
    if program.platform.name == "switch" and ev.borrowed:
        for caller, callees in program.calls.items():
            for callee in callees:
                if callee != caller:
                    near[caller].append(callee)
                    near[callee].append(caller)
    for row in [r for r in stated if r not in ev.edges] + [r for r in stated if r in ev.edges] + rest + tails + apart \
            + languages + beyond:
        lo, hi, because = row
        toward = ev.toward.get(row, ev.edges.get(row, lo))  # among equal places, the one nearest the evidence
                                                             # (else the earliest)
        if any(lo <= c.position <= hi for c in chosen):
            continue
        # the order clang creates a unit's functions in (a deferred tail) parts a global's near users (`globals`)
        # and another class's constructor inlining a table's constructor (`inlined`)
        bound = held if row in tail_rows else joined
        candidates = [p for p in range(lo, hi + 1) if not bound[p] and not (row in ev.borrowed and reach[p])]
        if not candidates and (lo, hi, because) in ev.direct:   # data one run uses across what the code itself
            candidates = [p for p in range(lo, hi + 1) if not cited[p] and not first[p]]   # separates is shared
            # (a template's table, an inline's static, a class's static member); a weak function is in its first
            # user's unit whatever the files between cite (one file including another)
        if not candidates:
            continue
        if row in apart_rows:           # a call says nothing of a class's or namespace's run of functions, and
            # the weakest (`beyond`) cuts only at an end of the caller's or the callee's class run
            left, right = owner.get(lo - 1), owner.get(hi)
            whole = [p for p in candidates if not (owner.get(p - 1) and owner.get(p - 1) == owner.get(p))
                     and (row not in beyond_rows or left and owner.get(p - 1) == left
                          or right and owner.get(p) == right)]
            if not whole:
                continue
            candidates = whole
        affinity = _call_affinity(program, ev, row, candidates, near)
        sides = _class_sides(program, row, candidates, owner) if row in apart_rows else {}
        best = min(candidates, key=lambda p: (*cost(p)[:2], sides.get(p, 0), cost(p)[2], affinity.get(p, 0),
                                              abs(p - toward)))
        chosen.append(Boundary(best, (candidates[0], candidates[-1]), crossings[best], because))
    return sorted(chosen, key=lambda c: c.position)


def _call_affinity(program: Program, ev: Evidence, row: tuple[int, int, str], candidates: list[int],
                   near: dict[int, list[int]]) -> dict[int, int]:
    """Switch: among places that cost the same, a boundary only another build's units give (`borrowed`) puts the
    functions between, which that build does not place (code a later build added), with the file whose code they
    call or are called by: per place, the calls (either way) of a function it leaves on one side with code of the
    other side's file, wherever that code is."""
    pair = ev.pairs.get(row)
    if program.platform.name != "switch" or row not in ev.borrowed or pair is None or len(candidates) < 2 \
            or pair[0] == pair[1]:
        return {}
    lo, hi = candidates[0], candidates[-1]
    calls = {k: [sum(1 for j in near.get(k, ()) if ev.files.get(j) == f) for f in pair] for k in range(lo, hi)}
    if not any(a or b for a, b in calls.values()):
        return {}
    return {p: sum(calls[k][1] for k in range(lo, p)) + sum(calls[k][0] for k in range(p, hi)) for p in candidates}


def _class_sides(program: Program, row: tuple[int, int, str], candidates: list[int],
                 owner: dict[int, str]) -> dict[int, int]:
    """Switch: a call that says two functions are in different files (`apart`) leaves the classes between to
    either side; a class's own (strong) functions are its file's, so each goes to the side its class's other
    strong functions nearby are on, ahead of short calls (a widely used constructor is called from beside it):
    per place, the functions it leaves apart from all of their class's others outside the window."""
    if program.platform.name != "switch" or len(candidates) < 2:
        return {}
    from .score import placeholder
    weak, bound = set(getattr(program.image, "weak", ())), getattr(program.image, "symbols", None) or {}
    functions = program.functions
    strong = lambda i: functions[i].scope != "weak" and functions[i].address not in weak and \
        (functions[i].address in bound or functions[i].scope == "global" and not placeholder(functions[i].name))
    lo, hi = candidates[0], candidates[-1]
    side: dict[int, int] = {}            # window function -> -1 (its class is left of the window), 1 (right)
    for k in range(lo, hi):
        cls = owner.get(k)
        if not cls or not strong(k):
            continue
        others = {-1 if i < lo else 1 for i in range(max(0, k - CLASS_SPAN), min(len(functions), k + CLASS_SPAN + 1))
                  if not lo <= i < hi and owner.get(i) == cls and strong(i)}
        if len(others) == 1:
            side[k] = others.pop()
    if not side:
        return {}
    return {p: sum(1 for k, s in side.items() if (k < p) == (s > 0)) for p in candidates}


def _stated(ev: Evidence) -> list[tuple[int, int, str]]:
    """The separations, less those only another build's units give (`borrowed`) between the same two files as the
    citations around them where the code itself states a boundary (another cited file, a static initializer)
    between those citations: that build's units are evidence where the code says nothing, not against it. One
    that puts a third file between them stands: the code's boundary can be that file's end."""
    cited = sorted(i for i in ev.files if i not in ev.placed)
    direct = sorted(lo for lo, _, _ in ev.direct)
    out = []
    for row in ev.separations:
        lo, hi, _ = row
        if row in ev.borrowed:
            left = bisect.bisect_left(cited, lo)
            after = cited[left - 1] if left else -1                      # the last citation before the window
            right = bisect.bisect_left(cited, hi)
            before = cited[right] if right < len(cited) else len(ev.files) + (1 << 30)   # the first after it
            first = bisect.bisect_right(direct, after)
            around = {ev.files.get(after), ev.files.get(before)}
            if first < len(direct) and direct[first] <= before and set(ev.pairs.get(row, around)) == around:
                continue
        out.append(row)
    return out


def _cover(spans, count: int) -> list[int]:
    """cover[p]: how many (lo, hi) spans a boundary before function p would cut."""
    diff = [0] * (count + 2)
    for lo, hi in spans:
        diff[lo + 1] += 1
        diff[hi + 1] -= 1
    out, running = [0] * (count + 1), 0
    for p in range(1, count + 1):
        running += diff[p]
        out[p] = running
    return out


# A fresh proposal

def propose_project(project, target: str | None = None) -> dict[str, Any]:
    from .bridge import default_target
    target = default_target(project, target)
    return {"target": target, **propose(Program.from_project(project, target))}


def check_project(project, target: str | None = None, limit: int = 60, write: bool = False) -> dict[str, Any]:
    """`check` for a target's splits.txt, with the data objects `relative_cuts` finds cut first. `write`: the cuts
    go into its symbols file and the claims and moves into its splits file (folds and splits stay proposals)."""
    from .bridge import default_target
    from .gc import read_splits
    target = default_target(project, target)
    config = project.target(target)
    if not config.get("splits"):
        raise ValueError(f"Target {target} has no `splits` file to check (a splits.txt)")
    splits = project.file(config["repository"], config["splits"])
    rows = read_splits(splits)
    program = Program.from_project(project, target)
    cuts = relative_cuts(program)
    if cuts:
        program = with_cuts(program, cuts)
    data = {"target": target, **check(program, rows, 1 << 30 if write else limit), "cuts": cuts}
    if write:
        written = [str(write_check(splits, data["claims"], data["moves"], int(program.platform.text(0), 16)))]
        if cuts and config.get("symbols"):
            written.append(str(write_cuts(project.file(config["repository"], config["symbols"]), cuts)))
        data["written"] = written
        for key in ("claims", "moves", "folds", "splits"):
            data[key] = data[key][:limit]
    return data


def relative_cuts(program: Program) -> list[dict[str, Any]]:
    """Switch: a relative lookup table's entries (`aarch64.relative_references`) are the addresses of the objects
    the original switch table pointed to. Where every entry one table holds inside a data object lies past that
    object's start, the symbols merged objects: the lowest entry starts one of its own. Only an object named for its
    address is cut (a recovered name's size is its symbol's), and not at a string's tail (a suffix the linker
    shares with a longer string). {address, size, section, inside (the object cut), function}."""
    if program.platform.name != "switch":
        return []
    from .aarch64 import relative_references
    from .nxdata import int32_reader
    from .score import placeholder
    read32, text = int32_reader(program.image), program.platform.text
    lowest: dict[int, tuple[int, str]] = {}
    for f in program.functions:
        try:
            words = program.platform.words(program.image, f.address, f.size)
        except ValueError:
            continue
        reached: dict[tuple[int, int], list[int]] = collections.defaultdict(list)
        for pc, address in relative_references(words, f.address, read32, program._extent):
            o = program.object_at(address)
            if o is not None:
                reached[(pc, o.address)].append(address)
        for (pc, start), addresses in reached.items():
            first, o = min(addresses), program.object_at(start)
            if first == start or not placeholder(o.name):
                continue
            try:
                if 0x20 <= program.read(first - 1, 1)[0] < 0x7F:
                    continue
            except ValueError:
                continue
            if first not in lowest:
                lowest[first] = (start, f.name)
    out = []
    for address, (start, function) in sorted(lowest.items()):
        o = program.object_at(start)
        end = min([a for a in lowest if address < a < o.address + o.size] + [o.address + o.size])
        out.append({"address": text(address), "size": end - address, "section": o.section, "inside": o.name,
                    "inside_address": text(start), "function": function})
    return out


def _cut_points(cuts: list[dict[str, Any]], base: int) -> dict[int, list[int]]:
    points: dict[int, list[int]] = collections.defaultdict(list)
    for c in cuts:
        points[int(c["inside_address"], 16) - base].append(int(c["address"], 16) - base)
    return points


def with_cuts(program: Program, cuts: list[dict[str, Any]]) -> Program:
    """The program with each cut object ending at its first cut and an object (`lbl_<address>`) per cut."""
    text = program.platform.text
    points = _cut_points(cuts, int(text(0), 16))
    objects = []
    for o in program.objects:
        if o.address not in points:
            objects.append(o)
            continue
        edges = [o.address] + sorted(points[o.address]) + [o.address + o.size]
        objects.append(DataObject(o.address, edges[1] - o.address, o.name, o.section, o.scope, o.data))
        objects += [DataObject(a, b - a, f"lbl_{text(a)[2:]}", o.section, "global") for a, b in zip(edges[1:], edges[2:])]
    return program.derived(None, sorted(objects, key=lambda o: o.address))


def write_cuts(path: Path, cuts: list[dict[str, Any]]) -> Path:
    """The cuts written into a symbols.txt: the cut object's line gets its new size and each new object's line
    follows it; every other line stays as it is."""
    from .gc import SYMBOL_LINE
    by_inside = collections.defaultdict(list)
    for c in cuts:
        by_inside[c["inside"]].append(c)
    lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = SYMBOL_LINE.match(line.strip())
        rows = by_inside.get(match["name"]) if match else None
        if not rows:
            lines.append(line)
            continue
        rows = sorted(rows, key=lambda c: int(c["address"], 16))
        start = int(match["address"], 16)
        first = int(rows[0]["address"], 16) - int(rows[0]["inside_address"], 16) + start
        lines.append(re.sub(r"\bsize:0x[0-9A-Fa-f]+", f"size:0x{first - start:X}", line))
        for c in rows:
            at = int(c["address"], 16) - int(c["inside_address"], 16) + start
            lines.append(f"lbl_{c['address'][2:]} = {match['section']}:0x{at:08X}; // type:object "
                         f"size:0x{c['size']:X} scope:global")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_check(path: Path, claims: list[dict[str, Any]], moves: list[dict[str, Any]], base: int) -> Path:
    """`check`'s claims and moves written into a splits.txt: a move's run is cut off the edge of the range holding
    it, and each claim or run joins its unit's range of that section it touches, or becomes a range of its own in
    address order; every other line stays as it is."""
    lines = path.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(r"(\s+)(\.\S+)(\s+)start:0x([0-9A-Fa-f]+) end:0x([0-9A-Fa-f]+)(.*)")

    def line(m, lo: int, hi: int) -> str:
        return f"{m[1]}{m[2]}{m[3]}start:0x{lo:08X} end:0x{hi:08X}{m[6]}"

    def give(unit: str, section: str, lo: int, hi: int) -> None:
        i = lines.index(f"{unit}:") + 1
        last = None
        while i < len(lines) and lines[i][:1].isspace():
            m = pattern.fullmatch(lines[i])
            if m and m[2] == section:
                a, b = int(m[4], 16), int(m[5], 16)
                if b == lo or a == hi:
                    lines[i] = line(m, min(a, lo), max(b, hi))
                    return
                if a > lo:
                    break
                last = i
            i += 1
        at = i if last is None or i < len(lines) and pattern.fullmatch(lines[i]) else last + 1
        lines.insert(at, f"\t{section:<12} start:0x{lo:08X} end:0x{hi:08X}")
    for move in moves:
        lo, hi = int(move["start"], 16) - base, int(move["end"], 16) - base
        unit = None
        for i, text in enumerate(lines):
            if text and not text[0].isspace():
                unit = text.rstrip(":")
            m = pattern.fullmatch(text)
            if unit == move["from"] and m and m[2] == move["section"] and int(m[4], 16) <= lo and hi <= int(m[5], 16):
                a, b = int(m[4], 16), int(m[5], 16)
                lines[i] = line(m, hi, b) if a == lo else line(m, a, lo)
                break
        else:
            continue
        give(move["unit"], move["section"], lo, hi)
    for claim in claims:
        lo = int(claim["address"], 16) - base
        give(claim["unit"], claim["section"], lo, lo + max(claim["size"], 1))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def linker_code(program: Program) -> set[int]:
    """Indices of the functions in code the linker made itself (a Switch module's `.plt`: a stub per imported
    function, `nx._plt`): no source compiles them, so they are no unit's."""
    if program.platform.name != "switch":
        return set()
    spans = linker_spans(program.image)
    return {i for i, f in enumerate(program.functions) if any(a <= f.address < b for a, b in spans)}


def linker_spans(image) -> list[tuple[int, int]]:
    """(start, end) of each section a Switch module's linker made inside its code (`.plt`)."""
    code = [(s.offset, s.offset + s.size) for s in getattr(image, "segments", ()) if s.kind == "code"]
    return [(a, b) for name, (a, b) in getattr(image, "tables", {}).items()
            if name in LINKER_SECTIONS and any(lo <= a < hi for lo, hi in code)]


def propose(program: Program, fixed: list[dict[str, Any]] | None = None,
            placed: dict[int, str] | None = None, sources: Iterable[str] = ()) -> dict[str, Any]:
    """Units for every function from the evidence: boundaries, a name per unit, and the data each unit owns.
    `fixed` units ({unit, how, ranges: [(section, start, end)]}, from a linker map: mapalign.py) are taken as
    they are, code and data; the evidence decides the rest around them. `placed` ({function address: unit},
    from another build's units) counts like a source file a function cites; of those, `sources` are files of
    the sources (a compiled object's unit), each kept as its own file under its own name."""
    ev = evidence(program, placed, sources)
    cuts = boundaries(program, ev)
    text = program.platform.text
    functions = program.functions
    sections = [program.section_of(f.address) or "" for f in functions]
    held: dict[tuple[int, int], dict[str, Any]] = {}  # (first, end) function index -> the fixed unit
    for unit in fixed or ():
        for section, start, stop in unit["ranges"]:
            if section in CODE_SECTIONS:
                first = bisect.bisect_left(program._function_starts, start)
                end = bisect.bisect_left(program._function_starts, stop)
                if first < end:
                    held[(first, end)] = unit
    inside = {p for first, end in held for p in range(first + 1, end)}
    linker = linker_code(program)                    # the linker's stubs: no unit's code
    edges = sorted({0, len(functions), *(c.position for c in cuts if c.position not in inside),
                    *(p for p in range(1, len(functions)) if sections[p] != sections[p - 1]),   # a unit never
                    *(p for span in held for p in span),                                        # spans two
                    *(p for p in range(1, len(functions)) if (p in linker) != (p - 1 in linker))})
    class_of = _function_classes(program)
    qualified = _function_classes(program, qualifiers=True)  # a unit no class names: what its names qualify
    qualified = {i: q for i, q in qualified.items() if re.fullmatch(r"[A-Za-z_][\w/]*", q)}
    units = []
    reserved = {u["unit"] for u in held.values()}     # a fixed unit keeps its name in every code section
    named: list[tuple[int, int, str, str]] = []
    for first, end in zip(edges, edges[1:]):
        if first >= end or first in linker and (first, end) not in held:
            continue
        span = range(first, end)
        files = collections.Counter(ev.files[i] for i in span if i in ev.files and i not in ev.placed) or \
            collections.Counter(ev.files[i] for i in span if i in ev.files)    # its own citations first
        if (first, end) in held:
            name, how = held[(first, end)]["unit"], held[(first, end)]["how"]
        elif files:
            name = files.most_common(1)[0][0]
            own = [i for i in span if ev.files.get(i) == name and i not in ev.placed]
            how = "file string" if any(i not in ev.classed for i in own) else "class's file" if own \
                else "another build"
        else:
            name, how = _unnamed(program, class_of, first, end, qualified)
        if UNNAMED.match(name) and name not in ev.sources:   # another build's placeholder: this build's address
            folder = name.rpartition("/")[0]                   # names it (a file of the sources keeps its name)
            name, how = f"{folder + '/' if folder else ''}unit_{text(functions[first].address)[2:]}.cpp", "placeholder"
        named.append((first, end, name, how))
    named = _not_another_build_s_file(program, named, lambda first, end: _unnamed(program, class_of, first, end,
                                                                                    qualified))
    named = _in_neighbours_folder(named, held)
    plain = _plain_pieces(named, held, lambda first, end, name: (
        sum(1 for i in range(first, end) if ev.files.get(i) == name and i not in ev.placed),
        sum(1 for i in range(first, end) if ev.files.get(i) == name)))
    for piece, (first, end, name, how) in enumerate(named):
        if (first, end) not in held:
            if piece not in plain or name in reserved:   # one file in several pieces keeps one name per piece
                stem, dot, ext = (PIECE.sub("", name) if name in ev.sources else name).rpartition(".")
                name = f"{stem}_{text(functions[first].address)[2:]}.{ext}"
        last = functions[end - 1]
        units.append({"unit": name, "named_by": how, "first": first, "end": end,
                      "section": sections[first] if sections[first].startswith(".") else ".text",
                      "start": text(functions[first].address), "stop": text(last.address + last.size),
                      "start_key": functions[first].address, "end_key": last.address + last.size,
                      "functions": end - first})
    owner = {}
    for u in units:
        for i in range(u["first"], u["end"]):
            owner[i] = u["unit"]
    spans = {(functions[first].address, functions[end - 1].address + functions[end - 1].size)
             for first, end in held}
    fixed_data = [(start, stop, unit["unit"], section) for unit in fixed or ()   # code with no functions in it
                  for section, start, stop in unit["ranges"]                   # (tables, entry labels) is data
                  if section not in CODE_SECTIONS or not any(a < stop and start < b for a, b in spans)]
    firm = {unit["unit"] for unit in fixed or () if unit["how"] == "source"}
    data = _data_ownership(program, ev, owner, fixed_data, firm)
    by_unit = collections.defaultdict(list)
    for row in data:
        by_unit[row[2]].append(row)
    for u in units:
        u["data"] = [{"section": s, "start": text(a), "end": text(b), "start_key": a, "end_key": b}
                     for a, b, _, s in sorted(by_unit.get(u["unit"], []))]
    coded = {u["unit"] for u in units}
    for unit in fixed or ():                          # a fixed unit with no functions: its ranges only
        rows = sorted(by_unit.get(unit["unit"], [])) if unit["unit"] not in coded else []
        if rows:
            units.append({"unit": unit["unit"], "named_by": unit["how"], "functions": 0, "start": text(rows[0][0]),
                          "stop": text(rows[0][1]), "data": [{"section": s, "start": text(a), "end": text(b),
                                                              "start_key": a, "end_key": b} for a, b, _, s in rows]})
    named = collections.Counter(u["named_by"] for u in units)
    return {"units": units, "boundaries": [{"before": text(functions[c.position].address),
                                            "window": [text(functions[c.window[0]].address),
                                                       text(functions[c.window[1]].address)],
                                            "crossings": c.crossings, "because": c.because} for c in cuts],
            "names": [{"address": text(functions[i].address), "current": functions[i].name, "proposed": n}
                      for i, n in sorted(ev.names.items())],
            "counts": {"units": len({u["unit"] for u in units}), "named_by": dict(named), "boundaries": len(cuts),
                       "data_ranges": len(data), "data_bytes": sum(b - a for a, b, _, _ in data),
                       "functions": len(functions)},
            "limits": "Boundaries need evidence: a run with none stays one unit (the coarsest split the evidence "
                      "allows), so a proposed unit can hold several original files. A boundary's window is where it "
                      "may go; compiling decides the exact place."}


SORTED_PAIRS = 20        # file pairs a folder-sorted link must show before its order places other units
SORTED_SHARE = 0.95      # the share of them in name order it needs
COMMON_DEPTH = 2         # folders two files' paths must share to place a unit between them: libraries under one
                         # top folder cite paths from their own roots (`sources/api.cpp`)


def _not_another_build_s_file(program: Program, named: list, rename) -> list:
    """A file's code is one run: a unit only another build names after the file its neighbour's own code cites is
    another file, which that build had not told apart. On the Switch (one linker run keeping each object's
    sections in order), so is one apart from the unit whose own code cites that file, across other files' units.
    `rename(first, end)` names it as a unit no file names."""
    cited = {name for _, _, name, how in named if how == "file string"} if program.platform.name == "switch" \
        else set()
    out = list(named)
    for k, (first, end, name, how) in enumerate(named):
        if how == "another build" and (name in cited or any(
                0 <= j < len(named) and named[j][2] == name and named[j][3] == "file string" for j in (k - 1, k + 1))):
            out[k] = (first, end, *rename(first, end))
    return out


def _sort_key(name: str) -> str:
    """A file name as a Windows build orders a folder's files: case folded to upper, so `_` sorts after letters."""
    return name.upper()


def _plain_pieces(named: list, held: dict, votes) -> set[int]:
    """Which of `named`'s pieces keep their file's plain name: of the pieces one name falls to, the one holding most
    of that file's evidence (`votes(first, end, name)`, compared in order), the earliest of equals. A file's other
    pieces (code another build's coarser unit lent the name, a template run cut off its start) take their address."""
    best: dict[str, tuple[Any, int]] = {}
    for piece, (first, end, name, _) in enumerate(named):
        if (first, end) in held:
            continue
        count = votes(first, end, name)
        if name not in best or count > best[name][0]:
            best[name] = (count, piece)
    return {piece for _, piece in best.values()}


def _in_neighbours_folder(named: list, held: dict) -> list:
    """Units no file names (named after their class or address), placed in the folder of the files around them,
    where the files link in name order within a folder (a build that globs each folder): one between two files of
    a folder is that folder's, and one between the last file of a folder and the first of another lies in the
    deepest folder both are in (a folder-by-folder walk lists nothing outside a folder between two of its files),
    when that is deeper than the top folder.
    The files' own order is the evidence, so only a link whose consecutive files of one folder are almost all in
    name order counts; a hand-ordered link (a CodeWarrior project's) places nothing. The files the code itself
    cites decide it, where there are any: another build's units can be named after their classes."""
    files = [k for k, (_, _, name, how) in enumerate(named)
             if how not in ("class", "placeholder") and "/" in name and not UNNAMED.match(name)]
    cited = [k for k in files if named[k][3] == "file string"] or files   # the code's own file names: another
    pairs = [(named[a][2], named[b][2]) for a, b in zip(cited, cited[1:])   # build's can be its class names
             if named[a][2].rpartition("/")[0] == named[b][2].rpartition("/")[0]]
    ordered = sum(_sort_key(a) < _sort_key(b) for a, b in pairs)
    if len(pairs) < SORTED_PAIRS or ordered < SORTED_SHARE * len(pairs):
        return named
    out = list(named)
    for k, (first, end, name, how) in enumerate(named):
        if how not in ("class", "placeholder") or (first, end) in held:
            continue
        before = [j for j in files if j < k]
        after = [j for j in files if j > k]
        if not before or not after:
            continue
        folder = _common_folder(named[before[-1]][2], named[after[0]][2])
        if folder.count("/") + 1 >= COMMON_DEPTH:
            out[k] = (first, end, f"{folder}/{name.rsplit('/', 1)[-1]}", how)
    return out


def _common_folder(a: str, b: str) -> str:
    """The deepest folder two file paths are both in ("" for none)."""
    shared = []
    for x, y in zip(a.split("/")[:-1], b.split("/")[:-1]):
        if x != y:
            break
        shared.append(x)
    return "/".join(shared)


def _unnamed(program: Program, class_of: dict[int, str], first: int, end: int,
             qualified: dict[int, str] | None = None) -> tuple[str, str]:
    """A name for a unit no file names: the class most of its functions belong to, else the class (or namespace)
    most of their names qualify them with when no class has a constructor here (`ns::Util`'s static
    functions), else its address."""
    classes = collections.Counter(class_of[i] for i in range(first, end) if i in class_of)
    named = collections.Counter((qualified or {})[i] for i in range(first, end) if i in (qualified or {}))
    if not classes or program.platform.name == "switch" and named and \
            named.most_common(1)[0][1] > classes.most_common(1)[0][1] and \
            _only_structors(program, class_of, classes.most_common(1)[0][0], first, end):
        classes = named or classes      # (Switch) a class only constructed here (a value type's constructors
        # beside the methods of a class whose constructor every caller inlined) names nothing
    if classes:
        return classes.most_common(1)[0][0] + ".cpp", "class"
    return f"unit_{program.platform.text(program.functions[first].address)[2:]}.cpp", "placeholder"


def _only_structors(program: Program, class_of: dict[int, str], cls: str, first: int, end: int) -> bool:
    """Whether every function of `cls` in first..end is one of its constructors or destructors."""
    from .platform import demangle_itanium
    leaf = cls.rsplit("/", 1)[-1]
    wanted = [i for i in range(first, end) if class_of.get(i) == cls]
    texts = demangle_itanium([program.functions[i].name for i in wanted])
    return all(text and (parts := _qualified(text)) and parts[-1] in (leaf, "~" + leaf) for text in texts)


def _function_classes(program: Program, qualifiers: bool = False) -> dict[int, str]:
    """Function index -> the class it belongs to: the recovered class of a CodeWarrior table, or the class an
    Itanium name qualifies (`_itanium_classes`)."""
    key = ("function classes", qualifiers)
    if key not in program.cache:
        program.cache[key] = _classes_of_functions(program, qualifiers)
    return program.cache[key]


def _classes_of_functions(program: Program, qualifiers: bool) -> dict[int, str]:
    if program.platform.name == "switch":
        return _itanium_classes(program, qualifiers)
    if program.platform.name != "gamecube":
        return {}
    from .classes import recover
    from .vtables import find
    tables = find(program)
    found = recover(program, tables)
    out = {}
    for address, info in found.items():
        name = tables[address].name or f"TUnk_{program.platform.text(address)[2:]}"
        base = tables.get(info.base) if info.base else None
        own = [s for i, s in enumerate(tables[address].slots)
               if s and not (base and i < len(base.slots) and base.slots[i] == s)]
        for function in [*info.constructors, info.destructor, *own]:
            index = program.function_index.get(function)
            if index is not None:
                out.setdefault(index, name)
    return out


def _itanium_classes(program: Program, qualifiers: bool = False) -> dict[int, str]:
    """Function index -> the class its Itanium name qualifies it with, where some function is that class's
    constructor or destructor (a namespace has neither) and the class is no template's instance (the linker keeps
    one of those from whichever unit comes first). The class is spelled as a path: `ns::Camera` is `ns/Camera`.
    With `qualifiers`, also a qualifier that qualifies nothing else's (a class whose constructor every caller
    inlined, `ns::Controller`; a namespace holds classes or namespaces)."""
    from .platform import demangle_itanium
    named = [(i, f.name) for i, f in enumerate(program.functions) if f.name.startswith("_Z")]
    owners: dict[int, str] = {}
    classes: set[str] = set()
    for (index, _), text in zip(named, demangle_itanium([n for _, n in named])):
        parts = _qualified(text) if text else None
        if not parts or len(parts) < 2:
            continue
        owner, method = "::".join(parts[:-1]), parts[-1]
        if "<" in owner:
            continue
        owners[index] = owner
        if method.lstrip("~") == parts[-2]:
            classes.add(owner)
    if qualifiers:
        outer = {"::".join(o.split("::")[:k]) for o in set(owners.values()) for k in range(1, o.count("::") + 1)}
        classes |= set(owners.values()) - outer
    return {index: owner.replace("::", "/") for index, owner in owners.items() if owner in classes}


def _qualified(text: str) -> list[str] | None:
    """The `::` parts of a demangled function's name, up to its parameters (None for a thunk, a guard variable, a
    table, or an operator whose name holds a bracket)."""
    if text.startswith("{") or " thunk to " in text or " for " in text:
        return None
    depth, parts, start = 0, [], 0
    for at, c in enumerate(text):
        if c == "<":
            depth += 1
        elif c == ">":
            depth -= 1
        elif depth == 0 and c == "(":
            parts.append(text[start:at])
            return [p for p in parts if p]
        elif depth == 0 and text.startswith("::", at):
            parts.append(text[start:at])
            start = at + 2
    return None


TABLES = (".ctors", ".dtors")      # pointer tables: one entry per unit's static initializer (finalizer)
ARRAYS = (".init_array", ".fini_array")   # an ELF's: one pointer per unit's initializer (finalizer)
# what an ELF linker makes itself: no unit's data, whatever code refers to it (the runtime's start-up code does)
LINKER_SECTIONS = (".dynamic", ".dynsym", ".dynstr", ".hash", ".gnu.hash", ".rela.dyn", ".rela.plt", ".relr.dyn",
                   ".eh_frame", ".eh_frame_hdr", ".got", ".got.plt", ".plt")
LEADING = 4                        # .dtors entries the runtime's own can lead with


FIXED, FIRM = 8, 1 << 30   # a linker map's placement against claims of one object each; a unit with a source


def _data_ownership(program: Program, ev: Evidence, owner: dict[int, str],
                    fixed: list[tuple[int, int, str, str]] = (), firm: set[str] = frozenset()
                    ) -> list[tuple[int, int, str, str]]:
    """(start, end, unit, section): data only one unit's code uses, data only that data points to (a table of
    strings), and class tables whose constructors are all in one unit. The linker lays out every section in link
    order, one contiguous block per object, so in each section a unit owns one range, and the units' ranges come
    in the order of their code: a claim against that order is a reference from another unit, not ownership, and is
    dropped (the fewest claims that restore the order). A range always covers whole symbols. `fixed` ranges (a
    linker map's) take part in that order as `FIXED` claims each (the `firm` units' never give way: they have a
    source); one that stands is kept as given, and no claim crosses it or adds to its unit in its section. Weak
    data (an inline's static, a template's member or table) is in every unit using it, and the linker keeps the
    copy of the first in link order: it is that unit's. Data several units use is the unit's whose own static
    initializer stores into it, when only one does: the unit defining a global runs its constructor (a class's
    runtime type, a file's static vectors), however many others read it. Otherwise (Switch) data holding
    functions only it refers to is the unit's holding them (`_held_tables`), and a merged literal only several
    units' data points to is the first unit's in link order (`_shared_literals`)."""
    from .link import LINKER_OBJECTS
    order: dict[str, int] = {}                         # unit -> its place in link order (its first code)
    ordered = set()                                    # .init code says nothing of where its unit is linked
    for index in sorted(owner):
        if owner[index] not in order:
            order[owner[index]] = len(order)
            if program.section_of(program.functions[index].address) != ".init":
                ordered.add(owner[index])
    weak = set(getattr(program.image, "weak", ()))
    merged = not program.platform.literals_per_unit   # one copy of each literal for the whole module
    claims: list[tuple[int, int, str, str]] = []
    soft: list[tuple[int, int, str, str]] = []       # weak data, merged literals: the first unit using it, where
                                                     # the order allows
    constructed = _constructed(program, owner)
    keyed = _key_function_tables(program, owner, weak) if program.platform.name == "switch" else []
    keyed_at = {row[0] for row in keyed}               # where the order of the others allows (below): a table
                                                       # out of its key function's order says the units are wrong
    held = {row[0]: row for row in _held_tables(program, owner, _weak(program)) if row[0] not in keyed_at} \
        if program.platform.name == "switch" else {}  # data holding functions only it refers to: where no
    decided: set[int] = set()                          # one unit's code or initializer claims it (below)
    users = program.users()
    if program.platform.name == "switch":
        claims += _reached_data(program, owner, users)
    for o, fs in users.items():                        # however far apart its users are: they are one unit's
        homes = {owner.get(i) for i in fs} - {None}
        if o.name in LINKER_OBJECTS or o.section in TABLES + ARRAYS + LINKER_SECTIONS:   # the linker's, or a
            continue                                                                    # table entry (below)
        if o.address in keyed_at:                                       # its key function's unit (above)
            continue
        if program.in_code(o.address):                                  # data in code is in its unit's code range
            continue
        definers = constructed.get(o.address, set())
        decided.add(o.address)
        if len(homes) == 1:
            claims.append((o.address, o.address + max(o.size, 1), next(iter(homes)), o.section))
        elif len(definers) == 1 and definers <= homes and o.scope != "weak" and o.address not in weak:
            claims.append((o.address, o.address + max(o.size, 1), next(iter(definers)), o.section))
        elif o.address in held:
            decided.discard(o.address)
        elif homes and (o.scope == "weak" or o.address in weak or merged and o.section in MERGED_SECTIONS) \
                and homes <= ordered:
            soft.append((o.address, o.address + max(o.size, 1), min(homes, key=order.__getitem__), o.section))
    for at, row in held.items():
        found = program.object_at(at)
        if at not in decided and found.name not in LINKER_OBJECTS and \
                found.section not in TABLES + ARRAYS + LINKER_SECTIONS:
            keyed.append(row)
    if program.platform.name == "gamecube":
        from .classes import recover
        from .vtables import find
        tables = find(program)
        for address, info in recover(program, tables).items():
            homes = {owner.get(program.function_index.get(c)) for c in info.constructors} - {None}
            if len(homes) == 1:
                claims.append((address, address + tables[address].size, next(iter(homes)), ".data"))
        claims += _exception_tables(program, owner)
    claims += _through_data(program, ev, claims)
    if merged:
        claims += _dropped_files(program, ev, order)
        soft += _shared_literals(program, claims, order, ordered)
    out: list[tuple[int, int, str, str]] = []
    if program.platform.name == "gamecube":
        claims += _initializer_tables(program, owner)
    claims += _initializer_arrays(program, owner)
    blocks = _literal_blocks(program, claims + soft, order, ordered) if merged else {}

    def place(row) -> tuple:
        key = (row[3], _instance(program, row[0]))
        return (*key, bisect.bisect_right(blocks.get(key, ()), row[0]))
    by_section: dict[tuple, list] = collections.defaultdict(list)
    for claim in claims:
        by_section[place(claim)].append(claim)
    pinned = {row: FIRM if row[2] in firm else FIXED for row in fixed}
    for row in pinned:
        by_section[place(row)].append(row)
    by_soft: dict[tuple, list] = collections.defaultdict(list)
    by_keyed: dict[tuple, list] = collections.defaultdict(list)
    for claim in soft:
        by_soft[place(claim)].append(claim)
        by_section.setdefault(place(claim), [])
    for claim in keyed:
        by_keyed[place(claim)].append(claim)
        by_section.setdefault(place(claim), [])
    for (section, instance, _block), rows in by_section.items():
        rows = sorted(r if r in pinned else _whole_symbols(program, [r])[0] for r in rows)
        if section in TABLES and len(rows) > 1 and rows[0] not in pinned and rows[0][2] in order and \
                order[rows[0][2]] > min(order.get(r[2], 0) for r in rows[1:]):
            lead = rows.pop(0)                        # the runtime's leading entries: one range of their own
            while rows and rows[0][2] == lead[2] and rows[0][0] == lead[1] and rows[0] not in pinned:
                lead = (lead[0], rows.pop(0)[1], lead[2], section)
            out.append(lead)
        kept = _in_link_order([r for r in rows if r[2] in ordered], order, pinned) + \
            [r for r in rows if r[2] not in ordered]
        stand = [r for r in kept if r in pinned]      # a fixed range that agrees with the order stands as given
        fixed_units = {r[2] for r in stand}
        kept = [r for r in kept if r not in pinned and r[2] not in fixed_units
                and not any(a < r[1] and r[0] < b for a, b, _, _ in stand)]
        for group in (by_keyed, by_soft):              # a key function's table before the first users' copies
            kept += _fitting(kept, _whole_symbols(program, group.get((section, instance, _block), [])), order,
                             ordered, fixed_units, stand)
        spans: dict[str, list[int]] = {}
        for start, stop, unit, _ in kept:
            span = spans.setdefault(unit, [start, stop])
            span[0], span[1] = min(span[0], start), max(span[1], stop)
        ranges = [(*_word_bounds(program, start, stop), unit, section) for unit, (start, stop) in spans.items()]
        last = None
        for row in sorted(ranges + stand):
            if last is not None and row[0] < last[1]:
                continue                               # overlaps the previous unit's range: no claim is safe
            out.append(row)
            last = row
    out.sort()
    if program.platform.name == "switch":
        out = _gap_owners(program, out, owner, order, weak, merged)
        out = _through_gaps(program, ev, out, order)
    return out


def _through_gaps(program: Program, ev: Evidence, out: list[tuple[int, int, str, str]], order: dict[str, int]
                  ) -> list[tuple[int, int, str, str]]:
    """Data no code uses that only one unit's data points to (`_through_data`), where it lies in a gap between
    two units' ranges of its section that keeps link order and that unit is linked between them, both included:
    the data a range placed after the claims (`_gap_owners`) points to, a table of tables its own code never
    names. Repeated as far as the pointers reach."""
    rows = out
    while True:
        starts = [r[0] for r in rows]
        placed: dict[int, list[tuple[int, int, str]]] = collections.defaultdict(list)
        for start, stop, unit, section in _through_data(program, ev, rows, deep=False):
            k = bisect.bisect_right(starts, start) - 1
            if k < 0 or k + 1 >= len(rows) or unit not in order:
                continue
            a, b = rows[k], rows[k + 1]
            if a[3] == b[3] == section and a[1] <= start and stop <= b[0] and a[2] in order and b[2] in order \
                    and order[a[2]] <= order[unit] <= order[b[2]] and order[a[2]] < order[b[2]] and \
                    (unit in (a[2], b[2]) or not any(r[2] == unit and r[3] == section for r in rows)):
                placed[k].append((start, stop, unit))
        if not placed:
            return rows
        grown = _into_gaps(rows, placed, order)
        if grown == rows:
            return rows
        rows = grown


def _data_qualifier(text: str) -> list[str]:
    """The `::` parts of a demangled data symbol's name (`ns::Sound::s_configName`), brackets
    kept whole."""
    depth, parts, start = 0, [], 0
    for at, c in enumerate(text):
        if c == "<":
            depth += 1
        elif c == ">":
            depth -= 1
        elif depth == 0 and text.startswith("::", at):
            parts.append(text[start:at])
            start = at + 2
    return [p for p in parts + [text[start:]] if p]


def _gap_owners(program: Program, out: list[tuple[int, int, str, str]], owner: dict[int, str],
                order: dict[str, int], weak: set[int], merged: bool) -> list[tuple[int, int, str, str]]:
    """A data object between two units' ranges of a section that no claim placed (only other units' code uses it,
    or several units' do) is one of the units linked between them, both included: the linker lays out each
    object's section whole, in link order. It is the one whose code its name's deepest qualifier qualifies
    (`ns::Sound::s_configName` is Sound's unit's), when only one candidate's does (or, when several do, the one
    whose code all its pointers point to: a static table of the class's member functions); the
    objects so placed keep link order, or none of the gap's is. Weak data (the first user's), tables, guards and
    a function's statics follow their own rules, and merged literals their blocks."""
    from .platform import demangle_itanium
    named = [(i, f.name) for i, f in enumerate(program.functions) if f.name.startswith("_Z") and i in owner]
    quals: dict[str, set[str]] = collections.defaultdict(set)   # unit -> every qualifier its functions carry
    for (index, _), text in zip(named, demangle_itanium([n for _, n in named])):
        parts = _qualified(text) if text else None
        if parts and len(parts) > 1:
            for k in range(1, len(parts)):
                quals[owner[index]].add("::".join(parts[:k]))
    by_order = sorted(order, key=order.__getitem__)
    gaps: list[tuple[int, int, int]] = []        # (index in out of the range before, gap start, gap end)
    for k in range(len(out) - 1):
        a, b = out[k], out[k + 1]
        if a[3] == b[3] and a[1] < b[0] and a[2] in order and b[2] in order and order[a[2]] < order[b[2]] \
                and not (merged and a[3] in MERGED_SECTIONS):
            gaps.append((k, a[1], b[0]))
    if not gaps:
        return out
    starts = program._object_starts
    candidates = []
    for k, start, stop in gaps:
        index = bisect.bisect_left(starts, start)
        while index < len(starts) and program.objects[index].address < stop:
            o = program.objects[index]
            index += 1
            if o.address + max(o.size, 1) > stop or o.section != out[k][3] or o.scope == "weak" or \
                    o.address in weak or not o.name.startswith("_ZN"):
                continue
            candidates.append((k, o))
    texts = demangle_itanium([o.name for _, o in candidates])
    placed: dict[int, list[tuple[int, int, str]]] = collections.defaultdict(list)
    pointers: list[tuple[int, int]] | None = None
    for (k, o), text in zip(candidates, texts):
        parts = _data_qualifier(text) if text else []
        if len(parts) < 2:
            continue
        first, last = order[out[k][2]], order[out[k + 1][2]]
        window = by_order[first:last + 1]
        best, chosen = 0, []
        for unit in window:
            depth = next((d for d in range(len(parts) - 1, 0, -1) if "::".join(parts[:d]) in quals[unit]), 0)
            if depth > best:
                best, chosen = depth, [unit]
            elif depth and depth == best:
                chosen.append(unit)
        if len(chosen) > 1:                           # the names tie: the code it points to, if one unit's
            if pointers is None:
                pointers = sorted(program.pointers)
            at = bisect.bisect_left(pointers, (o.address, -1))
            pointed = set()
            while at < len(pointers) and pointers[at][0] < o.address + o.size:
                pointed.add(owner.get(program.function_index.get(pointers[at][1], -1)))
                at += 1
            chosen = [unit for unit in chosen if pointed == {unit}]
        if len(chosen) == 1:
            placed[k].append((o.address, o.address + max(o.size, 1), chosen[0]))
    return _into_gaps(out, placed, order)


def _into_gaps(out: list[tuple[int, int, str, str]], placed: dict[int, list[tuple[int, int, str]]],
               order: dict[str, int]) -> list[tuple[int, int, str, str]]:
    """`out` with the objects `placed` in the gap after its range k ({k: [(start, stop, unit)]}): the range
    before or after the gap grows over those of its own unit, another unit gets a range there when it has none in
    the section; a gap whose objects go against link order gets none."""
    rows = list(out)
    for k, objects in placed.items():
        objects.sort()
        if any(order[x[2]] > order[y[2]] for x, y in zip(objects, objects[1:])):
            continue                                  # against link order: no placement is safe
        before, after = rows[k], rows[k + 1]
        spans: dict[str, list[int]] = {}
        for start, stop, unit in objects:
            span = spans.setdefault(unit, [start, stop])
            span[0], span[1] = min(span[0], start), max(span[1], stop)
        for unit, (start, stop) in spans.items():
            if unit == before[2]:
                rows[k] = before = (before[0], stop, unit, before[3])
            elif unit == after[2]:
                rows[k + 1] = after = (start, after[1], unit, after[3])
            elif not any(r[2] == unit and r[3] == before[3] for r in rows):
                rows.append((start, stop, unit, before[3]))
    rows.sort()
    return rows


def _dropped_files(program: Program, ev: Evidence, order: dict[str, int]) -> list[tuple[int, int, str, str]]:
    """A source file's own path that no code or data refers to is that file's: the `__FILE__` of code the linker
    dropped (`--gc-sections` removes unreferenced functions, while their file's literals stay where its object's
    went, in link order between its neighbours' literals). Only a path naming a unit; a header's is no file's."""
    referred = {address for rows in program.refs.values() for _, address, _ in rows}
    referred.update(pointee for _, pointee in program.pointers)
    out = []
    for address, text in program.strings().items():
        if not SOURCE.search(text) or HEADER.search(text) or address in referred:
            continue
        found = program.object_at(address)
        if found is None or found.section not in MERGED_SECTIONS:
            continue
        unit = _unit_name(text, ev.roots)
        if unit not in order:                          # a unit its own code names by a shorter path
            tails = [u for u in order if unit.casefold().endswith("/" + u.casefold())]
            unit = tails[0] if len(tails) == 1 else None
        if unit is not None:
            out.append((address, address + len(text) + 1, unit, found.section))
    return out


MERGED_SECTIONS = (".rodata",)   # where a linker merging literals keeps one copy of each, the first unit's


def _literal_blocks(program: Program, rows: list[tuple[int, int, str, str]], order: dict[str, int],
                    ordered: set[str]) -> dict[tuple[str, int], list[int]]:
    """{(section, instance): addresses where a block starts}. A linker that merges literals (clang's strings and
    4, 8 and 16-byte constants: one copy for the module) puts each kind in one block where the first unit's goes,
    the first unit's copy of each, so in a block the units come in link order again: a unit owns a range in each
    block (its strings, its constants, its other read-only data). A block starts where the claims' units go
    back in link order and a cut there lets at least half the claims on its smaller side stand in that order (a
    claim out of place, data another unit defines, lets a few)."""
    groups: dict[tuple[str, int], list[tuple[int, int]]] = collections.defaultdict(list)
    for start, _, unit, section in rows:
        if section in MERGED_SECTIONS and unit in ordered:
            groups[(section, _instance(program, start))].append((start, order[unit]))
    out = {}
    for key, seq in groups.items():
        seq.sort()
        values = [v for _, v in seq]
        cuts = _cuts(values)
        if cuts:
            out[key] = [seq[k][0] for k in cuts]
    return out


def _cuts(values: list[int]) -> list[int]:
    """Indexes where `values` (units' places in link order) start again: cut greedily, the best gain first."""
    def run(part: list[int]) -> int:             # the longest run that never goes back
        tails: list[int] = []
        for v in part:
            k = bisect.bisect_right(tails, v)
            tails[k:k + 1] = [v]
        return len(tails)
    top = max(values, default=0) + 1
    candidates = [k for k in range(1, len(values)) if values[k - 1] - values[k] > top // 4]
    cuts: list[int] = []
    while True:
        bounds = [0, *sorted(cuts), len(values)]
        best = None
        for k in candidates:
            if k in cuts:
                continue
            i = bisect.bisect_right(bounds, k)
            s, e = bounds[i - 1], bounds[i]
            gain = run(values[s:k]) + run(values[k:e]) - run(values[s:e])
            if gain >= max(4, (min(k - s, e - k) + 1) // 2) and (best is None or gain > best[0]):
                best = (gain, k)
        if best is None:
            return sorted(cuts)
        cuts.append(best[1])


def _fitting(kept: list[tuple[int, int, str, str]], soft: list[tuple[int, int, str, str]], order: dict[str, int],
             ordered: set[str], fixed_units: set[str], stand: list) -> list[tuple[int, int, str, str]]:
    """The `soft` claims that fit the link order of the `kept` ones where they lie: never one that would displace a
    claim, since the unit that kept a weak object's copy may be one whose code no longer refers to it (its copy
    of the inline using it was dropped for another unit's)."""
    places = sorted((r[0], order[r[2]]) for r in kept if r[2] in ordered)
    out = []
    for row in sorted(soft):
        if row[2] not in ordered or row[2] in fixed_units or any(a < row[1] and row[0] < b for a, b, _, _ in stand):
            continue
        at = bisect.bisect_left(places, (row[0], -1))
        low = places[at - 1][1] if at else -1
        high = places[at][1] if at < len(places) else 1 << 30
        if low <= order[row[2]] <= high:
            places.insert(at, (row[0], order[row[2]]))
            out.append(row)
    return out


def _instance(program: Program, address: int) -> int:
    """Where the loaded range of the section holding an address starts. One name can be several ranges (an ELF's
    relro and data segments are both `.data`); a unit's range in one never reaches into another."""
    return next((start for _, start, end in program.sections if start <= address < end), 0)


def _through_data(program: Program, ev: Evidence, claims: list[tuple[int, int, str, str]], deep: bool = True
                  ) -> list[tuple[int, int, str, str]]:
    """Data no code uses that only data one unit owns points to (the strings of a table, the entries of a table of
    tables) belongs to that unit too, as far as the pointers reach (`deep`; else one step from the claims)."""
    used = {o.address for o in program.users()}
    claimed = sorted((start, stop, unit) for start, stop, unit, _ in claims)
    starts = [c[0] for c in claimed]

    def claim_at(address: int) -> str | None:
        index = bisect.bisect_right(starts, address) - 1
        return claimed[index][2] if index >= 0 and address < claimed[index][1] else None
    holders: dict[DataObject, set[str | None]] = collections.defaultdict(set)
    pointed = [(h, program.object_at(p)) for h, p in program.pointers]
    out: list[tuple[int, int, str, str]] = []
    found = True
    while found:
        found = False
        holders.clear()
        for holder, target in pointed:
            if target is not None and target.address not in used and not program.in_code(target.address):
                holders[target].add(claim_at(holder))
        for target, units in holders.items():
            if len(units) == 1 and None not in units and claim_at(target.address) is None:
                row = (target.address, target.address + max(target.size, 1), next(iter(units)), target.section)
                out.append(row)
                index = bisect.bisect_left(starts, row[0])
                starts.insert(index, row[0])
                claimed.insert(index, row[:3])
                found = deep
    return out


def _shared_literals(program: Program, claims: list[tuple[int, int, str, str]], order: dict[str, int],
                     ordered: set[str]) -> list[tuple[int, int, str, str]]:
    """A merged literal no code uses that the data of several units points to (one string two units' tables
    name): the linker keeps the copy of the first unit in link order, so it is that unit's, where the order of
    the others allows (`_fitting`)."""
    used = {o.address for o in program.users()}
    claimed = sorted((start, stop, unit) for start, stop, unit, _ in claims)
    starts = [c[0] for c in claimed]

    def claim_at(address: int) -> str | None:
        index = bisect.bisect_right(starts, address) - 1
        return claimed[index][2] if index >= 0 and address < claimed[index][1] else None
    holders: dict[DataObject, set[str | None]] = collections.defaultdict(set)
    for holder, pointee in program.pointers:
        target = program.object_at(pointee)
        if target is not None and target.section in MERGED_SECTIONS and target.address not in used \
                and not program.in_code(target.address):
            holders[target].add(claim_at(holder))
    out = []
    for target, units in holders.items():
        if len(units) > 1 and None not in units and units <= ordered and claim_at(target.address) is None:
            out.append((target.address, target.address + max(target.size, 1), min(units, key=order.__getitem__),
                        target.section))
    return out


def _key_function_tables(program: Program, owner: dict[int, str], weak: set[int]) -> list[tuple[int, int, str, str]]:
    """Itanium class tables with a key function (the class's first virtual defined out of line): clang emits such
    a table in that function's unit alone, whatever other code refers to it (a template instance in another file
    that builds the class). So a strong table whose class's own strong methods in its slots are all in one unit
    is that unit's. A weak table (no key function) goes by its users, unless its class has a key function all
    the same, the mark being another build's (`_keyed_tables`)."""
    from .itanium import methods, recover
    named = methods(program)
    keyed = _keyed_weak_tables(program)
    out = []
    for cls in recover(program).values():
        table = program.object_at(cls.table) if cls.table is not None else None
        if table is None or table.address != cls.table or \
                (table.scope == "weak" or table.address in weak) and table.address not in keyed:
            continue
        homes = set()
        for group in cls.groups:
            for slot in group.slots:
                index = program.function_index.get(slot) if isinstance(slot, int) else None
                method = named.get(slot)
                if index is None or method is None or method.thunk or method.owner != cls.name:
                    continue
                if program.functions[index].scope == "weak" or slot in weak:
                    continue
                homes.add(owner.get(index))
        homes.discard(None)
        if len(homes) == 1:
            out.append((table.address, table.address + max(table.size, 1), homes.pop(), table.section))
    return out + _own_function_tables(program, owner, weak, {row[0] for row in out})


def _own_function_tables(program: Program, owner: dict[int, str], weak: set[int], done: set[int]
                         ) -> list[tuple[int, int, str, str]]:
    """A strong class table no name ties to a class: its class's own virtuals are the functions only it holds
    and no code refers to. The table is emitted with its key function, one of them, and the inline ones with
    it, so it is their unit's when they are all in one, whatever code builds the class (an inline constructor
    in another file)."""
    from .itanium import _groups
    from .score import placeholder
    index = program.function_index
    formed = {address for rows in program.refs.values() for _, address, kind in rows if kind == "addr"}
    referred: set[int] = set()
    for caller, callees in program.calls.items():
        referred.update(c for c in callees if c != caller)
    for user, rows in program.refs.items():
        referred.update(index[a] for _, a, _ in rows if a in index and index[a] != user)
    holders: dict[int, set[int]] = collections.defaultdict(set)
    for holder, pointee in program.pointers:
        found = program.object_at(holder) if pointee in index else None
        if found is not None and found.section not in INITIALIZER_SECTIONS:
            holders[index[pointee]].add(found.address)
    out = []
    for o in program.objects:
        if o.section != ".data" or o.address in done or not placeholder(o.name) or o.scope == "weak" or \
                o.address in weak or o.size < 24 or o.address + 16 not in formed:
            continue
        slots = {s for g in _groups(program, o.address, o.size) for s in g.slots if isinstance(s, int)}
        own = [index[s] for s in slots if s in index and holders[index[s]] == {o.address}
               and index[s] not in referred]
        homes = {owner.get(i) for i in own}
        if len(homes) == 1 and None not in homes:
            out.append((o.address, o.address + o.size, homes.pop(), o.section))
    return out


REACH = 0x8000      # bytes: the furthest a load or store's immediate offset reaches past its base register


def _reached_data(program: Program, owner: dict[int, str], users: dict[DataObject, set[int]]
                  ) -> list[tuple[int, int, str, str]]:
    """Switch: data no code forms an address of and no data points to, that code reaches through a neighbour's
    address plus an offset (`held_accesses`), is the unit's of the code reaching it, when that is one unit: one
    base serves two objects only inside one section of one object file (clang's merged globals, a function's
    static beside its guard), which the linker never parts."""
    from .aarch64 import held_accesses
    pointed = {pointee for _, pointee in program.pointers}
    skip = TABLES + ARRAYS + LINKER_SECTIONS + MERGED_SECTIONS
    used = sorted((o.address, o.section, i) for o, fs in users.items() for i in fs)
    loose = [o for o in program.objects if o not in users and o.address not in pointed and o.section not in skip
             and not program.in_code(o.address)]
    reachers: set[int] = set()
    for o in loose:
        at = bisect.bisect_left(used, (o.address - REACH,))
        while at < len(used) and used[at][0] < o.address:
            if used[at][1] == o.section:
                reachers.add(used[at][2])
            at += 1
    load64 = program.image.pointers.get
    homes: dict[DataObject, set[str | None]] = collections.defaultdict(set)
    wanted = set(loose)
    for i in reachers:
        f = program.functions[i]
        for address in held_accesses(program.platform.words(program.image, f.address, f.size), f.address, load64):
            found = program.object_at(address)
            if found in wanted:
                homes[found].add(owner.get(i))
    return [(o.address, o.address + max(o.size, 1), units.pop(), o.section) for o, units in homes.items()
            if len(units) == 1 and None not in units]


def _held_tables(program: Program, owner: dict[int, str], weak: set[int]) -> list[tuple[int, int, str, str]]:
    """Data holding inline or file-local functions that nothing else refers to (a class's table, its inline
    virtuals): every unit emitting the data emits those functions with it and only then, so the linker's kept
    copies (the first in link order of each) come from one unit, and the data is that unit's when all such
    functions it holds are in one unit."""
    functions, index = program.functions, program.function_index
    referred: set[int] = set()
    for caller, callees in program.calls.items():
        referred.update(c for c in callees if c != caller)
    for user, rows in program.refs.items():
        referred.update(index[a] for _, a, _ in rows if a in index and index[a] != user)
    local = _bindings(program)[1]
    holders: dict[int, set[DataObject]] = collections.defaultdict(set)
    for holder, pointee in program.pointers:
        found = program.object_at(holder) if pointee in index else None
        if found is not None and found.section not in INITIALIZER_SECTIONS:
            holders[index[pointee]].add(found)
    homes: dict[DataObject, set[str | None]] = collections.defaultdict(set)
    for i, found in holders.items():
        if len(found) == 1 and i not in referred and (functions[i].address in weak or i in local):
            homes[next(iter(found))].add(owner.get(i))
    return [(o.address, o.address + max(o.size, 1), units.pop(), o.section) for o, units in homes.items()
            if len(units) == 1 and None not in units and not program.in_code(o.address)]


def _initializer_tables(program: Program, owner: dict[int, str]) -> list[tuple[int, int, str, str]]:
    """.ctors and .dtors entries, each the unit's whose function it points to (its static initializer or
    finalizer), not the unit of code that walks the table. The C++ runtime's entries lead the tables although its
    unit links late: the linker puts them first itself (see link.RUNTIME_MEMBER). That unit is the one the first
    `.ctors` entry points into, and the `.dtors` entries before the first that points into it are its own too
    (CodeWarrior's runtime: `__destroy_global_chain_reference`, then `__fini_cpp_exceptions_reference`)."""
    entries: dict[str, list[tuple[int, str | None]]] = collections.defaultdict(list)
    for section in TABLES:
        for at in _table_entries(program, section):
            entries[section].append(
                (at, owner.get(program.function_index.get(int.from_bytes(program.read(at, 4), "big"), -1))))
    for rows in entries.values():
        rows.sort()
    runtime = entries[".ctors"][0][1] if entries.get(".ctors") else None
    lead = next((k for k, (_, unit) in enumerate(entries.get(".dtors", [])[:LEADING]) if unit == runtime), None)
    if runtime is not None and lead:                # its .dtors entries lead too, wherever they point (its
        rows = entries[".dtors"]                    # reference to the global destructor chain's code)
        rows[:lead] = [(at, runtime) for at, _ in rows[:lead]]
    return [(at, at + 4, unit, section) for section, rows in entries.items() for at, unit in rows if unit is not None]


def _static_initializers(program: Program, unit_of: list) -> dict[str, list[int]]:
    """Each unit's static initializers, the functions its `.ctors` entries point to, in address order. A compiler
    gives a file one (CodeWarrior's `__sinit_<file>`, GCC's `_GLOBAL__sub_I_<file>`): a unit holding two is two
    files, and two units holding one each are two files, whatever data their code shares."""
    found: dict[str, set[int]] = collections.defaultdict(set)
    for at in _table_entries(program, ".ctors"):
        i = program.function_index.get(int.from_bytes(program.read(at, 4), "big"))
        if i is not None and unit_of[i] is not None:
            found[unit_of[i]].add(i)
    return {unit: sorted(fs) for unit, fs in found.items()}


def _table_entries(program: Program, section: str) -> list[int]:
    """The addresses of a pointer table's words: the whole section where its range is known (a symbol names only
    the table's first entry, `__init_cpp_exceptions_reference`, not the files' entries after it), else its objects."""
    ranges = [(start, end) for name, start, end in getattr(program, "sections", ()) if name == section]
    if not ranges:
        ranges = [(o.address, o.address + o.size) for o in program.objects if o.section == section]
    return sorted({at for start, end in ranges for at in range(start, end - 3, 4)})


def _initializer_arrays(program: Program, owner: dict[int, str]) -> list[tuple[int, int, str, str]]:
    """`.init_array` and `.fini_array` entries, each the unit's whose function it points to (its static
    initializer or finalizer), read through the module's relocations."""
    pointers = getattr(program.image, "pointers", {})
    out = []
    for o in program.objects:
        if o.section in ARRAYS:
            for at in range(o.address, o.address + o.size - 7, 8):
                unit = owner.get(program.function_index.get(pointers.get(at), -1))
                if unit is not None:
                    out.append((at, at + 8, unit, o.section))
    return out


def _exception_tables(program: Program, owner: dict[int, str]) -> list[tuple[int, int, str, str]]:
    """CodeWarrior writes a function's exception tables into its own object: each `extabindex` entry (function,
    size, `extab` record) and the record it points to belong to the function's unit."""
    from .link import LINKER_OBJECTS
    out = []
    for o in program.objects:
        if o.section != "extabindex" or o.size < 12:
            continue
        if o.name in LINKER_OBJECTS:
            continue
        for at in range(o.address, o.address + o.size - 11, 12):
            function, _, record = (int.from_bytes(program.read(at + 4 * k, 4), "big") for k in range(3))
            unit = owner.get(program.function_index.get(function, -1))
            if unit is None:
                continue
            out.append((at, at + 12, unit, "extabindex"))
            held = program.object_at(record)
            if held is not None and held.section == "extab":
                out.append((held.address, held.address + held.size, unit, "extab"))
    return out


def _whole_symbols(program: Program, rows: list[tuple[int, int, str, str]]) -> list[tuple[int, int, str, str]]:
    """Each claim widened to the data objects it touches: a unit's range never cuts a symbol."""
    out = []
    for start, stop, unit, section in rows:
        first, last = program.object_at(start), program.object_at(stop - 1)
        start = min(start, first.address) if first else start
        stop = max(stop, last.address + last.size) if last else stop
        out.append((start, stop, unit, section))
    return out


def _word_bounds(program: Program, start: int, stop: int) -> tuple[int, int]:
    """A unit's data range on word boundaries where the platform aligns each object's sections to one (CodeWarrior
    aligns every object's sections to a word), so the objects up to the next word-aligned one are this
    unit's, and so is a start back to one. Elsewhere the range stays as claimed (`Platform.unit_alignment`)."""
    if program.platform.unit_alignment < 4:
        return start, stop
    starts = program._object_starts
    if start % 4:
        index = bisect.bisect_right(starts, start) - 1
        while index >= 0 and program.objects[index].address % 4:
            index -= 1
        start = program.objects[index].address if index >= 0 else start - start % 4
    if stop % 4:
        index = bisect.bisect_left(starts, stop)
        while index < len(starts) and program.objects[index].address % 4:
            index += 1
        same = index < len(starts) and program.objects[index].section == program.object_at(stop - 1).section \
            if program.object_at(stop - 1) else False
        stop = program.objects[index].address if same else stop  # a section's own end need not be a word's
    return start, stop


def _in_link_order(rows: list[tuple[int, int, str, str]], order: dict[str, int],
                   weights: dict[tuple, int] | None = None) -> list[tuple[int, int, str, str]]:
    """The heaviest run of claims (by address) whose units never go back in link order: each claim weighs 1
    unless `weights` says otherwise."""
    weights = weights or {}
    places = sorted({order[r[2]] for r in rows})
    rank = {place: k + 1 for k, place in enumerate(places)}
    tree: list[tuple[int, int]] = [(0, -1)] * (len(places) + 1)   # max (weight, row) over ranks up to k
    best, links = [], []
    for position, row in enumerate(rows):
        k, found = rank[order[row[2]]], (0, -1)
        while k > 0:
            found = max(found, tree[k])
            k -= k & -k
        total = found[0] + weights.get(row, 1)
        best.append(total)
        links.append(found[1])
        k = rank[order[row[2]]]
        while k < len(tree):
            tree[k] = max(tree[k], (total, position))
            k += k & -k
    kept, position = [], max(range(len(rows)), key=lambda i: (best[i], -i)) if rows else -1
    while position >= 0:
        kept.append(rows[position])
        position = links[position]
    return kept[::-1]


def write_splits(data: dict, path: Path) -> Path:
    """The proposal as a splits.txt: one block per unit (a unit with code in two sections, `.init` and `.text`,
    is one block), code then its data."""
    blocks: dict[str, list[tuple[str, int, int]]] = {}
    for unit in sorted(data["units"], key=lambda u: u.get("start_key", u["data"][0]["start_key"] if u.get("data")
                                                              else 0)):
        rows = blocks.setdefault(unit["unit"], [])
        if "start_key" in unit:                       # a unit with no functions has its data ranges only
            rows.append((unit.get("section", ".text"), unit["start_key"], unit["end_key"]))
        rows += [(row["section"], row["start_key"], row["end_key"]) for row in unit.get("data", [])]
    lines = []
    for name, rows in blocks.items():
        lines.append(f"{name}:")
        seen = set()
        for section, start, end in rows:
            if (section, start) not in seen:
                seen.add((section, start))
                lines.append(f"\t{section:<12} start:0x{start:08X} end:0x{end:08X}")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


# A decomp in progress: its units against the evidence

@dataclass
class Units:
    """A decomp's units as ranges, with lookups by address."""
    ranges: list[tuple[int, int, str, str]]            # (start, end, unit, section)
    starts: list[int] = field(default_factory=list)

    def __post_init__(self):
        self.ranges.sort()
        self.starts = [r[0] for r in self.ranges]

    def at(self, address: int) -> str | None:
        index = bisect.bisect_right(self.starts, address) - 1
        if index >= 0 and self.ranges[index][0] <= address < self.ranges[index][1]:
            return self.ranges[index][2]
        return None


def _file_statics(ev: Evidence, sections: tuple[str, ...] = WRITABLE_SECTIONS) -> list[tuple[DataObject, set[int]]]:
    """The `_direct_reach` objects (`ev.static_users`) no name declares a global: a name of internal linkage, a
    compiler local's or none (a placeholder). A named global formed directly may be hidden, a library's or a
    class's static member its own file defines: where its users are says nothing of the file defining it."""
    from .analyze import _internal
    from .score import placeholder
    return sorted(((o, fs) for o, fs in ev.static_users.items() if o.section in sections
                   and (o.scope == "local" or _internal(o.name) or placeholder(o.name))), key=lambda r: r[0].address)


def _static_moves(program: Program, ev: Evidence, units: Units, unit_of: list, folds: list) -> tuple[list, list]:
    """Switch: a file's static (`ev.static_users`: formed directly, its users however far apart) lies in the unit
    whose code reaches it, so one inside another unit's data range that only one unit's code reaches (two units a
    fold joins count as one) is that unit's, and the boundary is wrong. Moved as runs: the objects from it to the
    edge of the range holding it must all be such statics of the one unit, else the range is not cut (the evidence
    says only that the range is wrong). {unit, from, section, start, end, objects}, the start and end of the run;
    and (object, unit, users) for such statics in no unit (claims). Read-only data the same way: a constant formed
    directly (or a relative table's entry) that is not a string and no data points to."""
    sections = WRITABLE_SECTIONS + READ_ONLY_SECTIONS
    statics = _file_statics(ev, sections)
    if not statics:
        return [], []
    root: dict[str, str] = {}

    def find(u: str) -> str:
        while root.get(u, u) != u:
            u = root[u]
        return u
    for a, b in folds:
        root[find(a)] = find(b)
    owner: dict[int, str] = {}                     # object address -> the one unit whose code reaches it
    reached = []
    for o, fs in statics:
        homes = {unit_of[i] for i in fs}
        if None in homes or len({find(u) for u in homes}) != 1:
            continue
        held, unit = units.at(o.address), collections.Counter(unit_of[i] for i in fs).most_common(1)[0][0]
        if held is None:
            reached.append((o, unit, len(fs)))
        elif find(held) != find(unit):
            owner[o.address] = unit
    if not owner:
        return [], reached
    objects = sorted((o for o in getattr(program, "objects", ()) if o.section in sections), key=lambda o: o.address)
    starts = [o.address for o in objects]
    text = program.platform.text
    out = []
    for lo, hi, unit, section in units.ranges:
        inside = objects[bisect.bisect_left(starts, lo):bisect.bisect_left(starts, hi)]
        moved = [o.address in owner for o in inside]
        if not any(moved) or len({owner[o.address] for o in inside if o.address in owner}) != 1:
            continue
        to = next(owner[o.address] for o in inside if o.address in owner)
        first = moved.index(True)
        last = len(moved) - 1 - moved[::-1].index(True)
        if not all(moved[first:last + 1]) or (first and last != len(moved) - 1):
            continue                               # not one run at an edge of the range
        start = lo if not first else inside[first].address
        end = hi if last == len(moved) - 1 else inside[last + 1].address
        if (start, end) == (lo, hi):
            continue                               # the whole range: a fold or a claim's business
        out.append({"unit": to, "from": unit, "section": section, "start": text(start), "end": text(end),
                    "objects": last - first + 1})
    return out, reached


PLACEHOLDER_UNIT = re.compile(r"(^|_)[0-9A-Fa-f]{8,16}$")


def _placeholder_unit(unit: str) -> bool:
    """A unit named for no file: a placeholder the analysis gave a run of code, its address in the name
    (`unit_<address>`, `<class>_<address>`: 32- or 64-bit)."""
    return bool(PLACEHOLDER_UNIT.search(Path(unit).stem))


def check(program: Program, splits: list[tuple[str, str, int, int]], limit: int = 60) -> dict[str, Any]:
    """Folds, splits and data claims the evidence proposes for an existing splits.txt."""
    ev = evidence(program)
    units = Units([(start, end, unit, section) for unit, section, start, end in splits])
    text = program.platform.text
    unit_of = [units.at(f.address) for f in program.functions]
    block_moves = _block_moves(program, ev, units, unit_of)   # the rest is checked with these boundaries moved
    if block_moves:
        splits = _moved(splits, block_moves, int(text(0), 16))
        units = Units([(start, end, unit, section) for unit, section, start, end in splits])
        unit_of = [units.at(f.address) for f in program.functions]
    head_moves = _table_head_moves(program, units, unit_of)   # and these
    if head_moves:
        splits = _moved(splits, head_moves, int(text(0), 16))
        units = Units([(start, end, unit, section) for unit, section, start, end in splits])
        unit_of = [units.at(f.address) for f in program.functions]
    block_moves += head_moves
    linker: collections.Counter = collections.Counter(unit_of[i] for i in linker_code(program))   # no unit's code
    linker.pop(None, None)
    folds: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    untabled: set[tuple[str, str]] = set()
    for lo, hi, because in ev.joins:
        homes = sorted({unit_of[i] for i in range(lo, hi + 1)} - {None})
        if len(homes) == 2:
            folds[tuple(homes)].append(because)
            if (lo, hi, because) not in ev.tabled:
                untabled.add(tuple(homes))
    # A class table's joins say one class's code is one unit's, not which: between two units each named for a file
    # (another build's or a cited path, not a placeholder), they say the boundary is off (a class's constructors at
    # the end of the file before its own, or its members after its file's start), which a fold of two files would
    # hide; only a placeholder piece folds on them.
    named = {pair for pair in folds if pair not in untabled and not any(_placeholder_unit(u) for u in pair)}
    own = {i: f for i, f in ev.files.items() if i not in ev.placed and i not in ev.classed}
    for o, fs in _file_statics(ev):               # a file's static, however far apart its users: one unit, unless
        lo, hi = min(fs), max(fs)                 # the code between cites two files (near ones: the tight joins)
        if hi - lo <= TIGHT:
            continue
        homes = sorted({unit_of[i] for i in range(lo, hi + 1)} - {None})
        if len(homes) == 2 and len({own[i] for i in range(lo, hi + 1) if i in own}) <= 1:
            folds[tuple(homes)].append(f"{o.name} ({o.section}) is formed directly, never through the GOT")
    for lo, hi, because in ev.ordered:            # a pool out of order is local: every unit it spans is one
        run = [u for u in unit_of[lo:hi + 1] if u is not None]
        if len(set(run)) > 2:
            for pair in {tuple(sorted(p)) for p in zip(run, run[1:]) if p[0] != p[1]}:
                folds[pair].append(because)
    splits_needed: dict[str, list] = collections.defaultdict(list)
    apart: set[tuple[str, str]] = set()
    for lo, hi, because in ev.separations:
        if (lo, hi, because) in ev.edges:     # where evidence stops reaching, not what contradicts a unit
            continue
        inside = {unit_of[i] for i in range(lo - 1, hi + 1)}
        if len(inside) == 2 and None not in inside:   # the code states a boundary between these two: no fold,
            apart.add(tuple(sorted(inside)))          # whatever data (a global) their code shares
        if len(inside) == 1 and None not in inside:
            splits_needed[next(iter(inside))].append((lo, hi, because))
    for unit, row in _blocks_before_globals(program, ev, units, unit_of):
        splits_needed[unit].append(row)
    initializers = _static_initializers(program, unit_of)   # two holding one each are two files (one holding two
    apart |= {pair for pair in folds if all(u in initializers for u in pair)}   # is a separation already)
    claims = []
    for o, fs in ev.local.items():
        homes = {unit_of[i] for i in fs} - {None}
        if len(homes) == 1 and units.at(o.address) is None and o.section not in LINKER_SECTIONS:
            claims.append({"object": o.name, "address": text(o.address), "section": o.section, "size": o.size,
                           "unit": next(iter(homes)), "used_by": len(fs)})
    if program.platform.name == "gamecube":
        from .classes import recover
        from .vtables import find
        tables = find(program)
        names = {o.address: o.name for o in program.objects}
        for address, info in recover(program, tables).items():
            if units.at(address) is not None or not info.constructors:
                continue
            homes = {unit_of[program.function_index[c]] for c in info.constructors if c in program.function_index}
            homes.discard(None)
            if len(homes) == 1:
                claims.append({"object": names.get(address, "vtable"), "address": text(address), "section": ".data",
                               "size": tables[address].size, "unit": next(iter(homes)),
                               "used_by": len(info.constructors), "vtable": True})
    fold_rows = sorted(({"units": list(pair), "shared": len(why), "examples": why[:3]}
                        for pair, why in folds.items() if pair not in apart and pair not in named),
                       key=lambda r: -r["shared"])
    moves, reached = _static_moves(program, ev, units, unit_of, [r["units"] for r in fold_rows])
    moves = block_moves + moves
    claimed = {c["address"] for c in claims}
    for o, unit, count in reached:                # a file's static in no unit, its users far apart in one unit
        if text(o.address) not in claimed and o.section not in LINKER_SECTIONS:
            claims.append({"object": o.name, "address": text(o.address), "section": o.section, "size": o.size,
                           "unit": unit, "used_by": count})
    split_rows = sorted(({"unit": unit, "evidence": len(rows),
                          "window": [text(program.functions[rows[0][0] - 1].address),
                                     text(program.functions[rows[0][1]].address)],
                          "example": rows[0][2]} for unit, rows in splits_needed.items()),
                        key=lambda r: -r["evidence"])
    claims.sort(key=lambda c: (c["unit"], c["address"]))
    return {"linker": [{"unit": unit, "functions": n} for unit, n in sorted(linker.items())],
            "folds": fold_rows[:limit], "folds_total": len(fold_rows), "splits": split_rows[:limit],
            "splits_total": len(split_rows), "claims": claims[:limit], "claims_total": len(claims),
            "moves": moves[:limit], "moves_total": len(moves),
            "claimed_bytes": sum(c["size"] for c in claims),
            "limits": "A fold means two units hold one unit's data (a literal, a static, a pool base, one file's "
                      "strings); a split means one unit holds two copies of one literal or code citing two files. "
                      "Claims are data in no unit that only one unit's code uses, and class tables in no unit whose "
                      "constructors are all in one unit. Linker code (a module's PLT stubs) is no unit's. "
                      "A move is a run of a file's statics at the edge of one unit's data that only another unit's "
                      "code reaches, the folds applied, or a file's code and data after another file's merged statics in one unit "
                      "that the next unit's code reaches too, or the code before the constructor of the class table a unit's data "
                      "starts with that only the previous unit's code ties to: the boundary goes there. "
                      "A claim that crosses another unit's range is a fold or a "
                      "data-only unit instead; the link order decides."}
