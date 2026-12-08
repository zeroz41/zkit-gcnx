"""AArch64 code facts zkit needs from an original binary: direct calls, indirect calls, and the absolute
addresses straight-line code forms (adrp + add/ldr/str, adr, literal loads). Decoding only; no emulation."""

from __future__ import annotations

import collections
from collections.abc import Collection
from dataclasses import dataclass


def written(word: int) -> tuple[int, ...]:
    """General registers an instruction writes (approximate but conservative: when unsure, its rd field).

    Branches and stores write nothing (bl/blr clobber is handled by callers) except a store exclusive's status;
    loads write rt (pairs also rt2), atomics the register given the old value; every data-processing instruction
    writes rd."""
    group = word >> 25 & 0xF
    if group in (0b1010, 0b1011):                                   # branches, exceptions, system
        return ()
    if group & 0b0101 == 0b0100:                                    # loads and stores
        if word >> 26 & 1:                                          # SIMD/FP registers: not general registers
            return ()
        if word & 0x3F200C00 == 0x38200000:                         # atomic memory ops (ldadd, swp, ldapr): rt
            return (word & 31,)                                     # gets the old value
        if word & 0x3FA07C00 == 0x08A07C00:                         # cas: rs gets the old value
            return (word >> 16 & 31,)
        if word & 0xBFA07C00 == 0x08207C00:                         # casp: the rs pair
            return (word >> 16 & 31, (word >> 16 & 31) + 1)
        if word & 0x3FC00000 == 0x08000000:                         # store exclusive writes its status register
            return (word >> 16 & 31,)
        pair = word & 0x38000000 == 0x28000000
        load = bool(word >> 22 & 1)
        if word & 0x3B000000 in (0x18000000, 0x19000000):           # literal loads (and prefetch)
            return (word & 31,)
        if not load:
            return ()
        return (word & 31, word >> 10 & 31) if pair else (word & 31,)
    if group & 0b0111 == 0b0111:                                    # SIMD/FP data processing writes SIMD/FP
        if word & 0x5F20FC00 == 0x1E200000:                         # registers, except conversions to integer,
            return () if word >> 16 & 7 in (2, 3, 7) else (word & 31,)  # (scvtf/ucvtf/fmov from general: FP)
        if word & 0x5F200000 == 0x1E000000:                         # fixed-point conversions (fcvtzs/fcvtzu),
            return (word & 31,) if word >> 16 & 7 < 2 else ()
        if word & 0xBFE00000 == 0x0E000000 and word >> 10 & 0x3F in (0x0B, 0x0F):  # and smov/umov
            return (word & 31,)
        return ()
    return (word & 31,)


def _sign(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def direct_calls(words: list[int], start: int) -> list[tuple[int, int]]:
    """(site, target) of every BL in a function."""
    out = []
    for index, word in enumerate(words):
        if word & 0xFC000000 == 0x94000000:
            site = start + index * 4
            out.append((site, site + _sign(word & 0x03FFFFFF, 26) * 4))
    return out


def tail_calls(words: list[int], start: int, end: int) -> list[tuple[int, int]]:
    """(site, target) of B instructions that leave the function (tail calls)."""
    out = []
    for index, word in enumerate(words):
        if word & 0xFC000000 == 0x14000000:
            site = start + index * 4
            target = site + _sign(word & 0x03FFFFFF, 26) * 4
            if not start <= target < end:
                out.append((site, target))
    return out


def indirect_calls(words: list[int]) -> int:
    """Calls through a register (virtual calls and function pointers): every BLR, and every BR that is a tail
    call. A BR is a jump table's when an ADD (shifted or extended register: base + scaled entry) last formed its
    register; anything else (a load from a table or an object) leaves the function."""
    count = 0
    for index, word in enumerate(words):
        if word & 0xFFFFFC1F == 0xD63F0000:
            count += 1
        elif word & 0xFFFFFC1F == 0xD61F0000:
            register = word >> 5 & 31
            writer = next((w for w in reversed(words[:index]) if register in written(w)), None)
            count += writer is None or writer & 0x7F000000 != 0x0B000000
    return count


# Load/store (unsigned immediate) access size by (size, V, opc): only the kind of access matters here.
def _ldst_kind(word: int) -> str:
    vector = word >> 26 & 1
    opc = word >> 22 & 3
    size = word >> 30
    if vector:
        if opc & 1:
            return {2: "f32", 3: "f64"}.get(size, "load")
        return "store"
    return "store" if opc == 0 else "load"


def _ldst_scale(word: int) -> int:
    size = word >> 30
    if word >> 26 & 1 and word >> 23 & 1:  # 128-bit vector register
        return 4
    return size


class _Joins:
    """Where straight-line register tracking must meet other paths: an instruction after b, br or ret is reached only
    by branches, so it holds what every branch to it agrees on; a branch target also meets what its forward branches
    held; a loop head forgets the registers its loop writes."""

    def __init__(self, words: list[int]):
        count = len(words)
        self.sources: dict[int, list[int]] = collections.defaultdict(list)
        self.loops: dict[int, set[int]] = collections.defaultdict(set)
        self.dead: set[int] = set()
        for index, word in enumerate(words):
            target = _local_target(word, index)
            if word & 0xFC000000 == 0x14000000 or word & 0xFE000000 == 0xD6000000 and \
                    word & 0xFFFFFC1F != 0xD63F0000:          # b, br, ret: nothing falls through
                self.dead.add(index + 1)
            if target is None or not 0 <= target < count:
                continue
            if target > index:
                self.sources[target].append(index)
            else:
                for inner in range(target, index + 1):
                    self.loops[target].update(written(words[inner]))
        self.saved: dict[int, dict] = {}

    def enter(self, index: int, state: dict) -> dict:
        """The state at an instruction, from the one straight-line code reaches it with."""
        incoming = [self.saved[s] for s in self.sources.get(index, ()) if s in self.saved]
        if index in self.dead:
            if not incoming:
                state = {}
            else:
                state, incoming = dict(incoming[0]), incoming[1:]
        if incoming:
            state = {r: v for r, v in state.items() if all(other.get(r) == v for other in incoming)}
        for register in self.loops.get(index, ()):
            state.pop(register, None)
        return state

    def leave(self, index: int, word: int, state: dict) -> None:
        """Remember what a forward branch carries to its target."""
        target = _local_target(word, index)
        if target is not None and target > index:
            self.saved[index] = dict(state)


def _local_target(word: int, index: int) -> int | None:
    """The instruction index a branch inside the function goes to (b, b.cond, cbz/cbnz, tbz/tbnz), else None."""
    if word & 0xFC000000 == 0x14000000:
        return index + _sign(word & 0x3FFFFFF, 26)
    if word & 0xFF000010 == 0x54000000 or word & 0x7E000000 == 0x34000000:
        return index + _sign(word >> 5 & 0x7FFFF, 19)
    if word & 0x7E000000 == 0x36000000:
        return index + _sign(word >> 5 & 0x3FFF, 14)
    return None


def track_addresses(words: list[int], start: int, load64=None) -> dict[int, tuple[int, str]]:
    """{pc: (address, kind)} formed by straight-line code; kind is addr, load, store, f32 or f64.

    adrp sets a page in a register; a following add/ldr/str through that register completes the address. Calls
    forget the caller-saved registers; any other write to a tracked register is not followed (an over-approximation
    that keeps only addresses actually formed from an adrp). `load64(address)` returns the pointer a 64-bit load
    reads when it is known (a relocated GOT or table slot), so `ldr x8, [got]; add x8, x8, #16` is followed."""
    pages: dict[int, int] = {}
    out: dict[int, tuple[int, str]] = {}
    joins = _Joins(words)
    for index, word in enumerate(words):
        pages = joins.enter(index, pages)
        joins.leave(index, word, pages)
        pc = start + index * 4
        rd = word & 31
        if word & 0x9F000000 == 0x90000000:                       # adrp
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21) << 12
            pages[rd] = (pc & ~0xFFF) + imm
            continue
        if word & 0x9F000000 == 0x10000000:                       # adr
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21)
            out[pc] = (pc + imm, "addr")
            pages.pop(rd, None)
            continue
        if word & 0x3B000000 == 0x18000000:                       # ldr (literal)
            out[pc] = (pc + _sign(word >> 5 & 0x7FFFF, 19) * 4, "f64" if word >> 26 & 1 else "load")
            pages.pop(rd, None)
            continue
        rn = word >> 5 & 31
        if word & 0x7F800000 == 0x11000000 and rn in pages:      # add (immediate), 32 or 64 bit
            imm = (word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0)
            out[pc] = (pages[rn] + imm, "addr")
            if rd != rn:
                pages.pop(rd, None)
            else:
                pages.pop(rn, None)
            continue
        if word & 0x3B000000 == 0x39000000 and rn in pages:      # ldr/str (unsigned immediate)
            imm = (word >> 10 & 0xFFF) << _ldst_scale(word)
            address = pages[rn] + imm
            kind = _ldst_kind(word)
            out[pc] = (address, kind)
            if kind != "store":
                loaded = load64(address) if load64 is not None and word >> 30 == 3 and not word >> 26 & 1 else None
                if loaded is not None:
                    pages[rd] = loaded                             # the pointer the slot holds
                elif rd == rn or rd in pages:
                    pages.pop(rd, None)
            continue
        if word & 0xFC000000 == 0x94000000 or word & 0xFFFFFC1F == 0xD63F0000:  # bl / blr
            for register in range(19):
                pages.pop(register, None)
            continue
        for register in written(word):
            pages.pop(register, None)
    return out


def track_bases(words: list[int], start: int) -> dict[int, tuple[int, int, str]]:
    """{pc: (base, address, kind)} for each load or store through a register holding a whole address an adrp and
    an add formed (`adrp x23, page; add x23, x23, #lo; ...; str x0, [x23, #0x18]`), as clang reaches the objects
    it merges into one block (a file's statics, `.L_MergedGlobals`): one base, then offsets from it. An add of an
    immediate to such a register keeps a base at the new address. A callee-saved register keeps its base across a
    call; any other write ends it. Only addresses an adrp formed, never a pointer loaded from a slot."""
    state: dict[int, tuple[str, int]] = {}        # register: ("page", page) or ("base", address)
    out: dict[int, tuple[int, int, str]] = {}
    joins = _Joins(words)
    for index, word in enumerate(words):
        state = joins.enter(index, state)
        joins.leave(index, word, state)
        pc = start + index * 4
        rd, rn = word & 31, word >> 5 & 31
        held = state.get(rn)
        if word & 0x9F000000 == 0x90000000:                       # adrp
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21) << 12
            state[rd] = ("page", (pc & ~0xFFF) + imm)
            continue
        if word & 0xFF800000 == 0x91000000 and held is not None:  # add (immediate), 64 bit
            imm = (word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0)
            state[rd] = ("base", held[1] + imm)
            continue
        if word & 0x3B000000 == 0x39000000 and held is not None:  # ldr/str (unsigned immediate)
            kind = _ldst_kind(word)
            if held[0] == "base":
                out[pc] = (held[1], held[1] + ((word >> 10 & 0xFFF) << _ldst_scale(word)), kind)
            if kind != "store" and not word >> 26 & 1:            # an integer load replaces its target
                state.pop(rd, None)
            continue
        if word & 0xFC000000 == 0x94000000 or word & 0xFFFFFC1F == 0xD63F0000:  # bl / blr
            for register in range(19):
                state.pop(register, None)
            continue
        for register in written(word):
            state.pop(register, None)
    return out


RELATIVE_LIMIT = 1024     # entries read from a relative table at most


def relative_tables(words: list[int], start: int) -> list[tuple[int, int, int | None]]:
    """(pc, table, count) for each relative table the code reads: int32 entries holding offsets from the table's own
    address, as clang emits a switch's lookup table of addresses in position-independent code (and a jump table).
    The code forms the table's address (adrp + add), loads an entry sign-extended by a scaled index
    (`ldrsw xA, [xT, wI, uxtw #2]`) and adds the table back (`add xD, xT, xA`): each entry plus the table is an
    address the code reaches. `count` is the bound the index was checked against before (`cmp wI, #n` with a
    conditional branch out: b.hi or b.ls n + 1 entries, b.hs or b.lo n), None when no compare bounds it (an
    enumeration's names indexed by a value checked elsewhere). An entry not added back to the table is a plain
    table of integers, not one."""
    bases: dict[int, tuple[str, int]] = {}        # register: ("page", page) or ("base", address)
    bounds: dict[int, int] = {}                   # register: entries a compare and a branch limit it to
    loaded: dict[int, tuple] = {}                 # register: (pc, table register, table, count)
    out: list[tuple[int, int, int]] = []
    joins, limits = _Joins(words), _Joins(words)
    compared: tuple[int, int] | None = None       # (register, immediate) of the compare just before
    for index, word in enumerate(words):
        bases = joins.enter(index, bases)
        joins.leave(index, word, bases)
        bounds = limits.enter(index, bounds)
        if index in joins.dead or index in joins.sources:            # an entry loaded on another path is no
            loaded.clear()                                              # longer known here
        pc = start + index * 4
        rd, rn, rm = word & 31, word >> 5 & 31, word >> 16 & 31
        if compared is not None and word & 0xFF000010 == 0x54000000:   # b.cond after cmp #imm
            count = {8: 1, 9: 1, 2: 0, 3: 0}.get(word & 0xF)            # hi/ls: n + 1 entries, hs/lo: n
            if count is not None:
                bounds[compared[0]] = compared[1] + count
        limits.leave(index, word, bounds)
        compared = None
        if word & 0x7F80001F == 0x7100001F:                             # cmp (subs wzr/xzr, rn, #imm)
            compared = (rn, (word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0))
            continue
        if word & 0x9F000000 == 0x90000000:                             # adrp
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21) << 12
            bases[rd] = ("page", (pc & ~0xFFF) + imm)
            bounds.pop(rd, None)
            loaded.pop(rd, None)
            continue
        if word & 0xFF800000 == 0x91000000 and rn in bases:             # add (immediate), 64 bit
            imm = (word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0)
            bases[rd] = ("base", bases[rn][1] + imm)
            bounds.pop(rd, None)
            loaded.pop(rd, None)
            continue
        entry = None
        if word & 0xFFE00C00 == 0xB8A00800 and word >> 12 & 1 and word >> 13 & 7 in (2, 3, 6, 7) and \
                bases.get(rn, ("",))[0] == "base" and rd != rn:           # ldrsw xA, [xT, xI, lsl #2]
            entry = (pc, rn, bases[rn][1], bounds.get(rm))
        if word & 0xFFE0FC00 == 0x8B000000:                             # add xD, xN, xM (no shift)
            for table, held in ((rn, rm), (rm, rn)):
                pending = loaded.get(held)
                if pending is not None and pending[1] == table and bases.get(table) == ("base", pending[2]):
                    out.append((pending[0], pending[2], pending[3]))
                    break
        clobbered = range(19) if word & 0xFC000000 == 0x94000000 or word & 0xFFFFFC1F == 0xD63F0000 \
            else written(word)                                          # bl / blr: the caller-saved registers
        for register in clobbered:
            bases.pop(register, None)
            bounds.pop(register, None)
            loaded.pop(register, None)
            for other in [r for r, p in loaded.items() if p[1] == register]:
                loaded.pop(other)
        if entry is not None:
            loaded[rd] = entry
    return sorted(set(out))


def relative_references(words: list[int], start: int, entry, extent=None) -> list[tuple[int, int]]:
    """(pc, address) for each address a relative table the code reads holds (`relative_tables`), outside the
    function itself (a jump table's cases are its own code). `entry(address)` reads the signed int32 at an address,
    None where the image holds none; a table is read no further than that. A table no compare bounds runs over
    `extent(table)` bytes (the object there, None: unknown, not read). A zero entry is padding after the table: an
    entry holding the table itself."""
    end = start + len(words) * 4
    out = []
    for pc, table, count in relative_tables(words, start):
        if count is None:
            size = extent(table) if extent is not None else None
            count = size // 4 if size else 0
        for k in range(min(count, RELATIVE_LIMIT)):
            value = entry(table + 4 * k)
            if value is None:
                break
            if value and not start <= table + value < end:
                out.append((pc, table + value))
    return out


THIS = "this"


def object_stores(words: list[int], start: int, load64=None) -> list[tuple]:
    """What straight-line code stores into objects and passes them to, in order: ("store", pc, object, offset,
    address) for each 64-bit store of an address the code formed (adrp + add, or a pointer `load64` knows a load
    read, then offset) into an object, and ("call", pc, target, object, offset) for each call and tail call, with
    what x0 holds (object None when not an object). An object is THIS (x0 on entry) or the pc of the call that
    returned it; moves, adds and write-back addressing follow it, and a call forgets the caller-saved registers."""
    held: dict[int, tuple] = {0: ("object", THIS, 0)}   # register -> ("address", value) / ("object", origin, offset)
    out: list[tuple] = []
    end = start + 4 * len(words)
    joins = _Joins(words)

    def store(pc: int, value: int, base: int, offset: int) -> None:
        v, b = held.get(value), held.get(base)
        if v is not None and b is not None and v[0] == "address" and b[0] == "object":
            out.append(("store", pc, b[1], b[2] + offset, v[1]))

    def advance(register: int, amount: int) -> None:          # write-back: the base register moves
        b = held.get(register)
        if b is not None and b[0] == "object":
            held[register] = ("object", b[1], b[2] + amount)
        else:
            held.pop(register, None)
    for index, word in enumerate(words):
        held = joins.enter(index, held)
        joins.leave(index, word, held)
        pc = start + 4 * index
        rd, rn = word & 31, word >> 5 & 31
        if word & 0x9F000000 == 0x90000000:                       # adrp
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21) << 12
            held[rd] = ("address", (pc & ~0xFFF) + imm)
        elif word & 0xFF800000 == 0x91000000:                     # add (immediate), 64 bit
            imm = (word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0)
            v = held.get(rn)
            if v is None:
                held.pop(rd, None)
            else:
                held[rd] = (v[0], v[1] + imm) if v[0] == "address" else ("object", v[1], v[2] + imm)
        elif word & 0xFFC00000 == 0xF9400000:                     # ldr x (unsigned immediate)
            v = held.get(rn)
            loaded = load64(v[1] + (word >> 10 & 0xFFF) * 8) if v and v[0] == "address" and load64 else None
            if loaded is not None:
                held[rd] = ("address", loaded)
            else:
                held.pop(rd, None)
        elif word & 0xFFE0FFE0 == 0xAA0003E0:                     # mov x, x (orr with xzr)
            if (word >> 16 & 31) in held:
                held[rd] = held[word >> 16 & 31]
            else:
                held.pop(rd, None)
        elif word & 0xFFC00000 == 0xF9000000:                     # str x (unsigned immediate)
            store(pc, rd, rn, (word >> 10 & 0xFFF) * 8)
        elif word & 0xFFE00000 == 0xF8000000 and word >> 10 & 3 != 2:   # str x pre-, post-index, stur
            imm = _sign(word >> 12 & 0x1FF, 9)
            store(pc, rd, rn, imm if word >> 10 & 3 in (0, 3) else 0)
            if word >> 10 & 1:
                advance(rn, imm)
        elif word & 0xFE400000 == 0xA8000000 and word >> 23 & 3:  # stp x (offset, pre-, post-index)
            imm = _sign(word >> 15 & 0x7F, 7) * 8
            at = 0 if word >> 23 & 3 == 1 else imm
            store(pc, rd, rn, at)
            store(pc, word >> 10 & 31, rn, at + 8)
            if word >> 23 & 3 != 2:
                advance(rn, imm)
        elif word & 0x7C000000 == 0x14000000:                     # bl / b
            target = pc + _sign(word & 0x03FFFFFF, 26) * 4
            if word >> 31 or not start <= target < end:
                x0 = held.get(0)
                out.append(("call", pc, target, *(x0[1:] if x0 and x0[0] == "object" else (None, 0))))
            if word >> 31:
                for register in (*range(19), 30):
                    held.pop(register, None)
                held[0] = ("object", pc, 0)
        elif word & 0xFFFFFC1F == 0xD63F0000:                     # blr
            for register in (*range(19), 30):
                held.pop(register, None)
        else:
            if word & 0x3B200400 == 0x38000400:                   # load/store, pre- or post-index: base written
                advance(rn, _sign(word >> 12 & 0x1FF, 9))
            elif word & 0x3A000000 == 0x28000000 and word >> 23 & 1:   # pair, pre- or post-index
                scale = 4 << (word >> 30) if word >> 26 & 1 else 4 << (word >> 31)
                advance(rn, _sign(word >> 15 & 0x7F, 7) * scale)
            for register in written(word):
                held.pop(register, None)
        held.pop(31, None)                                         # the zero register or sp: never an address
    return out


def global_stores(words: list[int], start: int, load64=None) -> set[int]:
    """Addresses straight-line code stores into: a store of any width whose base register holds an address formed
    by adrp (+ add) or read from a pointer `load64` knows (a GOT slot), plus its offset. What a unit's static
    initializer stores into is what it constructs."""
    return _through_held(words, start, load64, False)


def held_accesses(words: list[int], start: int, load64=None) -> set[int]:
    """Addresses straight-line code reaches through a register holding a whole address it formed (adrp + add, or
    a pointer `load64` knows): every load, store and add (immediate) on it, plus its offset. An adrp page plus its
    low bits names an address itself; one address plus an offset reaches data the code never names: a neighbour
    in the same block (clang's merged globals, a function's static beside its guard)."""
    return _through_held(words, start, load64, True)


def _through_held(words: list[int], start: int, load64, every: bool) -> set[int]:
    """`global_stores`, or with `every` `held_accesses`."""
    held: dict[int, tuple[int, bool]] = {}                       # register -> (the address it holds, a bare page)
    out: set[int] = set()
    joins = _Joins(words)
    for index, word in enumerate(words):
        held = joins.enter(index, held)
        joins.leave(index, word, held)
        pc = start + 4 * index
        rd, rn = word & 31, word >> 5 & 31
        if word & 0x9F000000 == 0x90000000:                       # adrp
            held[rd] = ((pc & ~0xFFF) + (_sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21) << 12), True)
            continue
        base, page = held.get(rn, (0, False))
        counted = rn in held and not (every and page)            # with `every`, only offsets from a whole address
        if word & 0xFF800000 == 0x91000000 and rn in held:        # add (immediate), 64 bit
            held[rd] = (base + ((word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0)), False)
            if every and counted:
                out.add(held[rd][0])
            continue
        if word & 0xFFC00000 == 0xF9400000 and rn in held and load64:   # ldr x through a pointer slot
            loaded = load64(base + (word >> 10 & 0xFFF) * 8)
            if loaded is not None:
                held[rd] = (loaded, False)
                continue
        # a store: opc 00 (general registers), or 00/10 (SIMD/FP: 10 is a 128-bit one); else a load or prfm
        store = every or (not word >> 22 & 3 if not word >> 26 & 1 else not word >> 22 & 1)
        if word & 0x3B000000 == 0x39000000 and store and counted:        # str (unsigned immediate), any width
            scale = 4 if word >> 26 & 1 and word >> 23 & 1 else word >> 30
            out.add(base + ((word >> 10 & 0xFFF) << scale))
        elif word & 0x3B200000 == 0x38000000 and store and counted:      # stur, str pre-/post-index
            out.add(base + (_sign(word >> 12 & 0x1FF, 9) if word >> 10 & 3 != 1 else 0))
        elif word & (0x3A000000 if every else 0x3A400000) == 0x28000000 and counted:   # stp (ldp), offset,
            scale = 4 << (word >> 30) if word >> 26 & 1 else 4 << (word >> 31)          # pre-, post-index
            at = 0 if word >> 23 & 3 == 1 else _sign(word >> 15 & 0x7F, 7) * scale
            out.update((base + at, base + at + scale))
        if word & 0x7C000000 == 0x14000000 and word >> 31 or word & 0xFFFFFC1F == 0xD63F0000:   # bl, blr
            for register in (*range(19), 30):
                held.pop(register, None)
            continue
        for register in register_use(word)[1]:
            if register < V:
                held.pop(register, None)
    return out


# Relocations recovered for delinking (ELF AArch64 numbers)
ABS64, PREL32 = 257, 261
LD_PREL_LO19, ADR_PREL_LO21, ADR_PREL_PG_HI21, ADD_ABS_LO12_NC = 273, 274, 275, 277
LDST8, JUMP26, CALL26, LDST16, LDST32, LDST64, LDST128 = 278, 282, 283, 284, 285, 286, 299
ADR_GOT_PAGE, LD64_GOT_LO12_NC = 311, 312
ADR_PREL_PG_HI21_NC = 276
LDST = {0: LDST8, 1: LDST16, 2: LDST32, 3: LDST64, 4: LDST128}
NOP = 0xD503201F
BRK_TRAP = 0xD4200020   # `brk #1`: what clang writes for a trap (`__builtin_trap`, `llvm.trap`) on AArch64
# The bits of its instruction each relocation fills, as `code_relocations` clears them (an assembler leaves them
# zero): a branch's offset, an adrp's or adr's immediate, a literal load's offset, a low 12 bits' field.
FILLS = {CALL26: 0x03FFFFFF, JUMP26: 0x03FFFFFF, ADR_PREL_LO21: 0x60FFFFE0, ADR_PREL_PG_HI21: 0x60FFFFE0,
         ADR_GOT_PAGE: 0x60FFFFE0, LD_PREL_LO19: 0x00FFFFE0, ADD_ABS_LO12_NC: 0x003FFC00,
         LD64_GOT_LO12_NC: 0x003FFC00, **{kind: 0x003FFC00 for kind in LDST.values()}}


def object_kind(kind: int) -> int | None:
    """An object's relocation type as `code_relocations` names what it finds in linked code (None: one it does
    not find there)."""
    kind = ADR_PREL_PG_HI21 if kind == ADR_PREL_PG_HI21_NC else kind
    return kind if kind in FILLS else None


def assembled(word: int, offset: int, size: int) -> int | None:
    """The kind `code_relocations` gives an instruction at `offset` of a function `size` bytes long whose
    reference an assembler resolved itself, leaving the object no relocation: every adrp, adr, literal load and
    call is relocated in linked code, and a branch out of the function."""
    if word & 0x7C000000 == 0x14000000:
        if word >> 31:
            return CALL26
        return JUMP26 if not 0 <= offset + _sign(word & 0x03FFFFFF, 26) * 4 < size else None
    if word & 0x9F000000 == 0x90000000:
        return ADR_PREL_PG_HI21
    if word & 0x9F000000 == 0x10000000:
        return ADR_PREL_LO21
    if word & 0x3B000000 == 0x18000000:
        return LD_PREL_LO19
    return None


def unrelaxed(words: list[int], kinds: dict[int, int]) -> list[int]:
    """Undo in place what a linker's relaxations may have made of an address's two instructions, so the same code
    compares equal unlinked, linked by a linker that relaxes and by one that does not: an adjacent GOT load of
    one register (`adrp xN, :got:s` then `ldr xN, [xN, :got_lo12:s]`, which lld turns into `adrp xN, s` + `add
    xN, xN, :lo12:s` for a symbol the module defines) and a `nop` + `adr xN, s` (what lld turns that pair into for
    a target within a MiB) both become the `adrp` + `add`, all three giving xN the address of s. `words` are
    cleared as `code_relocations` leaves them, `kinds` holds the relocation kind of each relocated word by
    index. Returns the indexes of the pairs' first words."""
    out = []
    for index in range(len(words) - 1):
        first, second = words[index], words[index + 1]
        if kinds.get(index) == ADR_GOT_PAGE and kinds.get(index + 1) == LD64_GOT_LO12_NC \
                and first & 0x9F000000 == 0x90000000 and second & 0xFFC00000 == 0xF9400000 \
                and second & 31 == first & 31 == second >> 5 & 31:
            register = first & 31
        elif first == NOP and kinds.get(index + 1) == ADR_PREL_LO21 and second & 0x9F000000 == 0x10000000:
            register = second & 31
        else:
            continue
        words[index], words[index + 1] = 0x90000000 | register, 0x91000000 | register << 5 | register
        kinds[index], kinds[index + 1] = ADR_PREL_PG_HI21, ADD_ABS_LO12_NC
        out.append(index)
    return out


# What lld's relaxations (its AArch64Relaxer, as of LLVM 23; `--no-relax` turns them off) make of an input
# section's address pairs, rule for rule. lld walks the section's relocations in their order (an assembler's:
# by offset) and looks at each one with the next:
# - a GOT load `adrp xN, :got:s` + `ldr xN, [xN, :got_lo12:s]` (ADR_GOT_PAGE, then LD64_GOT_LO12_NC) becomes
#   `adrp xN, s` + `add xN, xN, :lo12:s` when the pair is a candidate: the relocations patch adjacent
#   instructions, name one symbol with addends 0, and that symbol binds in the module (defined there, not
#   preemptible: every symbol a position-independent executable defines; never an import, an absolute symbol or
#   an ifunc), the load any 64-bit load or store of the unsigned-offset encoding with the adrp's register as both
#   its own registers, and s within 4 GiB of the adrp's page (always, in a module under 4 GiB). A pair the
#   scheduler parted keeps its own GOT load only. The section as a whole relaxes no GOT load at all unless every
#   ADR_GOT_PAGE in it is followed by an LD64_GOT_LO12_NC as the next relocation and no LD64_GOT_LO12_NC stands
#   alone (lld's `safeToRelaxAdrpLdr`): two loads whose pages come first, a page shared by two loads, or a load
#   whose page sits in another section keep every symbol's GOT loads in that section;
# - an `adrp xN, s` + `add xN, xN, :lo12:s` (ADR_PREL_PG_HI21 + ADD_ABS_LO12_NC, adjacent, one symbol, addends
#   0, one register throughout), and the pair the first rule made, becomes `nop` + `adr xN, s` when s is within a
#   MiB of the add (adr reaches [-1 MiB, 1 MiB)).
# The GOT slot stays in the GOT either way.
ADR = 0x10000000


def relaxable_got(adrp: int, load: int) -> bool:
    """The instruction half of lld's GOT-load rule: an adrp, then a 64-bit unsigned-offset load or store whose
    two registers are the adrp's."""
    register = adrp & 31
    return adrp & 0x9F000000 == 0x90000000 and load & 0x3B000000 == 0x39000000 and bool(load >> 31) \
        and load & 31 == register == load >> 5 & 31


def relaxable_add(adrp: int, add: int) -> bool:
    """The instruction half of lld's adrp + add rule: an adrp, then a 64-bit add (immediate) of its register to
    itself."""
    register = adrp & 31
    return adrp & 0x9F000000 == 0x90000000 and add & 0xFFC00000 == 0x91000000 \
        and add & 31 == register == add >> 5 & 31


def adr_reaches(target: int, pc: int) -> bool:
    return -(1 << 20) <= target - pc < (1 << 20)


def relaxed_pairs(relocations: list, word, binds_locally, near=None) -> dict[int, str]:
    """The pairs lld relaxes in one input section, by the index of each pair's first relocation: "add" for a GOT
    load it makes `adrp` + `add`, "adr" for a pair it makes `nop` + `adr`. `relocations` in the section's own
    order (each with offset, type, symbol, addend; one symbol index per symbol), `word(offset)` the instruction a
    relocation patches as the object holds it; by a relocation's index, `binds_locally(i)` whether its symbol
    binds in the module and `near(i)` whether its target (S) is within adr's reach of the instruction it patches;
    without `near` (addresses unknown) no pair becomes `nop` + `adr`."""
    count = len(relocations)

    def got_pair(index: int) -> bool:
        return index + 1 < count and relocations[index].type == ADR_GOT_PAGE \
            and relocations[index + 1].type == LD64_GOT_LO12_NC

    def candidate(index: int) -> bool:
        first, second = relocations[index], relocations[index + 1]
        return second.offset == first.offset + 4 and second.symbol == first.symbol \
            and first.addend == second.addend == 0 and relaxable_got(word(first.offset), word(second.offset)) \
            and binds_locally(index)
    safe, index = True, 0                      # every GOT page followed by its load, no load alone
    while index < count:
        if got_pair(index):
            index += 2
            continue
        if relocations[index].type in (ADR_GOT_PAGE, LD64_GOT_LO12_NC):
            safe = False
            break
        index += 1
    out: dict[int, str] = {}
    index = 0
    while index + 1 < count:
        first, second = relocations[index], relocations[index + 1]
        if safe and got_pair(index) and candidate(index):
            out[index] = "adr" if near is not None and near(index + 1) else "add"
            index += 2
            continue
        if first.type == ADR_PREL_PG_HI21 and second.type == ADD_ABS_LO12_NC and second.offset == first.offset + 4 \
                and second.symbol == first.symbol and first.addend == second.addend == 0 \
                and relaxable_add(word(first.offset), word(second.offset)) and near is not None and near(index + 1):
            out[index] = "adr"
            index += 2
            continue
        index += 1
    return out


@dataclass
class Reloc:
    offset: int        # original address of the patched instruction or word
    kind: int
    target: int        # original address the reference resolves to (the symbol is found later)
    got: bool = False


def code_relocations(words: list[int], start: int, pointers: dict[int, int],
                     resolved=lambda target: False, got: tuple[int, int] | None = None,
                     imports: Collection[int] = (), relaxed: bool = False) -> tuple[list[Reloc], dict[int, int]]:
    """Relocations of a function's instructions, and the cleared instruction words by address.

    `relaxed`: the module's linker relaxed address pairs (lld's rules, `relaxed_pairs`). A `nop` + `adr xN, s`
    whose s is not inside the function (where the adr of a jump table points) is what it made of `adrp xN, s` +
    `add xN, xN, :lo12:s` for a near s, and is read as that pair, as the compiler wrote it.

    A 64-bit load through an adrp page is a GOT load (to the pointee) when it reads a relocated pointer inside
    `got`, the module's `.got` (start, end); any other load, of a pointer table's element in `.data` too, is a
    plain load of the word's own address. Without a known `.got` every relocated pointer counts as a slot.
    A slot in `imports` holds a symbol another module defines: its load is a GOT load too, to the slot itself,
    which the caller names after the import.

    Branches inside the function, and calls `resolved(target)` says the assembler resolves itself (an
    internal-linkage function in the same section), keep their encoded offset and get no relocation."""
    end = start + len(words) * 4
    out: list[Reloc] = []
    cleared: dict[int, int] = {}
    pages: dict[int, tuple[int, int]] = {}  # register -> (page, pc of the adrp)
    pending: dict[int, list[int]] = collections.defaultdict(list)  # adrp pc -> indices of its paired relocs
    adrps: dict[int, int] = {}              # pc of every adrp -> its page
    joins = _Joins(words)
    for index, word in enumerate(words):
        pages = joins.enter(index, pages)
        joins.leave(index, word, pages)
        pc = start + index * 4
        if word & 0x7C000000 == 0x14000000:                                   # b / bl
            target = pc + _sign(word & 0x03FFFFFF, 26) * 4
            if not (start <= target < end and not word >> 31) and not resolved(target):
                out.append(Reloc(pc, CALL26 if word >> 31 else JUMP26, target))
                cleared[pc] = word & 0xFC000000
            if word >> 31:
                for register in range(19):
                    pages.pop(register, None)
            continue
        rd = word & 31
        if word & 0x9F000000 == 0x90000000:                                   # adrp
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21) << 12
            pages[rd] = ((pc & ~0xFFF) + imm, pc)
            adrps[pc] = (pc & ~0xFFF) + imm
            cleared[pc] = word & ~((3 << 29) | (0x7FFFF << 5))
            continue
        if word & 0x9F000000 == 0x10000000:                                   # adr
            imm = _sign(((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3), 21)
            if relaxed and index and words[index - 1] == NOP and not start < pc + imm < end:
                out += [Reloc(pc - 4, ADR_PREL_PG_HI21, pc + imm), Reloc(pc, ADD_ABS_LO12_NC, pc + imm)]
                cleared[pc - 4], cleared[pc] = 0x90000000 | rd, 0x91000000 | rd << 5 | rd
            else:
                out.append(Reloc(pc, ADR_PREL_LO21, pc + imm))
                cleared[pc] = word & ~((3 << 29) | (0x7FFFF << 5))
            pages.pop(rd, None)
            continue
        if word & 0x3B000000 == 0x18000000:                                   # ldr (literal)
            out.append(Reloc(pc, LD_PREL_LO19, pc + _sign(word >> 5 & 0x7FFFF, 19) * 4))
            cleared[pc] = word & ~(0x7FFFF << 5)
            pages.pop(rd, None)
            continue
        rn = word >> 5 & 31
        if word & 0x7F800000 == 0x11000000 and not word >> 22 & 1 and rn in pages:  # add (immediate, lsl 0)
            page, origin = pages[rn]
            target = page + (word >> 10 & 0xFFF)
            pending[origin].append(len(out))
            out.append(Reloc(pc, ADD_ABS_LO12_NC, target))
            cleared[pc] = word & ~(0xFFF << 10)
            pages.pop(rd, None)            # it holds the whole address now, the page no longer (rd == rn too)
            continue
        if word & 0x3B000000 == 0x39000000 and rn in pages:                  # ldr/str (unsigned immediate)
            page, origin = pages[rn]
            vector = word >> 26 & 1
            scale = word >> 30
            if vector and word >> 23 & 1:
                scale = 4
            target = page + ((word >> 10 & 0xFFF) << scale)
            slot = not vector and scale == 3 and word >> 22 & 3 == 1 and (target in pointers or target in imports) \
                and (got is None or got[0] <= target < got[1])
            pending[origin].append(len(out))
            out.append(Reloc(pc, LD64_GOT_LO12_NC if slot else LDST.get(scale, LDST64),
                             pointers.get(target, target) if slot else target, slot))
            cleared[pc] = word & ~(0xFFF << 10)
            if word >> 22 & 3 and not vector:  # a load writes its general register, whichever it is
                pages.pop(rd, None)
            continue
        if word & 0xFFFFFC1F == 0xD63F0000:                                   # blr
            for register in range(19):
                pages.pop(register, None)
            continue
        for register in written(word):
            pages.pop(register, None)
    # Each adrp takes the symbol of the first reference it pairs with (GOT pairs use the GOT page type).
    for origin, members in pending.items():
        first = out[members[0]]
        out.append(Reloc(origin, ADR_GOT_PAGE if first.got else ADR_PREL_PG_HI21, first.target, first.got))
    for origin, page in adrps.items():      # an adrp whose low half no path here reads: keep its page
        if origin not in pending:
            out.append(Reloc(origin, ADR_PREL_PG_HI21, page))
    out.sort(key=lambda r: r.offset)
    return out, cleared


def guarded(words: list[int]) -> bool:
    """Whether a function begins by testing a guard byte (`ldrb`, then `tbz`/`tbnz`/`cbz`/`cbnz` on what it
    loaded): an initializer of a template's static member or an inline's static, which the linker keeps from
    whichever unit comes first, not a unit's own initializer."""
    for index, word in enumerate(words[:12]):
        if word & 0xFFC00000 == 0x39400000:                               # ldrb (unsigned immediate)
            loaded = word & 31
            if any((test & 0x7E000000 in (0x36000000, 0x34000000)) and test & 31 == loaded
                   for test in words[index + 1:index + 4]):
                return True
    return False


# Registers an instruction reads and writes, for argument liveness. General registers are 0-30 (31, the zero
# register or sp, is left out), SIMD/FP registers 32-63 (v0 is 32). Where an encoding is not recognised the
# instruction reads nothing and writes its rd field: that can hide a read, never invent one.
V = 32
CALL_CLOBBERED = frozenset(range(0, 19)) | frozenset(range(V, V + 8)) | frozenset(range(V + 16, V + 32))


def _g(*fields: int) -> tuple[int, ...]:
    return tuple(f for f in fields if f != 31)


def register_use(word: int) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """(read, written) registers of one instruction. A call (bl, blr) writes the registers calls clobber."""
    rd, rn, rm, ra = word & 31, word >> 5 & 31, word >> 16 & 31, word >> 10 & 31
    op0 = word >> 25 & 0xF
    if op0 in (0b1000, 0b1001):                                         # data processing, immediate
        op1 = word >> 23 & 7
        if op1 <= 1:                                                    # adr, adrp
            return (), _g(rd)
        if op1 == 0b101:                                                # move wide: movk keeps the other bits
            return (_g(rd) if word >> 29 & 3 == 3 else ()), _g(rd)
        if op1 == 0b110 and word >> 29 & 3 == 1:                        # bfm (bfi, bfxil) keeps rd's other bits
            return _g(rn, rd), _g(rd)
        if op1 == 0b111:                                                # extr
            return _g(rn, rm), _g(rd)
        return _g(rn), _g(rd)                                           # add/sub, logical, sbfm/ubfm
    if op0 in (0b1010, 0b1011):                                         # branches, exceptions, system
        if word & 0xFC000000 == 0x94000000:                             # bl
            return (), tuple(CALL_CLOBBERED)
        if word & 0xFFFFFC1F == 0xD63F0000:                             # blr
            return _g(rn), tuple(CALL_CLOBBERED)
        if word & 0xFE000000 == 0xD6000000:                             # br, ret
            return _g(rn), ()
        if word & 0x7C000000 == 0x34000000:                             # cbz, cbnz, tbz, tbnz
            return _g(rd), ()
        if word & 0xFFF00000 == 0xD5300000:                             # mrs
            return (), _g(rd)
        if word & 0xFFF00000 == 0xD5100000:                             # msr (register)
            return _g(rd), ()
        return (), ()
    if op0 & 0b0101 == 0b0100:                                          # loads and stores
        return _load_store(word)
    if op0 & 0b0111 == 0b0101:                                          # data processing, register
        if word >> 28 & 1 == 0:                                         # logical, add/sub (shifted, extended)
            return _g(rn, rm), _g(rd)
        op2 = word >> 21 & 0xF
        if op2 == 0b0010:                                               # ccmp, ccmn: flags only
            return (_g(rn) if word >> 11 & 1 else _g(rn, rm)), ()
        if op2 & 0b1000:                                                # madd, msub, smaddl, umulh, ...
            return _g(rn, rm, ra), _g(rd)
        if op2 == 0b0110 and word >> 30 & 1:                            # one source: rbit, rev, clz
            return _g(rn), _g(rd)
        return _g(rn, rm), _g(rd)                                       # adc, csel, two sources
    return _simd(word)


def _load_store(word: int) -> tuple[tuple[int, ...], tuple[int, ...]]:
    rt, rn, rt2, rm = word & 31, word >> 5 & 31, word >> 10 & 31, word >> 16 & 31
    vector = word >> 26 & 1
    reg = (lambda r: (V + r,)) if vector else (lambda r: _g(r))
    if word & 0x3B000000 == 0x18000000:                                 # load literal (and prfm literal)
        return (), (() if not vector and word >> 30 == 3 else reg(rt))
    if word & 0x3F200C00 == 0x38200000:                                 # atomic memory ops (ldadd, swp, ldapr):
        return _g(rn, rm), _g(rt)                                       # rs is the operand, rt gets the old value
    if word & 0x3FA07C00 == 0x08A07C00:                                 # cas: compares rs, stores rt, rs gets
        return _g(rn, rm, rt), _g(rm)                                   # the old value
    if word & 0xBFA07C00 == 0x08207C00:                                 # casp: register pairs
        return _g(rn, rm, rm + 1, rt, rt + 1), _g(rm, rm + 1)
    if word & 0x3F000000 == 0x08000000:                                 # exclusive, acquire/release
        load = word >> 22 & 1
        pair = word >> 21 & 1
        if load:
            return _g(rn), _g(rt) + (_g(rt2) if pair else ())
        status = _g(rm) if not word >> 23 & 1 else ()                   # stxr writes its status register
        return _g(rn) + _g(rt) + (_g(rt2) if pair else ()), status
    if word & 0x3A000000 == 0x28000000:                                 # pairs
        load = word >> 22 & 1
        index = word >> 23 & 3
        base = _g(rn) if index in (1, 3) else ()                        # post/pre-index write the base back
        if load:
            return _g(rn), reg(rt) + reg(rt2) + base
        return _g(rn) + reg(rt) + reg(rt2), base
    if word & 0x3B000000 == 0x39000000 or word & 0x3B200000 == 0x38000000 or \
            word & 0x3B200C00 == 0x38200800:                            # single register: imm, unscaled, reg offset
        size, opc = word >> 30, word >> 22 & 3
        if vector:
            load = opc & 1
        else:
            if size == 3 and opc == 2:                                  # prfm
                return (), ()
            load = opc != 0
        offset = _g(rm) if word & 0x3B200C00 == 0x38200800 else ()
        index = word >> 10 & 3
        base = _g(rn) if word & 0x3B200000 == 0x38000000 and index in (1, 3) else ()
        if load:
            return _g(rn) + offset, reg(rt) + base
        return _g(rn) + offset + reg(rt), base
    if word & 0xBF800000 in (0x0C000000, 0x0C800000) or word & 0xBF800000 in (0x0D000000, 0x0D800000):
        load = word >> 22 & 1                                           # ld1/st1 ... structures
        count = 4
        vectors = tuple(V + (rt + i) % 32 for i in range(count))
        base = _g(rn) if word >> 23 & 1 else ()
        if load:
            return _g(rn), vectors[:1] + base
        return _g(rn), base
    return (), ()


def _simd(word: int) -> tuple[tuple[int, ...], tuple[int, ...]]:
    rd, rn, rm, ra = word & 31, word >> 5 & 31, word >> 16 & 31, word >> 10 & 31
    vd, vn, vm, va = V + rd, V + rn, V + rm, V + ra
    if word & 0x5F000000 == 0x1E000000:                                 # scalar floating point (bit 31: sf)
        if word >> 21 & 1 == 0:                                         # fixed-point conversions
            opcode = word >> 16 & 7
            return ((vn,), _g(rd)) if opcode in (0, 1) else (_g(rn), (vd,))
        low = word >> 10 & 3
        if low == 0b10:                                                 # two sources
            return (vn, vm), (vd,)
        if low == 0b11:                                                 # fcsel
            return (vn, vm), (vd,)
        if low == 0b01:                                                 # fccmp
            return (vn, vm), ()
        if word >> 10 & 0x1F == 0b10000:                                # one source
            return (vn,), (vd,)
        if word >> 10 & 0xF == 0b1000:                                  # fcmp (with zero: rm unused)
            return ((vn,) if word >> 3 & 1 else (vn, vm)), ()
        if word >> 10 & 7 == 0b100:                                     # fmov immediate
            return (), (vd,)
        if word >> 10 & 0x3F == 0:                                      # to and from general registers
            opcode = word >> 16 & 7
            if opcode in (2, 3, 7):                                     # scvtf, ucvtf, fmov from general
                return _g(rn), (vd,)
            return (vn,), _g(rd)                                        # fcvt*, fmov to general
        return (), (vd,)
    if word & 0xDF000000 == 0x1F000000:                                 # fmadd, fmsub, fnmadd, fnmsub
        return (vn, vm, va), (vd,)
    if word & 0x9F000000 in (0x0E000000, 0x0F000000) or word & 0xDF000000 in (0x5E000000, 0x5F000000):
        # advanced SIMD: vector, and scalar
        u = word >> 29 & 1
        if word >> 24 & 1 == 0:
            if word >> 21 & 1 and word >> 10 & 1:                       # three same
                opcode = word >> 11 & 0x1F
                accumulate = opcode == 0b11001 or opcode == 0b10010 or \
                    (u == 1 and opcode == 0b00011 and word >> 22 & 3)   # fmla/fmls, mla/mls, bsl/bit/bif
                return ((vn, vm, vd) if accumulate else (vn, vm)), (vd,)
            if word >> 21 & 1 and word >> 10 & 3 == 0:                 # three different (widening)
                return (vn, vm), (vd,)
            if word >> 17 & 0x1F in (0b10000, 0b11000) and word >> 10 & 3 == 0b10:   # two-reg misc, across lanes
                return (vn,), (vd,)
            if word & 0x1FE08400 == 0x0E000400:                         # copy: dup, ins, umov, smov
                imm4 = word >> 11 & 0xF
                if u:                                                   # ins (element)
                    return (vd, vn), (vd,)
                if imm4 == 0:                                           # dup (element)
                    return (vn,), (vd,)
                if imm4 == 1:                                           # dup (general)
                    return _g(rn), (vd,)
                if imm4 == 3:                                           # ins (general)
                    return (vd,) + _g(rn), (vd,)
                return (vn,), _g(rd)                                    # umov, smov
            if word >> 21 & 1 == 0 and word >> 10 & 1 == 0:             # permute, ext, table lookup
                if word & 0x3F208C00 == 0x0E000000:                     # tbl, tbx
                    return ((vn, vm, vd) if word >> 12 & 1 else (vn, vm)), (vd,)
                return (vn, vm), (vd,)
            return (), (vd,)
        if word >> 10 & 1:                                              # shift by immediate, modified immediate
            if word >> 19 & 0x1F == 0:                                  # movi, mvni, orr/bic immediate, fmov
                cmode = word >> 12 & 0xF
                keep = cmode & 1 and cmode < 0b1100
                return ((vd,) if keep else ()), (vd,)
            opcode = word >> 11 & 0x1F
            keep = opcode in (0b00010, 0b00110) or (u and opcode in (0b01000, 0b01010))   # sra, rsra, sri, sli
            return ((vn, vd) if keep else (vn,)), (vd,)
        # by element: a half-word element's index takes the top bit of the register field
        element = V + (word >> 16 & (0xF if word >> 22 & 3 == 1 else 0x1F))
        opcode = word >> 12 & 0xF
        accumulate = opcode in ((0b0000, 0b0100) if u else (0b0001, 0b0101)) or opcode in (0b0010, 0b0011, 0b0110,
                                                                                            0b0111)
        return ((vn, element, vd) if accumulate else (vn, element)), (vd,)
    if word & 0xFF3E0C00 == 0x4E280800:                                 # aes, sha: read and write rd
        return (vd, vn), (vd,)
    return (), (vd,)


def argument_reads(words: list[int], start: int) -> set[int]:
    """Argument registers (x0-x7 as 0-7, v0-v7 as 32-39) some path from the entry reads before writing: what
    the function takes from its caller. A call reads nothing (what it passes on is not counted) and clobbers what
    calls clobber; a branch out of the function (a tail call) and an indirect branch end the path."""
    count = len(words)
    end = start + count * 4
    leaders = {0}
    successors: list[list[int]] = []
    targets: dict[int, int] = {}
    for index, word in enumerate(words):
        site = start + index * 4
        target = None
        if word & 0xFC000000 == 0x14000000:                             # b
            target = site + _sign(word & 0x3FFFFFF, 26) * 4
        elif word & 0xFF000010 == 0x54000000 or word & 0x7E000000 == 0x34000000:   # b.cond, cbz, cbnz
            target = site + _sign(word >> 5 & 0x7FFFF, 19) * 4
        elif word & 0x7E000000 == 0x36000000:                           # tbz, tbnz
            target = site + _sign(word >> 5 & 0x3FFF, 14) * 4
        elif word & 0xFE000000 == 0xD6000000 and word & 0xFFFFFC1F != 0xD63F0000:   # br, ret
            leaders.add(index + 1)
            continue
        if target is not None:
            leaders.add(index + 1)
            if start <= target < end and (target - start) % 4 == 0:
                targets[index] = (target - start) // 4
                leaders.add(targets[index])
    order = sorted(i for i in leaders if i < count)
    block_of = {first: n for n, first in enumerate(order)}
    use: list[set[int]] = []
    defined: list[set[int]] = []
    for n, first in enumerate(order):
        last = order[n + 1] if n + 1 < len(order) else count
        reads, writes = set(), set()
        for index in range(first, last):
            r, w = register_use(words[index])
            reads |= {x for x in r if x not in writes and (x < 8 or V <= x < V + 8)}
            writes |= set(w)
        word = words[last - 1]
        follow = []
        if word & 0xFC000000 == 0x14000000 or word & 0xFE000000 == 0xD6000000 and word & 0xFFFFFC1F != 0xD63F0000:
            if last - 1 in targets:
                follow.append(block_of[targets[last - 1]])
        else:
            if last - 1 in targets:
                follow.append(block_of[targets[last - 1]])
            if last < count:
                follow.append(block_of[last])
        use.append(reads)
        defined.append(writes)
        successors.append(follow)
    live = [set() for _ in order]
    changed = True
    while changed:
        changed = False
        for n in range(len(order) - 1, -1, -1):
            out = set()
            for s in successors[n]:
                out |= live[s]
            new = use[n] | (out - defined[n])
            if new != live[n]:
                live[n], changed = new, True
    return live[0] if live else set()
