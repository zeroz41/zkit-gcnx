"""Source quality of a decomp: how much of the matching source still reads as decompiler output.

A byte match proves the code compiles to the original; it says nothing about whether the source is the program's
own C/C++. These counts measure what is left to clean (hand-mangled names, raw offsets, fake vtables, decompiler
temporaries, placeholder names), at the working tree or at any git revision, so a cleanup is measured on the tree
instead of trusted from a tool's own summary line. The same patterns judge added lines in `check` and a function's
body in port readiness.
"""

from __future__ import annotations

import bisect
import collections
import itertools
import math
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Container, Iterable

from .misowned import misowned_members
from .project import Project

SOURCE_SUFFIXES = {".c", ".cc", ".cp", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".inl"}
HEADER_SUFFIXES = {".h", ".hh", ".hpp", ".hxx", ".inc", ".inl"}
CPP_SUFFIXES = {".cc", ".cp", ".cpp", ".cxx"}           # C++ source files
CXX_FILES = CPP_SUFFIXES | {".hh", ".hpp", ".hxx"}      # C++ files: sources and C++-only headers (.h is either)


@dataclass(frozen=True)
class Pattern:
    key: str
    label: str
    regex: re.Pattern
    group: str      # what kind of debt: linkage, layout, types, names, vtables, decompiler, asm
    blocks_port: bool = True  # inside a function body, the function is not yet a readable behavior reference
    sources_only: bool = False  # counted in .c/.cpp files only (headers may legitimately contain it)
    needle: re.Pattern | None = None   # text every match contains: files without it are skipped (speed only)


def _p(key: str, label: str, regex: str, group: str, blocks_port: bool = True, flags: int = 0,
       sources_only: bool = False, needle: str | None = None) -> Pattern:
    return Pattern(key, label, re.compile(regex, flags), group, blocks_port, sources_only,
                   re.compile(needle) if needle else None)


_EXTERN_PATTERN = r'\bextern\s+"C"'
_NEVER = r"(?!)"   # judged by a parser (PARSED) or over the whole tree (TREE_CHECKS), not by a pattern
# Placeholder offsets in names; real words spelled in hex digits are names, not offsets.
_HEX_OFFSET = (r"(?:0x)?(?!(?i:acc|add|bad|bed|cab|dab|dad|ebb|fab|fad|fed|fee|ace|bee|cafe|face|fade|dead|deaf|beef|"
               r"babe|bead|cede|dace|abbe)\b)[0-9A-Fa-f]{1,4}\b")
_BYTE_TYPE = r"(?:u8|s8|char|unsigned\s+char|signed\s+char|uint8_t|int8_t|byte|undefined1?)"
_OPERAND = r"&?\s*[\w.\->]+(?:\s*\[[^\[\]\n]*\])?"   # p, &p->x, &table[i]
_BYTE_CAST = r"\(\s*(?:const\s+)?" + _BYTE_TYPE + r"\s*\*\s*\)\s*(?:\(\s*" + _OPERAND + r"\s*\)|" + _OPERAND + r")\s*"
_PLUS_OFFSET = r"\+\s*(?:0x[0-9A-Fa-f]+|\d+)\b(?!\s*[\[(])"
_THIS_INIT = (r"(?:\(\s*(?:const\s+)?(?:(?:struct|class)\s+)?[A-Za-z_][\w:]*\s*\*\s*\)"
              r"|(?:reinterpret|static)_cast\s*<[^>]*\*\s*>\s*)\(?\s*this\b")   # (T *)this, static_cast<T *>(this)
_SELF_THIS = r"self\s*=\s*this\s*;"   # self = this; (any other name set to a bare this is often a cursor)
# The integer types a pointer is cast to and back from.
_INT_TYPE = r"(?:[su]addr|u32|s32|u?intptr_t|int|long|unsigned(?:\s+(?:int|long))?)"

# Defaults cover CodeWarrior (GameCube/Wii) and Clang/GCC (Itanium ABI) decomps and both m2c and Ghidra output.
# A project adds or replaces patterns in its manifest (`quality.patterns`: key -> {label, regex, group}).
DEFAULT_PATTERNS: tuple[Pattern, ...] = (
    # a C module's header declares its functions in a guarded extern "C" block (the contract's rule 6), and a
    # definition gives what its file owns the original's C name; a source file's declaration of what another file
    # defines, or a C name on a C++ function, is the debt (`extern_c_debt`)
    _p("extern_c", 'extern "C" declarations of what another file defines', _EXTERN_PATTERN, "linkage",
       blocks_port=False, sources_only=True),
    # a header's extern "C" on a function a C++ unit defines (and no C unit): C linkage on what is a member or a
    # C++ function (`extern_c_functions` against the config's symbols and splits)
    _p("header_extern_c", 'extern "C" on C++ functions in headers (extern "C" void widget_update(TWidget *);)',
       _NEVER, "linkage", blocks_port=False),
    # a prototype or `extern` at file scope of a source file, or inside a function body, for what another file
    # defines: it belongs in that file's header (`local_decl_debt`, `block_decls`)
    _p("local_decl", "prototypes and externs in source files and function bodies (void heap_free(void *);)", _NEVER,
       "linkage", blocks_port=False, sources_only=True),
    # a member written as a C function on a `self` receiver (`self_params`)
    _p("self_param", "self receivers in C++ files (void widget_draw(TWidget *self))", _NEVER, "linkage",
       blocks_port=False),
    # a definition under extern "C" whose symbol is mangled: CodeWarrior keeps the C++ linkage of an earlier
    # prototype, so the build matches while the source says C (`extern_c_defined` against the config)
    _p("extern_c_cxx", 'C++ functions defined under extern "C" (extern "C" { void widget_reset(TWidget *w) {)',
       _NEVER, "linkage", blocks_port=False, sources_only=True),
    # a pointer placed in .ctors by hand: the compiler writes a unit's static initializer and its entry from the
    # file's global constructors and initialized data (`static_inits`)
    _p("static_init", "hand-written static initializers (__declspec(section \".ctors\") ... = __sinit_x_cpp;)",
       _NEVER, "linkage", blocks_port=False, sources_only=True, needle=r"ctors"),
    # A hand-mangled spelling names its callee in full: spelling debt that does not hide what the code does.
    _p("mangled_member", "hand-mangled member names (CodeWarrior)",
       r"\b[A-Za-z_]\w*?__\d+[A-Za-z_]\w*?F\w*\b", "linkage", blocks_port=False),
    _p("mangled_free", "hand-mangled free functions (CodeWarrior name__F...)", r"\b[A-Za-z_]\w*?__F[A-Za-z]\w*\b",
       "linkage", blocks_port=False),
    _p("mangled_itanium", "hand-mangled names (Itanium _Z...)", r"\b_Z(?:N|L|T[VIS])?\d*[A-Za-z_]\w*\b", "linkage",
       blocks_port=False),
    # A member spelled as a C name (`TClass__method`): it is not the member's mangled symbol either, so the name must
    # change again once the function or object becomes a real member. Mangled, address and slot spellings are
    # counted by their own patterns.
    _p("flat_name", "flat C spellings of members (TClass__method, TClass__instance)",
       r"\b(?![A-Za-z0-9_]*__(?:\d|F[A-Za-z]|(?:sub|data)_[0-9A-Fa-f]{6}|vt\d))"
       r"(?=[A-Z](?:[A-Z0-9]|_(?!_))*(?:[a-z]|\d__))[A-Z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)*__[a-z_][A-Za-z0-9_]*\b", "linkage", blocks_port=False),
    _p("raw_offset", "raw pointer + offset accesses ((u8 *)p + 0x30)",
       r"\(\s*" + _BYTE_CAST + r"\)\s*" + _PLUS_OFFSET + "|" + _BYTE_CAST + _PLUS_OFFSET, "layout"),
    _p("offset_cast", "casts of a pointer plus an offset ((Vec *)(p + 0x178))",
       r"(?<!\*)(?<!\*\s)(?<!\*\()(?<!\*\s\()(?<!\*\(\s)"
       r"\(\s*(?:const\s+)?[A-Za-z_]\w*\s*\*+\s*\)\s*\(\s*[\w.\->]+\s*\+\s*0x[0-9A-Fa-f]+\s*\)",
       "layout"),
    _p("punned_deref", "type-punned or cast-pointer derefs (*(f32 *)&x, *(s32 *)(p + 0x18))",
       r"\*\s*(?:\(\s*)?\(\s*(?:(?:const|volatile)\s+)*[A-Za-z_][\w:]*(?:\s+[A-Za-z_]\w*)*\s*\*+\s*(?:const\s*)?\)\s*"
       r"(?:\(\s*)?(?:&|\(\s*[^()]*?\+\s*(?:0x[0-9A-Fa-f]+|\d+)\s*\))", "layout"),
    _p("offset_member", "offset-named members (unk_30, m_c, field_96, set_field_378, ->f30, ->x7A, ->b9)",
       r"\b(?:m_|unk_?|unknown_?|field_?|mbr_)" + _HEX_OFFSET +
       r"|\b[A-Za-z]\w*?_(?:field|unk|unknown)_?" + _HEX_OFFSET +
       r"|(?:->|\.)\s*f(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{2,4}\b|\b[a-z]\w*Field_?(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{1,4}\b"
       r"|(?:->|\.)\s*(?!f[0-9A-Fa-f]{2,4}\b)(?![usf](?:8|16|32|64)\b)(?!m[0-3][0-3]\b)(?!ip\d+\b)(?!sp[0-9A-F])"
       r"[a-z]{1,2}(?=[0-9A-F])(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{2,4}\b"
       r"|(?:->|\.)\s*[bfhw][0-9A-F]\b", "layout"),   # one hex digit: byte, field, half or word at 0-F
    # a padding field a function body reads or writes has a meaning (`pad_accesses`)
    _p("pad_access", "padding fields read or written (p->pad_3E = 0)", _NEVER, "layout"),
    _p("offsetof_access", "offsetof used as an address (bytes[offsetof(TWidget, pos)], p + offsetof(TWidget, pos))",
       r"(?:[\w)\]]\s*\+\s*\(?\s*|\[\s*)offsetof\s*\([^()\n]*\)", "layout", needle=r"offsetof"),
    # an object read as an array of scalars (`scalar_views`)
    _p("scalar_view", "objects indexed as arrays of scalars (((s16 *)this)[9], ((u32 *)widget)[i])", _NEVER,
       "layout"),
    _p("size_assert", "hand-written size asserts (typedef char check[sizeof(T) == 8 ? 1 : -1];)", _NEVER, "layout",
       blocks_port=False),
    _p("blob_type", "size-named blob types (ByteBlock_28)", r"\bByteBlock_?(?:0x)?[0-9A-Fa-f]{1,4}\b", "layout",
       needle=r"ByteBlock"),
    # judged over every file (`overlay_types`)
    _p("overlay_type", "structs only reached by casts (struct PhaseView { u8 pad[0x28]; s32 phase; };)", _NEVER,
       "layout"),
    _p("fp_cast", "calls through function-pointer casts ((void (*)(T *))p)",
       r"\(\s*[A-Za-z_][\w:\s\*&<>,]*\(\s*\*+\s*\)\s*\([^()]*\)\s*\)\s*[\w(*&]", "types"),
    # counted on the text with its string literals kept (`string_casts`)
    _p("string_cast", "string literals cast to integers or void * ((saddr)\"file.gvm\")",
       r"\(\s*(?:" + _INT_TYPE + r"|(?:const\s+)?void\s*\*)\s*\)\s*\"", "types"),
    _p("ghidra_type", "Ghidra placeholder types (undefined4, code *)", r"\bundefined[1248]?\b", "types"),
    _p("address_type", "address-named types (Obj_800EB910 *, TUnk_804806E8::, VObj_18_...)",
       r"\b(?:struct|class|union)\s+[A-Za-z]\w*?_[0-9A-Fa-f]{8}\w*"
       r"|\b(?!(?:lbl|fn|FUN|func|sub|DAT|PTR|dat|jumptable|switch)_)[A-Za-z]\w*?_[0-9A-Fa-f]{8}\w*(?=\s*(?:[*&]|::|<))",
       "types"),
    _p("hash_type", "hash-named types (VObj_18_4a35f9)",
       r"\b[A-Z][A-Za-z]*_(?:[0-9A-Fa-f]{1,3}_)?(?=[0-9a-f]*\d)[0-9a-f]{6}\b", "types"),
    _p("retype_macro", "#define re-typings of globals or functions",
       r"#\s*define\s+(\w+)\s+\(\s*\*\s*\([^)]*\*\s*\)\s*&\s*\1\s*\)|#\s*define\s+(\w+)\s+\(\s*\([^)]*\(\s*\*\s*\)\s*\([^)]*\)\s*\)\s*\2\s*\)",
       "types"),
    # an object-like macro standing in for a value: any lower-case one, and an upper-case one that is a cast
    # (re-typing macros are counted above)
    _p("alias_macro", "object macros standing in for values (#define obj ((T *)this), #define SELF ((T *)this))",
       r"(?m)^[ \t]*#[ \t]*define[ \t]+(?!_|nullptr\b)([a-z]\w*)[ \t]+"
       r"(?!\(\s*\*\s*\([^)]*\*\s*\)\s*&\s*\1\s*\)|\(\s*\([^)]*\(\s*\*\s*\)\s*\([^)]*\)\s*\)\s*\1\s*\))\S[^\n]*"
       r"|^[ \t]*#[ \t]*define[ \t]+(?!NULL\b)[A-Z_][A-Z0-9_]*[ \t]+\(?\s*\(\s*(?:const\s+)?(?:(?:struct|class)\s+)?"
       r"[A-Za-z_]\w*\s*\*+\s*\)\s*\(?\s*[A-Za-z_&][^\n]*",
       "types", needle=r"define[ \t]+\w"),
    _p("this_alias", "aliases of this (TWidget *self = (TWidget *)this;)",
       r"\b[A-Za-z_][\w:]*\s*\*\s*(?:const\s+)?(?:\w+\s*=\s*" + _THIS_INIT + r"\s*\)?\s*;|" + _SELF_THIS + ")",
       "types", needle=r"this"),
    # an integer cast to a pointer (a round trip when the integer was a pointer), and a pointer cast to an integer
    _p("ptr_int_roundtrip", "casts between pointers and integers ((T *)(u32)p, (u32)(T *)p)",
       r"\(\s*(?:const\s+)?[A-Za-z_]\w*\s*\*+\s*\)\s*\(\s*" + _INT_TYPE + r"\s*\)"
       r"|\(\s*" + _INT_TYPE + r"\s*\)\s*\(\s*(?:const\s+)?[A-Za-z_]\w*\s*\*+\s*\)"
       # pointer arithmetic done on an integer: (T *)((u32)p + 0x10)
       r"|\(\s*(?:const\s+)?[A-Za-z_]\w*\s*\*+\s*\)\s*\(\s*(?:\(\s*)?\(\s*" + _INT_TYPE
       + r"\s*\)\s*[\w.\->]+(?:\s*\([^()]*\))?\s*\)?\s*[-+]", "types"),
    _p("repeat_cast", "values cast to one type again and again (((TWidget *)p)->x = ((TWidget *)p)->y;)", _NEVER,
       "types"),
    # casts judged by the declared type of what they cast (`typed_casts`): a local, parameter or file-scope variable
    _p("redundant_cast", "casts to the type a value already has (TWidget w; f((TWidget *)&w);)", _NEVER, "types"),
    _p("void_value", "void * values cast back to a type (void *w = ...; ((TWidget *)w)->x)", _NEVER, "types"),
    _p("pointer_as_int", "pointers and addresses cast to integers (f((saddr)&pos), (u32)widget)", _NEVER, "types"),
    # judged over every file: a pointer cast to a class neither derived from nor a base of its own
    _p("cross_cast", "pointers cast to an unrelated class (TPlayer *p; ((TWidget *)p)->f())", _NEVER, "types"),
    _p("void_arg", "void * casts on call arguments (f((void *)widget))", _NEVER, "types", needle=r"void"),
    # judged over every file: a function's name cast to void *, put in a void * variable, or stored in a field
    # declared void * (`void_function_candidates`, `void_functions`)
    _p("void_function", "functions kept as void * (params->on_hit = (void *)spawn_hit_effect;)", _NEVER, "types"),
    _p("void_table", "tables of void pointers (void *handlers[] = {)",
       r"\bvoid\s*\*\s*(?:const\s+)?(?!(?i:\w*(?:vt|vtable|vtbl)))\w+\s*\[[^\]\n]*\]\s*(?:\[[^\]\n]*\]\s*)*=\s*\{",
       "types", needle=r"void"),
    _p("byte_new", "allocations by byte count (operator new(0x1C))",
       r"\boperator\s+new\s*\(\s*(?:0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)", "types", needle=r"operator"),
    _p("cast_macro", "function-like macros that cast their arguments (#define HP(p) (((TObjChara *)(p))->hp))",
       _NEVER, "types", needle=r"define"),
    _p("static_this", "own members called with this as an argument (TWidget::update(this, dt))", _NEVER, "types",
       needle=r"this"),
    _p("decomp_temp", "m2c temporaries (temp_r3, var_f31)", r"\b(?:temp|var)_[rfa]\d+(?:_\d+)?\b", "decompiler"),
    _p("stack_local", "stack-slot locals (sp8, sp1C)", r"\bsp[0-9A-F]{1,3}\b", "decompiler"),
    _p("arg_name", "numbered parameters (arg0, farg1, arg2_, param1)", r"\bf?arg_?\d+(?:_\w*)?\b|\bparam\d+\b",
       "decompiler"),
    _p("ghidra_temp", "Ghidra temporaries (iVar1, puVar2, param_1, local_10)",
       r"\b(?:[a-z]{1,3}Var\d+|param_\d+|local_[0-9a-fA-F]+|unaff_\w+|extraout_\w+|auStack_\w+|"
       r"in_(?:[a-z]{1,4}\d+|lr|ctr|xer|fpscr|fpcr|sp|pc|nzcv|tpidr\w*|stack_[0-9a-fA-F]+|[A-Z]\w*))\b",
       "decompiler"),
    _p("m2c_macro", "m2c helper macros (M2C_FIELD, M2C_ERROR)", r"\bM2C_\w+", "decompiler"),
    # an address of the executable's image in a comment (`address_comments`): where code came from belongs in
    # history, what it is belongs in its name
    _p("address_comment", "comments naming an address of the image or a placeholder (// moved from 0x8043E828, "
       "// was fn_80123456)", _NEVER, "decompiler", blocks_port=False),
    # a local or parameter named after a register (`register_names`), a decompiler's labels, a permuter's
    # variables, and statements that do nothing (`no_ops`)
    _p("register_name", "register-style locals and parameters (f32 f31; void f(s32 r3))", _NEVER, "decompiler"),
    _p("decomp_label", "decompiler labels (goto block_12;)",
       r"(?m)\bgoto\s+(?:block|loop|label|lbl|L|bb|jump|case|lab)_?[0-9A-Fa-f]+\b"
       r"|^\s*(?:block|loop|label|lbl|bb|lab)_?[0-9A-Fa-f]+\s*:(?!:)", "decompiler",
       needle=r"goto|(?:block|loop|label|lbl|bb|lab)_?[0-9A-Fa-f]+\s*:"),
    _p("permuter_var", "permuter variables (new_var2, phi_r3)", r"\bnew_var\d*\b|\bsaved_reg_\w+|\bphi_[rf]\d+\b",
       "decompiler", needle=r"new_var|saved_reg_|phi_"),
    _p("no_op", "no-op statements (x = x; if (1), extern \"C\" {})", _NEVER, "decompiler", blocks_port=False),
    _p("data_label", "address-named data (lbl_8045A010, DAT_, Class__data_)",
       r"\b(?:lbl|DAT|PTR|dat)_[0-9A-Fa-f]{6,16}\b|\b\w+__data_[0-9A-Fa-f]{6,16}\b", "names"),
    _p("function_placeholder", "address-named functions (fn_, FUN_, sub_, Class__sub_)",
       r"\b(?:fn|FUN|func|sub)_[0-9A-Fa-f]{6,16}\b|\b\w+__sub_[0-9A-Fa-f]{6,16}\b", "names"),
    _p("address_in_name", "names built around an address (call_36A90_with_1)",
       r"\b(?!(?:lbl|fn|sub|func|dat|ptr|jumptable|switch|temp|var|arg|sp|text|data|bss|rodata)_[0-9A-F])"
       r"[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*)*_(?=[0-9A-F]*\d)[0-9A-F]{5,8}_[A-Za-z0-9]\w*\b", "names"),
    _p("hex_name", "names holding hex numbers (set_mode_0x15)", r"\b[A-Za-z_]\w*?0x[0-9A-Fa-f]+\w*", "names",
       needle=r"0x"),
    # any other identifier holding an address of the image (`address_idents`)
    _p("address_ident", "other address-named identifiers (Thing_80123456)", _NEVER, "names"),
    # a parameter named by a placeholder in a prototype or its definition and really named in the other
    # (`param_names`)
    _p("param_name_split", "placeholder parameters named on the other side (f(int arg0); / f(int count) {)", _NEVER,
       "names", blocks_port=False),
    _p("vtable_symbol", "vtable symbols spelled in source (__vt__, _ZTV)", r"\b__vt__\d+\w+|\b_ZTV\w+|\b\w+__vtable\b",
       "vtables"),
    _p("hand_vtable", "hand-written function tables standing in for vtables",
       r"\bvoid\s*\*\s*(?:const\s+)?\w*(?:vt|vtable|vtbl)\w*\s*\[\s*\d*\s*\]\s*=", "vtables", flags=re.I),
    _p("filler_virtual", "filler virtuals (VA, CAT(f, __LINE__), reserved_N, slotNN)",
       r"CAT\s*\(\s*\w+\s*,\s*__LINE__\s*\)|\bvirtual\s+\w[\w\s\*&]*\b(?:reserved|virtual|slot|dummy|pad)_?\d+\s*\(",
       "vtables"),
    _p("slot_name", "vtable-slot names (vfunc_67, vf12, Class__vt82, ->m4())",
       r"\bvfunc_?\d+(?!\d)|\bvf\d+\b|\b[A-Za-z_]\w*?__vt\d+(?!\d)"
       r"|(?:->|\.)\s*(?:(?![bfhw]\d\b)[a-z]{1,2}\d|m[0-3][0-3])\s*\(", "vtables"),
    _p("local_virtual", "virtual declarations in source files (TU-local stand-in classes)",
       r"(?m)^\s*virtual\b[^;{]*[;{]", "vtables", sources_only=True),
    # where units and classes live: a unit named after an address is a fragment not yet in its real unit (a header
    # counts only when no unit has its name, since one rename fixes both), a class declared in a C++ source file is
    # a stand-in or a layout kept out of its header, a class with a body in more than one file is a copy, and a
    # member whose body uses nothing of its class's hierarchy belongs to another class (`address_unit`,
    # `local_classes`, `duplicates`, `misowned.misowned_members`)
    _p("address_unit", "units and headers named after an address (TEnemy_80123456.cpp)", _NEVER, "placement",
       blocks_port=False),
    _p("local_class", "classes declared in C++ source files instead of a header", _NEVER, "placement",
       blocks_port=False, sources_only=True),
    _p("duplicate_class", "classes declared in more than one file", _NEVER, "placement", blocks_port=False),
    # a free function's prototype in a second header, or twice in one (`repeated_prototypes`)
    _p("duplicate_decl", "functions declared in more than one header", _NEVER, "placement", blocks_port=False),
    _p("misowned_member", "member functions that belong to another class", _NEVER, "placement", blocks_port=False),
    # a unit (or a header no unit is named after) in an unk folder, a unit whose header is in another folder, and a
    # family's part (Family_Part, FamilyPart) away from its family's folder (`misplaced_units`)
    _p("misplaced_unit", "units filed in the wrong folder (unk/TWidgetTimer.cpp, enemy/wolf/TWidget.cpp)", _NEVER,
       "placement", blocks_port=False),
    _p("inline_asm", "assembly in source (asm blocks, __asm__)",
       r"\basm\s*\{|\b__asm__\b|\basm\s+[\w\s\*&:~<>,]+?\w+\s*\([^;]*\)\s*\{", "asm"),
)
# How a report names each check, with what it looks like (a manifest's own pattern shows its label), and each
# group's title.
DISPLAY = {   # key -> (name, example)
    "extern_c": ('extern "C" declarations', 'extern "C" void TEnemy__update(void *);'),
    "header_extern_c": ('extern "C" on C++ functions in headers', 'extern "C" void widget_update(TWidget *);'),
    "local_decl": ("Prototypes and externs in source files", "void heap_free(void *);"),
    "self_param": ("self receivers in C++", "void widget_draw(TWidget *self)"),
    "extern_c_cxx": ('C++ functions defined under extern "C"', 'extern "C" { void widget_reset(TWidget *w) {'),
    "static_init": ("Hand-written static initializers",
                    '__declspec(section ".ctors") static void *const init = (void *)__sinit_TWidget_cpp;'),
    "mangled_member": ("Hand-mangled member names", "update__6TEnemyFv"),
    "mangled_free": ("Hand-mangled free functions", "helper__Fv"),
    "mangled_itanium": ("Itanium-mangled names", "_ZN6TEnemy6updateEv"),
    "flat_name": ("Members spelled as C names", "TEnemy__update"),
    "raw_offset": ("Byte-pointer offsets", "(u8 *)p + 0x30"),
    "offset_cast": ("Casts of pointer plus offset", "(Vec *)(p + 0x178)"),
    "punned_deref": ("Type-punned dereferences", "*(f32 *)&x, *(s32 *)(p + 0x18)"),
    "offset_member": ("Offset-named fields", "unk_30, m_c, field_96, set_field_378, ->x7A, ->b9"),
    "pad_access": ("Padding fields read or written", "p->pad_3E = 0"),
    "offsetof_access": ("offsetof as an address", "bytes[offsetof(TWidget, pos)], p + offsetof(TWidget, pos)"),
    "scalar_view": ("Objects indexed as scalars", "((s16 *)this)[9], ((u32 *)widget)[i]"),
    "size_assert": ("Hand-written size asserts", "typedef char check[sizeof(T) == 8 ? 1 : -1];"),
    "blob_type": ("Size-named blob types", "ByteBlock_28"),
    "overlay_type": ("Structs only reached by casts", "struct PhaseView { u8 pad[0x28]; s32 phase; };"),
    "fp_cast": ("Function-pointer casts", "((void (*)(T *))p)(x)"),
    "string_cast": ("Strings cast to integers or void *", '(saddr)"file.gvm"'),
    "ghidra_type": ("Ghidra types", "undefined4"),
    "address_type": ("Address-named types", "TUnk_804806E8"),
    "hash_type": ("Hash-named types", "VObj_18_4a35f9"),
    "retype_macro": ("Re-typing macros", "#define g (*(T *)&g)"),
    "alias_macro": ("Object macros for values", "#define obj ((T *)this), #define SELF ((T *)this)"),
    "this_alias": ("Aliases of this", "TWidget *self = (TWidget *)this;"),
    "ptr_int_roundtrip": ("Casts between pointers and integers", "(T *)(u32)p, (u32)(T *)p"),
    "repeat_cast": ("Values cast to one type again and again", "((TWidget *)p)->x = ((TWidget *)p)->y;"),
    "redundant_cast": ("Casts to the type a value already has", "TWidget w; f((TWidget *)&w);"),
    "void_value": ("void * values cast back to a type", "void *w = ...; ((TWidget *)w)->x"),
    "pointer_as_int": ("Pointers and addresses cast to integers", "f((saddr)&pos), (u32)widget"),
    "cross_cast": ("Pointers cast to an unrelated class", "TPlayer *p; ((TWidget *)p)->f()"),
    "void_arg": ("void * casts on arguments", "f((void *)widget)"),
    "void_function": ("Functions kept as void *", "params->on_hit = (void *)spawn_hit_effect;"),
    "void_table": ("Tables of void pointers", "void *handlers[] = {"),
    "byte_new": ("Allocations by byte count", "operator new(0x1C)"),
    "cast_macro": ("Function macros that cast their arguments", "#define HP(p) (((TObjChara *)(p))->hp)"),
    "static_this": ("Own members called with this", "TWidget::update(this, dt)"),
    "decomp_temp": ("m2c temporaries", "temp_r3, var_f31"),
    "stack_local": ("Stack-slot locals", "sp1C"),
    "arg_name": ("Numbered parameters", "arg0, farg1, arg2_, param1"),
    "ghidra_temp": ("Ghidra temporaries", "iVar1, param_1"),
    "m2c_macro": ("m2c macros", "M2C_FIELD"),
    "address_comment": ("Address comments", "// moved from 0x8043E828, // was fn_80123456"),
    "register_name": ("Register-style names", "f32 f31; void f(s32 r3)"),
    "decomp_label": ("Decompiler labels", "goto block_12;"),
    "permuter_var": ("Permuter variables", "new_var2, phi_r3"),
    "no_op": ("No-op statements", "x = x; if (1), extern \"C\" {}"),
    "data_label": ("Address-named data", "lbl_8045A010"),
    "function_placeholder": ("Address-named functions", "fn_80123456, TEnemy__sub_80123456"),
    "address_in_name": ("Names built on an address", "call_36A90_with_1"),
    "hex_name": ("Names holding hex numbers", "set_mode_0x15"),
    "address_ident": ("Other address-named identifiers", "Thing_80123456"),
    "param_name_split": ("Placeholder parameters named on the other side", "f(int arg0); / f(int count) {"),
    "vtable_symbol": ("Vtable symbols in source", "__vt__6TEnemy"),
    "hand_vtable": ("Hand-written vtables", "void *TEnemy_vtable[] = {"),
    "filler_virtual": ("Filler virtuals", "virtual void reserved_3();"),
    "slot_name": ("Slot-numbered names", "vfunc_67, TEnemy__vt82, ->m4()"),
    "local_virtual": ("Virtuals in source files", "virtual void draw();"),
    "address_unit": ("Units named after an address", "TEnemy_80123456.cpp"),
    "local_class": ("Classes declared in source files", "struct EnemyView : TObject {"),
    "duplicate_class": ("Classes declared in more than one file", "class TEnemy {"),
    "duplicate_decl": ("Functions declared in more than one header", "void heap_free(void *); (two headers)"),
    "misowned_member": ("Members that belong to another class", "TWidget::set_sound_volume(int)"),
    "misplaced_unit": ("Units filed in the wrong folder", "unk/TWidgetTimer.cpp, enemy/wolf/TWidget.cpp"),
    "inline_asm": ("Inline assembly", "asm { ... }"),
}
GROUP_TITLES = {"linkage": "Linkage", "layout": "Layout", "types": "Types", "decompiler": "Decompiler output",
                "names": "Names", "vtables": "Vtables", "placement": "Units and classes", "asm": "Assembly",
                "ownership": "Members in the wrong class (not in the total)"}
# Members written in the wrong class, read from the class declarations: reported beside the debt, not in its total.
OWNERSHIP = {   # key -> (name, example)
    "this_cast": ("Casts of this to an unrelated class", "((TObjPlayer *)this)->f()"),
    "subobject_call": ("Own member called on a sub-object", "TEnemy__f((char *)this + 0x3C)"),
}
_DEFAULTS = {p.key: p for p in DEFAULT_PATTERNS}
_STRING_CAST = re.compile(_DEFAULTS["string_cast"].regex.pattern + r'(?:\\.|[^"\\\n])*"')   # with the literal


def patterns(project: Project | None = None, repo: str | None = None) -> list[Pattern]:
    """The default catalog, adjusted by the repository's manifest `quality` block."""
    config = (project.config["repositories"][repo].get("quality", {}) if project and repo else {})
    out = {p.key: p for p in DEFAULT_PATTERNS if p.key not in set(config.get("disable", []))}
    for key, spec in (config.get("patterns") or {}).items():
        out[key] = _p(key, spec.get("label", key), spec["regex"], spec.get("group", "custom"),
                      spec.get("blocks_port", True))
    return list(out.values())


def _strip_comments(text: str) -> str:
    """Drop comments and string literals so documentation of a pattern is not counted as the pattern."""
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"', lambda m: "" if m[0][0] == "/" else '""', text, flags=re.S)


def blank_comments(text: str) -> str:
    """`text` with comments and string literals dropped as `_strip_comments` drops them and C++ casts spelled as C
    casts (`c_casts`), but every line kept in place, so a line read on its own inside a block comment is not taken
    for code and a cast is one shape."""
    return c_casts(re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"',
                          lambda m: "\n" * m[0].count("\n") if m[0][0] == "/" else '""', text, flags=re.S))


_CXX_CAST = re.compile(r"\b(?:reinterpret|static|const|dynamic)_cast\s*<")
_POSTFIX_NEXT = re.compile(r"\s*(?:->|\.(?!\.)|\[|\(|\+\+|--)")


def c_casts(code: str, pad: bool = False) -> str:
    """Each `reinterpret_cast<T>(e)` (and static_, const_, dynamic_) spelled as the C cast `(T)e` would be written:
    the operand in parentheses only when it has an operator, the whole in parentheses only when a postfix operator
    follows. A respelled cast then reads, and is reported, the same as the C cast. Newlines are kept (after the
    cast); with pad, spaces after it keep the length too. Innermost first: the rightmost cast has no cast inside
    it, and a rewrite keeps every offset before it."""
    if "_cast" not in code:
        return code
    for match in reversed(list(_CXX_CAST.finditer(code))):
        depth, at = 1, match.end()
        while at < len(code) and depth:
            c = code[at]
            depth += c == "<"
            depth -= c == ">" and code[at - 1] != "-"
            if c in ";{}":
                break
            at += 1
        if depth:
            continue
        kind = code[match.end():at - 1]
        while at < len(code) and code[at] in " \t\n":
            at += 1
        if at >= len(code) or code[at] != "(":
            continue
        end = _parenthesis(code, at)
        if end is None:
            continue
        operand = code[at + 1:end]
        spelled = "(" + " ".join(kind.split()) + ")" + (operand if _bare_operand(operand) else "(" + operand + ")")
        if _POSTFIX_NEXT.match(code, end + 1) or code[:match.start()].rstrip().endswith("sizeof"):
            spelled = "(" + spelled + ")"
        span = code[match.start():end + 1]
        lines = span.count("\n") - operand.count("\n")   # newlines outside the operand
        spaces = len(span) - len(spelled) - lines if pad else 0
        if spaces < 0:
            continue
        code = code[:match.start()] + spelled + "\n" * lines + " " * spaces + code[end + 1:]
    return code


def _bare_operand(operand: str) -> bool:
    """Whether a cast operand needs no parentheses: unary prefixes, then a name, number or parenthesised group with
    only member access, calls and indexing after it (no binary operator at the top level)."""
    code = operand.strip().lstrip("&*!~- \t\n")
    at = 0
    if not code:
        return False
    while at < len(code):
        c = code[at]
        if c in "([":
            close = _closing(code, at)
            if close is None:
                return False
            at = close + 1
        elif c.isalnum() or c in "_. \t\n\"":
            at += 1
        elif code.startswith("->", at) or code.startswith("::", at):
            at += 2
        else:
            return False
    return True


def _closing(code: str, at: int) -> int | None:
    """The offset of the bracket closing the `(` or `[` at `at`, or None."""
    depth = 0
    for index in range(at, len(code)):
        c = code[index]
        depth += c in "(["
        depth -= c in ")]"
        if not depth:
            return index
    return None


def _parenthesis(code: str, at: int) -> int | None:
    """The offset of the `)` matching the `(` at `at`, or None (unbalanced before a `;`, `{` or `}`)."""
    depth = 0
    for index in range(at, len(code)):
        c = code[index]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return index
        elif c in ";{}":
            return None
    return None


_EXTERN_C = re.compile(_EXTERN_PATTERN + r"\s*")
_ATTRIBUTE = re.compile(r"\b(?:__declspec|__attribute__|alignas)\s*\(")
_NOT_DECLARED = re.compile(r"\s*(?:typedef|using|template|static_assert|namespace|extern\s*$)\b|"
                           r"\s*(?:struct|class|union|enum)\s+\w+\s*$")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_C_KEYWORDS = {"const", "volatile", "static", "extern", "inline", "unsigned", "signed", "struct", "class", "union",
               "enum", "register", "restrict", "__restrict"}


def _top_level(text: str, char: str) -> list[int]:
    """Offsets of `char` outside parentheses, brackets and braces (an '=' never as part of '==', '<=', ...)."""
    out, depth = [], 0
    for index, c in enumerate(text):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= depth > 0
        elif c == char and depth == 0 and not (char == "=" and (text[index + 1:index + 2] == "="
                                                                or text[index - 1:index] in ("=", "!", "<", ">"))):
            out.append(index)
    return out


def _declared(declarator: str) -> tuple[str, bool] | None:
    """(name, is a function) of one declarator: `void *f(int)`, `int (*fp)(void)`, `const char s[4]`."""
    pointer = re.match(r"[^(]*\(\s*[*&]+\s*(?:const\s+)?([A-Za-z_]\w*)\s*\)", declarator)
    if pointer:
        return pointer[1], False
    opens = [i for i in range(len(declarator)) if declarator[i] == "(" and not _top_level(declarator[:i], "(")]
    if opens:
        name = re.search(r"([A-Za-z_]\w*)\s*$", declarator[:opens[0]])
        return (name[1], True) if name and name[1] not in _C_KEYWORDS else None
    names = [n for n in _IDENTIFIER.findall(re.sub(r"\[[^\]]*\]", " ", declarator)) if n not in _C_KEYWORDS]
    return (names[-1], False) if len(names) > 1 else None


_EXPRESSION_ARGUMENT = re.compile(r"""\s*(?:[-+!~&("']|\d|(?:nullptr|true|false|this|sizeof)\b)""")


def _direct_initialized(piece: str, name: str) -> bool:
    """Whether `name(...)` in a file-scope declarator is an object's initializer list, not a parameter list: an
    argument that starts with a literal, an operator or a parenthesis can never begin a parameter declaration
    (`Registration r(kTypeEffect, 129, &create);`)."""
    found = re.search(r"\b" + re.escape(name) + r"\s*\(", piece)
    if not found:
        return False
    depth, start, args = 1, found.end(), []
    for index in range(found.end(), len(piece)):
        depth += {"(": 1, ")": -1}.get(piece[index], 0)
        if depth == 1 and piece[index] == ",":
            args.append(piece[start:index]); start = index + 1
        elif depth == 0:
            args.append(piece[start:index])
            break
    return any(_EXPRESSION_ARGUMENT.match(arg) for arg in args if arg.strip())


def _drop_attributes(head: str) -> str:
    """head with each `__declspec(...)`, `__attribute__((...))` and `alignas(...)` blanked (same length)."""
    for attribute in list(_ATTRIBUTE.finditer(head)):
        depth, index = 0, attribute.end() - 1
        while index < len(head):
            depth += head[index] == "("
            depth -= head[index] == ")"
            if depth == 0:
                break
            index += 1
        head = head[:attribute.start()] + " " * (index + 1 - attribute.start()) + head[index + 1:]
    return head


_PUNCTUATION = re.compile(r"[()\[\]{;]")


def _items(code: str, start: int, stop: int, single: bool) -> list[tuple[int, int, bool]]:
    """(start, end, has a body) of each declaration from `start`: one, or every one inside a block."""
    from .cxx import _matching
    out, begin, index, depth = [], start, start, 0
    while index < stop:
        found = _PUNCTUATION.search(code, index, stop)
        if found is None:
            break
        index, c = found.start(), found[0]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= depth > 0
        elif c == "{" and depth == 0:
            close = _matching(code, index)
            head = code[begin:index]
            if _top_level(head, "=") or "(" not in head:   # an initializer, or a class or enum body
                index = close + 1
                continue
            out.append((begin, close + 1, True))
            begin = index = close + 1
            if single:
                break
            continue
        elif c == ";" and depth == 0:
            out.append((begin, index, False))
            begin = index + 1
            if single:
                break
        index += 1
    return out


def _line_index(code: str):
    """The 1-based line of an offset in `code`."""
    starts = [0] + [m.end() for m in re.finditer(r"\n", code)]
    return lambda offset: bisect.bisect_right(starts, offset)


class _Source:
    """One file's text, and what the parsers read from it (blanked text, function definitions, class bodies, line
    numbers), each computed once and only when a check needs it."""

    def __init__(self, text: str):
        self.text = text
        self._code = self._defs = self._bodies = self._line = self._kept = None
        self._prototypes: list = []
        self._matches: dict[tuple[str, str], list[re.Match]] = {}
        self._typed: list | None = None   # see typed_casts()
        self.virtuals: Virtuals | None = None   # the tree's classes, for void_values(); None: this file's only

    @property
    def code(self) -> str:
        if self._code is None:
            from .cxx import blank
            self._code = c_casts(blank(self.text), pad=True)   # C++ casts spelled as C casts, offsets kept
        return self._code

    @property
    def defs(self) -> list:
        if self._defs is None:
            from .cxx import definitions
            self._defs = definitions(self.text, self.code, self._prototypes)
        return self._defs

    @property
    def prototypes(self) -> list:
        """Function declarations ending in `;`, found with `defs`."""
        if self._defs is None:
            _ = self.defs
        return self._prototypes

    @property
    def bodies(self) -> list[tuple[int, str, str]]:
        if self._bodies is None:
            self._bodies = class_bodies(self.code) if _HAS_CLASS.search(self.text) else []
        return self._bodies

    def line(self, offset: int) -> int:
        if self._line is None:
            self._line = _line_index(self.code)
        return self._line(offset)

    @property
    def kept(self) -> str:
        """blank_comments(text): code and preprocessor lines kept, comments and literals blanked."""
        if self._kept is None:
            self._kept = blank_comments(self.text)
        return self._kept

    def matches(self, pattern: Pattern) -> list[re.Match]:
        """A pattern's matches on `kept`, found once (address_idents reads the address-named checks')."""
        key = (pattern.key, pattern.regex.pattern)
        if key not in self._matches:
            kept = self.kept
            self._matches[key] = [] if pattern.needle and not pattern.needle.search(kept) else \
                list(pattern.regex.finditer(kept))
        return self._matches[key]


def _extern_c_heads(text: str, code: str) -> Iterable[tuple[int, str, bool, bool]]:
    """(offset, head, has a body, in an `extern "C" {` block) of each declaration under `extern "C"`."""
    from .cxx import _matching
    for match in _EXTERN_C.finditer(text):
        if code[match.start():match.start() + 6] != "extern":   # in a comment or a string
            continue
        at = match.end()
        block = code[at:at + 1] == "{"
        stop = _matching(code, at) if block else len(code)
        for begin, end, body in _items(code, at + 1 if block else at, stop, single=not block):
            head = _drop_attributes(code[begin:end].split("{", 1)[0] if body else code[begin:end])
            if head.strip() and not _NOT_DECLARED.match(head):
                yield begin + len(head) - len(head.lstrip()), head, body, block


def _declarators(head: str) -> list[str]:
    """The pieces of a declaration between its top-level commas."""
    commas = _top_level(head, ",")
    return [head[a:b] for a, b in zip([0, *(i + 1 for i in commas)], [*commas, len(head)])]


def extern_c_debt(text: str, source: _Source | None = None) -> list[tuple[int, str]]:
    """(1-based line, name) of each `extern "C"` in a source file that is linkage debt: a declaration of a name the
    file does not define (a call-site prototype; it belongs in the owner's header), or a C name on a C++ function
    (a hand-mangled spelling). A definition under `extern "C"` (a body, an initializer, an object inside an
    `extern "C" { }` block) gives what this file owns its C name, and a forward declaration of one is fine."""
    if "extern" not in text:
        return []
    source = source or _Source(text)
    code = source.code
    mangled = [p.regex for p in DEFAULT_PATTERNS if p.key.startswith("mangled_")]
    defined, declared, debt = set(), [], []
    for lead, head, body, block in _extern_c_heads(text, code):
        initialized = bool(_top_level(head, "="))
        extern = bool(re.match(r"\s*extern\b", head))
        for piece in (head.split("=", 1)[0],) if initialized else _declarators(head):
            found = _declared(piece)
            if found is None:
                continue
            name, function = found
            if any(r.fullmatch(name) for r in mangled):
                debt.append((source.line(lead), name))
            elif body or initialized or (block and not extern and not function):
                defined.add(name)
            else:
                declared.append((source.line(lead), name))
    if declared:   # what else the file defines: function bodies, and objects initialized outside a body
        spans = []   # bodies by offset, not by line: `void f() { g = 1; }` on one line still holds `g = 1`
        for definition in source.defs:
            defined.add(definition.name.split("::")[-1])
            spans.append(definition.span)
        spans.sort()
        opens = [a for a, _ in spans]
        for found in re.finditer(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\]\s*)*=(?!=)", code):
            index = bisect.bisect_left(opens, found.start()) - 1
            if index < 0 or not found.start() < spans[index][1]:
                defined.add(found[1])
        debt += [(where, name) for where, name in declared if name not in defined]
    return sorted(debt)


def extern_c_functions(text: str, source: _Source) -> list[tuple[int, str]]:
    """(1-based line, name) of each function a header declares under `extern "C"` (header_extern_c judges them
    against the unit that defines each: C linkage is right for a C unit's functions, not a C++ unit's)."""
    out = []
    for lead, head, body, _ in _extern_c_heads(text, source.code):
        if body or _top_level(head, "="):
            continue
        for piece in _declarators(head):
            found = _declared(piece)
            if found and found[1]:
                out.append((source.line(lead), found[0]))
    return out


def extern_c_definitions(text: str) -> set[str]:
    """Names of the functions a source file defines under `extern "C"` (a body after `extern "C"`, or inside an
    `extern "C" { }` block): the definition itself gives them C linkage, whatever the file is called. A definition
    that only takes C linkage from an earlier `extern "C"` prototype (a header) is not one of them."""
    if "extern" not in text:
        return set()
    source = _Source(text)
    out = set()
    for _, head, body, _ in _extern_c_heads(text, source.code):
        found = _declared(head) if body else None
        if found and found[1]:
            out.add(found[0])
    return out


_MACRO_NAME = re.compile(r"[A-Z][A-Z0-9_]*")   # MACRO(...) at file scope is an invocation, not a prototype


def _file_scope(text: str, code: str, start: int, stop: int, under_c: bool,
                out: list[tuple[int, int, bool, bool]]) -> None:
    """(begin, end, has a body, under extern "C") of each declaration and definition at file scope, inside
    namespaces and extern "C" blocks too. A class body or an initializer stays part of its declaration."""
    from .cxx import _matching
    begin = index = start
    depth = 0
    while index < stop:
        found = _PUNCTUATION.search(code, index, stop)
        if found is None:
            break
        at, c = found.start(), found[0]
        index = at + 1
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= depth > 0
        elif depth:
            continue
        elif c == ";":
            out.append((begin, at, False, under_c))
            begin = index
        else:
            close = _matching(code, at)
            head = code[begin:at]
            lead = begin + len(head) - len(head.lstrip())
            if re.fullmatch(r"\s*extern\s*", head):   # extern "C" { (its string blanked)
                _file_scope(text, code, at + 1, close, under_c or bool(_EXTERN_C.match(text, lead)), out)
                begin = index = close + 1
            elif re.fullmatch(r"\s*(?:inline\s+)?namespace\b[\w\s:]*", head):
                _file_scope(text, code, at + 1, close, under_c, out)
                begin = index = close + 1
            elif _top_level(head, "=") or "(" not in head:
                index = close + 1
            else:
                out.append((begin, close + 1, True, under_c))
                begin = index = close + 1


def _unbraced(head: str) -> str:
    """head with every {...} (a class body, an initializer) replaced by spaces."""
    out, depth = [], 0
    for c in head:
        depth += c == "{"
        out.append(" " if depth else c)
        depth -= c == "}" and depth > 0
    return "".join(out)


def local_decl_debt(text: str, source: _Source | None = None) -> tuple[list[tuple[int, str]], set[str]]:
    """(1-based line, declaration) of each prototype or `extern` at file scope of a source file, outside
    `extern "C"` (extern_c judges those), that names nothing the file defines: it belongs in the header of the
    file that defines it, which this file should include. Also the names the file defines (its functions and its
    data at file scope)."""
    from .cxx import _NOT_A_NAME
    source = source or _Source(text)
    code = source.code
    items: list[tuple[int, int, bool, bool]] = []
    _file_scope(text, code, 0, len(code), False, items)
    defined = {d.name.split("::")[-1] for d in source.defs}
    declared = []
    for begin, end, body, under_c in items:
        if body:
            continue
        head = _unbraced(_drop_attributes(code[begin:end]))
        lead = begin + len(head) - len(head.lstrip())
        if not head.strip() or _NOT_DECLARED.match(head):
            continue
        single_c = bool(_EXTERN_C.match(text, lead))
        extern = bool(re.match(r"\s*extern\b", head))
        internal = bool(re.match(r"\s*(?:static|inline)\b", head))
        commas = _top_level(head, ",")
        for a, b in zip([0, *(i + 1 for i in commas)], [*commas, len(head)]):
            piece = head[a:b]
            initialized = _top_level(piece, "=")
            found = _declared(piece[:initialized[0]] if initialized else piece)
            if found is None or found[0] in _NOT_A_NAME or _MACRO_NAME.fullmatch(found[0]):
                continue
            name, function = found
            # A qualified name outside its class or namespace can only be defined there (C++ allows no prototype of
            # `X::f` and no `extern` of `X::v` outside X): `T X::v("x", &y);` is a static member direct-initialized.
            qualified = bool(re.search(r"::\s*" + re.escape(name) + r"\s*(?:\(|\[|$)", piece))
            direct = function and not extern and _direct_initialized(piece, name)
            if initialized or qualified or direct or not (function or extern):
                defined.add(name)
            elif not (under_c or single_c or (function and internal)):
                declared.append((lead, name, " ".join(head.split())[:80]))
    if not declared:
        return [], defined
    return [(source.line(lead), found) for lead, name, found in declared if name not in defined], defined


_LITERAL_OR_COMMENT = re.compile(r'R"(?P<d>[^ ()\\\t\r\n]{0,16})\(.*?\)(?P=d)"|"(?:\\.|[^"\\\n])*"|'
                                 r"'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*.*?\*/", re.S)
_ADDRESS = re.compile(r"\b(?:0[xX])?(8[0-5][0-9A-Fa-f]{6})\b")
_UNIT_ADDRESS = re.compile(r"_(8[0-5][0-9A-Fa-f]{6})")
_COMMENT_PLACEHOLDER = re.compile(r"\b(?:fn|lbl|sub|FUN|DAT|func|loc)_[0-9A-Fa-f]{6,8}\b|\w__sub_[0-9A-Fa-f]{6,8}\b")


def address_comments(text: str, image: tuple[int, int] | None) -> list[tuple[int, str]]:
    """(1-based line, comment) of each comment that names an address in the executable's image (`image_range`) or
    a placeholder name (fn_80123456): where code came from belongs in history, what it is belongs in its name.
    Other 0x8xxxxxxx values (masks, OS globals, heap addresses) are not code or data addresses; without an image
    only placeholders are read."""
    out, line = [], None
    for match in _LITERAL_OR_COMMENT.finditer(text):
        if match[0][0] != "/":
            continue
        address = next((a for a in _ADDRESS.finditer(match[0]) if image[0] <= int(a[1], 16) < image[1]),
                       None) if image else None
        placeholder = _COMMENT_PLACEHOLDER.search(match[0])
        if address or placeholder:
            line = line or _line_index(text)
            at = min(m.start() for m in (address, placeholder) if m)
            out.append((line(match.start() + at), " ".join(match[0].split())[:80]))
    return out


def string_casts(text: str) -> list[tuple[int, str]]:
    """(1-based line, cast with its literal) of each string literal cast to an integer type. Read on the text with
    comments and the insides of literals blanked (offsets kept), so `"(u32)"` inside a string is no cast."""
    if '"' not in text:
        return []
    kept = _LITERAL_OR_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0][0] == "/" else
                                   m[0][0] + re.sub(r"[^\n]", " ", m[0][1:-1]) + m[0][-1], text)
    found = list(_DEFAULTS["string_cast"].regex.finditer(kept))
    if not found:
        return []
    line = _line_index(kept)
    return [(line(m.start()), " ".join((_STRING_CAST.match(text, m.start()) or m)[0].split())[:80]) for m in found]


def address_unit(rel: str, image: tuple[int, int] | None) -> list[tuple[int, str]]:
    """A source file named after an address of the image: a fragment that is not in its real unit yet."""
    path = Path(rel)
    if image and any(image[0] <= int(m[1], 16) < image[1] for m in _UNIT_ADDRESS.finditer(path.stem)):
        return [(1, path.name)]
    return []


_UNIT_SUFFIXES = {".c", ".cc", ".cp", ".cpp", ".cxx"}


def misplaced_units(paths: Iterable[str]) -> dict[str, list[tuple[int, str, str]]]:
    """misplaced_unit by file: a unit in a folder named unk (not sorted yet) and a header there that no unit is
    named after, a unit whose header (the one header with its name) is in another folder, and a unit named as a
    part of a family (Family_Part, or FamilyPart where the family name has two words or more) whose family unit is
    in another folder that is not a parent of this one. Folders are compared under the top folder (src/ and
    include/, which mirror each other)."""
    paths = list(paths)
    folder = lambda rel: "/".join(Path(rel).parent.parts[1:])
    units = [rel for rel in paths if Path(rel).suffix.lower() in _UNIT_SUFFIXES]
    headers = collections.defaultdict(list)
    for rel in paths:
        if Path(rel).suffix.lower() in HEADER_SUFFIXES:
            headers[Path(rel).stem].append(rel)
    families = collections.defaultdict(set)
    for rel in units:
        families[Path(rel).stem].add(folder(rel))
    out = collections.defaultdict(list)
    for stem, found in headers.items():   # a header no unit is named after counts on its own (one move fixes both)
        for rel in found:
            if "unk" in Path(rel).parts and stem not in families:
                out[rel].append((1, "misplaced_unit", f"{Path(rel).name} (in unk)"))
    for rel in units:
        here, stem, name = folder(rel), Path(rel).stem, Path(rel).name
        own = headers.get(stem, [])
        if "unk" in Path(rel).parts:
            out[rel].append((1, "misplaced_unit", f"{name} (in unk)"))
        elif len(own) == 1 and folder(own[0]) != here:
            out[rel].append((1, "misplaced_unit", f"{name} (header in {folder(own[0])})"))
        elif family := _family(stem, families):
            if here not in families[family] and not any(here.startswith(f + "/") for f in families[family]):
                out[rel].append((1, "misplaced_unit", f"{name} ({family} in {min(families[family])})"))
    return out


def _family(stem: str, families: Container[str]) -> str | None:
    """The longest unit name that stem extends at a word boundary (Family_Part, FamilyPart), when it has two words
    or more after a class prefix T."""
    for cut in range(len(stem) - 1, 2, -1):
        if not (stem[cut] == "_" or (stem[cut].isupper() and stem[cut - 1].islower())):
            continue
        family = stem[:cut]
        if len(re.findall(r"[A-Z][a-z0-9]+", family[1:] if family.startswith("T") else family)) < 2:
            return None
        if family in families:
            return family
    return None


_CLASS_BODY = re.compile(r"\b(typedef\s+)?(class|struct|union)\b\s*(?:([A-Za-z_]\w*)\s*)?(?:final\s*)?"
                         r"(?::(?!:)\s*[^{};]*)?\{")
_HAS_CLASS = re.compile(r"\b(?:class|struct|union)\b")


def class_bodies(code: str) -> list[tuple[int, str, str]]:
    """(offset, keyword, name) of each class body in blanked source not nested in another one, named by its tag
    or, for an anonymous one, by its typedef. Anonymous bodies without a typedef (one variable's type) are left
    out."""
    from .cxx import _matching
    out, outer_end = [], -1
    for match in _CLASS_BODY.finditer(code):
        brace = match.end() - 1
        if brace < outer_end or code[max(0, match.start() - 12):match.start()].rstrip().endswith("enum"):
            continue
        outer_end = _matching(code, brace)
        name = match[3]
        if not name and match[1]:
            typedef = re.match(r"\s*([A-Za-z_]\w*)\s*[;,\[]", code[outer_end + 1:outer_end + 200])
            name = typedef and typedef[1]
        if name:
            out.append((match.start(), match[2], name))
    return out


def local_classes(rel: str, source: _Source) -> list[tuple[int, str]]:
    """(line, class) of each class a C++ source file declares instead of a header. C files are left out: C code
    keeps a struct only one file uses in that file."""
    if Path(rel).suffix.lower() not in CPP_SUFFIXES:
        return []
    return [(source.line(offset), f"{keyword} {name}") for offset, keyword, name in source.bodies]


# Slipped decompiler shapes: what a byte match lets through that is still the decompiler's or the permuter's.

def _normal(found: str) -> str:
    return " ".join(found.split())[:80]


def _inside(spans: list[tuple[int, int]]):
    """offset -> whether it falls strictly inside one of the (sorted, disjoint) spans."""
    opens = [a for a, _ in spans]

    def test(offset: int) -> bool:
        index = bisect.bisect_left(opens, offset) - 1
        return index >= 0 and offset < spans[index][1]
    return test


def _outermost(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """The spans not inside another, sorted."""
    out: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if not out or a >= out[-1][1]:
            out.append((a, b))
    return out


def _in_bodies(source: _Source):
    return _inside(_outermost(d.span for d in source.defs))


_ADDRESS_IDENT = re.compile(r"\b[A-Za-z_]\w*?_(8[0-5][0-9A-Fa-f]{6})(?![0-9A-Fa-f])\w*\b")
_ADDRESS_NAMED = ("data_label", "function_placeholder", "address_type", "address_in_name")


def address_idents(source: _Source, image: tuple[int, int] | None) -> list[tuple[int, str]]:
    """(line, identifier) of each identifier holding an address of the image that the address-named checks
    (data, functions, types, names built on an address) do not count. Include guards (`..._H`) are skipped: they
    follow the header's name, which address_unit counts."""
    if not image:
        return []
    kept = source.kept
    found = [m for m in _ADDRESS_IDENT.finditer(kept)
             if image[0] <= int(m[1], 16) < image[1] and not m[0].endswith(("_H", "_H_"))]
    if not found:
        return []
    spans = sorted(m.span() for key in _ADDRESS_NAMED for m in source.matches(_DEFAULTS[key]))
    ends = list(itertools.accumulate((b for _, b in spans), max))
    starts = [a for a, _ in spans]
    line = _line_index(kept)
    out = []
    for m in found:
        index = bisect.bisect_left(starts, m.end()) - 1   # spans starting before the match ends
        if index >= 0 and ends[index] > m.start():
            continue
        out.append((line(m.start()), m[0][:80]))
    return out


_PAD_ACCESS = re.compile(r"(?:->|\.)\s*(?:m_)?pad_?(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{1,4}\b"
                         r"|(?<![\w.>])(?:m_)?pad_?(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{1,4}\s*(?:\[[^\]]*\]\s*)*"
                         r"(?:[-+*/|&^]?=(?!=)|\+\+|--)")


def pad_accesses(source: _Source) -> list[tuple[int, str]]:
    """(line, access) of each padding field a function body reads or writes: the field has a meaning."""
    code = source.code
    found = list(_PAD_ACCESS.finditer(code)) if "pad" in code else []
    if not found:
        return []
    inside = _in_bodies(source)
    return [(source.line(m.start()), _normal(m[0])) for m in found if inside(m.start())]


_SELF_PARAM = re.compile(r"[(,]\s*(?:const\s+)?[A-Za-z_][\w:]*\s*\*\s*(?:const\s+)?self\s*[,)]"
                         r"|\b[A-Za-z_][\w:]*\s*\*\s*(?!" + _SELF_THIS + r")self\s*=(?!\s*" + _THIS_INIT + r")")


# (T *)value: a name or a member chain, bare or in parentheses, that is the whole operand (not called, indexed,
# followed by -> or ., or by pointer arithmetic)
_CAST_OF = re.compile(r"\(\s*(?:const\s+)?((?:(?:struct|class|union)\s+)?[A-Za-z_][\w:]*)\s*(\*+)\s*(?:const\s*)?\)\s*"
                      r"(\(\s*)?(?<![\w.>])((?>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*))(?(3)\s*\))"
                      r"(?!\s*(?:[\w(\[.:]|->|[-+](?![-+=>])))")
_BYTE_POINTEE = {"void", "u8", "s8", "char", "uint8_t", "int8_t", "byte"}


def repeat_casts(source: _Source) -> list[tuple[int, str]]:
    """(line, cast) of each cast of one name or member chain to one pointer type that a function body makes more
    than once: the value is declared as one type and used as another. Casts of this (this_cast), to byte and void
    pointers (raw_offset and offset_cast count their arithmetic) and of call results are left out."""
    code = source.code
    out = []
    for start, stop in _outermost(d.span for d in source.defs if d.span[1] > d.span[0]):
        seen = collections.defaultdict(list)
        for match in _CAST_OF.finditer(code, start, stop):
            pointee = re.sub(r"\b(?:struct|class|union)\s+", "", match[1])
            value = re.sub(r"\s+", "", match[4])
            if pointee not in _BYTE_POINTEE and not re.match(r"(?:this|NULL|nullptr)\b", value):
                seen[f"({pointee} {match[2]}){value}"].append(match.start())
        out += [(source.line(at), cast) for cast, offsets in seen.items() if len(offsets) > 1 for at in offsets]
    return sorted(out)


def self_params(rel: str, source: _Source) -> list[tuple[int, str]]:
    """(line, declaration) of each `self` receiver in a C++ file: a member written as a C function."""
    if Path(rel).suffix.lower() not in CXX_FILES or "self" not in source.text:
        return []
    kept = source.kept
    found = list(_SELF_PARAM.finditer(kept))
    if not found:
        return []
    line = _line_index(kept)
    return [(line(m.start()), _normal(m[0])) for m in found]


_SCALAR = (r"(?:(?:unsigned|signed)\s+)?(?:u8|s8|u16|s16|u32|s32|u64|s64|f32|f64|uaddr|saddr|int|char|short|long|"
           r"float|double|bool|BOOL|uintptr_t|intptr_t|size_t|unsigned|signed|void|vu8|vu16|vu32|vs32)")
_SCALAR_NAME = re.compile(_SCALAR + r"$")
# no r0-r2: under the PowerPC EABI r0 is scratch, r1 the stack pointer and r2 the SDA2 base, never a named local
_REGISTER = re.compile(r"\b(?:f(?:[0-9]|[12][0-9]|3[01])|r(?:[3-9]|[12][0-9]|3[01]))\b")
_TYPE_BEFORE = re.compile(r"\b(?:" + _SCALAR + r"|const|struct|class|[A-Z]\w*|[a-z]\w*_t)\s*[\*&]*\s*$")
_COMMA_BEFORE = re.compile(r",\s*[\*&]*\s*$")
_NOT_DECLARATOR = re.compile(r"\b(?:return|case|goto)\s*$")
_DECLARATION = re.compile(r"\s*(?:(?:static|const|register|volatile)\s+)*(?:" + _SCALAR + r"|[A-Z]\w*)\b[^();]*$")
_ASM_LINE = re.compile(r"^\s*(?!" + _SCALAR + r"\s)[a-z_][a-z0-9_]*\.?\s+[rf]\d+\s*,")   # fmr f30, f31
_ASM_BLOCK = re.compile(r"\basm\b[^;{]*\{")


def register_names(text: str, source: _Source) -> list[tuple[int, str]]:
    """(line, declaration) of each local or parameter declared with a register's name (r3, f31) outside assembly:
    where m2c saw the value live, not what it is. Fields are left out (u16 f4; often names its offset)."""
    from .cxx import _matching
    code = source.code
    found = list(_REGISTER.finditer(code))
    if not found:
        return []
    defs = source.defs
    in_scope = _inside(_outermost([d.span for d in defs] + [d.parens for d in defs + source.prototypes]))
    asm: list[tuple[int, int]] = []
    for match in _ASM_BLOCK.finditer(code):
        if not asm or match.start() >= asm[-1][1]:
            asm.append((match.start(), _matching(code, match.end() - 1)))
    in_asm = _inside(asm)
    lines = text.split("\n")
    out = []
    for m in found:
        before = code[max(0, m.start() - 60):m.start()]
        if not in_scope(m.start()) or in_asm(m.start()) or _NOT_DECLARATOR.search(before):
            continue
        if not _TYPE_BEFORE.search(before):
            # `f32 f30, f31;`: a comma counts only in a declaration statement
            start = max(code.rfind(c, 0, m.start()) for c in ";{}") + 1
            if not (_COMMA_BEFORE.search(before) and _DECLARATION.match(code, start, m.start())
                    and _DECLARATION.match(code[start:m.start()])):
                continue
        number = source.line(m.start())
        if _ASM_LINE.search(lines[number - 1]):
            continue
        out.append((number, _normal(lines[number - 1])))
    return out


_SIZE_ASSERT = re.compile(r"\btypedef\s+(?:char|int|u8|s8)\s+\w+\s*\[\s*\(?\s*[^;\]]*?\?\s*1\s*:\s*-\s*1\s*\)?\s*\]")


def _word(c: str) -> bool:
    return c.isalnum() or c == "_"


_SELF_ASSIGNED = re.compile(r"=\s*([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\[\s*\w+\s*\])*)\s*;")
_CONSTANT_TEST = re.compile(r"if\s*\(\s*(?:0|1|true|false|TRUE|FALSE)\s*\)|while\s*\(\s*(?:0|false|FALSE)\s*\)")


def no_ops(source: _Source) -> list[tuple[int, str]]:
    """(line, statement) of each no-op: `x = x;`, `if (1)`, `while (0)` (a decompiler's or permuter's shape), and an
    empty `extern "C" {}`."""
    code = source.code
    out = []
    for m in _SELF_ASSIGNED.finditer(code):
        end = m.start()
        while end and code[end - 1].isspace():
            end -= 1
        start = end - len(m[1])
        if start >= 0 and code[start:end] == m[1] and \
                not (start and (_word(code[start - 1]) or code[start - 1] in ".>*")):
            out.append((start, _normal(code[start:m.end()])))
    for m in _CONSTANT_TEST.finditer(code):
        if not (m.start() and _word(code[m.start() - 1])):
            out.append((m.start(), _normal(m[0])))
    found = [(source.line(at), text) for at, text in sorted(out)]
    if "extern" in code:
        kept = source.kept
        line = _line_index(kept)
        found += [(line(m.start()), 'extern "C" {}') for m in _EMPTY_EXTERN.finditer(kept)]
    return found


_EMPTY_EXTERN = re.compile(r'\bextern\s+"[^"\n]*"\s*\{\s*\}')


_TYPE_WORDS = r"(?:(?:unsigned|signed|long|short)\s+)*[A-Za-z_][\w:]*"
# a declaration of one variable: [qualifiers] type [*...] name, then = ; , ) or [
_VAR_DECL = re.compile(r"(?:(?<=[;{}(,])|^)\s*(?:(?:const|volatile|static|register|struct|class|union)\s+)*"
                       r"(" + _TYPE_WORDS + r")(\s+|\s*(?:\*\s*(?:const\b\s*)?)+)([A-Za-z_]\w*)\s*(?=[=;,)\[])", re.M)
_NOT_TYPE = {"return", "goto", "delete", "case", "else", "new", "throw", "typedef", "using", "namespace", "sizeof",
             "do", "if", "while", "for", "switch", "operator", "public", "private", "protected", "virtual", "inline",
             "friend", "template", "typename", "explicit", "default", "extern", "enum", "const", "volatile"}
# (T *)x, (T *)&x, (T)(x), (T *)&a->b.c: a cast whose whole operand is a name, its address, or a member's address
_VAR_CAST = re.compile(r"(?<![\w)\]])\(\s*(?:(?:const|volatile)\s+)*(?:(?:struct|class|union)\s+)?(" + _TYPE_WORDS
                       + r")\s*((?:\*\s*(?:const\b\s*)?)*)\)\s*(\()?\s*(&\s*)?(this|[A-Za-z_]\w*)"
                       r"((?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\[\]]*\])*)\s*(?(3)\))"
                       r"(?!\s*(?:\(|\[|->|\.(?!\.)|::|\+\+|--))")
# a binary + - * / % & | ^ << >> next to an operand (not -> -- ++ && || or a unary & * after an operator)
_ARITH_AFTER = re.compile(r"\s*(?:[+*/%^]|-(?![->])|&(?!&)|\|(?!\|)|<<|>>)(?!=)")
_ARITH_BEFORE = re.compile(r"(?:[\w)\]]\s*(?:[+*/%^]|-|&|\|)|<<|>>)\s*\(?\s*$")
_INDEXED = re.compile(r"\s*\)\s*\[")
_INT_NAMES = {"saddr", "uaddr", "u32", "s32", "uintptr_t", "intptr_t", "int", "long", "unsigned", "unsigned int",
              "unsigned long", "signed int", "signed long"}
_BYTE_TYPES = {"void", "u8", "s8", "char", "unsigned char", "signed char", "uint8_t", "int8_t", "byte"}


@dataclass(frozen=True)
class TypedCast:
    offset: int        # of the cast in blank(text)
    cast: str          # the type cast to, less qualifiers and its pointers: TWidget
    depth: int         # its pointer depth
    address: bool      # the operand is &name...
    name: str          # the operand's variable (this for this)
    member: bool       # the operand goes on to a member or element (&a->b)
    declared: str      # the variable's declared type ("" when unknown)
    declared_depth: int
    declared_at: int   # offset of the variable's declaration (-1 when unknown)
    text: str
    array: bool = False   # the variable is an array of declared_depth pointers
    arithmetic: bool = False   # the cast is an operand of + - * / % & | ^ << >>
    indexed: bool = False      # ((T *)x)[i]


_FOR_OPEN = re.compile(r"\bfor\s*\($")


def _declarations(code: str, start: int, end: int, lists: tuple = ()) -> dict[str, tuple[str, int, int, bool]]:
    """name -> (type, pointer depth, offset, array) of the variables declared between start and end: statements, and
    after a ( or , only in a parameter list (lists: their parenthesis offsets) or a for. A name declared as two types
    is dropped."""
    out: dict[str, tuple[str, int, int, bool] | None] = {}
    chunk = code[start:end]
    for match in _VAR_DECL.finditer(chunk):
        kind = " ".join(match[1].split())
        if kind in _NOT_TYPE or kind.split()[0] in _NOT_TYPE or match[3] in _NOT_TYPE:
            continue
        at = start + match.start()
        lead = code[at - 1] if at else ";"
        if lead in "(," and not any(a < at <= b for a, b in lists) \
                and not _FOR_OPEN.search(code, max(0, at - 8), at):
            continue
        array = chunk[match.end():match.end() + 1] == "["
        found = (kind, match[2].count("*"), start + match.start(3), array)
        if match[3] in out and (out[match[3]] is None or out[match[3]][:2] != found[:2]
                                or out[match[3]][3] != array):
            out[match[3]] = None
        elif match[3] not in out:
            out[match[3]] = found
    return {name: found for name, found in out.items() if found}


def _global_decls(code: str) -> dict[str, tuple[str, int, int, bool]]:
    """Variables declared at file scope (outside every body and brace), as _declarations()."""
    depth, outside, at = 0, [], 0
    for index, c in enumerate(code):
        if c == "{":
            if depth == 0:
                outside.append((at, index))
            depth += 1
        elif c == "}":
            depth = max(depth - 1, 0)
            if depth == 0:
                at = index + 1
    outside.append((at, len(code)))
    out: dict[str, tuple[str, int, int, bool] | None] = {}
    for start, end in outside:
        for name, found in _declarations(code, start, end).items():
            if name in out and (out[name] is None or out[name][:2] != found[:2] or out[name][3] != found[3]):
                out[name] = None
            elif name not in out:
                out[name] = found
    return {name: found for name, found in out.items() if found}


def typed_casts(source: _Source) -> list[TypedCast]:
    """Each cast in a function body whose operand is a variable (or its address, or a member's address), with the
    variable's declared type: its parameter or local declaration, else the file's. Found once per file."""
    if source._typed is not None:
        return source._typed
    code, out = source.code, []
    defs = [d for d in source.defs if d.span[1] > d.span[0]]
    if defs and "(" in code:
        globals_ = _global_decls(code)
        lists = tuple(d.parens for d in defs if d.parens[1] > d.parens[0])
        for start, stop in _outermost((d.parens[0], d.span[1]) for d in defs if d.parens[1] > d.parens[0]):
            local = _declarations(code, start, stop, lists)
            for match in _VAR_CAST.finditer(code, start, stop):
                before = code[max(start, match.start() - 8):match.start()]
                if re.search(r"\b(?:if|while|for|switch|return|sizeof)\s*$", before):
                    continue
                cast = re.sub(r"^(?:struct|class|union)\s+", "", " ".join(match[1].split()))
                if cast in _NOT_TYPE:
                    continue
                name = match[5]
                kind, depth, at, array = local.get(name) or globals_.get(name) or ("", 0, -1, False)
                arithmetic = bool(_ARITH_AFTER.match(code, match.end()) or _ARITH_BEFORE.search(code, start, match.start()))
                indexed = bool(_INDEXED.match(code, match.end())) and code[:match.start()].rstrip().endswith("(")
                out.append(TypedCast(match.start(), cast, match[2].count("*"), bool(match[4]), name,
                                     bool(match[6].strip()), kind, depth, at, _normal(match[0]), array, arithmetic,
                                     indexed))
    source._typed = out
    return out


def redundant_casts(source: _Source) -> list[tuple[int, str]]:
    """(line, cast) of each cast of a variable, or of its address, to the type it already has: `(T *)&t` for `T t`,
    `(T)t` for `T t`. A cast that changes nothing is left from a decompiler or from a retyping."""
    code = source.code
    return [(source.line(c.offset), c.text) for c in typed_casts(source)
            if c.declared and not c.member and c.name != "this" and c.cast == c.declared
            and (c.depth == c.declared_depth + c.address or (c.array and c.depth == c.declared_depth + 1))
            and not (c.depth and _pointee_qualifiers(code[_declaration_start(code, c.declared_at):c.declared_at])
                     - _pointee_qualifiers(c.text[:c.text.index(")")]))]


_QUALIFIER = re.compile(r"\b(const|volatile)\b")


def _pointee_qualifiers(text: str) -> set[str]:
    """The const and volatile of what a declaration's or a cast's pointer points to: before its last *, or all of
    it when it has none (`const T t`, whose address is a `const T *`)."""
    star = text.rfind("*")
    return set(_QUALIFIER.findall(text[:star] if star >= 0 else text))


def _declaration_start(code: str, at: int) -> int:
    """Offset where the declaration of the name at `at` begins: after the ; { } ( or , before it."""
    return max(code.rfind(mark, 0, at) for mark in ";{}(,") + 1


_CONST_VOID = re.compile(r"\bconst\s+void\s*\*\s*(?:const\s+)?$")   # a read-only buffer of any type


def void_values(source: _Source, virtuals: "Virtuals | None" = None) -> list[tuple[int, str]]:
    """(line, declaration) of each `void *` parameter or local, once, that its function casts to a pointer to some
    other type (not a byte or void pointer): the variable has that type. `const void *` stays, a read-only buffer of
    any type. So do a callback's parameters and an override's: a base class's virtual declares that parameter
    `void *` (judged on this file's classes and those of `virtuals`, the tree's), so its overrides cannot choose."""
    seen, code, callbacks, own = {}, source.code, None, None
    for c in typed_casts(source):
        if c.declared == "void" and c.declared_depth == 1 and not c.address and not c.member and c.depth \
                and c.cast not in _BYTE_TYPES and c.declared_at >= 0 and c.declared_at not in seen \
                and not _CONST_VOID.search(code, max(0, c.declared_at - 40), c.declared_at):
            if callbacks is None:
                values = _values(code)
                callbacks = [d.parens for d in source.defs if d.span[1] > d.span[0] and _passed_as_value(d.name, values)]
            if any(start < c.declared_at < stop for start, stop in callbacks):
                continue
            owner = next((d for d in source.defs if d.span[1] > d.span[0] and d.parens[0] < c.declared_at < d.parens[1]),
                         None)
            if owner is not None and "::" in owner.qualified:
                own = own or Virtuals({"": source.text})
                klass, method = owner.qualified.rsplit("::", 1)
                index = _top_level_commas(code[owner.parens[0] + 1:c.declared_at])
                if own.fixed(klass, method, index) or (virtuals is not None and virtuals.fixed(klass, method, index)):
                    continue
            seen[c.declared_at] = f"void *{c.name}"
    return [(source.line(at), text) for at, text in sorted(seen.items())]


def _top_level_commas(text: str) -> int:
    """How many commas `text` has outside parentheses, brackets and angle brackets: the index of the parameter it
    leads up to."""
    depth, count = 0, 0
    for char in text:
        if char in "(<[":
            depth += 1
        elif char in ")>]" and depth:
            depth -= 1
        elif char == "," and not depth:
            count += 1
    return count


def _top_level_split(text: str) -> list[str]:
    """`text` split at the commas outside parentheses, brackets and angle brackets."""
    parts, depth, start = [], 0, 0
    for index, char in enumerate(text):
        if char in "(<[":
            depth += 1
        elif char in ")>]" and depth:
            depth -= 1
        elif char == "," and not depth:
            parts.append(text[start:index])
            start = index + 1
    return parts + [text[start:]]


_VOID_PARAM = re.compile(r"\s*(?:volatile\s+)?void\s*\*\s*(?:const\b\s*)?(?:[A-Za-z_]\w*)?\s*(?:=.*)?", re.S)
_TEMPLATE_ARGS = re.compile(r"<[^<>]*>")
_PURE = re.compile(r"(\)\s*(?:(?:const|volatile|noexcept|override|final)\b\s*|&{1,2}\s*)*)(=\s*0)(?=\s*;)")


def _bare_type(name: str) -> str:
    """A class name as written without template arguments, a leading `::` or surrounding space."""
    name = name.strip()
    while "<" in name and _TEMPLATE_ARGS.search(name):
        name = _TEMPLATE_ARGS.sub("", name)
    return re.sub(r"\s+", "", name).lstrip(":")


@dataclass(frozen=True)
class _Member:
    virtual: bool                # declared `virtual`
    override: bool               # declared `override` or `final`
    voids: frozenset[int]        # indexes of its `void *` parameters


class Virtuals:
    """The classes some texts declare (name with its namespaces and outer classes, its bases as written) and the
    member functions each declares in its body: whether `virtual`, `override` or `final`, and which parameters are
    `void *`. Read on first use, from a {path: text} mapping or a function giving one."""

    def __init__(self, texts):
        self._texts = texts
        self._classes: dict[str, list[str]] | None = None
        self._members: dict[str, dict[str, list[_Member]]] = collections.defaultdict(dict)

    def _load(self) -> None:
        from .cxx import blank, scan
        self._classes = {}
        texts = self._texts() if callable(self._texts) else self._texts
        for text in (texts.values() if hasattr(texts, "values") else (t for _, t in texts)):
            if "(" not in text or not ("class" in text or "struct" in text):
                continue
            # a pure virtual's `= 0` blanked (same length), so it reads as the declaration it is
            code = _PURE.sub(lambda m: m[1] + " " * len(m[2]), blank(text))
            prototypes: list = []
            defs, blocks = scan(text, code, prototypes)
            for block in blocks:
                if block.kind == "class" and block.name:
                    bases = [_bare_type(re.sub(r"\b(?:public|private|protected|virtual)\b", "", base))
                             for base in _top_level_split(block.bases)] if block.bases else []
                    self._classes.setdefault(block.name, [b for b in bases if b])
            for found in [*defs, *prototypes]:
                if not found.in_class or not found.scope:
                    continue
                start = max(code.rfind(mark, 0, found.parens[0]) for mark in ";{}") + 1
                after = code[found.parens[1] + 1:found.span[0]]
                params = code[found.parens[0] + 1:found.parens[1]]
                voids = frozenset(i for i, param in enumerate(_top_level_split(params)) if _VOID_PARAM.fullmatch(param))
                member = _Member(bool(re.search(r"\bvirtual\b", code[start:found.parens[0]])),
                                 bool(re.search(r"\b(?:override|final)\b", after)), voids)
                self._members[found.scope].setdefault(found.name, []).append(member)

    def _resolve(self, name: str, scope: str) -> str | None:
        """The class `name` means where `scope` (namespaces and classes joined by ::) writes it: the innermost
        enclosing scope that has it, else the only class of that name."""
        name = _bare_type(name)
        parts = [p for p in scope.split("::") if p]
        for depth in range(len(parts), -1, -1):
            key = "::".join(parts[:depth] + [name])
            if key in self._classes:
                return key
        tail = [key for key in self._classes if key.endswith("::" + name)]
        return tail[0] if len(tail) == 1 else None

    def _scope_of(self, key: str) -> str:
        return key.rsplit("::", 1)[0] if "::" in key else ""

    def _declares_virtual(self, key: str, method: str, index: int, seen: set[str]) -> bool:
        """Whether class `key` or a base of it declares `method` virtual with a `void *` parameter at `index`."""
        if key in seen:
            return False
        seen.add(key)
        mine = [m for m in self._members.get(key, {}).get(method, []) if index in m.voids]
        if any(m.virtual or m.override for m in mine):
            return True
        return any(base is not None and self._declares_virtual(base, method, index, seen)
                   for base in (self._resolve(b, self._scope_of(key)) for b in self._classes.get(key, [])))

    def fixed(self, owner: str, method: str, index: int) -> bool:
        """Whether the parameter at `index` of member `method` of class `owner` (as a definition qualifies it) is a
        `void *` its class declares and a base class's virtual fixes: declared `override`/`final`, or the same
        member with a `void *` there is virtual in a base."""
        if self._classes is None:
            self._load()
        owner = _bare_type(owner)
        key = self._resolve(owner.rsplit("::", 1)[-1], self._scope_of(owner))
        if key is None:
            return False
        mine = [m for m in self._members.get(key, {}).get(_bare_type(method), []) if index in m.voids]
        if not mine:
            return False
        if any(m.override for m in mine):
            return True
        return any(base is not None and self._declares_virtual(base, _bare_type(method), index, {key})
                   for base in (self._resolve(b, self._scope_of(key)) for b in self._classes.get(key, [])))


_VALUE_NAME = re.compile(r"(?<![\w.>~])(?:\w+::)*([A-Za-z_]\w*)\b(?!\s*[(*&\w])")


def _values(code: str) -> set[str]:
    """Names used as values in code, other than right after a cast: `qsort(.., compare)`, `= handler;`. A
    function so used is a callback, whose signature its caller fixes; `(void *)f` in a table fixes nothing."""
    out = set()
    for match in _VALUE_NAME.finditer(code):
        at = match.start() - 1
        while at >= 0 and code[at] in " \t\n":
            at -= 1
        if at < 0 or code[at] != ")":
            out.add(match[1])
    return out


def _passed_as_value(name: str, values: set[str]) -> bool:
    """Whether the function `name` (not a constructor, destructor or operator) is used as a value (_values)."""
    parts = name.split("::")
    bare = parts[-1]
    return not (bare.startswith(("~", "operator")) or len(parts) > 1 and parts[-2] == bare) and bare in values


def pointers_as_int(source: _Source) -> list[tuple[int, str]]:
    """(line, cast) of each address, pointer variable or this cast to an integer: `(saddr)&pos`, `(u32)widget`."""
    return [(source.line(c.offset), c.text) for c in typed_casts(source)
            if not c.depth and c.cast in _INT_NAMES and not c.arithmetic
            and (c.address or ((c.name == "this" or c.declared_depth or c.array) and not c.member))]


def scalar_views(source: _Source) -> list[tuple[int, str]]:
    """(line, cast) of each object read as an array of scalars: `((s16 *)this)[9]`, `((u32 *)widget)[i]` for a
    pointer to a class or struct."""
    return [(source.line(c.offset), c.text) for c in typed_casts(source)
            if c.indexed and c.depth == 1 and _SCALAR_NAME.match(c.cast) and not c.member and not c.address
            and (c.name == "this" or (c.declared_depth == 1 and not c.array and c.declared
                                      and not _SCALAR_NAME.match(c.declared)))]


_VOID_CAST = re.compile(r"\(\s*(?:const\s+)?void\s*\*\s*\)\s*(?!\s|0\b|NULL\b|\)|,)")
_NOT_CALL = {"if", "while", "switch", "return", "sizeof", "for", "do", "else", "case"}


def void_args(source: _Source) -> list[tuple[int, str]]:
    """(line, argument) of each `(void *)` cast on a call's argument, other than of 0 or NULL: a pointer converts to
    void * by itself, so the cast either does nothing or turns an integer into a pointer."""
    code, out = source.code, []
    for match in _VOID_CAST.finditer(code):
        depth, at = 0, match.start() - 1
        while at >= 0:
            c = code[at]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif c == ";" and depth == 0:
                at = -1
                break
            at -= 1
        if at < 0 or code[at] != "(":
            continue
        callee = re.search(r"([A-Za-z_]\w*)\s*$", code[max(0, at - 80):at])
        if not callee or callee[1] in _NOT_CALL:
            continue
        end, depth = match.end(), 0
        while end < len(code):
            c = code[end]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "," and depth == 0 or c == ";":
                break
            end += 1
        out.append((source.line(match.start()), _normal(code[match.start():end])))
    return out


_MACRO = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)\(([^)\n]*)\)((?:[^\n]*\\\n)*[^\n]*)")


def cast_macros(source: _Source) -> list[tuple[int, str]]:
    """(line, `#define NAME`) of each function-like macro whose body casts one of its parameters to a pointer to some
    type other than void or a byte: each use re-types an argument out of sight."""
    kept, out = source.kept, []
    if "define" not in kept:
        return out
    line = _line_index(kept)
    for match in _MACRO.finditer(kept):
        for param in (p.strip() for p in match[2].split(",")):
            if param and param != "..." and re.search(
                    r"\(\s*(?:const\s+)?(?:(?:struct|class|union)\s+)?(?!(?:void|" + _BYTE_TYPE + r")\s*\*)[A-Za-z_][\w:]*\s*\*+\s*(?:const\s*)?\)"
                    r"\s*\(?\s*" + re.escape(param) + r"\b", match[3]):
                out.append((line(match.start()), f"#define {match[1]}"))
                break
    return out


def static_this_calls(source: _Source) -> list[tuple[int, str]]:
    """(line, call) of each `C::f(this, ...)` in a member of C: a member written as a static that takes its object."""
    code, out = source.code, []
    for d in source.defs:
        owner = d.owner
        if not owner or d.span[1] <= d.span[0]:
            continue
        for match in re.finditer(r"(?<![\w:])" + re.escape(owner) + r"::(~?\w+)\s*\(\s*(?:\(\s*[\w:]+\s*\*\s*\)\s*)?"
                                 r"this\s*[,)]", code[d.span[0]:d.span[1]]):
            if match[1] not in (owner, "~" + owner):
                out.append((source.line(d.span[0] + match.start()), _normal(match[0])))
    return out


_BLOCK_EXTERN = re.compile(r"(?m)^[ \t]+extern[ \t]+[^;{}]*;")
_BLOCK_PROTOTYPE = re.compile(
    r"(?m)^[ \t]+(?:static[ \t]+)?(?:const[ \t]+)?(?:" + _SCALAR +
    r"|[A-Z]\w*)(?:[ \t]*\*+[ \t]*|[ \t]+)[A-Za-z_]\w*[ \t]*\([ \t]*(?:void|(?:const[ \t]+)?"
    r"(?:struct[ \t]+)?(?:" + _SCALAR + r"|[A-Z]\w*)[ \t]*[\*&]*(?:[ \t]*\w+)?(?:[ \t]*,[ \t]*(?:const[ \t]+)?"
    r"(?:struct[ \t]+)?(?:" + _SCALAR + r"|[A-Z]\w*)[ \t]*[\*&]*(?:[ \t]*\w+)?)*)?[ \t]*\)[ \t]*;")
_MACRO_CALL = re.compile(r"\(\s*[A-Z_][A-Z0-9_]*\s*\)\s*;")   # f(MACRO); is a call, not a prototype


def block_decls(text: str, source: _Source, defined: Container[str]) -> list[tuple[int, str]]:
    """(line, declaration) of each prototype or `extern` declared inside a function body, of a name the file does
    not define (`defined`): it belongs in the header of the file that defines it."""
    code = source.code
    found = list(_BLOCK_EXTERN.finditer(code)) if "extern" in text else []
    for open_, end in _outermost(d.span for d in source.defs):
        found += [m for m in _BLOCK_PROTOTYPE.finditer(code, open_, end) if not _MACRO_CALL.search(m[0])]
    if not found:
        return []
    inside = _in_bodies(source)
    out = []
    for m in found:
        lead = m.start() + len(m[0]) - len(m[0].lstrip())
        if not inside(lead) or _EXTERN_C.match(text, lead):
            continue
        names = [_declared(piece[:equals[0]] if equals else piece)
                 for piece in _declarators(m[0].strip().rstrip(";")) for equals in [_top_level(piece, "=")]]
        if not all(name and name[0] in defined for name in names):
            out.append((source.line(lead), _normal(m[0])))
    return sorted(out)


def local_decls(text: str, source: _Source) -> list[tuple[int, str]]:
    """local_decl: prototypes and externs at file scope and in function bodies of names the file does not define."""
    found, defined = local_decl_debt(text, source)
    return sorted(found + block_decls(text, source, defined))


# Functions kept as void *, static initializers, prototypes in more than one header. A function stored in a void *
# field or variable loses its type: the call site casts it back to whatever it guesses. Which names are functions is
# known only over the whole tree, so a file keeps its candidates and `void_functions` judges them.

_QUALIFIED = r"((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)"
_VOID_FUNCTION = re.compile(r"\(\s*(?:const\s+)?void\s*\*\s*\)\s*&?\s*" + _QUALIFIED + r"\b(?!\s*(?:[(\[.]|->|::))")
_FIELD_STORE = re.compile(r"(?:->|(?<![.\w])\.)\s*([A-Za-z_]\w*)\s*=(?!=)\s*&?\s*" + _QUALIFIED + r"\s*;")
_VOID_VARIABLE = re.compile(r"\bvoid\s*\*\s*(?:const\s+)?[A-Za-z_]\w*\s*=\s*&?\s*" + _QUALIFIED + r"\s*[;,]")
_VOID_TABLE = re.compile(r"\bvoid\s*\*\s*(?:const\s+)?\w+\s*(?:\[[^\]\n]*\]\s*)+=\s*\{")   # void_table, hand_vtable
_STATIC_INIT = re.compile(r'__declspec\s*\(\s*section\s+"\.ctors"\s*\)')
_FIELD_DECL = re.compile(r"\s*(?:(?:const|volatile|mutable)\s+)*(?:(?:struct|class|union|enum)\s+)?"
                         r"([A-Za-z_][\w:]*)\s*([*&\s]*?)\s*(?:const\s+)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*"
                         r"(?::\s*\w+\s*)?")
_FUNCTION_POINTER = re.compile(r"\(\s*\*\s*(?:const\s+)?([A-Za-z_]\w*)\s*\)\s*\(")


def _void_casts_skipped(text: str, source: _Source):
    """(offset, finding text) -> whether other checks count a (void *) cast there: tables of void pointers
    (void_table, hand_vtable), .ctors entries (static_init) and call arguments (void_arg, by line)."""
    from .cxx import _matching
    code = source.code
    spans = [(m.end() - 1, _matching(code, m.end() - 1)) for m in _VOID_TABLE.finditer(code)]
    spans += [(m.start(), code.find(";", m.end())) for m in _STATIC_INIT.finditer(text)]
    inside = _inside(_outermost(spans))
    args = set(void_args(source))
    return lambda offset, found: inside(offset) or (source.line(offset), found) in args


def void_function_candidates(text: str, source: _Source) -> list[tuple[str, str, str, int]]:
    """(name, field or "", finding text, line) of each place a name may be a function kept as void *: a
    `(void *)name` cast, `void *p = name;`, and `->field = name;` (judged against the fields declared void *)."""
    if "void" not in text and "=" not in text:
        return []
    code, out = source.code, []
    if "void" in text:
        skipped = _void_casts_skipped(text, source)
        for match in _VOID_FUNCTION.finditer(code):
            if not skipped(match.start(), _normal(match[0])):
                out.append((re.sub(r"\s+", "", match[1]), "", _normal(match[0]), source.line(match.start())))
        for match in _VOID_VARIABLE.finditer(code):
            if not skipped(match.start(), ""):
                out.append((re.sub(r"\s+", "", match[1]), "", _normal(match[0].rstrip(";,")),
                            source.line(match.start())))
    for match in _FIELD_STORE.finditer(code):
        out.append((re.sub(r"\s+", "", match[2]), match[1], _normal(match[0].rstrip(";")),
                    source.line(match.start())))
    return out


def member_types(source: _Source) -> tuple[set[str], set[str]]:
    """(fields declared void *, fields declared with any other type) of the classes in a file."""
    from .cxx import _ACCESS, _matching
    if not source.bodies:
        return set(), set()
    code, void, other = source.code, set(), set()
    for offset, _, _ in source.bodies:
        brace = code.find("{", offset)
        for piece in re.split(r"[;{}]", code[brace + 1:_matching(code, brace)]):
            piece = _ACCESS.sub("", piece)
            pointer = _FUNCTION_POINTER.search(piece)
            if pointer:
                other.add(pointer[1])
                continue
            if "(" in piece or "=" in piece or "," in piece:
                continue
            found = _FIELD_DECL.fullmatch(piece)
            if found and found[1] not in ("typedef", "return", "using", "friend"):
                (void if found[1] == "void" and found[2].strip() == "*" else other).add(found[3])
    return void, other


def static_inits(text: str, source: _Source) -> list[tuple[int, str]]:
    """static_init: (line, entry) of each pointer placed in .ctors by hand. The compiler writes a unit's static
    initializer (__sinit_<unit>) and its .ctors entry from the file's global constructors and initialized data."""
    code, out = source.code, []
    for match in _STATIC_INIT.finditer(text):
        if code[match.start():match.start() + 10] == "__declspec":   # not in a comment
            end = code.find(";", match.end())
            entry = code[match.end():end].split("=", 1)[-1]
            out.append((source.line(match.start()), _normal(c_casts(entry).replace("(void *)", " "))))
    return out


def extern_c_defined(text: str, source: _Source) -> list[tuple[int, str]]:
    """(line, name) of each free function a C++ source file defines under `extern "C"` (a member keeps C++ linkage
    wherever it is defined); `extern_c_cxx` when the config has only mangled symbols by its name."""
    out = []
    for lead, head, body, _ in _extern_c_heads(text, source.code):
        found = _declared(head) if body else None
        if (found and found[1] and not re.search(r"::\s*~?" + found[0] + r"\s*\(", head)
                and not re.match(r'extern\s*"C\+\+"', text[lead:lead + 16])):
            out.append((source.line(lead), found[0]))
    return out


_STANDARD_HEADERS = {"assert.h", "ctype.h", "errno.h", "float.h", "limits.h", "locale.h", "math.h", "setjmp.h",
                     "signal.h", "stdarg.h", "stddef.h", "stdint.h", "stdio.h", "stdlib.h", "string.h", "time.h",
                     "wchar.h", "wctype.h", "inttypes.h", "stdbool.h", "iso646.h", "fenv.h", "complex.h", "tgmath.h"}


def _param_types(code: str, span: tuple[int, int]) -> tuple[str, ...]:
    """The parameter types of the list whose parentheses are at span, names, defaults and tags dropped."""
    from .cxx import _NOT_A_NAME
    inner = code[span[0] + 1:span[1]]
    if inner.strip() in ("", "void"):
        return ()
    out = []
    for piece in _declarators(inner):
        equals = _top_level(piece, "=")
        piece = piece[:equals[0]] if equals else piece
        found = _declared(piece)
        if found and not found[1] and found[0] not in _NOT_A_NAME:
            at = piece.rfind(found[0])
            piece = piece[:at] + piece[at + len(found[0]):]
        piece = re.sub(r"\b(?:struct|class|union|enum)\s+", "", piece)
        out.append(re.sub(r"\s*([*&,()\[\]])\s*", r"\1", " ".join(piece.split())))
    return tuple(out)


def free_prototypes(source: _Source) -> list[tuple[str, int, tuple[str, ...]]]:
    """(name, line, parameter types) of each free function a header declares without defining: not a member, not
    in a namespace, not static (each unit has its own), not a typedef or a macro invocation."""
    code, out = source.code, []
    for d in source.prototypes:
        if d.in_class or d.scope or "::" in d.name or _MACRO_NAME.fullmatch(d.name):
            continue
        start = max(code.rfind(c, 0, d.parens[0]) for c in ";{}") + 1
        head = _drop_attributes(code[start:d.parens[0]])
        if re.search(r"\b(?:typedef|static|template|using|friend)\b", head) or "operator" in d.name:
            continue
        out.append((d.name, source.line(d.parens[0]), _param_types(code, d.parens)))
    return out


def _public(rel: str) -> bool:
    """A library header others include (under an include directory), not one private to the library's sources."""
    return "include" in Path(rel).parts[:-1]


def repeated_prototypes(files: dict[str, list[tuple[str, int, tuple[str, ...]]]],
                        library: dict[str, list[tuple[str, int, tuple[str, ...]]]],
                        config: "Config | None") -> dict[str, list[tuple[int, str, str]]]:
    """duplicate_decl by file: each copy of a free function's prototype after the one that stays, the copies being
    those with the same parameter types or, when the config has one function by the name (no overloads), any.
    The copy that stays is a library's own (a public library header), else the C library's (a header named like
    one, which is never counted: each runtime has its own), else the one in the header named after the unit
    defining the function, else one in the defining unit's component (a public header before a private one, then
    the nearest folder), else the first by path. Files are the counted headers; library holds the public library
    headers' prototypes."""
    places = collections.defaultdict(list)   # name -> [(path, line, types, counted)]
    for rel, found in [*files.items(), *((rel, found) for rel, found in library.items() if _public(rel))]:
        for name, line, types in found:
            places[name].append((rel, line, types, rel in files))
    out = collections.defaultdict(list)
    for name, copies in places.items():
        if len(copies) < 2 or not any(counted for *_, counted in copies):
            continue
        symbols, units = config.functions(name) if config else ((), ())
        stems = {Path(unit).stem for unit in units}
        homes = [Path(unit).parent.parts for unit in units]

        def rank(copy):
            rel, line, _, counted = copy
            folder = Path(rel).parent.parts[1:]   # under src/ or include/, as units are named
            near = max((len(list(itertools.takewhile(lambda pair: pair[0] == pair[1], zip(folder, home))))
                        for home in homes), default=0)
            return (counted, Path(rel).name not in _STANDARD_HEADERS, Path(rel).stem not in stems,
                    near == 0, not rel.startswith("include/"), -near, rel, line)

        sets = [sorted(copies, key=rank)] if len(symbols) == 1 else \
            [sorted(group, key=rank) for group in _by_types(copies).values()]
        for group in sets:
            home = group[0]
            for rel, line, _, counted in group[1:]:
                if counted and Path(rel).name not in _STANDARD_HEADERS:
                    where = "again in this header" if rel == home[0] else f"also in {Path(home[0]).name}"
                    out[rel].append((line, "duplicate_decl", f"{name} ({where})"))
    return out


def _by_types(copies: list) -> dict[tuple[str, ...], list]:
    groups = collections.defaultdict(list)
    for copy in copies:
        groups[copy[2]].append(copy)
    return groups


def duplicates(bodies: dict[str, dict[str, int]]) -> dict[str, list[tuple[int, str]]]:
    """Classes with a body in more than one file (`bodies`: path -> class -> line): every copy after the first, by
    the file holding it, a header's copy counting as the first. A name declared only in .c files is left out, since
    separate C files may each keep their own struct."""
    homes = collections.defaultdict(list)
    for rel, names in bodies.items():
        for name, line in names.items():
            homes[name].append((rel, line))
    out = collections.defaultdict(list)
    for name, places in homes.items():
        if len(places) < 2 or all(Path(rel).suffix.lower() == ".c" for rel, _ in places):
            continue
        places.sort(key=lambda place: (Path(place[0]).suffix.lower() not in HEADER_SUFFIXES, place[0]))
        for rel, line in places[1:]:
            out[rel].append((line, name))
    return dict(out)


_CAST_TYPE = r"\(\s*(?:const\s+)?([A-Za-z_]\w*)\s*\*\s*\)\s*"
_THIS_CAST = re.compile(_CAST_TYPE + r"(?:\(\s*this\s*\)|this\b(?!\s*(?:->|\.|\[)))"
                        r"|\b(?:static|reinterpret)_cast\s*<\s*(?:const\s+)?([A-Za-z_]\w*)\s*\*\s*>\s*\(\s*this\s*\)")
_BYTE_THIS = (r"\(\s*\(?\s*(?:const\s+)?(?:u8|s8|char|unsigned\s+char|signed\s+char)\s*\*\s*\)\s*\(?\s*this\s*\)?"
              r"\s*\+\s*(0x[0-9A-Fa-f]+|\d+)\s*\)?")
_SUB_CALLS = (   # a member of the class called on `(u8 *)this + offset`: flat C name, hand-mangled, or through a cast
    ("flat", re.compile(r"\b([A-Z][A-Za-z0-9]*[a-z0-9])__[a-z_]\w*\s*\(\s*" + _BYTE_THIS)),
    ("mangled", re.compile(r"\b[A-Za-z_~]\w*?__(\d+)([A-Za-z_]\w*?)F\w*\s*\(\s*" + _BYTE_THIS)),
    ("cast", re.compile(r"\(\s*\(\s*([A-Za-z_]\w*)\s*\*\s*\)\s*" + _BYTE_THIS + r"\s*\)\s*->\s*~?\w+\s*\(")),
)
_CLASS_DECL = re.compile(r"\b(?:class|struct|union)\s+([A-Za-z_]\w*)\s*(?:final\s*)?(?::(?!:)\s*([^{;]*))?\{")
_TYPEDEF = re.compile(r"\btypedef\s+(?:(?:struct|class|union)\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*;")
_TYPEDEF_BODY = re.compile(r"\btypedef\s+(?:struct|class|union)\s*\w*\s*\{")
_USING = re.compile(r"\busing\s+([A-Za-z_]\w*)\s*=\s*(?:(?:struct|class|union)\s+)?([A-Za-z_]\w*)\s*;")


@dataclass
class ClassFacts:
    """What one file says about classes: those it declares with their direct bases, its typedef and using names,
    and its members' casts of `this` and calls on a sub-object of their own class."""
    bases: dict[str, set[str]]
    aliases: dict[str, str]
    this_casts: list[tuple[str, str, int]]     # (owner class, cast type, line)
    subobject_calls: list[tuple[str, int]]     # (call text, line)
    var_casts: list[tuple[str, str, str, int]] = field(default_factory=list)   # see var_casts()


def class_facts(rel: str, source: _Source) -> ClassFacts:
    from .cxx import _matching
    text = source.text
    bases: dict[str, set[str]] = collections.defaultdict(set)
    aliases: dict[str, str] = {}
    this_casts, calls = [], []
    if any(word in text for word in ("class", "struct", "union", "typedef", "using")):
        code = source.code
        for match in _CLASS_DECL.finditer(code):
            found = bases[match[1]]
            for base in (match[2] or "").split(","):
                base = re.sub(r"<.*", "", re.sub(r"\b(?:public|private|protected|virtual)\b", "", base))
                base = base.split("::")[-1].strip()
                if base:
                    found.add(base)
        for match in _TYPEDEF.finditer(code):
            aliases[match[2]] = match[1]
        for match in _USING.finditer(code):
            aliases[match[1]] = match[2]
        for match in _TYPEDEF_BODY.finditer(code):
            close = _matching(code, match.end() - 1)
            name = re.match(r"\s*([A-Za-z_]\w*)\s*;", code[close + 1:close + 200])
            if name:
                bases.setdefault(name[1], set())
    if "this" in text and (Path(rel).suffix.lower() not in HEADER_SUFFIXES or "{" in text):
        code = source.code
        if _THIS_CAST.search(code) or re.search(_BYTE_THIS, code):
            for definition in source.defs:
                owner, (start, end) = definition.owner, definition.span
                if owner is None:
                    continue
                body = code[start:end]
                for match in _THIS_CAST.finditer(body):
                    this_casts.append((owner, match[1] or match[2], source.line(start + match.start())))
                for kind, regex in _SUB_CALLS:
                    for match in regex.finditer(body):
                        target = match[2][:int(match[1])] if kind == "mangled" else match[1]
                        offset = int(match[3] if kind == "mangled" else match[2], 0)
                        if target == owner and offset:
                            calls.append((f"{owner}: {' '.join(match[0].split())}", source.line(start + match.start())))
    return ClassFacts(dict(bases), aliases, this_casts, calls)


class ClassMap:
    """Declared classes and their bases, merged over every file (a class declared twice keeps every base)."""

    def __init__(self, facts: Iterable[ClassFacts]):
        self.bases: dict[str, set[str]] = collections.defaultdict(set)
        self.aliases: dict[str, str] = {}
        for one in facts:
            for name, bases in one.bases.items():
                self.bases[name].update(bases)
            self.aliases.update(one.aliases)
        self._ancestors: dict[str, set[str]] = {}

    def resolve(self, name: str) -> str:
        seen = set()
        while name in self.aliases and name not in seen:
            seen.add(name)
            name = self.aliases[name]
        return name

    def ancestors(self, name: str) -> set[str]:
        if name not in self._ancestors:
            out, todo = set(), [name]
            while todo:
                for base in self.bases.get(todo.pop(), ()):
                    base = self.resolve(base)
                    if base not in out:
                        out.add(base)
                        todo.append(base)
            self._ancestors[name] = out
        return self._ancestors[name]

    def unrelated(self, owner: str, target: str) -> bool:
        """True only when both are declared classes and neither derives from the other."""
        owner, target = self.resolve(owner), self.resolve(target)
        if owner not in self.bases or target not in self.bases or owner == target:
            return False
        return target not in self.ancestors(owner) and owner not in self.ancestors(target)


def var_casts(source: _Source) -> list[tuple[str, str, str, int]]:
    """(declared class, cast class, cast, line) of each pointer variable cast to a pointer to another type: judged
    against every file's classes (cross_cast)."""
    if "*)" not in source.text and "_cast" not in source.text:
        return []
    return [(c.declared, c.cast, c.text, source.line(c.offset)) for c in typed_casts(source)
            if c.depth == 1 and c.declared_depth == 1 and not c.address and not c.member and c.name != "this"
            and c.declared and c.declared != c.cast]


def cross_casts(facts: ClassFacts, classes: ClassMap) -> list[tuple[int, str, str]]:
    """(line, "cross_cast", cast) of each pointer variable cast to a class neither derived from nor a base of the
    one it is declared as."""
    return [(line, "cross_cast", text) for declared, cast, text, line in facts.var_casts
            if classes.unrelated(declared, cast)]


def ownership(facts: ClassFacts, classes: ClassMap) -> list[tuple[int, str, str]]:
    """(line, key, text) of a file's members written in the wrong class: a cast of `this` to a class neither derived
    from nor a base of the member's own, and a member of its own class called on a sub-object of `this`."""
    out = [(line, "this_cast", f"{owner}: ({target} *)this")
           for owner, target, line in facts.this_casts if classes.unrelated(owner, target)]
    return out + [(line, "subobject_call", call[:120]) for call, line in facts.subobject_calls]


# --- parameter names, compared across files ----------------------------------------------------------------------
# A prototype pairs with the one definition of the same qualified name and parameter count. A parameter named by a
# placeholder on one side and a real name on the other is debt (param_name_split).

_PARAM_PLACEHOLDER = re.compile(
    r"^_*(?:[a-z]?arg_?\d+|a\d+|param_?\d+|p\d+|var_?[rf]?\d+\w*|temp_\w+|tmp_?\d*|sp[0-9A-Fa-f]+"
    r"|pad_?\w*|unk\w*|lbl_\w*|field_?[0-9A-Fa-f]+\w*|m_[0-9A-Fa-f]+|local_(?:res)?[0-9A-Fa-f]+|r\d+|f\d+|v\d+"
    r"|ptr_?\d*|unused\w*|\w*_[0-9A-Fa-f]{6,8}|[A-Za-z]|saved_r\d+|in_r\d+|in_f\d+)$")
_PARTNER_LINE = re.compile(r":\d+\)$")


def _placeholder(name: str, other: str) -> bool:
    """A decompiler-style parameter name (arg0, param_1, unk_4, a lone letter). A letter that starts the other
    side's real name abbreviates it (x / xPos) and is a name."""
    name, other = name.rstrip("_"), other.rstrip("_")
    return bool(_PARAM_PLACEHOLDER.match(name)) and (len(name) > 1 or not other.lower().startswith(name.lower())
                                                     or bool(_PARAM_PLACEHOLDER.match(other)))


def _param_names(code: str, span: tuple[int, int], line) -> tuple[tuple[str, int], ...]:
    """(name or "", line) of each parameter in the list whose parentheses are at span."""
    from .cxx import _NOT_A_NAME
    inner = code[span[0] + 1:span[1]]
    if inner.strip() in ("", "void"):
        return ()
    out, commas = [], _top_level(inner, ",")
    for a, b in zip([0, *(i + 1 for i in commas)], [*commas, len(inner)]):
        piece = inner[a:b]
        equals = _top_level(piece, "=")
        found = _declared(piece[:equals[0]] if equals else piece)
        name = found[0] if found and not found[1] and found[0] not in _NOT_A_NAME else ""
        out.append((name, line(span[0] + 1 + a + len(piece) - len(piece.lstrip()))))
    return tuple(out)


def signatures(source: _Source) -> list[tuple[bool, str, tuple[tuple[str, int], ...]]]:
    """(is a definition, qualified name, parameters) of each function prototype and definition in a file."""
    return [(definition, d.qualified, _param_names(source.code, d.parens, source.line))
            for definition, found in ((True, source.defs), (False, source.prototypes)) for d in found]


def param_names(files: Iterable[tuple[str, list]], counted: Container[str]) -> dict[str, list[tuple[int, str, str]]]:
    """param_name_split by the file holding the line to fix (the placeholder's), for files in `counted`."""
    defined, declared = collections.defaultdict(list), collections.defaultdict(list)
    for rel, sigs in files:
        for definition, name, params in sigs:
            (defined if definition else declared)[(name, len(params))].append((rel, params))
    out: dict[str, list[tuple[int, str, str]]] = collections.defaultdict(list)
    seen = set()
    for key, prototypes in declared.items():
        if len(defined.get(key, ())) != 1:
            continue
        def_rel, def_params = defined[key][0]
        for rel, params in prototypes:
            for (dn, dl), (fn, fl) in zip(params, def_params):
                if not dn or not fn or dn == fn:
                    continue
                weak = [n for n, o in ((dn, fn), (fn, dn)) if _placeholder(n, o)]
                if len(weak) != 1:
                    continue
                site, line, good, other, other_line = (rel, dl, fn, def_rel, fl) if weak[0] == dn else \
                    (def_rel, fl, dn, rel, dl)
                if site not in counted or (site, line, weak[0], good) in seen:
                    continue
                seen.add((site, line, weak[0], good))
                out[site].append((line, "param_name_split",
                                  f"{weak[0]} ({good} at {other.rsplit('/', 1)[-1]}:{other_line})"))
    return dict(out)


def identity(key: str, text: str, context: str = "") -> tuple[str, str, str]:
    """What a finding is matched by between revisions: (key, text, the line it is on), less a partner's line (other
    edits move it). The line makes a moved finding cancel and a new one count: `(saddr)this` reads the same on every
    line that has it."""
    return key, _PARTNER_LINE.sub(")", text) if key == "param_name_split" else text, context


def _in_context(found: Iterable[tuple[int, str, str]], text: str) -> list[tuple[int, str, str, str]]:
    """found, each with the source line it is on, whitespace collapsed."""
    lines = text.split("\n")
    return [(line, key, found_text, " ".join(lines[line - 1].split()) if 0 < line <= len(lines) else "")
            for line, key, found_text in found]


# Checks a parser judges, with what it needs: "file" a whole file and its path, "image" the image's address range.
# Each takes (path or None, text, source, image) and gives [(1-based line, text of the finding)].
PARSED = {
    "extern_c": ((), lambda rel, text, source, image: [(n, f'extern "C" {name}')
                                                         for n, name in extern_c_debt(text, source)]),
    "local_decl": ((), lambda rel, text, source, image: local_decls(text, source)),
    "self_param": (("file",), lambda rel, text, source, image: self_params(rel, source)),
    "pad_access": ((), lambda rel, text, source, image: pad_accesses(source)),
    "size_assert": ((), lambda rel, text, source, image: [] if "typedef" not in text else
                    [(source.line(m.start()), _normal(m[0])) for m in _SIZE_ASSERT.finditer(source.code)]),
    "string_cast": ((), lambda rel, text, source, image: string_casts(text)),
    "address_comment": ((), lambda rel, text, source, image: address_comments(text, image)),
    "register_name": ((), lambda rel, text, source, image: register_names(text, source)),
    "no_op": ((), lambda rel, text, source, image: no_ops(source)),
    "address_ident": (("image",), lambda rel, text, source, image: address_idents(source, image)),
    "address_unit": (("file", "image"), lambda rel, text, source, image:
                     [] if Path(rel).suffix.lower() in HEADER_SUFFIXES else address_unit(rel, image)),
    "local_class": (("file",), lambda rel, text, source, image: local_classes(rel, source)),
    "repeat_cast": ((), lambda rel, text, source, image: repeat_casts(source) if "*)" in text or "_cast" in text
                    else []),
    "redundant_cast": ((), lambda rel, text, source, image: redundant_casts(source)),
    "void_value": ((), lambda rel, text, source, image: void_values(source, source.virtuals) if "void" in text
                   else []),
    "pointer_as_int": ((), lambda rel, text, source, image: pointers_as_int(source)),
    "scalar_view": ((), lambda rel, text, source, image: scalar_views(source) if "*)" in text or "_cast" in text
                    else []),
    "void_arg": ((), lambda rel, text, source, image: void_args(source) if "void" in text else []),
    "cast_macro": ((), lambda rel, text, source, image: cast_macros(source) if "define" in text else []),
    "static_this": ((), lambda rel, text, source, image: static_this_calls(source) if "this" in text and "::" in text
                    else []),
    "static_init": ((), lambda rel, text, source, image: static_inits(text, source) if ".ctors" in text else []),
}
# judged over every file at once: copies of a class (`duplicates`), a header's extern "C" on a function a C++ unit
# defines (`extern_c_functions` against the config), parameter names (`param_names`) and members that belong to
# another class (`misowned.misowned_members`, against the config) and structs only reached by casts
# (`overlay_types`), pointers cast to a class unrelated to their declared one (cross_cast, `var_casts`), units in
# the wrong folder (`misplaced_units`), functions kept as void * (`void_functions`), prototypes in more than one
# header (`repeated_prototypes`, against the config) and C++ functions defined under extern "C" (`extern_c_defined`
# against the config). A header named after an address (address_unit) counts only when no unit has its name, since
# one rename fixes both.
TREE_CHECKS = {"duplicate_class", "header_extern_c", "param_name_split", "address_unit", "misowned_member",
               "misplaced_unit", "overlay_type", "cross_cast", "void_function", "duplicate_decl", "extern_c_cxx"}


def _parsed(pattern: Pattern) -> bool:
    """The pattern is judged by its parser (a manifest that replaces its regex judges it by the regex)."""
    return pattern.key in PARSED and pattern.regex.pattern == _DEFAULTS[pattern.key].regex.pattern


def _elsewhere(pattern: Pattern) -> bool:
    """The pattern is judged over the whole tree, not in one file."""
    return pattern.key in TREE_CHECKS and pattern.regex.pattern == _NEVER


def parsed_findings(text: str, catalog: Iterable[Pattern], rel: str | None = None, header: bool = False,
                    image: tuple[int, int] | None = None, source: _Source | None = None,
                    virtuals: Virtuals | None = None) -> list[tuple[int, str, str]]:
    """(1-based line, key, text) of the parser-judged checks in a whole file. Those that need the file's path or the
    image's range are skipped without them; `virtuals` (the tree's classes) judges overrides beyond the file's."""
    if rel is not None:
        header = Path(rel).suffix.lower() in HEADER_SUFFIXES
    source = source or _Source(text)
    if virtuals is not None:
        source.virtuals = virtuals
    out = []
    for pattern in catalog:
        if (header and pattern.sources_only) or not _parsed(pattern):
            continue
        needs, judge = PARSED[pattern.key]
        if ("file" in needs and rel is None) or ("image" in needs and not image):
            continue
        out += [(line, pattern.key, found) for line, found in judge(rel, text, source, image)]
    return out


def located(text: str, catalog: Iterable[Pattern], header: bool = False, rel: str | None = None,
            image: tuple[int, int] | None = None, source: _Source | None = None,
            virtuals: Virtuals | None = None) -> list[tuple[int, str, str]]:
    """(1-based line, key, text) of every finding in a file (`rel` its path, which also says whether it is a header)
    or a piece of one. Comments and string literals are blanked with every line kept in place."""
    catalog = list(catalog)
    if rel is not None:
        header = Path(rel).suffix.lower() in HEADER_SUFFIXES
    source = source or _Source(text)
    line = None
    out = []
    for pattern in catalog:
        if (header and pattern.sources_only) or _parsed(pattern) or _elsewhere(pattern):
            continue
        for match in source.matches(pattern):
            line = line or _line_index(source.kept)
            out.append((line(match.start()), pattern.key, match[0][:80]))
    return out + parsed_findings(text, catalog, rel, header, image, source, virtuals)


def count(text: str, catalog: Iterable[Pattern], header: bool = False, rel: str | None = None,
          image: tuple[int, int] | None = None, source: _Source | None = None) -> collections.Counter:
    """Debt per pattern in a file (`rel` its path, which also says whether it is a header) or a piece of one."""
    return collections.Counter(key for _, key, _ in located(text, catalog, header, rel, image, source))


def image_range(project: Project | None, repo: str | None) -> tuple[int, int] | None:
    """The executable's address range (its first section to the end of .bss), which address comments and units
    named after an address are read against: the manifest's `quality.image` ([start, end]), else the original DOL of
    a target built from the repository. None (no such checks) when neither is known."""
    if not project or not repo:
        return None
    config = project.config["repositories"][repo].get("quality", {})
    if config.get("image"):
        start, end = (int(v, 0) if isinstance(v, str) else int(v) for v in config["image"][:2])
        return start, end
    from .inspect_dol import _dol
    for name, target in project.config.get("targets", {}).items():
        if target.get("repository") != repo:
            continue
        try:
            image = _dol(project, name)
        except (ValueError, OSError):
            continue
        if not getattr(image, "sections", None) or not hasattr(image, "bss"):   # only a GameCube/Wii DOL
            continue
        start = min(s.address for s in image.sections)
        end = max([s.address + s.size for s in image.sections] + [image.bss[0] + image.bss[1]])
        return start, end
    return None


def _paths(project: Project, repo: str, paths: list[str] | None) -> tuple[list[str], list[re.Pattern]]:
    config = project.config["repositories"][repo]
    quality = config.get("quality", {})
    roots = paths or quality.get("paths") or [p for p in ("src", "include") if (project.root(repo) / p).exists()]
    exclude = [re.compile(x) for x in quality.get("exclude", [])]
    return roots, exclude


def _keep(rel: str, exclude: list[re.Pattern]) -> bool:
    return Path(rel).suffix.lower() in SOURCE_SUFFIXES and not any(x.search(rel) for x in exclude)


def _tree_files(root: Path, roots: list[str], exclude: list[re.Pattern]) -> Iterable[tuple[str, str]]:
    for base in roots:
        top = root / base
        candidates = [top] if top.is_file() else sorted(top.rglob("*")) if top.is_dir() else []
        for path in candidates:
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if _keep(rel, exclude):
                yield rel, path.read_text(encoding="utf-8", errors="replace")


def _revision_files(root: Path, revision: str, roots: list[str], exclude: list[re.Pattern]) -> Iterable[tuple[str, str]]:
    """Every source blob at a revision, read with one `git cat-file --batch` (no checkout)."""
    listing = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z", revision, "--", *roots],
                             capture_output=True, check=False)
    if listing.returncode:
        raise ValueError(f"Cannot list {revision}: {listing.stderr.decode(errors='replace').strip()}")
    blobs = []
    for entry in listing.stdout.split(b"\0"):
        if not entry:
            continue
        meta, _, name = entry.partition(b"\t")
        parts = meta.split()
        rel = name.decode("utf-8", errors="surrogateescape")
        if len(parts) == 3 and parts[1] == b"blob" and _keep(rel, exclude):
            blobs.append((rel, parts[2]))
    if not blobs:
        return
    process = subprocess.Popen(["git", "-C", str(root), "cat-file", "--batch"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE)
    assert process.stdin and process.stdout
    import threading
    feeder = threading.Thread(target=lambda: (process.stdin.write(b"".join(o + b"\n" for _, o in blobs)),
                                              process.stdin.close()), daemon=True)
    feeder.start()
    for rel, _ in blobs:
        header = process.stdout.readline().split()
        size = int(header[2])
        data = process.stdout.read(size)
        process.stdout.read(1)
        yield rel, data.decode("utf-8", errors="replace")
    feeder.join()
    process.stdout.close()
    process.wait()


@dataclass
class _Scan:
    counts: collections.Counter                   # finding counts by key
    bodies: dict[str, int]                        # class with a body here, not nested in another -> its line
    classes: ClassFacts
    found: list[tuple[int, str, str]] | None      # every finding (line, key, text), kept for changed files only
    c_functions: list[tuple[int, str]]            # a header's functions under extern "C": (line, name)
    signatures: list = field(default_factory=list)    # see signatures()
    overlays: list = field(default_factory=list)      # see plain_structs()
    blobs: dict = field(default_factory=dict)         # struct of byte arrays declared here -> its size
    void_uses: list = field(default_factory=list)     # see void_function_candidates()
    void_fields: set = field(default_factory=set)     # fields declared void * (member_types())
    typed_fields: set = field(default_factory=set)    # fields declared with another type
    prototypes: list = field(default_factory=list)    # a header's free_prototypes()
    c_definitions: list = field(default_factory=list)   # a C++ source's extern_c_defined()


def _scan(rel: str, text: str, catalog: list[Pattern], image: tuple[int, int] | None, keep: bool = False,
          virtuals: Virtuals | None = None) -> _Scan:
    source = _Source(text)
    found = located(text, catalog, rel=rel, image=image, source=source, virtuals=virtuals)
    bodies: dict[str, int] = {}
    for offset, _, name in source.bodies:
        bodies.setdefault(name, source.line(offset))
    header = Path(rel).suffix.lower() in HEADER_SUFFIXES
    c_functions = extern_c_functions(text, source) if header and "extern" in text else []
    tree = {p.key for p in catalog if _elsewhere(p)}
    facts = class_facts(rel, source)
    if "cross_cast" in tree:
        facts.var_casts = var_casts(source)
    scan = _Scan(collections.Counter(key for _, key, _ in found), bodies, facts, found if keep else None, c_functions,
                 signatures(source) if tree & {"param_name_split", "void_function"} else [], *plain_structs(source))
    if "void_function" in tree:
        scan.void_uses = void_function_candidates(text, source)
        scan.void_fields, scan.typed_fields = member_types(source)
    if "duplicate_decl" in tree and header:
        scan.prototypes = free_prototypes(source)
    if "extern_c_cxx" in tree and Path(rel).suffix.lower() in CPP_SUFFIXES and "extern" in text:
        scan.c_definitions = extern_c_defined(text, source)
    return scan


def _checks(project: Project | None, repo: str | None) -> tuple[list[Pattern], set[str], list[str]]:
    """The catalog, its checks judged over the whole tree or from the config, and the ownership checks the manifest
    keeps."""
    catalog = patterns(project, repo)
    config = (project.config["repositories"][repo].get("quality", {}) if project and repo else {})
    tree = {p.key for p in catalog if _elsewhere(p)}
    return catalog, tree, [k for k in OWNERSHIP if k not in set(config.get("disable", []))]


_PAD_FIRST = re.compile(r"\s*(?:(?:unsigned|signed|const|volatile)\s+)*[A-Za-z_]\w*\s+"
                        r"(?:pad|unk|padding|gap|reserved|_)\w*\s*\[")
_BYTE_ARRAY = re.compile(r"\s*(?:const\s+)?(?:u8|s8|char|(?:un)?signed\s+char|u?int8_t)\s+\w+\s*((?:\[[^\]]+\]\s*)+)$")


def plain_structs(source: _Source) -> tuple[list[tuple[str, int, str]], dict[str, int]]:
    """Class bodies of plain fields (no member functions or nested bodies). Overlays: (name, line, `struct Name`) of
    those that start with padding or are a single array, the shapes of a view over part of something else and of a
    blob for copying bytes. Blobs: name -> size of those made only of byte arrays with literal sizes."""
    from .cxx import _matching
    out, blobs = [], {}
    code = source.code
    for offset, keyword, name in source.bodies:
        brace = code.index("{", offset)
        inner = re.sub(r"\b(?:public|private|protected)\s*:(?!:)", "", code[brace + 1:_matching(code, brace)])
        if re.search(r"[(){]", inner):
            continue
        fields = [part for part in inner.split(";") if part.strip()]
        if len(fields) == 1 and fields[0].rstrip().endswith("]") or len(fields) > 1 and _PAD_FIRST.match(fields[0]):
            out.append((name, source.line(offset), f"{keyword} {name}"))
        arrays = [_BYTE_ARRAY.match(part) for part in fields]
        if fields and all(arrays):
            try:
                blobs[name] = sum(math.prod(int(n, 0) for n in re.findall(r"\[\s*(\w+)\s*\]", a[1])) for a in arrays)
            except ValueError:
                pass
    return out, blobs


_BLOB_SIZE = re.compile(r"ByteBlock_?(?:0x)?([0-9A-Fa-f]{1,4})")


def renamed_blobs(before: Iterable[_Scan], after: dict[str, _Scan],
                  texts: dict[str, str]) -> dict[str, list[tuple[int, str, str]]]:
    """blob_type findings at each mention of a struct of byte arrays a change added in place of a size-named blob it
    removed: `struct ByteBlock_78 { u8 bytes[0x78]; };` renamed `struct BodyCopy { u8 data[0x78]; };` is still a
    blob. Only a change shows the rename, so these count in comparisons only."""
    from .cxx import blank
    before = list(before)
    sizes = lambda scans: {int(size[1], 16) for scan in scans for _, key, text in scan.found
                           if key == "blob_type" and (size := _BLOB_SIZE.search(text))}
    gone = sizes(before) - sizes(after[rel] for rel in texts)
    old = {name for scan in before for name in scan.bodies}
    names = {name for rel in texts for name, size in after[rel].blobs.items() if size in gone and name not in old}
    if not names:
        return {}
    mention = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\b")
    out = {}
    for rel, text in texts.items():
        if mention.search(text):
            code = blank(text)
            line = _line_index(code)
            out[rel] = [(line(m.start()), "blob_type", m[0]) for m in mention.finditer(code)]
    return out


_TAG = r"(?:(?:const|volatile|struct|class|union)\s+)*"


def _type_use(code: str, start: int, end: int, name: str) -> str:
    """How one mention of a class name uses it: "declaration" (its body, a forward declaration, a typedef), "size",
    "cast" (a pointer cast to it, or a local holding one), or "typed" (anything else: a variable, member, parameter
    or return type, a base, a scope)."""
    before, after = code[max(0, start - 80):start], code[end:end + 160]
    if (re.search(r"\b(?:class|struct|union)\s*$", before) and re.match(r"\s*(?:final\s*)?[:{;]", after)
            or re.search(r"}\s*$", before) and re.match(r"\s*[;,]", after)
            or re.search(r"\btypedef\s+(?:struct|class|union)\s+(?:\w+\s*)?$", before) and re.match(r"\s*\w*\s*;", after)):
        return "declaration"
    if re.search(r"\b(?:sizeof|alignof)\s*\(\s*" + _TAG + "$", before):
        return "size"
    if (re.search(r"\(\s*" + _TAG + "$", before) and re.match(r"\s*\*+\s*(?:const\s*)?\)", after)
            or re.search(r"\b(?:static|reinterpret|const)_cast\s*<\s*" + _TAG + "$", before)):
        return "cast"
    if re.match(r"\s*\*\s*(?:const\s+)?\w+\s*=\s*(?:\(\s*" + _TAG + re.escape(name) + r"\s*\*|"
                r"(?:static|reinterpret)_cast\s*<\s*" + _TAG + re.escape(name) + r"\b)", after):
        return "cast"
    return "typed"


_CAST_TO = re.compile(r"(?:\(|_cast\s*<)\s*" + _TAG + r"([A-Za-z_]\w*)\s*\*")
_IDENT = re.compile(r"[A-Za-z_]\w*")


def overlay_types(texts: dict[str, str], scans: dict[str, _Scan]) -> dict[str, list[tuple[int, str, str]]]:
    """overlay_type findings by file: the overlays (plain_structs()) of the files in scans that no file of the
    revision (texts) uses as a type, only casts other pointers to."""
    from .cxx import blank
    names = {name for scan in scans.values() for name, _, _ in scan.overlays}
    if names:   # only a name some text casts to can be an overlay
        names &= {match[1] for text in texts.values() if "*" in text for match in _CAST_TO.finditer(text)}
    cast, typed = set(), set()
    for text in texts.values():
        found = set(_IDENT.findall(text)) & names if names else None
        if not found:
            continue
        code = blank(text)
        for match in re.finditer(r"\b(?:" + "|".join(map(re.escape, sorted(found))) + r")\b", code):
            if match[0] not in typed:
                use = _type_use(code, match.start(), match.end(), match[0])
                (cast if use == "cast" else typed if use == "typed" else set()).add(match[0])
    out = collections.defaultdict(list)
    for rel, scan in scans.items():
        out[rel] += [(line, "overlay_type", text) for name, line, text in scan.overlays
                     if name in cast and name not in typed]
    return {rel: found for rel, found in out.items() if found}


def void_functions(scans: dict[str, _Scan], library: dict[str, tuple[list, list]],
                   classes: ClassMap) -> dict[str, list[tuple[int, str, str]]]:
    """void_function by file: a function's name cast to void *, put in a void * variable, or stored in a field that
    every class declaring it declares void *. A name is a function when some file declares or defines one by it
    and no class has it (a constructor's name is its class's)."""
    functions = {name.rsplit("::", 1)[-1] for sigs in [*(scan.signatures for scan in scans.values()),
                                                      *(sigs for sigs, _ in library.values())]
                 for _, name, _ in sigs}
    functions -= set(classes.bases) | set(classes.aliases)
    void = set().union(*(scan.void_fields for scan in scans.values()))
    void -= set().union(*(scan.typed_fields for scan in scans.values()))
    out = collections.defaultdict(list)
    for rel, scan in scans.items():
        for name, member, text, line in scan.void_uses:
            if name.rsplit("::", 1)[-1] in functions and (not member or member in void):
                out[rel].append((line, "void_function", text))
    return out


def text_relations(texts: dict[str, str], config: "Config | None", scans: dict[str, _Scan],
                   tree: set[str]) -> dict[str, list[tuple[int, str, str]]]:
    """Cross-file findings read again from the revision's texts, for the files in scans: members that belong to
    another class (`misowned_members()`, against the config) and structs only reached by casts (`overlay_types()`)."""
    out = collections.defaultdict(list)
    parts = [misowned_members(texts, config.pairs, scans) if "misowned_member" in tree and config else {},
             overlay_types(texts, scans) if "overlay_type" in tree else {}]
    for found in parts:
        for rel, items in found.items():
            out[rel] += items
    return dict(out)


def _relations(scans: dict[str, _Scan], tree: set[str], owned: list[str], config: "Config | None" = None,
               library: dict[str, tuple[list, list]] | None = None, image: tuple[int, int] | None = None,
               members: dict[str, list[tuple[int, str, str]]] | None = None) -> dict[str, list[tuple[int, str, str]]]:
    """Findings that depend on more than one file, by the file holding them: copies of a class declared in more than
    one file, a header's extern "C" on functions a C++ unit defines, placeholder parameters named on the other side
    (library: `_library_facts()` of files read only to pair them), prototypes in more than one header, functions
    kept as void *, units in the wrong folder, headers named after an address of the image that no unit shares a
    name with, C++ functions defined under extern "C", the findings read again from the texts (members:
    `text_relations()`) and members in the wrong class (ownership)."""
    out: dict[str, list[tuple[int, str, str]]] = collections.defaultdict(list)
    if "duplicate_class" in tree:
        for rel, copies in duplicates({rel: scan.bodies for rel, scan in scans.items() if scan.bodies}).items():
            out[rel] += [(line, "duplicate_class", name) for line, name in copies]
    for rel, found in (members or {}).items():
        out[rel] += found
    if "param_name_split" in tree:
        files = [*sorted((rel, scan.signatures) for rel, scan in scans.items()),
                 *sorted((rel, sigs) for rel, (sigs, _) in (library or {}).items() if rel not in scans)]
        for rel, found in param_names(files, scans).items():
            out[rel] += found
    if "duplicate_decl" in tree:
        protos = {rel: found for rel, (_, found) in (library or {}).items() if found and rel not in scans}
        for rel, found in repeated_prototypes({rel: scan.prototypes for rel, scan in scans.items() if scan.prototypes},
                                              protos, config).items():
            out[rel] += found
    if "misplaced_unit" in tree:
        for rel, found in misplaced_units(scans).items():
            out[rel] += found
    if "address_unit" in tree and image:
        units = {Path(rel).stem for rel in scans if Path(rel).suffix.lower() not in HEADER_SUFFIXES}
        for rel in scans:
            if Path(rel).suffix.lower() in HEADER_SUFFIXES and Path(rel).stem not in units:
                found = [(line, "address_unit", name) for line, name in address_unit(rel, image)]
                if found:
                    out[rel] += found
    if owned or tree & {"cross_cast", "void_function"}:
        classes = ClassMap(scan.classes for scan in scans.values())
        if "void_function" in tree:
            for rel, found in void_functions(scans, library or {}, classes).items():
                out[rel] += found
        for rel, scan in scans.items():
            found = [f for f in ownership(scan.classes, classes) if f[1] in owned] if owned else []
            if "cross_cast" in tree:
                found += cross_casts(scan.classes, classes)
            if found:
                out[rel] += found
    if config is not None and "header_extern_c" in tree:
        for rel, scan in scans.items():
            found = [(line, "header_extern_c", f'extern "C" {name}') for line, name in scan.c_functions
                     if config.cxx_linkage(name)]
            if found:
                out[rel] += found
    if config is not None and "extern_c_cxx" in tree:
        for rel, scan in scans.items():
            found = [(line, "extern_c_cxx", f'extern "C" {name}') for line, name in scan.c_definitions
                     if config.mangled_only(name)]
            if found:
                out[rel] += found
    return dict(out)


# The config (a dtk project's config.yml, with its symbols.txt and splits.txt): which unit defines each function.

_CONFIG_PATHS = re.compile(r"^(symbols|splits):\s*(\S+)", re.M)
_SPLIT_TEXT = re.compile(r"^\s+\.text\s+start:(0x[0-9A-Fa-f]+)\s+end:(0x[0-9A-Fa-f]+)")
_SYMBOL = re.compile(r"^(\S+)\s*=\s*([.\w]+):(0x[0-9A-Fa-f]+);\s*//(.*)$")


def split_units(text: str) -> list[tuple[int, int, str]]:
    """(start, end, unit) of every unit's .text in a splits.txt, sorted."""
    out, unit = [], None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            unit = line[:-1]
        elif unit:
            found = _SPLIT_TEXT.match(line)
            if found:
                out.append((int(found[1], 16), int(found[2], 16), unit))
    return sorted(out)


_MIDDLEWARE = re.compile(r"^MIDDLEWARE\b[^=\n]*=\s*\[.*?(0x[0-9A-Fa-f]+)", re.M | re.S)
_MIDDLEWARE_END = re.compile(r"^MIDDLEWARE_END\s*=\s*(0x[0-9A-Fa-f]+)", re.M)


def middleware(configure: str) -> tuple[int, int] | None:
    """Where configure.py links its prebuilt C libraries: from the first start in its MIDDLEWARE list to
    MIDDLEWARE_END (None when it does not say)."""
    start, end = _MIDDLEWARE.search(configure), _MIDDLEWARE_END.search(configure)
    return (int(start[1], 16), int(end[1], 16)) if start and end else None


_FREE_SYMBOL = re.compile(r"([A-Za-z_]\w*?)__F\w*")   # CodeWarrior's free function: name__F<parameters>


@dataclass
class Config:
    linkage: dict[str, set[str]]                                   # function name -> the units defining it
    middleware: set[str] = field(default_factory=set)              # units of the prebuilt C libraries
    pairs: list[tuple[str, str]] = field(default_factory=list)     # (symbols.txt, splits.txt) texts
    root: Path | None = None                                       # where the units' sources are read
    revision: str | None = None                                    # None: the working tree
    c_defined: dict[str, set[str]] = field(default_factory=dict)   # unit -> its extern "C" definitions (read lazily)
    sources: list[str] | None = None                               # the C++ source files of the tree (read lazily)
    library: list[str] = field(default_factory=list)               # roots of library sources (quality.library)
    free: dict[str, set[str]] | None = None                        # free function name -> its symbols (read lazily)

    def c_definitions(self, unit: str) -> set[str]:
        """The functions the unit's source (the C++ file under a library root whose path ends with the unit's name)
        defines under `extern "C"`. Only a library's own source is read: the game's C++ has no C entry points, and an
        `extern "C"` around one of its definitions is the same debt as the header's."""
        if unit not in self.c_defined:
            if self.root is None:
                self.c_defined[unit] = set()
                return self.c_defined[unit]
            if self.sources is None:
                self.sources = _source_files(self.root, self.revision)
            rels = [rel for rel in self.sources if (rel == unit or rel.endswith("/" + unit))
                    and any(rel.startswith(root.rstrip("/") + "/") for root in self.library)]
            texts = _read(self.root, self.revision, rels)
            self.c_defined[unit] = set().union(*(extern_c_definitions(text) for text in texts.values()))
        return self.c_defined[unit]

    def functions(self, name: str) -> tuple[set[str], set[str]]:
        """(symbols, units) of the free functions named `name`: its C symbol and its C++ ones (name__F...)."""
        if self.free is None:
            self.free = collections.defaultdict(set)
            for symbol in self.linkage:
                mangled = _FREE_SYMBOL.fullmatch(symbol)
                if mangled or not re.search(r"__\d|[^\w]", symbol):
                    self.free[mangled[1] if mangled else symbol].add(symbol)
        symbols = self.free.get(name, set())
        return symbols, set().union(*(self.linkage[s] for s in symbols)) if symbols else set()

    def mangled_only(self, name: str) -> bool:
        """True when symbols.txt has C++ functions named `name` (name__F...) and no C one."""
        return name not in self.linkage and bool(self.functions(name)[0])

    def cxx_linkage(self, name: str) -> bool:
        """True when a C++ unit, and no C unit, defines the function with C++ linkage. A middleware unit is never
        C++: the libraries are C, whatever the unit's file is called. A definition under `extern "C"` in the
        library unit's own source has C linkage (the runtime's and the SDK's .cpp files define their C entry points
        so); one that only takes it from a header's prototype, or a game unit's, does not."""
        units = self.linkage.get(name, ())
        return any(Path(u).suffix.lower() in CPP_SUFFIXES and u not in self.middleware
                   and name not in self.c_definitions(u) for u in units) and \
            not any(Path(u).suffix.lower() == ".c" for u in units)


def _source_files(root: Path, revision: str | None) -> list[str]:
    """The C++ source files git knows at a revision (None: the working tree, tracked and untracked)."""
    command = ["ls-tree", "-r", "-z", "--name-only", revision] if revision else \
        ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    result = subprocess.run(["git", "-C", str(root), *command], capture_output=True, check=False)
    return sorted({rel for rel in result.stdout.decode("utf-8", "surrogateescape").split("\0")
                   if Path(rel).suffix.lower() in CPP_SUFFIXES})


def _config_dirs(project: Project, repo: str) -> list[str]:
    """Where the config.yml files are (the manifest's `quality.config`, else `config`)."""
    return list(project.config["repositories"][repo].get("quality", {}).get("config") or ["config"])


def _read(root: Path, revision: str | None, rels: list[str]) -> dict[str, str]:
    """The text of each file that exists at a revision (None: the working tree), by path."""
    if revision is None:
        return {rel: (root / rel).read_text(encoding="utf-8", errors="replace") for rel in rels
                if (root / rel).is_file()}
    if not rels:
        return {}
    result = subprocess.run(["git", "-C", str(root), "cat-file", "--batch"], capture_output=True, check=False,
                            input=b"".join(f"{revision}:{rel}\n".encode() for rel in rels))
    out, data, at = {}, result.stdout, 0
    for rel in rels:
        end = data.find(b"\n", at)
        header = data[at:end].split()
        at = end + 1
        if len(header) < 3 or header[-1] == b"missing":
            continue
        size = int(header[2])
        out[rel] = data[at:at + size].decode("utf-8", errors="replace")
        at += size + 1
    return out


def read_config(root: Path, revision: str | None, dirs: list[str]) -> Config:
    """Every config.yml's symbols.txt and splits.txt under `dirs` at a revision (None: the working tree): which unit
    defines each function, which units start in configure.py's middleware range, and the two files' texts."""
    if revision is None:
        configs = sorted(p.relative_to(root).as_posix() for d in dirs if (root / d).is_dir()
                         for p in (root / d).rglob("config.yml"))
    else:
        listing = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z", "--name-only", revision, "--",
                                  *dirs], capture_output=True, check=False)
        configs = sorted(rel for rel in listing.stdout.decode("utf-8", "surrogateescape").split("\0")
                         if rel.endswith("config.yml"))
    pairs = []
    for text in _read(root, revision, configs).values():
        paths = dict(_CONFIG_PATHS.findall(text))
        if "symbols" in paths:
            pairs.append((paths["symbols"], paths.get("splits")))
    texts = _read(root, revision, sorted({p for pair in pairs for p in pair if p}))
    config = Config(collections.defaultdict(set), root=root, revision=revision)
    libraries = middleware(_read(root, revision, ["configure.py"]).get("configure.py", ""))
    for symbols_path, splits_path in sorted(set(pairs)):
        config.pairs.append((texts.get(symbols_path, ""), texts.get(splits_path, "") if splits_path else ""))
        units = split_units(texts.get(splits_path, "")) if splits_path else []
        starts = [u[0] for u in units]
        if libraries:
            config.middleware.update(unit for start, _, unit in units if libraries[0] <= start < libraries[1])
        for line in texts.get(symbols_path, "").splitlines():
            match = _SYMBOL.match(line.strip())
            if not match or match[2] != ".text" or not re.search(r"\btype:function\b", match[4]):
                continue
            index = bisect.bisect_right(starts, int(match[3], 16)) - 1
            if index >= 0 and units[index][0] <= int(match[3], 16) < units[index][1]:
                config.linkage[match[1]].add(units[index][2])
    return config


def _config(project: Project, repo: str, revision: str | None, tree: set[str]) -> Config | None:
    """The config at a revision, when a check reads it."""
    if not tree & {"header_extern_c", "misowned_member", "duplicate_decl", "extern_c_cxx"}:
        return None
    config = read_config(project.root(repo), revision, _config_dirs(project, repo))
    config.library = _library_roots(project, repo)
    return config


def _totals(scans: dict[str, _Scan], related: dict[str, list[tuple[int, str, str]]]) -> collections.Counter:
    totals: collections.Counter = collections.Counter()
    for scan in scans.values():
        totals.update(scan.counts)
    for found in related.values():
        totals.update(key for _, key, _ in found)
    return totals


def _library_roots(project: Project, repo: str) -> list[str]:
    """Where the files read only to pair a prototype with its definition and to type the members misowned_member
    judges are (the manifest's `quality.library`, else libs)."""
    return list(project.config["repositories"][repo].get("quality", {}).get("library", ["libs"]))


def _context_roots(project: Project, repo: str, paths: list[str] | None) -> list[str]:
    """The library roots, and when the count is limited to some paths, the rest of the quality scope too: a class,
    its bases and its definitions live outside the counted folder, and the cross-file checks need them."""
    roots = _library_roots(project, repo)
    return roots + [r for r in _paths(project, repo, None)[0] if r not in roots] if paths else roots


def _library(root: Path, revision: str | None, roots: list[str]) -> dict[str, str]:
    """The source files under `roots` at a revision (None: the working tree), by path."""
    if not roots:
        return {}
    return dict(_revision_files(root, revision, roots, []) if revision else _tree_files(root, roots, []))


# What the cross-file checks read from a file outside the count: its signatures (param_name_split, void_function)
# and, for a public header under a library root, its prototypes (duplicate_decl).
_LIBRARY_CHECKS = {"param_name_split", "void_function", "duplicate_decl"}


def _library_facts(texts: dict[str, str], tree: set[str], roots: list[str]) -> dict[str, tuple[list, list]]:
    """(signatures(), free_prototypes() of a public library header) of the files read only for context."""
    out = {}
    for rel, text in texts.items():
        source = _Source(text)
        header = Path(rel).suffix.lower() in HEADER_SUFFIXES and _public(rel) and \
            any(rel.startswith(root.rstrip("/") + "/") for root in roots)
        out[rel] = (signatures(source) if tree & {"param_name_split", "void_function"} else [],
                    free_prototypes(source) if header and "duplicate_decl" in tree else [])
    return out


def describe(key: str, catalog: Iterable[Pattern] = ()) -> dict[str, str]:
    """A check's key, name, example, group and category (its group's title), for a report."""
    if key in OWNERSHIP:
        name, example, group = *OWNERSHIP[key], "ownership"
    else:
        pattern = next((p for p in catalog if p.key == key), None) or _DEFAULTS.get(key)
        group = pattern.group if pattern else "custom"
        name, example = DISPLAY.get(key) or ((pattern.label if pattern else key), "")
    return {"key": key, "name": name, "example": example, "group": group,
            "category": GROUP_TITLES.get(group, group.capitalize())}


def audit(project: Project, repo: str, paths: list[str] | None = None, revision: str | None = None,
          top: int = 15) -> dict[str, Any]:
    """Counts per pattern for the working tree (or a revision), the files holding the most debt, and the members in
    the wrong class (beside the total, not in it)."""
    catalog, tree, owned = _checks(project, repo)
    roots, exclude = _paths(project, repo, paths)
    root = project.root(repo)
    texts = dict(_revision_files(root, revision, roots, exclude) if revision else _tree_files(root, roots, exclude))
    image = image_range(project, repo)
    virtuals = Virtuals(texts)
    scans = {rel: _scan(rel, text, catalog, image, virtuals=virtuals) for rel, text in texts.items()}
    config = _config(project, repo, revision, tree)
    other = _library(root, revision, _context_roots(project, repo, paths)) \
        if tree & (_LIBRARY_CHECKS | {"misowned_member", "overlay_type"}) else {}
    other = {rel: text for rel, text in other.items() if rel not in texts}
    library = _library_facts(other, tree, _library_roots(project, repo)) if tree & _LIBRARY_CHECKS else None
    members = text_relations(texts | other, config, scans, tree)
    related = _relations(scans, tree, owned, config, library, image, members)
    totals = _totals(scans, related)
    keys = {p.key for p in catalog}
    per_file = {}
    for rel, scan in scans.items():
        found = scan.counts + collections.Counter(key for _, key, _ in related.get(rel, []) if key in keys)
        if found:
            per_file[rel] = found
    groups = collections.Counter()
    for pattern in catalog:
        groups[pattern.group] += totals[pattern.key]
    worst = sorted(per_file.items(), key=lambda item: -sum(item[1].values()))[:top]
    return {"repo": repo, "revision": revision or "working tree", "paths": roots, "files": len(scans),
            "files_with_debt": len(per_file),
            "counts": [{**describe(p.key, catalog), "label": p.label, "count": totals[p.key]} for p in catalog],
            "ownership": [{**describe(k), "label": OWNERSHIP[k][0], "count": totals[k]} for k in owned],
            "groups": dict(groups), "total": sum(totals[p.key] for p in catalog),
            "worst_files": [{"path": rel, "total": sum(c.values()), "top": c.most_common(3)} for rel, c in worst]}


def _git(root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(root), "-c", "core.quotePath=false", *args], capture_output=True,
                            check=False)
    if result.returncode:
        raise ValueError(f"git {args[0]}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode("utf-8", errors="surrogateescape")


Hunk = tuple[range, range]   # a diff hunk: the lines `before` removed, the lines `after` added


def _diff(root: Path, before: str, after: str | None, roots: list[str],
          exclude: list[re.Pattern]) -> dict[str, list[Hunk]]:
    """{source file that differs between `before` and `after` (None: the working tree, untracked files included):
    its hunks}; an untracked file is one hunk adding all of it."""
    out: dict[str, list[Hunk]] = {}
    current = old = None
    header = False
    for line in _git(root, "diff", "-U0", "--text", "--no-renames", "--no-color", "--no-ext-diff", before,
                     *([after] if after else []), "--", *roots).splitlines():
        if line.startswith("diff --git "):
            current, header, old = None, True, None
        elif header and line.startswith("--- "):   # ---/+++ are headers only before the first @@
            old = _diff_path(line[4:])
        elif header and line.startswith("+++ "):
            current = _diff_path(line[4:]) or old
            if current is not None and _keep(current, exclude):
                out.setdefault(current, [])
            else:
                current = None
        elif line.startswith("@@") and current is not None:
            header = False
            hunk = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if hunk:
                old_at, old_n, new_at, new_n = (int(n) if n is not None else 1 for n in hunk.groups())
                out[current].append((range(old_at, old_at + old_n), range(new_at, new_at + new_n)))
    if not after:
        for rel in _git(root, "ls-files", "-z", "-o", "--exclude-standard", "--", *roots).split("\0"):
            if rel and _keep(rel, exclude) and (root / rel).is_file():
                lines = len((root / rel).read_text(encoding="utf-8", errors="replace").splitlines())
                out[rel] = [(range(0), range(1, lines + 2))]
    return out


def _diff_path(field: str) -> str | None:
    """The path of a diff's ---/+++ line less its a/ or b/ (None for /dev/null). Git quotes a path holding special
    characters and ends one holding a space with a tab."""
    field = field.rstrip("\t")
    if field == "/dev/null":
        return None
    if len(field) > 1 and field[0] == field[-1] == '"':
        field = field[1:-1]
    return field[2:]


def _placed(counts: collections.Counter, found: list[tuple[str, tuple[int, str, str, str]]]) \
        -> list[tuple[str, tuple[int, str, str, str]]]:
    """The findings in `found` (taken in path and line order) that account for `counts`, a multiset of identities."""
    left, out = collections.Counter(counts), []
    for rel, f in sorted(found, key=lambda item: (item[0], item[1][0])):
        if left[identity(*f[1:])] > 0:
            left[identity(*f[1:])] -= 1
            out.append((rel, f))
    return out


def _hunk(hunks: dict[str, list[Hunk]], rel: str, line: int, side: int) -> int | None:
    """The hunk of rel holding line among the lines `before` removed (side 0) or `after` added (side 1)."""
    found = hunks.get(rel, ())
    index = bisect.bisect_right(found, line, key=lambda hunk: hunk[side].start) - 1   # sorted, disjoint per side
    return index if index >= 0 and line in found[index][side] else None


def compare(project: Project, repo: str, before: str, after: str | None = None,
            paths: list[str] | None = None) -> dict[str, Any]:
    """Debt at `before` (a revision) and `after` (a revision, or the working tree), check by check: the tree's count
    at each, and what the change between them removed and added. Findings are matched by their text and the line they
    are on, so code that only moves (between functions or files) counts as neither, and neither does a hunk that
    rewrites a debt line without adding a finding of its check (a rename on the line), while debt on a new line
    counts even when it reads the same as debt removed elsewhere. Also the findings the change added on its own lines,
    and the members in the wrong class (beside the total, not in it). A header's extern "C" is judged against the
    config at `after` on both sides, so only header edits move it; a member that belongs to another class against
    each side's own."""
    catalog, tree, owned = _checks(project, repo)
    roots, exclude = _paths(project, repo, paths)
    root = project.root(repo)
    image = image_range(project, repo)
    hunks = _diff(root, before, after, roots, exclude)
    head_config = _config(project, repo, after, tree)
    changed = set(hunks)
    head_texts = dict(_revision_files(root, after, roots, exclude) if after else _tree_files(root, roots, exclude))
    head_virtuals = Virtuals(head_texts)
    head = {rel: _scan(rel, text, catalog, image, keep=rel in changed, virtuals=head_virtuals)
            for rel, text in head_texts.items()}
    wanted = sorted(changed) if len(changed) <= 500 else roots
    base_texts = {rel: text for rel, text in (_revision_files(root, before, wanted, exclude) if changed else ())
                  if rel in changed}
    base_virtuals = Virtuals(lambda: {rel: text for rel, text in head_texts.items() if rel not in changed} | base_texts)
    base_changed = {rel: _scan(rel, text, catalog, image, keep=True, virtuals=base_virtuals)
                    for rel, text in base_texts.items()}
    base = {rel: scan for rel, scan in head.items() if rel not in changed} | base_changed
    head_library = base_library = head_members = base_members = None
    head_other: dict[str, str] = {}
    base_other: dict[str, str] = {}
    if tree & (_LIBRARY_CHECKS | {"misowned_member", "overlay_type"}):
        library_roots = _context_roots(project, repo, paths)
        head_other = {rel: text for rel, text in _library(root, after, library_roots).items() if rel not in head_texts}
        moved = set(_diff(root, before, after, library_roots, [])) - set(head_texts) - changed if library_roots else set()
        moved_texts = _library(root, before, sorted(moved))
        base_other = {rel: text for rel, text in head_other.items() if rel not in moved} | moved_texts
    if tree & _LIBRARY_CHECKS:
        own_roots = _library_roots(project, repo)
        head_library = _library_facts(head_other, tree, own_roots)
        base_library = {rel: facts for rel, facts in head_library.items() if rel not in moved} | \
            _library_facts(moved_texts, tree, own_roots)
    if tree & {"misowned_member", "overlay_type"}:
        # a member's class is judged against each side's own config, since a rename changes symbols.txt and the
        # source together
        base_config = _config(project, repo, before, tree) if head_config is not None else None
        head_members = text_relations(head_texts | head_other, head_config, head, tree)
        base_members = text_relations({rel: text for rel, text in head_texts.items() if rel not in changed} |
                                      base_texts | base_other, base_config, base, tree)
    head_related = _relations(head, tree, owned, head_config, head_library, image, head_members)
    if "blob_type" in {p.key for p in catalog}:
        for rel, found in renamed_blobs(base_changed.values(), head,
                                        {rel: head_texts[rel] for rel in changed if rel in head}).items():
            head_related[rel] = head_related.get(rel, []) + found
    base_related = _relations(base, tree, owned, head_config, base_library, image, base_members)
    head_totals, base_totals = _totals(head, head_related), _totals(base, base_related)

    # Findings across files can change in files the change did not touch (a class gained a base, a class's other
    # copy went away), so they are matched over the whole tree.
    base_text = lambda rel: base_texts[rel] if rel in base_texts else head_texts.get(rel, "")
    head_found = {rel: _in_context(head[rel].found, head_texts[rel]) for rel in changed if rel in head}
    base_found = {rel: _in_context(scan.found, base_texts[rel]) for rel, scan in base_changed.items()}
    head_own = {rel: _in_context(found, head_texts.get(rel, "")) for rel, found in head_related.items()}
    base_own = {rel: _in_context(found, base_text(rel)) for rel, found in base_related.items()}
    rise = collections.Counter(identity(*f[1:]) for side in (head_found, head_own) for found in side.values()
                               for f in found)
    fall = collections.Counter(identity(*f[1:]) for side in (base_found, base_own) for found in side.values()
                               for f in found)
    rise, fall = rise - fall, fall - rise
    added, removed = collections.Counter(), collections.Counter()
    for (key, *_), n in rise.items():
        added[key] += n
    for (key, *_), n in fall.items():
        removed[key] += n

    # Where they are: the rise on lines the change added (and in files a cross-file finding moved in), the fall on
    # lines it removed. A hunk that replaces lines nets each check within it, so rewriting a debt line (renaming a
    # variable on it) is neither added nor removed debt.
    risen, fallen = [], []
    for rel in sorted(changed & head.keys()):
        lines = {n for _, add in hunks[rel] for n in add}
        risen += [(rel, f) for f in head_found[rel] + head_own.get(rel, []) if f[0] in lines]
    risen += [(rel, f) for rel, found in head_own.items() if rel not in changed for f in found]
    for rel in base_changed:
        lines = {n for gone, _ in hunks[rel] for n in gone}
        fallen += [(rel, f) for f in base_found[rel] + base_own.get(rel, []) if f[0] in lines]
    replaced = collections.Counter((rel, _hunk(hunks, rel, f[0], 0), f[1]) for rel, f in _placed(fall, fallen))
    placed = _placed(rise, risen)
    # A cross-file finding can appear on a line the change kept (its partner changed): list it there.
    rest = rise - collections.Counter(identity(*f[1:]) for _, f in placed)
    listed = {id(f) for _, f in placed}
    kept = [(rel, f) for rel in sorted(changed & head.keys()) for f in head_own.get(rel, []) if id(f) not in listed]
    new = []
    for rel, (line, key, text, _) in placed + _placed(rest, kept):
        at = (rel, _hunk(hunks, rel, line, 1), key)
        if at[1] is not None and replaced[at] > 0:
            replaced[at] -= 1
            added[key] -= 1
            removed[key] -= 1
        else:
            new.append({"key": key, "path": rel, "line": line, "text": text})

    def row(key: str, label: str) -> dict[str, Any]:
        return {**describe(key, catalog), "label": label, "before": base_totals[key], "after": head_totals[key],
                "delta": head_totals[key] - base_totals[key], "removed": removed[key], "added": added[key]}

    def commit(revision: str | None) -> str | None:
        return _git(root, "rev-parse", "--verify", f"{revision}^{{commit}}").strip() if revision else None

    rows = [row(p.key, p.label) for p in catalog]
    return {"repo": repo, "before": before, "after": after or "working tree", "before_commit": commit(before),
            "after_commit": commit(after), "files_changed": len(changed), "rows": rows,
            "ownership": [row(k, OWNERSHIP[k][0]) for k in owned],
            "total": {k: sum(r[k] for r in rows) for k in ("before", "after", "delta", "removed", "added")},
            "worse": [r for r in rows if r["delta"] > 0], "new": new}


def findings(text: str, catalog: Iterable[Pattern], header: bool = False, skip: Iterable[str] = ()) -> list[dict]:
    """Every match in a piece of source (one line or a function body), for check and port readiness; `blocks`
    says whether it hides what the code does (spelling debt such as a hand-mangled call does not). In a header,
    what is debt only in a source file (a class declared with virtuals) is none. `skip` names patterns the caller
    judges itself (check reads the parser-judged checks against the whole file, `parsed_findings`). Of those,
    `extern "C"`, string casts, register names, no-ops and padding accesses are judged in a piece; the rest need the
    whole file, its path, the whole tree or the config."""
    code = _strip_comments(text)
    out = []
    for pattern in catalog:
        if (header and pattern.sources_only) or pattern.key in skip or _elsewhere(pattern):
            continue
        if _parsed(pattern):
            judge = {"extern_c": lambda: [f'extern "C" {name}' for _, name in extern_c_debt(text)],
                     "string_cast": lambda: [found for _, found in string_casts(text)],
                     "register_name": lambda: [found for _, found in register_names(text, _Source(text))],
                     "no_op": lambda: [found for _, found in no_ops(_Source(text))],
                     "pad_access": lambda: [found for _, found in pad_accesses(_Source(text))]}.get(pattern.key)
            out += [{"key": pattern.key, "label": pattern.label, "text": found, "group": pattern.group,
                     "blocks": pattern.blocks_port} for found in (judge() if judge else [])]
            continue
        for match in pattern.regex.finditer(code):
            out.append({"key": pattern.key, "label": pattern.label, "text": match.group(0)[:80],
                        "group": pattern.group, "blocks": pattern.blocks_port})
    return out


def body(lines: list[str], start: int) -> tuple[int, int] | None:
    """(first, last) 0-based line indexes of the brace-delimited body that opens at or after `start`."""
    depth, opened = 0, False
    for index in range(start, min(len(lines), start + 4000)):
        code = _strip_comments(lines[index])
        for char in code:
            if char == "{":
                depth += 1
                opened = True
            elif char == "}":
                depth -= 1
                if opened and depth == 0:
                    return start, index
        if not opened and index > start + 12:
            return None
    return None
