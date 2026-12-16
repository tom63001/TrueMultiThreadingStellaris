#!/usr/bin/env python3
"""
Phase 0 Codebase Offset Census & Incremental Raw-Offset CI Gate for stellaris_mt.

Pure Python 3 standard-library tool (zero external pip dependencies, zero game binary required).
Scans production C/C++ sources under `mt/src/` (excluding `mt/src/third_party/`), classifies each
source file into its owning target (`win64_v462_9281`, `win64_v314_b9c5`, `macos_arm64_v462_9281`,
or `core_infra`), strips comments and string literals while preserving exact 1-based line numbers,
and audits:
  1. `named_rva_defs`: named RVA constants in image RVA range or `*_rva` namespaces.
  2. `named_offset_defs`: named game-layout offset/stride/size constants, plus a cross-file
     duplicate same-name offset census (highlighting `kPoolSlotsOff` across all 16 headers and
     all other multi-header offset constants).
  3. `inline_memory_reads` and `inline_memory_writes`: cast-based pointer arithmetic
     (`reinterpret_cast<...>(expr + off)`), uncasted pointer displacements (`ptr + 0x...`,
     `ptr - 0x...`, `ptr + decimal`), byte-array / vtable indexing (`icon[0x93bu]`,
     `g[0x1f0]`, `vt[0x58 / 8]`), and non-type template offset arguments
     (`resolve_pool_obj<0x20u>(...)`, `s9d_call_vt_bool<0x38>(...)`), distinguishing write sites
     (`=`, `+=`, `++`, `--`, `memcpy` dst, interlocked/atomic stores) from read sites.
  4. `sdk_typed_unit_defs`: handwritten `mts::sdk::{ByteOffset,StrideBytes,FuncRva,VtableSlot}`
     constructions in explicit declarations, `auto`-deduced declarations, direct inline temporaries,
     and `using`/`typedef` aliases, gated by `deferred_typed_offsets`.
  5. `ambiguous_review`: pointer-like `ident + 0x...` or unresolved offset/template arguments
     whose value cannot be statically resolved, using per-function variable provenance instead of
     global variable-name blacklists.
  6. `enforced_scopes`: file-scoped or function-scoped rules forbidding raw game-layout offsets
     (all raw offsets or specific numeric displacements/patterns) and unapproved handwritten SDK
     typed units in migrated `mts::sdk` code.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = 1
MACHO_ARM64_BASE = 0x100000000
MAX_IMAGE_RVA = 0x04000000
MIN_HIGH_RVA = 0x00040000
MIN_LOW_RVA = 0x00001000

TARGETS_ORDER: Tuple[str, ...] = (
    "win64_v462_9281",
    "win64_v314_b9c5",
    "macos_arm64_v462_9281",
    "core_infra",
)

HEX_CHARS = set("0123456789abcdefABCDEF")

CPP_KEYWORDS: Set[str] = {
    "alignas",
    "alignof",
    "and",
    "asm",
    "auto",
    "bool",
    "break",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "const_cast",
    "constexpr",
    "constinit",
    "continue",
    "decltype",
    "default",
    "delete",
    "do",
    "double",
    "dynamic_cast",
    "else",
    "enum",
    "explicit",
    "extern",
    "false",
    "float",
    "for",
    "friend",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "mutable",
    "namespace",
    "new",
    "noexcept",
    "nullptr",
    "operator",
    "or",
    "private",
    "protected",
    "public",
    "register",
    "reinterpret_cast",
    "requires",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "static_cast",
    "struct",
    "switch",
    "template",
    "this",
    "thread_local",
    "throw",
    "true",
    "try",
    "typedef",
    "typeid",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "void",
    "volatile",
    "wchar_t",
    "while",
}

CANONICAL_SDK_UNITS: Tuple[str, ...] = (
    "ByteOffset",
    "StrideBytes",
    "FuncRva",
    "VtableSlot",
)

CAST_TEMPLATE_NAMES: Set[str] = {
    "static_cast",
    "reinterpret_cast",
    "const_cast",
    "dynamic_cast",
    "bit_cast",
}

NON_OFFSET_STD_TEMPLATES: Set[str] = {
    "array",
    "bitset",
    "get",
    "make_unique",
    "make_shared",
    "tuple_element",
    "integral_constant",
    "aligned_storage",
    "aligned_storage_t",
}

DEFAULT_DEFERRED_TYPED_OFFSET_REASONS: Dict[Tuple[str, str, str, str], str] = {
    (
        "mt/src/opt_s6_render.cpp",
        "s6_gui_update_elements_entry",
        "ByteOffset",
        "kV462GuiElementsArrayOff",
    ): "Deferred CGui.m_Elements embedded array member offset pending Phase 3 CGuiLayout migration",
}

RAW_CONST_DECL_RE = re.compile(
    r"\b(?:inline\s+|static\s+|constexpr\s+|const\s+)+"
    r"(?:std::)?(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|DWORD|ULONG|unsigned(?:\s+int|\s+long(?:\s+long)?)?|int|long(?:\s+long)?)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*([^;{}]+)|\{\s*([^;{}]+)\s*\})\s*;"
)

FN_PTR_ALIAS_RE = re.compile(
    r"\busing\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]*\(\s*(?:__fastcall|__cdecl|__stdcall|WINAPI|\*)\s*\*"
)

OFFSET_NAME_SUFFIX_RE = re.compile(
    r"(?:^k(?:Off|Offset|Stride)[A-Z_]|"
    r"(?:Off|Offset|Stride|SlotBytes|SlotSize|ElemSize|EntrySize|ByteSize|StructSize|VtblIdx|VtableSlot|VfnIndex)(?:[0-9]|$))"
)

EXPLICIT_LAYOUT_CONST_RE = re.compile(
    r"^(?:kCountryUsableBp(?:Data|Cnt)|kTls[A-Z]\w*|k(?:V314)?GameState[A-Z]\w*|kV314Impl[A-Z]\w*|kCTaskSize|kModBlockAllocSize)$"
)

NON_GAME_CONST_NAME_RE = re.compile(
    r"(?:"
    r"Mask|Bits?|Sentinel|Magic|Seed|Version|Timestamp|SizeOfImage|Machine|"
    r"Fixed|Unreachable|RngLine|Tag[0-9A-Fa-f]{2,}|ScopeType|RuleId|Mod[A-Za-z0-9]*Id|MultId|ComboId|"
    r"LutSize|^kMax[A-Z]\w*|^kMin[A-Z]\w*|Max(?:Combo|Filter|Sibling|Workers|Threads|Mirrors|Depth|Nodes|Slots|Entries|Clusters)?$"
    r"|MinSiblings$|Limit$|Budget|HoldMs|GraceMs|Interval|Period|Freq|Spin|Threshold|Cooldown|Strikes|"
    r"Bytes$|^k\d+(?:Kb|Mb|Gb|KiB|MiB|GiB)$|"
    r"FowOffFlag|^kGL_|^kMulOff$|^kDivOff$|^kOff$|^kFixedHalfPiOff$"
    r")"
)

PE_MACHO_HEADER_TYPE_RE = re.compile(
    r"\b(?:IMAGE_[A-Z0-9_]+|PIMAGE_[A-Z0-9_]+|mach_header(?:_64)?|load_command|segment_command(?:_64)?|section(?:_64)?|uuid_command|dylib_command)\b"
)

RVA_HINT_NAME_RE = re.compile(
    r"(?:Rva|Ptr|Addr|Fn|Hook|Patch|Resume|Vtable|VfnRet|Ret(?:True|False|Zero|Void|Self|Addr)|Helper|Global)"
)

EXE_BASE_EXPR_RE = re.compile(
    r"\b(?:exe_base|module_base|image_base|dylib_base|macho_base)\b"
)

KNOWN_PTR_VAR_NAMES: Set[str] = {
    "arr",
    "arr_ptr",
    "all_arr",
    "all_icons_p",
    "base",
    "base_ptr",
    "bucket",
    "child",
    "child_head",
    "col",
    "colony",
    "comp",
    "country",
    "cur",
    "dst",
    "el",
    "elem",
    "ent",
    "entity",
    "events",
    "first_child",
    "first_node",
    "fleet",
    "g",
    "gal_arr",
    "gal_icons_p",
    "gal_pool",
    "gal_slots",
    "gfx",
    "gs",
    "gui",
    "gui_gfx",
    "gui_self",
    "head",
    "icon",
    "idler",
    "impl",
    "m",
    "mgr",
    "mod",
    "mouse",
    "next",
    "node",
    "obj",
    "orig_rcx",
    "owner",
    "p",
    "parent",
    "pf",
    "pg",
    "pg_pool",
    "pg_slots",
    "planet",
    "pool",
    "pool_arr",
    "pool_p",
    "pool_slots",
    "pop",
    "pop_group",
    "prev",
    "ptr",
    "raw",
    "rcx",
    "rdx",
    "s",
    "sec",
    "sector_obj",
    "self",
    "ship",
    "ship_pool",
    "sib",
    "sibling",
    "slots",
    "src",
    "starbase",
    "start_node",
    "sys",
    "sys_ptr",
    "tail",
    "target",
    "this_ptr",
    "tls",
    "v",
    "weapon",
}

KNOWN_SCALAR_VAR_NAMES: Set[str] = {
    "a",
    "align",
    "b0",
    "b1",
    "bg",
    "bit",
    "bits",
    "budget",
    "c",
    "cap",
    "capacity",
    "cnt",
    "col",
    "code_char",
    "count",
    "cur_gen",
    "d",
    "day",
    "delta",
    "depth",
    "diff",
    "dist",
    "dt",
    "end",
    "end_idx",
    "epoch",
    "err",
    "errors",
    "flags",
    "gen",
    "h",
    "hash",
    "hi",
    "hops",
    "i",
    "id",
    "idx",
    "j",
    "k",
    "key",
    "len",
    "length",
    "lo",
    "mask",
    "max_id",
    "max_workers",
    "mid",
    "mode",
    "my_idx",
    "n",
    "new_cnt",
    "now",
    "num",
    "nw",
    "off",
    "offset",
    "old_prot",
    "pos",
    "prot_len",
    "psz",
    "qword",
    "rel",
    "rem",
    "res",
    "ret",
    "rva",
    "s",
    "seed",
    "seen_gen",
    "shift",
    "sig_len",
    "size",
    "slot_idx",
    "span",
    "speed",
    "spin",
    "start",
    "state",
    "step",
    "stolen",
    "sub_end",
    "sum",
    "sz",
    "tag",
    "tick",
    "ticks",
    "total",
    "tpos",
    "ts",
    "u",
    "val",
    "ver",
    "vm",
    "w",
    "word",
    "worker_idx",
    "x",
    "y",
    "z",
}

VTABLE_VAR_RE = re.compile(r"^(?:vt|vtbl|vtable|[A-Za-z0-9_]*_(?:vt|vtbl|vtable))$")

ATOMIC_WRITE_FN_RE = re.compile(
    r"(?:_Interlocked[A-Za-z0-9_]*|Interlocked[A-Za-z0-9_]*|"
    r"__atomic_(?:store|exchange|fetch_add|fetch_sub|fetch_and|fetch_or|fetch_xor|compare_exchange)[A-Za-z0-9_]*)$"
)

MEM_WRITE_DST_FN_RE = re.compile(r"(?:std::)?(?:memcpy|memmove|memset)$")
MEM_READ_SRC_FN_RE = re.compile(r"(?:std::)?(?:memcpy|memmove|memcmp)$")
PREFETCH_FN_RE = re.compile(r"(?:_mm_prefetch|__builtin_prefetch)$")


def classify_target(rel_path: str) -> str:
    """Classify a repo-relative `mt/src/...` path into its owning target bucket."""
    norm = rel_path.replace("\\", "/")
    if norm.startswith("mt/src/v314/"):
        return "win64_v314_b9c5"
    if norm.startswith("mt/src/macos/"):
        return "macos_arm64_v462_9281"
    base = os.path.basename(norm)
    if norm.startswith("mt/src/") and "/" not in norm[len("mt/src/") :] and base.startswith("opt_"):
        return "win64_v462_9281"
    return "core_infra"


def strip_comments_and_strings_keep_lines(raw: str) -> Tuple[str, List[int]]:
    """
    Strip C/C++ line comments, block comments, string literals, raw string literals,
    and character literals (without stripping C++14 numeric digit separators like 1'000),
    replacing stripped characters with spaces while preserving every '\\n' at its exact offset.
    Returns (cleaned_source, newline_offsets).
    """
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    n = len(text)
    out = list(text)
    i = 0

    while i < n:
        ch = text[i]

        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = i
            while j < n and text[j] != "\n":
                out[j] = " "
                j += 1
            i = j
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            j = i + 2
            while j < n:
                if text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    out[j] = " "
                    out[j + 1] = " "
                    j += 2
                    break
                if text[j] != "\n":
                    out[j] = " "
                j += 1
            i = j
            continue

        # Numeric literal (handles 0x1234'5678 and 1'000'000 so ' is never mistaken for a char literal)
        if ch.isdigit():
            j = i + 1
            while j < n:
                cj = text[j]
                if cj.isalnum() or cj == "_":
                    j += 1
                elif cj == "'" and j + 1 < n and (text[j + 1].isalnum()):
                    # Replace digit separator apostrophe with underscore placeholder? Better: keep digits contiguous?
                    # No, keeping "'" and stripping "'" in _parse_int_token keeps exact char offsets!
                    j += 2
                else:
                    break
            i = j
            continue

        # Raw string literal R"delim(...)delim"
        if ch == "R" and i + 1 < n and text[i + 1] == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            k = i + 2
            while k < n and k - (i + 2) <= 16 and text[k] not in ('(', ' ', '\t', '\n', '\\', ')'):
                k += 1
            if k < n and text[k] == "(":
                delim = text[i + 2 : k]
                closing = ")" + delim + '"'
                end_idx = text.find(closing, k + 1)
                out[i] = " "
                out[i + 1] = '"'
                for p in range(i + 2, k + 1):
                    out[p] = " "
                if end_idx < 0:
                    for p in range(k + 1, n):
                        if out[p] != "\n":
                            out[p] = " "
                    break
                for p in range(k + 1, end_idx + len(closing) - 1):
                    if out[p] != "\n":
                        out[p] = " "
                out[end_idx + len(closing) - 1] = '"'
                i = end_idx + len(closing)
                continue

        # Standard string literal "..."
        if ch == '"':
            j = i + 1
            while j < n:
                cj = text[j]
                if cj == "\\" and j + 1 < n:
                    if out[j] != "\n":
                        out[j] = " "
                    if out[j + 1] != "\n":
                        out[j + 1] = " "
                    j += 2
                    continue
                if cj == '"':
                    j += 1
                    break
                if out[j] != "\n":
                    out[j] = " "
                j += 1
            i = j
            continue

        # Character literal '...'
        if ch == "'":
            j = i + 1
            while j < n:
                cj = text[j]
                if cj == "\\" and j + 1 < n:
                    if out[j] != "\n":
                        out[j] = " "
                    if out[j + 1] != "\n":
                        out[j + 1] = " "
                    j += 2
                    continue
                if cj == "'":
                    out[i] = "0"
                    for p in range(i + 1, j + 1):
                        if out[p] != "\n":
                            out[p] = " "
                    j += 1
                    break
                if cj == "\n":
                    break
                j += 1
            i = j
            continue

        i += 1

    cleaned = "".join(out)
    newlines = [idx for idx, c in enumerate(cleaned) if c == "\n"]
    return cleaned, newlines


def offset_to_line(newlines: Sequence[int], pos: int) -> int:
    return 1 + bisect_right(newlines, pos)


_CPP_INT_SUFFIX_RE = re.compile(r"(?:[uU](?:ll|LL|[lLzZ])?|(?:ll|LL|[lLzZ])[uU]?)$")


def _parse_int_literal(tok: str) -> Optional[int]:
    """
    Parse a C++20 integer literal (with optional leading +/- sign, valid `'` digit separators,
    and valid integer suffixes), following strict C++20 base rules:
      - `0x` / `0X`: hexadecimal (base 16)
      - `0b` / `0B`: binary (base 2)
      - `0`: zero
      - `0[0-7]+`: octal (base 8)
      - `0[0-9]*[89][0-9]*`: invalid octal -> None
      - `[1-9][0-9]*`: decimal (base 10)
    """
    s = tok.strip()
    if not s:
        return None
    sign = 1
    if s[0] in ("+", "-"):
        if s[0] == "-":
            sign = -1
        s = s[1:]
    if not s:
        return None
    m_suf = _CPP_INT_SUFFIX_RE.search(s)
    if m_suf:
        s = s[: m_suf.start()]
    if not s or s.endswith("'"):
        return None

    if re.fullmatch(r"0[xX][0-9a-fA-F](?:'?[0-9a-fA-F])*", s):
        return sign * int(s[2:].replace("'", ""), 16)
    if re.fullmatch(r"0[bB][01](?:'?[01])*", s):
        return sign * int(s[2:].replace("'", ""), 2)
    if s == "0":
        return 0
    if s[0] == "0":
        if re.fullmatch(r"0(?:'?[0-7])+", s):
            return sign * int(s.replace("'", ""), 8)
        return None
    if re.fullmatch(r"[1-9](?:'?[0-9])*", s):
        return sign * int(s.replace("'", ""), 10)
    return None


def _has_hex_or_octal_literal(expr: str) -> bool:
    """Return True iff `expr` contains a valid C++ hex (`0x...`) or multi-digit octal (`0[0-7]+`) literal."""
    for m in re.finditer(r"\b0[xX][0-9a-fA-F']+[uUlLzZ]*\b", expr):
        if _parse_int_literal(m.group(0)) is not None:
            return True
    for m in re.finditer(r"(?<![A-Za-z0-9_.])0(?:'?[0-7])+[uUlLzZ]*(?![A-Za-z0-9_.xXbB])", expr):
        if _parse_int_literal(m.group(0)) is not None:
            return True
    return False


def _expr_uses_known_offs(expr: str, known_offs: Dict[str, int]) -> bool:
    """Return True iff `expr` references any symbol in `known_offs` (Golden Rule: never exclude!)."""
    if not known_offs:
        return False
    return any(sym in known_offs for sym in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", expr))


def _eval_simple_const_expr(expr: str, known_consts: Dict[str, int]) -> Optional[int]:
    s = expr.strip()
    if not s:
        return None
    # Reject shifts/bitwise/float/sizeof/ternary expressions while allowing C++ `::` scope resolution!
    if any(op in s for op in ("<<", ">>", "~", "&", "|", "^", "sizeof", ".", "?")):
        return None
    if re.search(r"(?<!:):(?!:)", s):
        return None
    if re.search(r"\d+\.\d*|\d+[fF]\b", s):
        return None

    direct = _parse_int_literal(s)
    if direct is not None:
        return direct

    # Support `0x100... - 0x100000000` or simple +/- arithmetic of literals / [::]ns::kConst symbols
    if re.fullmatch(r"[0-9a-fA-FxXbB'uUlLzZ_A-Za-z:\s+\-*()/]+", s):
        tokens = re.findall(
            r"(?:(?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*|"
            r"0[xX][0-9a-fA-F']+[uUlLzZ]*|0[bB][01']+[uUlLzZ]*|\d[\d']*[uUlLzZ]*|[+\-*/()])",
            s,
        )
        if "".join(tokens) != re.sub(r"\s+", "", s):
            return None
        py_parts: List[str] = []
        for t in tokens:
            if t in ("+", "-", "*", "(", ")"):
                py_parts.append(t)
            elif t == "/":
                py_parts.append("//")
            else:
                lit = _parse_int_literal(t)
                if lit is not None:
                    py_parts.append(str(lit))
                else:
                    short = t.split("::")[-1]
                    if short in known_consts:
                        py_parts.append(str(known_consts[short]))
                    else:
                        return None
        try:
            val = eval(" ".join(py_parts), {"__builtins__": {}}, {})
            if isinstance(val, int):
                return val
        except Exception:
            return None
    return None


def _format_hex(val: int) -> str:
    if val < 0:
        return f"-0x{-val:x}"
    return f"0x{val:x}"


class FunctionSpan:
    __slots__ = ("name", "start_pos", "end_pos", "start_line", "end_line")

    def __init__(self, name: str, start_pos: int, end_pos: int, start_line: int, end_line: int) -> None:
        self.name = name
        self.start_pos = start_pos
        self.end_pos = end_pos
        self.start_line = start_line
        self.end_line = end_line


def _find_matching_delim(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    depth = 1
    pos = open_pos + 1
    n = len(text)
    while pos < n and depth > 0:
        c = text[pos]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return n - 1


def extract_function_and_namespace_spans(
    clean: str, newlines: Sequence[int]
) -> Tuple[List[FunctionSpan], List[Tuple[str, int, int]]]:
    """
    Extract function definitions (start_line..end_line) and RVA/offset namespace spans.
    Recurses into `namespace`, `extern`, `struct`, and `class` bodies while recording
    functions and methods cleanly.
    """
    functions: List[FunctionSpan] = []
    rva_namespaces: List[Tuple[str, int, int]] = []

    container_head_re = re.compile(
        r"^\s*(?:inline\s+)?(namespace|extern|struct|class|union|enum)\b(.*)$",
        re.S,
    )
    func_head_re = re.compile(
        r"([A-Za-z_~][A-Za-z0-9_:~]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept(?:\s*\([^)]*\))?\s*)?(?:override\s*)?(?:final\s*)?(?:->\s*[^;{}]+)?$",
        re.S,
    )

    def scan_region(start: int, end: int) -> None:
        pos = start
        stmt_start = start
        while pos < end:
            ch = clean[pos]
            if ch == ";":
                stmt_start = pos + 1
                pos += 1
                continue
            if ch == "{":
                close_brace = _find_matching_delim(clean, pos, "{", "}")
                header = clean[stmt_start:pos].strip()
                # Strip leading preprocessor lines and compiler attributes (__declspec / __attribute__)
                hdr_lines = [ln for ln in header.splitlines() if not ln.lstrip().startswith("#")]
                header_clean = "\n".join(hdr_lines).strip()
                header_clean = re.sub(r"\b__declspec\s*\([^)]*\)", " ", header_clean)
                header_clean = re.sub(r"\b__attribute__\s*\(\([^)]*\)\)", " ", header_clean)
                header_clean = re.sub(r"\balignas\s*\([^)]*\)", " ", header_clean).strip()

                cm = container_head_re.match(header_clean)
                if cm and ("(" not in header_clean or cm.group(1) == "namespace"):
                    kind = cm.group(1)
                    rest = cm.group(2).strip()
                    if kind == "namespace":
                        ns_m = re.match(r"([A-Za-z_][A-Za-z0-9_:]*)", rest)
                        if ns_m:
                            ns_name = ns_m.group(1)
                            if re.search(r"(?:_rva|_off|^rva$)", ns_name, re.I):
                                rva_namespaces.append((ns_name, pos, close_brace))
                        scan_region(pos + 1, close_brace)
                    elif kind in ("extern", "struct", "class"):
                        scan_region(pos + 1, close_brace)
                else:
                    fm = func_head_re.search(header_clean)
                    if fm:
                        raw_fn = fm.group(1)
                        short_fn = raw_fn.split("::")[-1]
                        if short_fn not in CPP_KEYWORDS and not short_fn.startswith("~"):
                            # Find approximate start of function signature (first non-space after stmt_start/preprocessor)
                            sig_offset = stmt_start
                            while sig_offset < pos and (
                                clean[sig_offset].isspace() or clean[sig_offset] == "#"
                            ):
                                if clean[sig_offset] == "#":
                                    nl = clean.find("\n", sig_offset, pos)
                                    sig_offset = (nl + 1) if nl >= 0 else pos
                                else:
                                    sig_offset += 1
                            functions.append(
                                FunctionSpan(
                                    name=short_fn,
                                    start_pos=sig_offset,
                                    end_pos=close_brace,
                                    start_line=offset_to_line(newlines, sig_offset),
                                    end_line=offset_to_line(newlines, close_brace),
                                )
                            )
                stmt_start = close_brace + 1
                pos = close_brace + 1
                continue
            pos += 1

    scan_region(0, len(clean))
    functions.sort(key=lambda f: (f.start_pos, f.end_pos))
    return functions, rva_namespaces


def _find_enclosing_function(functions: Sequence[FunctionSpan], pos: int) -> Optional[FunctionSpan]:
    best: Optional[FunctionSpan] = None
    for fn in functions:
        if fn.start_pos <= pos <= fn.end_pos:
            if best is None or (fn.end_pos - fn.start_pos) < (best.end_pos - best.start_pos):
                best = fn
        elif fn.start_pos > pos:
            break
    return best


def _is_array_declaration_or_new(clean: str, ident_start: int, non_type_vars: Set[str]) -> bool:
    """
    Distinguish C++ array declarations (`Type ident[N]`), parameter declarations (`(const uint8_t buf[16])`),
    and `new Type[N]` allocations from subscript expressions (`if (gfx && gfx[off])`, `ptr->arr[off]`,
    `*vt[slot]`, `&idler[off]`).
    """
    p = ident_start - 1
    dp = db = 0
    stopped_at = ""
    while p >= 0:
        c = clean[p]
        if c == ")":
            dp += 1
        elif c == "]":
            db += 1
        elif c == "(":
            if dp == 0:
                stopped_at = "("
                break
            dp -= 1
        elif c == "[":
            if db == 0:
                stopped_at = "["
                break
            db -= 1
        elif c in (";", "{", "}") and dp == 0 and db == 0:
            stopped_at = c
            break
        p -= 1

    if stopped_at == "[":
        return False

    clause_start = p + 1
    raw_prefix = clean[clause_start:ident_start]
    if stopped_at == "(":
        cur: List[str] = []
        cdp = cdb = cda = 0
        for ch in raw_prefix:
            if ch == "(":
                cdp += 1
            elif ch == ")":
                cdp = max(0, cdp - 1)
            elif ch == "[":
                cdb += 1
            elif ch == "]":
                cdb = max(0, cdb - 1)
            elif ch == "<":
                cda += 1
            elif ch == ">":
                cda = max(0, cda - 1)
            elif ch == "," and cdp == 0 and cdb == 0 and cda == 0:
                cur = []
                continue
            cur.append(ch)
        stmt_prefix = "".join(cur).strip()
    else:
        stmt_prefix = raw_prefix.strip()
        stmt_prefix = "\n".join(
            ln for ln in stmt_prefix.splitlines() if not ln.lstrip().startswith("#")
        ).strip()
        stmt_prefix = re.sub(r"^(?:public|private|protected)\s*:\s*", "", stmt_prefix).strip()

    if not stmt_prefix:
        return False

    stmt_prefix = re.sub(r"\balignas\s*\([^)]*\)", " ", stmt_prefix)
    stmt_prefix = re.sub(r"\b__declspec\s*\([^)]*\)", " ", stmt_prefix)
    stmt_prefix = re.sub(r"\b__attribute__\s*\(\([^)]*\)\)", " ", stmt_prefix)
    stmt_prefix = " ".join(stmt_prefix.split())
    if not stmt_prefix:
        return False

    # `new Type[N]` or placement `new (addr) Type[N]`
    if re.search(r"(?:^|[^A-Za-z0-9_])new(?:\s*\([^)]*\))?\s+[A-Za-z_][A-Za-z0-9_:*\s<>]*$", stmt_prefix):
        return True

    # Collapse balanced template arguments ONLY immediately after an identifier (`Ident<...>`)
    s = stmt_prefix
    while True:
        tm = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*<", s)
        if not tm:
            break
        lt = s.find("<", tm.start())
        depth = 1
        k = lt + 1
        matched = False
        while k < len(s):
            if s[k] == "<":
                depth += 1
            elif s[k] == ">":
                if k > 0 and s[k - 1] == "-":
                    k += 1
                    continue
                depth -= 1
                if depth == 0:
                    matched = True
                    break
            k += 1
        if not matched:
            return False
        s = s[: tm.end(1)] + s[k + 1 :]

    decl_m = re.fullmatch(
        r"(?:(?:static|constexpr|constinit|const|volatile|inline|extern|thread_local|mutable|register|"
        r"unsigned|signed|short|long|struct|class|enum|typename)\s+)*"
        r"((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)"
        r"(?:\s*(?:const|volatile|\*))*",
        s.strip(),
    )
    if not decl_m:
        return False

    base_type = decl_m.group(1).split("::")[-1]
    if base_type in (
        "return",
        "co_return",
        "delete",
        "sizeof",
        "alignof",
        "throw",
        "case",
        "else",
        "do",
        "goto",
        "and",
        "or",
        "not",
        "xor",
        "bitand",
        "bitor",
    ):
        return False
    if base_type in non_type_vars:
        return False
    return True


def _has_suspected_offset_token(
    expr: str,
    known_rvas: Dict[str, int],
    known_consts: Dict[str, int],
) -> bool:
    """
    Detect whether an unresolved offset/subscript expression still contains a hex/octal offset literal
    (including invalid octal like `018`) or an offset-like / qualified `ns::k...` symbol so suspected
    accesses route to `ambiguous_review` instead of being silently dropped.
    """
    for m in re.finditer(r"\b0[xX][0-9a-fA-F']+[uUlLzZ]*\b", expr):
        v = _parse_int_literal(m.group(0))
        if v is None or (0 < v < MIN_HIGH_RVA):
            return True
    for m in re.finditer(r"(?<![A-Za-z0-9_.])0[0-9']+[uUlLzZ]*(?![A-Za-z0-9_.xXbB])", expr):
        v = _parse_int_literal(m.group(0))
        if v is None or (0 < v < MIN_HIGH_RVA):
            return True
    for m in re.finditer(r"(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\b", expr):
        full = m.group(0)
        sym = m.group(1)
        if sym in CPP_KEYWORDS or sym in known_rvas:
            continue
        if NON_GAME_CONST_NAME_RE.search(sym):
            continue
        if sym in known_consts and known_consts[sym] >= MIN_HIGH_RVA:
            continue
        if OFFSET_NAME_SUFFIX_RE.search(sym) or EXPLICIT_LAYOUT_CONST_RE.match(sym):
            return True
        if "::" in full and sym.startswith("k") and len(sym) > 1 and sym[1].isupper() and sym not in known_consts:
            return True
    return False


def _is_in_mem_or_prefetch_ptr_arg(clean: str, expr_start: int) -> bool:
    """
    Walk backwards with balanced parentheses to check if `expr_start` is inside arg 0 (`_mm_prefetch`,
    `__builtin_prefetch`, `memset`, `memcpy`, `memmove`, `memcmp`) or arg 1 (`memcpy`, `memmove`, `memcmp`).
    """
    p = expr_start - 1
    depth = 0
    comma_cnt = 0
    floor = max(0, expr_start - 240)
    while p >= floor:
        c = clean[p]
        if c == ")":
            depth += 1
        elif c == "(":
            if depth == 0:
                prefix = clean[max(0, p - 64) : p].rstrip()
                fn_m = re.search(
                    r"\b(_mm_prefetch|__builtin_prefetch|memcpy|memmove|memset|memcmp)$",
                    prefix,
                )
                if fn_m:
                    fn_called = fn_m.group(1)
                    if fn_called in ("_mm_prefetch", "__builtin_prefetch", "memset") and comma_cnt == 0:
                        return True
                    if fn_called in ("memcpy", "memmove", "memcmp") and comma_cnt in (0, 1):
                        return True
                return False
            depth -= 1
        elif c == "," and depth == 0:
            comma_cnt += 1
        elif c in (";", "{", "}") and depth == 0:
            return False
        p -= 1
    return False


def _is_in_rva_namespace(rva_namespaces: Sequence[Tuple[str, int, int]], pos: int) -> bool:
    for _, s, e in rva_namespaces:
        if s <= pos <= e:
            return True
    return False


def _collect_static_assert_spans(clean: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    for m in re.finditer(r"\bstatic_assert\s*\(", clean):
        open_p = clean.find("(", m.start())
        if open_p >= 0:
            close_p = _find_matching_delim(clean, open_p, "(", ")")
            spans.append((m.start(), close_p + 1))
    return spans


def _pos_in_spans(pos: int, spans: Sequence[Tuple[int, int]]) -> bool:
    for s, e in spans:
        if s <= pos < e:
            return True
    return False


def _extract_file_static_arrays(clean: str) -> Set[str]:
    """
    Collect file-level `static` / `constexpr` fixed-size C arrays and lookup tables
    (e.g. `kSig...[...]`, `kSinLut[...]`, `static int32_t sin_lut[...]`) without
    matching non-static struct fields like `CountryEventScopeRaw::bytes[0x180]`.
    """
    out: Set[str] = set()
    for m in re.finditer(
        r"\b(?:static|constexpr)\s+(?:(?:static|constexpr|const|volatile|inline)\s+)*"
        r"(?:std::)?(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|unsigned\s+char|signed\s+char|char|short|int|long|unsigned|float|double|bool)"
        r"(?:\s+(?:const|volatile))*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[",
        clean,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS:
            out.add(vn)
    return out


def _extract_local_var_kinds(
    fn_body: str,
    file_static_arrays: Set[str],
    known_offs: Dict[str, int],
) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
    """
    Classify local/parameter declarations and variable provenance inside a function into:
      (ptr_vars, array_vars, scalar_vars, excluded_code_vars)
    where:
      - `array_vars`: local fixed-size C/`std::array` tables, file-static arrays, and math LUT pointers.
      - `excluded_code_vars`:
          * `code_buf_ptr_vars`: dynamic near-exec / raw page pointers initialized from
            `alloc_near_*`, `mts_alloc_near*`, `alloc_slot_*`, `VirtualAlloc`, or `mmap` (and 1-hop aliases).
          * `code_inspect_vars`: machine-code byte decoders that compare `var[const] == 0xc3/0xe8/0xe9/0x48`
            instruction opcodes and never reference `known_offs`.
    """
    ptr_vars: Set[str] = set()
    array_vars: Set[str] = set(file_static_arrays)
    scalar_vars: Set[str] = set()
    code_buf_ptr_vars: Set[str] = set()
    code_inspect_vars: Set[str] = set()

    # Local fixed-size C arrays: `Type var[N]` and `std::array<T, N> var`
    for m in re.finditer(
        r"\b(?:(?:static|constexpr|const|volatile)\s+)*(?:std::)?(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|"
        r"unsigned\s+char|signed\s+char|char|short|int|long|unsigned|float|double|bool|void\s*\*|[A-Z][A-Za-z0-9_]*)"
        r"(?:\s+(?:const|volatile))*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[",
        fn_body,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS:
            array_vars.add(vn)

    for m in re.finditer(
        r"\b(?:std::)?array\s*<[^;{}]+>\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        fn_body,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS:
            array_vars.add(vn)

    # Explicit pointer declarations: `Type* [const] var` or `auto* [const] var`
    for m in re.finditer(
        r"\b(?:const\s+|volatile\s+)*(?:std::)?(?:auto|void|char|unsigned\s+char|uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|uint64_t|int64_t|uintptr_t|float|double|[A-Z][A-Za-z0-9_]*)"
        r"(?:\s*(?:const|volatile))*\s*\*+(?:\s*(?:const|volatile))*\s*([A-Za-z_][A-Za-z0-9_]*)\b",
        fn_body,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS and vn not in array_vars:
            ptr_vars.add(vn)

    # `uintptr_t var = reinterpret_cast<uintptr_t>(...)` or `*reinterpret_cast<const uintptr_t*>(...)`
    for m in re.finditer(
        r"\b(?:const\s+)?(?:std::)?uintptr_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*=",
        fn_body,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS and not EXE_BASE_EXPR_RE.fullmatch(vn) and "rva" not in vn.lower():
            ptr_vars.add(vn)

    # Explicit non-pointer integer/float scalar declarations
    for m in re.finditer(
        r"\b(?:const\s+|constexpr\s+)*(?:std::)?(?:bool|int|unsigned|uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|uint64_t|int64_t|size_t|ptrdiff_t|float|double|DWORD)\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;|\(|,|\))",
        fn_body,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS and vn not in ptr_vars and vn not in array_vars:
            scalar_vars.add(vn)

    # Pointer aliases to static/local arrays or math lookup tables (`const int32_t* lut = kSinLut` / `sin_lut`)
    for m in re.finditer(
        r"\bconst\s+(?:std::)?int(?:16|32|64)_t\s*\*\s*(?:const\s*)?(lut|sin_lut|cos_lut)\b",
        fn_body,
    ):
        array_vars.add(m.group(1))
        ptr_vars.discard(m.group(1))

    for m in re.finditer(
        r"(?<!\.)(?<!->)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:&?\s*)?(?:[A-Za-z_][A-Za-z0-9_]*(?:\.|->))?([A-Za-z_][A-Za-z0-9_]*)\s*;",
        fn_body,
    ):
        lhs_v, rhs_v = m.group(1), m.group(2)
        if lhs_v not in CPP_KEYWORDS and (
            rhs_v in array_vars or re.search(r"(?:^k?[A-Za-z0-9_]*Lut$|^sin_lut$|^cos_lut$)", rhs_v)
        ):
            array_vars.add(lhs_v)
            ptr_vars.discard(lhs_v)

    # Per-function dynamic near-executable / raw page buffer pointers
    for m in re.finditer(
        r"(?<!\.)(?<!->)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;{}]*\b"
        r"(?:alloc_near_[A-Za-z0-9_]*|mts_alloc_near[A-Za-z0-9_]*|alloc_slot_[A-Za-z0-9_]*|VirtualAlloc|mmap)\s*\(",
        fn_body,
    ):
        vn = m.group(1)
        if vn not in CPP_KEYWORDS:
            code_buf_ptr_vars.add(vn)

    if code_buf_ptr_vars:
        for _ in range(2):
            added_alias = False
            for m in re.finditer(
                r"(?<!\.)(?<!->)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
                r"(?:(?:static_cast|reinterpret_cast|const_cast)\s*<[^>]+>\s*\(\s*)?"
                r"([A-Za-z_][A-Za-z0-9_]*)\b",
                fn_body,
            ):
                lhs_v, rhs_v = m.group(1), m.group(2)
                if rhs_v in code_buf_ptr_vars and lhs_v not in CPP_KEYWORDS and lhs_v not in scalar_vars:
                    prefix_ctx = fn_body[max(0, m.start() - 48) : m.start()]
                    if lhs_v in ptr_vars or "*" in prefix_ctx:
                        if lhs_v not in code_buf_ptr_vars:
                            code_buf_ptr_vars.add(lhs_v)
                            added_alias = True
            if not added_alias:
                break

    # Per-function machine-code instruction-byte decoders (`code[0] == 0x48u`, `code[5] == 0xc3u`)
    known_off_names = set(known_offs.keys())
    for m in re.finditer(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(\d+[uUlLzZ]*|0[xX][0-9a-fA-F]+[uUlLzZ]*)\s*\]\s*==\s*"
        r"0[xX]0*(?:c3|e8|e9|48|d65f03c0)[uUlLzZ]*\b",
        fn_body,
        re.I,
    ):
        vn = m.group(1)
        idx_v = _parse_int_literal(m.group(2))
        if vn in CPP_KEYWORDS or idx_v is None or idx_v > 64:
            continue
        uses_known_off = False
        for um in re.finditer(r"\b" + re.escape(vn) + r"\b\s*(?:\[[^\]]*\]|[+\-]\s*[A-Za-z0-9_:]+)", fn_body):
            if any(sym in known_off_names for sym in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", um.group(0))):
                uses_known_off = True
                break
        if not uses_known_off:
            code_inspect_vars.add(vn)

    return ptr_vars, array_vars, scalar_vars, (code_buf_ptr_vars | code_inspect_vars)


def _is_lhs_or_mutated(clean: str, expr_start: int, expr_end: int) -> bool:
    """
    Determine whether an expression `[expr_start, expr_end)` (or its enclosing `*...` / `(...)`
    dereference) is mutated as a write site (`=`, `+=`, `-=`, `|=`, `&=`, `^=`, `++`, `--`,
    `memcpy`/`memmove`/`memset` dst, or atomic/interlocked target).
    """
    n = len(clean)

    # Walk left past whitespace, grouping parens `(`, and pointer dereference `*`
    lpos = expr_start - 1
    saw_deref = False
    open_parens_consumed = 0
    while lpos >= 0:
        c = clean[lpos]
        if c.isspace():
            lpos -= 1
        elif c == "*":
            saw_deref = True
            lpos -= 1
        elif c == "(":
            open_parens_consumed += 1
            lpos -= 1
        else:
            break

    # Prefix ++ or --
    if lpos >= 1 and clean[lpos - 1 : lpos + 1] in ("++", "--"):
        return True

    # Walk right past matching `)` for any `(` consumed, plus optional `[idx]` subscript
    rpos = expr_end
    rem_parens = open_parens_consumed
    while rpos < n:
        c = clean[rpos]
        if c.isspace():
            rpos += 1
        elif c == ")" and rem_parens > 0:
            rem_parens -= 1
            rpos += 1
        elif c == "[" and not saw_deref:
            close_b = _find_matching_delim(clean, rpos, "[", "]")
            rpos = close_b + 1
            saw_deref = True
        else:
            break

    # Postfix ++ or --
    if rpos + 1 < n and clean[rpos : rpos + 2] in ("++", "--"):
        return True

    # Assignment `=` (excluding `==`) or compound assignment `+=`, `-=`, `|=`, `&=`, `^=`, `*=`, `/=`, `%=`, `<<=`, `>>=`
    tail = clean[rpos : min(n, rpos + 4)]
    if re.match(r"^(?:<<=|>>=|\+=|-=|\*=|/=|%=|&=|\|=|\^=|=(?!=))", tail):
        return True

    # Check if arg 0 (destination) of memcpy/memmove/memset or atomic/interlocked write intrinsic:
    # Look immediately before the innermost `(` enclosing `expr_start` without an intervening `,`
    p = expr_start - 1
    depth = 0
    saw_comma_at_zero = False
    while p >= max(0, expr_start - 160):
        c = clean[p]
        if c == ")":
            depth += 1
        elif c == "(":
            if depth == 0:
                prefix = clean[max(0, p - 64) : p].rstrip()
                if not saw_comma_at_zero:
                    if MEM_WRITE_DST_FN_RE.search(prefix) or ATOMIC_WRITE_FN_RE.search(prefix):
                        return True
                break
            depth -= 1
        elif c == "," and depth == 0:
            saw_comma_at_zero = True
        elif c in (";", "{", "}"):
            break
        p -= 1

    return False


def _extract_numeric_offsets(
    expr: str, known_offsets: Dict[str, int], is_vtable_slot: bool = False
) -> Tuple[List[int], bool]:
    """
    Extract all resolved non-negative byte offset integers referenced by an offset expression,
    returning `(sorted_unique_offsets, has_raw_numeric_literal)`.
    For vtable slot expressions:
      - `vt[0x58 / 8]` -> evaluates to slot 11 -> byte offset `0x58` (88) AND slot `11`?
        Note: `0x58` is explicitly written as hex byte offset `0x58`, so `88` is the byte offset;
        for `vtbl[4]`, `4 * 8 = 32` (byte offset 32).
    """
    offsets: Set[int] = set()
    has_literal = False

    if is_vtable_slot:
        s = expr.strip()
        m_div = re.fullmatch(r"(0[xX][0-9a-fA-F']+[uUlL]*|\d+[uUlL]*)\s*/\s*8[uUlL]*", s)
        m_shr = re.fullmatch(r"(0[xX][0-9a-fA-F']+[uUlL]*|\d+[uUlL]*)\s*>>\s*3[uUlL]*", s)
        if m_div or m_shr:
            raw_v = _parse_int_literal((m_div or m_shr).group(1))  # type: ignore[union-attr]
            if raw_v is not None:
                offsets.add(raw_v)
                has_literal = True
                return sorted(offsets), has_literal
        slot_v = _parse_int_literal(s)
        if slot_v is not None:
            offsets.add(slot_v * 8)
            has_literal = True
            return sorted(offsets), has_literal

    # Strip cast types like `static_cast<size_t>(...)` type keywords so `uint32_t` digits aren't matched
    cleaned = re.sub(r"\b(?:static_cast|reinterpret_cast|const_cast)\s*<[^>]+>", "", expr)
    cleaned = re.sub(r"\b(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|float|double)\b", "", cleaned)

    for m in re.finditer(r"0[xX][0-9a-fA-F']+[uUlL]*|(?<![A-Za-z0-9_.])\d[\d']*[uUlL]*(?![A-Za-z0-9_.])", cleaned):
        tok = m.group(0)
        val = _parse_int_literal(tok)
        if val is not None and 0 <= val < MIN_HIGH_RVA:
            # Skip `* 16u` / `* 8u` multiplier factors? Actually in `idx * 16u + 8u`, both stride 16 and offset 8 are raw layout numbers!
            offsets.add(val)
            has_literal = True

    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned):
        sym = m.group(1)
        if sym in known_offsets:
            offsets.add(known_offsets[sym])

    return sorted(offsets), has_literal


def _normalize_offset_tail(rhs_expr: str) -> str:
    s = " ".join(rhs_expr.strip().split())
    # Canonicalize hex literals (`0x0014u` -> `0x14`) so equivalent formatting maps deterministically
    def _canon_num(m: re.Match[str]) -> str:
        val = _parse_int_literal(m.group(0))
        if val is None:
            return m.group(0)
        return _format_hex(val)

    s = re.sub(r"\b0[xX][0-9a-fA-F']+[uUlL]*\b", _canon_num, s)
    s = re.sub(r"(?<![A-Za-z0-9_])(\d[\d']*)[uUlL]+\b", lambda m: m.group(1).replace("'", ""), s)
    return s


def _split_top_level_plus_minus(expr: str) -> Optional[Tuple[str, str, str]]:
    """
    If `expr` has a top-level binary `+` or `-` (not inside `()`, `[]`, `<>`), return
    `(lhs, first_op, rhs_from_first_op)`. Otherwise return None.
    """
    s = expr.strip()
    # Strip outer redundant parens `(ptr + 0x10)`
    while s.startswith("(") and s.endswith(")") and _find_matching_delim(s, 0, "(", ")") == len(s) - 1:
        s = s[1:-1].strip()

    dp = db = da = 0
    n = len(s)
    for i, ch in enumerate(s):
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp = max(0, dp - 1)
        elif ch == "[":
            db += 1
        elif ch == "]":
            db = max(0, db - 1)
        elif ch == "<":
            # Avoid treating `<=` or `<<` as template `<`
            if i + 1 < n and s[i + 1] in ("<", "="):
                continue
            da += 1
        elif ch == ">":
            if i > 0 and s[i - 1] in (">", "-", "="):
                continue
            da = max(0, da - 1)
        elif ch in ("+", "-") and dp == 0 and db == 0 and da == 0:
            # Must be binary, not unary prefix `+x` / `-0x70`
            prev_nonspace = s[:i].rstrip()
            if not prev_nonspace or prev_nonspace[-1] in ("(", "[", ",", "=", "+", "-", "*", "/", "%", "&", "|", "^", "?", ":"):
                continue
            # Ignore `->`
            if ch == "-" and i + 1 < n and s[i + 1] == ">":
                continue
            lhs = s[:i].strip()
            rhs = s[i + 1 :].strip()
            if lhs and rhs:
                return lhs, ch, rhs
    return None


def classify_named_constant(
    name: str,
    rhs: str,
    val: Optional[int],
    in_rva_ns: bool,
) -> Optional[str]:
    """
    Classify a named integer constant into `'named_rva_defs'`, `'named_offset_defs'`, or `None` (non-game constant).
    """
    if val is None or val < 0:
        return None

    norm_val = val
    if MACHO_ARM64_BASE <= norm_val < MACHO_ARM64_BASE + MAX_IMAGE_RVA:
        norm_val -= MACHO_ARM64_BASE

    if norm_val >= MAX_IMAGE_RVA:
        return None

    # Exclude explicit non-game sentinel/math/tuning/ID constants before RVA/offset checks,
    # while preserving legitimate layout offset names like `kPoolMaxIdOff` or `kModBlockAllocSize`.
    has_offset_suffix = bool(OFFSET_NAME_SUFFIX_RE.search(name)) and name not in (
        "kMulOff",
        "kDivOff",
        "kOff",
        "kFixedHalfPiOff",
    ) and "FowOffFlag" not in name

    if not has_offset_suffix and not EXPLICIT_LAYOUT_CONST_RE.match(name):
        if NON_GAME_CONST_NAME_RE.search(name):
            return None

    # High image RVAs [0x00040000, 0x04000000) are always code/global RVAs (including `kFnOff*`, `kGlobalOff*`, `kGlobalHopRowOffPtr`)
    if MIN_HIGH_RVA <= norm_val < MAX_IMAGE_RVA:
        return "named_rva_defs"

    # Layout offsets / strides / struct byte sizes in [0, 0x00040000)
    if has_offset_suffix or EXPLICIT_LAYOUT_CONST_RE.match(name):
        # Guard against signed fixed-point LL literals like `157100LL`
        if re.fullmatch(r"\d+\s*(?:LL|ll)", rhs.strip()):
            return None
        return "named_offset_defs"

    # Lower `.text` RVAs in [0x00001000, 0x00040000) (e.g., macOS `kRvaWorkerRingDrain = 0x000125b8`)
    if MIN_LOW_RVA <= norm_val < MIN_HIGH_RVA and (in_rva_ns or RVA_HINT_NAME_RE.search(name)):
        return "named_rva_defs"

    return None


def _extract_sdk_unit_aliases(
    clean: str,
    seed_aliases: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """
    Collect canonical `mts::sdk` typed unit names (`ByteOffset`, `StrideBytes`, `FuncRva`, `VtableSlot`)
    and resolve any file-local or header `using Alias = ...;` / `typedef ... Alias;` aliases transitively.
    """
    unit_map: Dict[str, str] = {u: u for u in CANONICAL_SDK_UNITS}
    if seed_aliases:
        unit_map.update(seed_aliases)

    using_re = re.compile(
        r"\busing\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
        r"(?:(?:const|volatile)\s+)*(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s+(?:const|volatile))*\s*;"
    )
    typedef_re = re.compile(
        r"\btypedef\s+(?:(?:const|volatile)\s+)*(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s+(?:const|volatile))*\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"
    )

    for _ in range(8):
        changed = False
        for m in using_re.finditer(clean):
            alias_name, target_name = m.group(1), m.group(2)
            if alias_name not in CPP_KEYWORDS and target_name in unit_map and unit_map.get(alias_name) != unit_map[target_name]:
                unit_map[alias_name] = unit_map[target_name]
                changed = True
        for m in typedef_re.finditer(clean):
            target_name, alias_name = m.group(1), m.group(2)
            if alias_name not in CPP_KEYWORDS and target_name in unit_map and unit_map.get(alias_name) != unit_map[target_name]:
                unit_map[alias_name] = unit_map[target_name]
                changed = True
        if not changed:
            break

    return unit_map


def _split_top_level_template_args(s: str) -> List[str]:
    """Split a template parameter or argument list on top-level `,` delimiters."""
    parts: List[str] = []
    cur: List[str] = []
    dp = db = dc = da = 0
    n = len(s)
    for i, ch in enumerate(s):
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp = max(0, dp - 1)
        elif ch == "[":
            db += 1
        elif ch == "]":
            db = max(0, db - 1)
        elif ch == "{":
            dc += 1
        elif ch == "}":
            dc = max(0, dc - 1)
        elif ch == "<" and dp == 0 and db == 0 and dc == 0:
            if not (i + 1 < n and s[i + 1] in ("<", "=")):
                da += 1
        elif ch == ">" and dp == 0 and db == 0 and dc == 0:
            if not (i > 0 and s[i - 1] == "-") and not (i + 1 < n and s[i + 1] == "="):
                da = max(0, da - 1)
        elif ch == "," and dp == 0 and db == 0 and dc == 0 and da == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _find_matching_template_close(text: str, open_lt: int) -> int:
    """
    Given `text[open_lt] == '<'`, find the matching closing `>` for a C++ template argument list,
    returning `-1` if `text[open_lt:]` is actually a `<` / `>` relational comparison chain, bit-shift,
    or spans across `;` / `{` / `}` statement boundaries.
    """
    n = len(text)
    if open_lt < 0 or open_lt >= n or text[open_lt] != "<":
        return -1
    if open_lt + 1 < n and text[open_lt + 1] in ("<", "="):
        return -1

    depth = 1
    dp = db = dc = 0
    k = open_lt + 1
    while k < n:
        c = text[k]
        if dp == 0 and db == 0 and dc == 0:
            if c in (";", "{", "}"):
                return -1
            if c in ("&", "|") and k + 1 < n and text[k + 1] == c:
                return -1
            if c in ("=", "!") and k + 1 < n and text[k + 1] == "=":
                return -1
        if c == "(":
            dp += 1
        elif c == ")":
            if dp == 0:
                return -1
            dp -= 1
        elif c == "[":
            db += 1
        elif c == "]":
            if db == 0:
                return -1
            db -= 1
        elif c == "{":
            dc += 1
        elif c == "}":
            if dc == 0:
                return -1
            dc -= 1
        elif dp == 0 and db == 0 and dc == 0:
            if c == "<":
                if k + 1 < n and text[k + 1] in ("<", "="):
                    return -1
                depth += 1
            elif c == ">":
                if k > 0 and text[k - 1] == "-":
                    k += 1
                    continue
                if k + 1 < n and text[k + 1] == "=":
                    return -1
                if depth == 1 and k + 1 < n and text[k + 1] == ">":
                    return -1
                depth -= 1
                if depth == 0:
                    return k
        k += 1
    return -1


def _extract_template_fn_info(
    clean: str,
) -> Tuple[Dict[str, Dict[int, str]], List[Tuple[int, int, Set[str]]]]:
    """
    Pre-scan `template <...>` declarations/definitions in `clean` to collect:
      1. `offset_tpl_fns`: `{short_fn_name: {param_index: "vtable_slot" | "byte_offset"}}`
         for non-type integer template parameters whose name matches offset/vtable conventions
         (`*Off*`, `*Offset*`, `*Stride*`, `*Slot*`, `*Disp*`, `*Vt*`, `*Vfn*`) OR is used inside
         pointer/vtable arithmetic in the template's body (`+ Param`, `[Param`, `Param / 8`, `Param / sizeof`).
      2. `tpl_outer_param_spans`: `[(span_start, span_end, param_names)]` so inner expressions referencing
         an enclosing template's own parameter are not misclassified as unresolved symbols.
    """
    offset_tpl_fns: Dict[str, Dict[int, str]] = {}
    tpl_outer_param_spans: List[Tuple[int, int, Set[str]]] = []
    n = len(clean)

    for m in re.finditer(r"\btemplate\s*<", clean):
        lt = clean.find("<", m.start())
        if lt < 0:
            continue
        # Match `<...>` of `template <...>` (allowing defaults like `= 0`)
        depth = 1
        dp = 0
        k = lt + 1
        gt = -1
        while k < n:
            c = clean[k]
            if c in (";", "{", "}") and dp == 0:
                break
            if c == "(":
                dp += 1
            elif c == ")":
                dp = max(0, dp - 1)
            elif dp == 0:
                if c == "<" and not (k + 1 < n and clean[k + 1] == "<"):
                    depth += 1
                elif c == ">" and not (k > 0 and clean[k - 1] == "-"):
                    depth -= 1
                    if depth == 0:
                        gt = k
                        break
            k += 1
        if gt < 0:
            continue

        raw_params = _split_top_level_template_args(clean[lt + 1 : gt])
        all_param_names: Set[str] = set()
        nontype_int_params: List[Tuple[int, str]] = []

        for p_idx, raw_p in enumerate(raw_params):
            decl_part = raw_p.split("=")[0].strip()
            if not decl_part:
                continue
            pm = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*$", decl_part)
            if not pm:
                continue
            pname = pm.group(1)
            ptype = " ".join(decl_part[: pm.start()].split())
            if pname not in CPP_KEYWORDS:
                all_param_names.add(pname)
            is_nontype_int = bool(
                ptype
                and not re.search(r"\b(?:typename|class|bool)\b", ptype)
                and "..." not in ptype
                and re.search(
                    r"\b(?:size_t|u?int(?:8|16|32|64|ptr)_t|ptrdiff_t|int|unsigned|long|short|DWORD|ULONG|auto|"
                    r"ByteOffset|StrideBytes|VtableSlot)\b",
                    ptype,
                )
            )
            if is_nontype_int and pname not in CPP_KEYWORDS:
                nontype_int_params.append((p_idx, pname))

        # Locate terminating `{` (definition) or `;` (declaration) after `template <...>`
        q = gt + 1
        q_dp = 0
        term_pos = -1
        term_ch = ""
        while q < n:
            cq = clean[q]
            if cq == "(":
                q_dp += 1
            elif cq == ")":
                q_dp = max(0, q_dp - 1)
            elif cq in ("{", ";") and q_dp == 0:
                term_pos = q
                term_ch = cq
                break
            q += 1
        if term_pos < 0:
            continue

        fn_body = ""
        if term_ch == "{":
            close_brace = _find_matching_delim(clean, term_pos, "{", "}")
            if all_param_names:
                tpl_outer_param_spans.append((m.start(), close_brace + 1, all_param_names))
            fn_body = clean[term_pos : close_brace + 1]

        if not nontype_int_params:
            continue

        sig_text = clean[gt + 1 : term_pos]
        sig_text = re.sub(r"\b__declspec\s*\([^)]*\)", " ", sig_text)
        sig_text = re.sub(r"\b__attribute__\s*\(\([^)]*\)\)", " ", sig_text)
        sig_text = re.sub(r"\balignas\s*\([^)]*\)", " ", sig_text)
        fm = re.search(r"([A-Za-z_][A-Za-z0-9_:]*)\s*\(", sig_text)
        if not fm:
            continue
        short_fn = fm.group(1).split("::")[-1]
        if short_fn in CPP_KEYWORDS:
            continue

        for p_idx, pname in nontype_int_params:
            esc = re.escape(pname)
            name_has_slot = bool(re.search(r"Slot", pname, re.I)) and not bool(
                re.search(r"(?:Byte|Off)", pname, re.I)
            )
            name_matches = bool(re.search(r"(?:Off|Offset|Stride|Slot|Disp|Vt|Vfn)", pname, re.I))
            body_uses_vtable_slot = bool(
                fn_body
                and re.search(
                    r"\b(?:vt|vtbl|vtable|[A-Za-z0-9_]*_(?:vt|vtbl|vtable))\s*\[\s*" + esc + r"\s*\]",
                    fn_body,
                )
            )
            body_uses_offset = bool(
                fn_body
                and (
                    re.search(r"[+\-]\s*" + esc + r"\b", fn_body)
                    or re.search(r"\[\s*" + esc + r"\b", fn_body)
                    or re.search(r"\b" + esc + r"\b\s*(?:/\s*(?:8\b|sizeof\b)|>>\s*3\b)", fn_body)
                )
            )
            if name_matches or body_uses_offset:
                is_vt_slot = body_uses_vtable_slot or (
                    name_has_slot and not bool(fn_body and re.search(r"\b" + esc + r"\b\s*/\s*(?:8\b|sizeof\b)", fn_body))
                )
                offset_tpl_fns.setdefault(short_fn, {})[p_idx] = (
                    "vtable_slot" if is_vt_slot else "byte_offset"
                )

    return offset_tpl_fns, tpl_outer_param_spans


def _get_enclosing_tpl_params(
    tpl_outer_param_spans: Sequence[Tuple[int, int, Set[str]]],
    pos: int,
) -> Set[str]:
    out: Set[str] = set()
    for s, e, params in tpl_outer_param_spans:
        if s <= pos < e:
            out.update(params)
    return out


def _looks_like_fn_param_list(inner: str) -> bool:
    """
    Distinguish function declarations returning an SDK unit (`ByteOffset make_off(int x);`, `ByteOffset get();`)
    from direct-initialized SDK unit variables (`ByteOffset kOff(0x168u);`, `ByteOffset kOff(dyn_var);`).
    """
    s = " ".join(inner.strip().split())
    if not s:
        return True
    parts = _split_top_level_template_args(s)
    if not parts:
        return True
    prim_types = {
        "void",
        "bool",
        "char",
        "short",
        "int",
        "long",
        "unsigned",
        "signed",
        "float",
        "double",
        "size_t",
        "ptrdiff_t",
        "intptr_t",
        "uintptr_t",
        "uint8_t",
        "int8_t",
        "uint16_t",
        "int16_t",
        "uint32_t",
        "int32_t",
        "uint64_t",
        "int64_t",
    }
    param_decl_re = re.compile(
        r"^(?:(?:const|volatile|unsigned|signed|short|long|struct|class|enum|typename)\s+)*"
        r"(?:::)?[A-Za-z_][A-Za-z0-9_:]*(?:\s*<[^<>]*>)?"
        r"(?:\s*(?:const|volatile|\*|&))*\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*=.*)?$"
    )
    for part in parts:
        p = part.strip()
        if p in prim_types:
            continue
        if param_decl_re.match(p):
            first_tok = re.split(r"\W+", p.lstrip(":"))[0]
            if first_tok not in ("return", "sizeof", "alignof"):
                continue
        return False
    return True


def _unwrap_sdk_unit_ctor_expr(rhs_expr: str, unit_alt: str) -> str:
    """If `rhs_expr` is itself `<QualUnit>{inner}` or `<QualUnit>(inner)`, unwrap to `inner`."""
    s = rhs_expr.strip()
    m = re.match(rf"^(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*(?:{unit_alt})\s*([{{(])", s)
    if m:
        open_pos = m.start(1)
        open_ch = m.group(1)
        close_ch = "}" if open_ch == "{" else ")"
        close_pos = _find_matching_delim(s, open_pos, open_ch, close_ch)
        if close_pos == len(s) - 1:
            return s[open_pos + 1 : close_pos].strip()
    return s


def _scan_sdk_typed_units(
    clean: str,
    newlines: Sequence[int],
    functions: Sequence[FunctionSpan],
    static_assert_spans: Sequence[Tuple[int, int]],
    tpl_outer_param_spans: Sequence[Tuple[int, int, Set[str]]],
    unit_aliases: Dict[str, str],
    known_consts: Dict[str, int],
) -> List[Dict[str, Any]]:
    """
    Scan all 3 C++ forms of handwritten `mts::sdk` typed offsets (`ByteOffset`, `StrideBytes`,
    `FuncRva`, `VtableSlot`, and any `using`/`typedef` aliases):
      - Form 1: Explicit typed named declaration (`constexpr ByteOffset kOff{0x168u};`, `(0x168u)`, `= ...;`)
      - Form 2: `auto` type-deduced named declaration (`constexpr auto kOff = ByteOffset{0x168u};`, `auto kOff{ByteOffset{...}};`)
      - Form 3: Direct temporary / anonymous construction (`from_embedded(p, ByteOffset{0x168u})`, `ByteOffset(0x168u)`)
    """
    sdk_typed_defs: List[Dict[str, Any]] = []
    claimed_sdk_spans: List[Tuple[int, int]] = []
    unit_alt = "|".join(sorted((re.escape(k) for k in unit_aliases.keys()), key=lambda x: (-len(x), x)))
    n = len(clean)

    def _record_sdk_def(pos: int, canonical_unit: str, sym_name: str, raw_rhs: str) -> None:
        rhs = _unwrap_sdk_unit_ctor_expr(raw_rhs.strip(), unit_alt)
        if rhs == "":
            val: Optional[int] = 0
        else:
            val = _eval_simple_const_expr(rhs, known_consts)
        if val is not None:
            norm_sdk_val: Optional[int] = (
                val - MACHO_ARM64_BASE
                if (MACHO_ARM64_BASE <= val < MACHO_ARM64_BASE + MAX_IMAGE_RVA)
                else val
            )
            if sym_name != "<temporary>":
                known_consts[sym_name] = norm_sdk_val
            hex_sdk_val: Optional[str] = _format_hex(norm_sdk_val)
        else:
            norm_sdk_val = None
            hex_sdk_val = None
        fn_span = _find_enclosing_function(functions, pos)
        scope_name = fn_span.name if fn_span else "<file>"
        norm_rhs = " ".join(rhs.split())
        fp_val = hex_sdk_val if hex_sdk_val is not None else f"<unresolved:{norm_rhs}>"
        sdk_typed_defs.append(
            {
                "unit": canonical_unit,
                "unit_type": canonical_unit,
                "name": sym_name,
                "line": offset_to_line(newlines, pos),
                "function": fn_span.name if fn_span else None,
                "scope": scope_name,
                "value": norm_sdk_val,
                "int_value": norm_sdk_val,
                "hex_value": hex_sdk_val,
                "raw_expr": norm_rhs,
                "fingerprint": f"sdk_unit:{scope_name}:{canonical_unit}:{sym_name}={fp_val}",
            }
        )

    # Form 1: Explicit typed named declaration
    form1_re = re.compile(
        rf"\b(?:(?:inline|static|constexpr|constinit|const|volatile)\s+)*"
        rf"((?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*({unit_alt}))\s+"
        rf"([A-Za-z_][A-Za-z0-9_]*)\s*([{{(=])"
    )
    for m in form1_re.finditer(clean):
        if _pos_in_spans(m.start(), static_assert_spans):
            continue
        qual_unit, raw_unit, sym_name, delim = m.group(1), m.group(2), m.group(3), m.group(4)
        if sym_name in CPP_KEYWORDS:
            continue
        if "::" not in qual_unit and raw_unit in _get_enclosing_tpl_params(tpl_outer_param_spans, m.start()):
            continue
        canonical_unit = unit_aliases[raw_unit]
        delim_pos = m.start(4)

        if delim == "{":
            close_b = _find_matching_delim(clean, delim_pos, "{", "}")
            after = clean[close_b + 1 : min(n, close_b + 16)].lstrip()
            if not after.startswith((";", ",")):
                continue
            rhs_expr = clean[delim_pos + 1 : close_b]
            claimed_sdk_spans.append((m.start(), close_b + 1))
            _record_sdk_def(m.start(), canonical_unit, sym_name, rhs_expr)
        elif delim == "(":
            close_p = _find_matching_delim(clean, delim_pos, "(", ")")
            after = clean[close_p + 1 : min(n, close_p + 32)].lstrip()
            if not after.startswith((";", ",")):
                continue
            inner_expr = clean[delim_pos + 1 : close_p].strip()
            if _looks_like_fn_param_list(inner_expr):
                continue
            claimed_sdk_spans.append((m.start(), close_p + 1))
            _record_sdk_def(m.start(), canonical_unit, sym_name, inner_expr)
        elif delim == "=":
            # Scan balanced expression after `=` up to `;` (or top-level `,`)
            q = delim_pos + 1
            dp = db = dc = 0
            end_q = -1
            while q < n:
                cq = clean[q]
                if cq == "(":
                    dp += 1
                elif cq == ")":
                    if dp == 0:
                        break
                    dp -= 1
                elif cq == "[":
                    db += 1
                elif cq == "]":
                    db = max(0, db - 1)
                elif cq == "{":
                    dc += 1
                elif cq == "}":
                    dc = max(0, dc - 1)
                elif cq == ";" and dp == 0 and db == 0 and dc == 0:
                    end_q = q
                    break
                q += 1
            if end_q < 0:
                continue
            rhs_full = clean[delim_pos + 1 : end_q].strip()
            # Skip pure references to already-generated layout constants (e.g. `= GenLayout::kData;`)
            # ONLY if they neither construct `<Unit>{...}`/`<Unit>(...)` nor use `{...}` nor literal/raw consts?
            # Note: `ByteOffset` has an `explicit` constructor, so `= GenLayout::kData;` copies a generated SDK constant,
            # whereas `= ByteOffset{0x168u};` or `= {0x168u};` constructs a handwritten offset!
            if re.fullmatch(r"(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*gen::[A-Za-z0-9_:]+", rhs_full):
                claimed_sdk_spans.append((m.start(), end_q + 1))
                continue
            if rhs_full.startswith("{") and rhs_full.endswith("}") and _find_matching_delim(rhs_full, 0, "{", "}") == len(rhs_full) - 1:
                rhs_full = rhs_full[1:-1].strip()
            claimed_sdk_spans.append((m.start(), end_q + 1))
            _record_sdk_def(m.start(), canonical_unit, sym_name, rhs_full)

    # Form 2: `auto` type-deduced named declaration (`constexpr auto kOff = ByteOffset{0x168u};`, `auto kOff{ByteOffset{...}};`)
    form2_re = re.compile(
        r"\b(?:(?:inline|static|constexpr|constinit|const|volatile)\s+)*"
        r"auto(?:\s+(?:const|volatile))?(?:\s*&{1,2})?\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*([={(])"
    )
    ctor_prefix_re = re.compile(
        rf"^\s*((?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*({unit_alt}))\s*([{{(])"
    )
    for m in form2_re.finditer(clean):
        if _pos_in_spans(m.start(), static_assert_spans) or _pos_in_spans(m.start(), claimed_sdk_spans):
            continue
        sym_name, delim = m.group(1), m.group(2)
        if sym_name in CPP_KEYWORDS:
            continue
        delim_pos = m.start(2)

        if delim == "=":
            q = delim_pos + 1
            while q < n and clean[q].isspace():
                q += 1
            # Unwrap optional outer grouping parens `= (ByteOffset{0x168u});`
            outer_end = -1
            while q < n and clean[q] == "(":
                cp = _find_matching_delim(clean, q, "(", ")")
                outer_end = max(outer_end, cp + 1)
                q += 1
                while q < n and clean[q].isspace():
                    q += 1
            cm = ctor_prefix_re.match(clean[q:])
            if not cm:
                continue
            qual_unit, raw_unit, open_ch = cm.group(1), cm.group(2), cm.group(3)
            if "::" not in qual_unit and raw_unit in _get_enclosing_tpl_params(tpl_outer_param_spans, q):
                continue
            open_pos = q + cm.start(3)
            close_ch = "}" if open_ch == "{" else ")"
            close_pos = _find_matching_delim(clean, open_pos, open_ch, close_ch)
            rhs_expr = clean[open_pos + 1 : close_pos]
            claim_end = max(close_pos + 1, outer_end)
            claimed_sdk_spans.append((m.start(), claim_end))
            _record_sdk_def(m.start(), unit_aliases[raw_unit], sym_name, rhs_expr)
        else:
            close_outer = _find_matching_delim(clean, delim_pos, delim, "}" if delim == "{" else ")")
            after = clean[close_outer + 1 : min(n, close_outer + 16)].lstrip()
            if not after.startswith((";", ",")):
                continue
            interior = clean[delim_pos + 1 : close_outer]
            cm = ctor_prefix_re.match(interior)
            if not cm:
                continue
            qual_unit, raw_unit, open_ch = cm.group(1), cm.group(2), cm.group(3)
            if "::" not in qual_unit and raw_unit in _get_enclosing_tpl_params(tpl_outer_param_spans, delim_pos):
                continue
            open_rel = cm.start(3)
            close_ch = "}" if open_ch == "{" else ")"
            close_rel = _find_matching_delim(interior, open_rel, open_ch, close_ch)
            if interior[close_rel + 1 :].strip():
                continue
            rhs_expr = interior[open_rel + 1 : close_rel]
            claimed_sdk_spans.append((m.start(), close_outer + 1))
            _record_sdk_def(m.start(), unit_aliases[raw_unit], sym_name, rhs_expr)

    # Form 3: Direct temporary / anonymous construction anywhere outside claimed Form 1/2 spans
    form3_re = re.compile(
        rf"(?<![A-Za-z0-9_~])((?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*({unit_alt}))\s*([{{(])"
    )
    for m in form3_re.finditer(clean):
        if _pos_in_spans(m.start(), static_assert_spans) or _pos_in_spans(m.start(), claimed_sdk_spans):
            continue
        # Ignore member access `obj.ByteOffset(` / `obj->ByteOffset(` and `struct ByteOffset {` type definitions
        prev_nonspace = clean[max(0, m.start() - 32) : m.start()].rstrip()
        if prev_nonspace.endswith((".", "->", "~")) or re.search(
            r"\b(?:struct|class|union|enum)\s*$", prev_nonspace
        ):
            continue
        qual_unit, raw_unit, open_ch = m.group(1), m.group(2), m.group(3)
        if "::" not in qual_unit and raw_unit in _get_enclosing_tpl_params(tpl_outer_param_spans, m.start()):
            continue
        open_pos = m.start(3)
        close_ch = "}" if open_ch == "{" else ")"
        close_pos = _find_matching_delim(clean, open_pos, open_ch, close_ch)
        rhs_expr = clean[open_pos + 1 : close_pos]
        # Skip constructor declarations/definitions (`ByteOffset(size_t) {}` / `= default;`)
        if open_ch == "(":
            after_p = clean[close_pos + 1 : min(n, close_pos + 32)].lstrip()
            if re.match(r"^(?:(?:const|noexcept(?:\s*\([^)]*\))?)\s*)*(?:\{|=\s*(?:default|delete)\b)", after_p):
                continue
            if rhs_expr.strip() and _looks_like_fn_param_list(rhs_expr):
                continue
        claimed_sdk_spans.append((m.start(), close_pos + 1))
        _record_sdk_def(m.start(), unit_aliases[raw_unit], "<temporary>", rhs_expr)

    sdk_typed_defs.sort(key=lambda d: (d["line"], d["fingerprint"]))
    return sdk_typed_defs


def _load_header_metadata_for_dir(
    src_root: Path,
) -> Tuple[
    Dict[str, Dict[str, int]],
    Dict[str, Dict[str, int]],
    Dict[str, Dict[str, str]],
    Dict[str, Dict[str, Dict[int, str]]],
]:
    """
    Pre-scan `.h`/`.hpp` headers under `mt/src/` to collect per-header:
      1. `rvas_by_hdr`: `named_rva_defs`
      2. `offs_by_hdr`: `named_offset_defs`
      3. `aliases_by_hdr`: `using`/`typedef` aliases of `mts::sdk` typed offset units
      4. `tpl_fns_by_hdr`: `template <...>` functions taking non-type offset/vtable parameters
    """
    rvas_by_hdr: Dict[str, Dict[str, int]] = {}
    offs_by_hdr: Dict[str, Dict[str, int]] = {}
    aliases_by_hdr: Dict[str, Dict[str, str]] = {}
    tpl_fns_by_hdr: Dict[str, Dict[str, Dict[int, str]]] = {}

    for path in sorted(src_root.rglob("*")):
        if not path.is_file() or path.suffix not in (".h", ".hpp"):
            continue
        if "third_party" in path.parts:
            continue
        rel = path.relative_to(src_root.parent.parent).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        clean, newlines = strip_comments_and_strings_keep_lines(raw)
        _, rva_ns = extract_function_and_namespace_spans(clean, newlines)

        known_all: Dict[str, int] = {}
        hdr_rvas: Dict[str, int] = {}
        hdr_offs: Dict[str, int] = {}

        for m in RAW_CONST_DECL_RE.finditer(clean):
            name = m.group(1)
            rhs = (m.group(2) if m.group(2) is not None else m.group(3)).strip()
            val = _eval_simple_const_expr(rhs, known_all)
            if val is None:
                continue
            norm_val = val - MACHO_ARM64_BASE if (MACHO_ARM64_BASE <= val < MACHO_ARM64_BASE + MAX_IMAGE_RVA) else val
            known_all[name] = norm_val
            cat = classify_named_constant(name, rhs, val, _is_in_rva_namespace(rva_ns, m.start()))
            if cat == "named_rva_defs":
                hdr_rvas[name] = norm_val
            elif cat == "named_offset_defs":
                hdr_offs[name] = norm_val

        rvas_by_hdr[rel] = hdr_rvas
        offs_by_hdr[rel] = hdr_offs
        aliases_by_hdr[rel] = _extract_sdk_unit_aliases(clean)
        hdr_tpl_fns, _ = _extract_template_fn_info(clean)
        tpl_fns_by_hdr[rel] = hdr_tpl_fns

    return rvas_by_hdr, offs_by_hdr, aliases_by_hdr, tpl_fns_by_hdr


def load_header_constants_for_dir(src_root: Path) -> Tuple[Dict[str, Dict[str, int]], Dict[str, Dict[str, int]]]:
    """
    Pre-scan `.h`/`.hpp` headers under `mt/src/` so `.cpp` files resolve sibling header
    `named_rva_defs` vs `named_offset_defs` accurately (e.g. distinguishing `exe_base + rva::kFn`
    from `pool + rva::kPoolSlotsOff`).
    Returns `(rvas_by_header_rel, offsets_by_header_rel)`.
    """
    rvas_by_hdr, offs_by_hdr, _, _ = _load_header_metadata_for_dir(src_root)
    return rvas_by_hdr, offs_by_hdr


def _extract_local_includes(raw: str, file_path: Path, repo_root: Path) -> List[str]:
    """Resolve `#include "..."` directives to repo-relative `mt/src/...` header paths when present."""
    included_rels: List[str] = []
    src_root = repo_root / "mt" / "src"
    for m in re.finditer(r'^\s*#\s*include\s*"([^"]+)"', raw, re.M):
        inc = m.group(1).strip()
        for base_dir in (file_path.parent, src_root):
            cand = (base_dir / inc).resolve()
            if cand.is_file() and cand.is_relative_to(repo_root):
                included_rels.append(cand.relative_to(repo_root).as_posix())
                break
    return included_rels


def scan_single_file(
    file_path: Path,
    repo_root: Path,
    sibling_hdr_rvas: Dict[str, int],
    sibling_hdr_offs: Dict[str, int],
    header_sdk_aliases: Optional[Dict[str, str]] = None,
    header_offset_tpl_fns: Optional[Dict[str, Dict[int, str]]] = None,
) -> Dict[str, Any]:
    rel = file_path.relative_to(repo_root).as_posix()
    target = classify_target(rel)
    raw = file_path.read_text(encoding="utf-8", errors="replace")
    clean, newlines = strip_comments_and_strings_keep_lines(raw)
    functions, rva_namespaces = extract_function_and_namespace_spans(clean, newlines)
    static_assert_spans = _collect_static_assert_spans(clean)

    # Collect function-pointer type aliases (`using FooFn = ...(__fastcall*)(...)`)
    fn_ptr_types: Set[str] = set(m.group(1) for m in FN_PTR_ALIAS_RE.finditer(clean))

    # Collect SDK typed unit aliases (`using MyOff = mts::sdk::ByteOffset;` / `typedef`) and template definitions
    unit_aliases = _extract_sdk_unit_aliases(clean, seed_aliases=header_sdk_aliases)
    local_offset_tpl_fns, tpl_outer_param_spans = _extract_template_fn_info(clean)
    offset_tpl_fns: Dict[str, Dict[int, str]] = {}
    if header_offset_tpl_fns:
        for fn_k, pmap in header_offset_tpl_fns.items():
            offset_tpl_fns.setdefault(fn_k, {}).update(pmap)
    for fn_k, pmap in local_offset_tpl_fns.items():
        offset_tpl_fns.setdefault(fn_k, {}).update(pmap)

    known_consts: Dict[str, int] = {}
    known_consts.update(sibling_hdr_rvas)
    known_consts.update(sibling_hdr_offs)
    known_rvas: Dict[str, int] = dict(sibling_hdr_rvas)
    known_offs: Dict[str, int] = dict(sibling_hdr_offs)

    named_rva_defs: List[Dict[str, Any]] = []
    named_offset_defs: List[Dict[str, Any]] = []

    for m in RAW_CONST_DECL_RE.finditer(clean):
        if _pos_in_spans(m.start(), static_assert_spans):
            continue
        name = m.group(1)
        if not (name.startswith("k") or name.isupper()):
            continue
        rhs = (m.group(2) if m.group(2) is not None else m.group(3)).strip()
        val = _eval_simple_const_expr(rhs, known_consts)
        if val is None:
            continue
        norm_val = val - MACHO_ARM64_BASE if (MACHO_ARM64_BASE <= val < MACHO_ARM64_BASE + MAX_IMAGE_RVA) else val
        known_consts[name] = norm_val

        in_rva_ns = _is_in_rva_namespace(rva_namespaces, m.start())
        cat = classify_named_constant(name, rhs, val, in_rva_ns)
        if cat is None:
            continue

        line_no = offset_to_line(newlines, m.start())
        fn_span = _find_enclosing_function(functions, m.start())
        scope_name = fn_span.name if fn_span else "<file>"
        hex_val = _format_hex(norm_val)

        if cat == "named_rva_defs":
            known_rvas[name] = norm_val
            named_rva_defs.append(
                {
                    "name": name,
                    "line": line_no,
                    "function": fn_span.name if fn_span else None,
                    "int_value": norm_val,
                    "hex_value": hex_val,
                    "fingerprint": f"rva:{scope_name}:{name}={hex_val}",
                }
            )
        elif cat == "named_offset_defs":
            known_offs[name] = norm_val
            named_offset_defs.append(
                {
                    "name": name,
                    "line": line_no,
                    "function": fn_span.name if fn_span else None,
                    "int_value": norm_val,
                    "hex_value": hex_val,
                    "fingerprint": f"off:{scope_name}:{name}={hex_val}",
                }
            )

    sdk_typed_defs = _scan_sdk_typed_units(
        clean=clean,
        newlines=newlines,
        functions=functions,
        static_assert_spans=static_assert_spans,
        tpl_outer_param_spans=tpl_outer_param_spans,
        unit_aliases=unit_aliases,
        known_consts=known_consts,
    )

    # Precompute file-static arrays and per-function local variable provenance classifications
    file_static_arrays = _extract_file_static_arrays(clean)
    fn_var_cache: Dict[int, Tuple[Set[str], Set[str], Set[str], Set[str]]] = {}
    fn_body_brace_cache: Dict[int, int] = {}
    for fn in functions:
        fn_slice = clean[fn.start_pos : fn.end_pos + 1]
        fn_var_cache[fn.start_pos] = _extract_local_var_kinds(fn_slice, file_static_arrays, known_offs)
        b_idx = clean.find("{", fn.start_pos, fn.end_pos + 1)
        fn_body_brace_cache[fn.start_pos] = b_idx if b_idx >= 0 else fn.start_pos

    is_hook_infra_file = os.path.basename(rel) in ("hook.cpp", "hook.h", "mac_hook.cpp", "mac_hook.h")
    if is_hook_infra_file:
        named_offset_defs = []

    inline_reads: List[Dict[str, Any]] = []
    inline_writes: List[Dict[str, Any]] = []
    ambiguous_review: List[Dict[str, Any]] = []
    claimed_arg_spans: List[Tuple[int, int]] = []

    # 1. Scan all `reinterpret_cast<Type>(arg)` expressions (handling nested casts cleanly)
    rcast_matches: List[Tuple[int, int, str, int, int]] = []
    for m in re.finditer(r"\breinterpret_cast\s*<", clean):
        if _pos_in_spans(m.start(), static_assert_spans):
            continue
        open_angle = clean.find("<", m.start())
        close_angle = _find_matching_delim(clean, open_angle, "<", ">")
        target_type = " ".join(clean[open_angle + 1 : close_angle].split())
        # Find opening '(' after '>'
        p = close_angle + 1
        while p < len(clean) and clean[p].isspace():
            p += 1
        if p >= len(clean) or clean[p] != "(":
            continue
        close_paren = _find_matching_delim(clean, p, "(", ")")
        rcast_matches.append((m.start(), close_paren + 1, target_type, p + 1, close_paren))

    # Sort innermost-first by span length so nested casts mask their interior for outer casts
    rcast_inner_first = sorted(rcast_matches, key=lambda x: (x[1] - x[0], x[0]))
    masked_cast_spans: List[Tuple[int, int]] = []

    for c_start, c_end, target_type, arg_start, arg_end in rcast_inner_first:
        # Skip function pointer casts and pure integer casts (`reinterpret_cast<uintptr_t>(ptr)`)
        type_no_cv = re.sub(r"\b(?:const|volatile)\b", "", target_type).strip()
        is_fn_ptr = (
            "(*)" in target_type
            or "__fastcall" in target_type
            or "__cdecl" in target_type
            or "WINAPI" in target_type
            or type_no_cv in fn_ptr_types
            or type_no_cv.endswith("Fn")
        )
        is_ptr_or_ref = ("*" in target_type or "&" in target_type) and not is_fn_ptr

        # Build masked view of immediate argument (replacing already-processed inner reinterpret_casts with `_PTR_`)
        arg_chars = list(clean[arg_start:arg_end])
        for ms, me in masked_cast_spans:
            if arg_start <= ms and me <= arg_end:
                rel_s = ms - arg_start
                rel_e = me - arg_start
                placeholder = "_PTR_" + (" " * max(0, (rel_e - rel_s) - 5))
                arg_chars[rel_s:rel_e] = list(placeholder[: rel_e - rel_s])
        masked_cast_spans.append((c_start, c_end))

        if not is_ptr_or_ref:
            continue
        if PE_MACHO_HEADER_TYPE_RE.search(target_type):
            claimed_arg_spans.append((arg_start, arg_end))
            continue

        arg_str = "".join(arg_chars)
        claimed_arg_spans.append((arg_start, arg_end))

        # Check `__readgsqword(0x58)` or `__readgsqword(0x1480u + ...)` inside reinterpret_cast
        gs_inner: Optional[str] = None
        gs_m = re.search(r"\b__readgsqword\s*\(", arg_str)
        if gs_m:
            gs_open = arg_str.find("(", gs_m.start())
            if gs_open >= 0:
                gs_close = _find_matching_delim(arg_str, gs_open, "(", ")")
                gs_inner = arg_str[gs_open + 1 : gs_close].strip()
        split_pm = _split_top_level_plus_minus(arg_str)

        if split_pm is None and gs_inner is None:
            continue

        fn_span = _find_enclosing_function(functions, c_start)
        scope_name = fn_span.name if fn_span else "<file>"
        ptr_vars, array_vars, _, excluded_code_vars = (
            fn_var_cache.get(fn_span.start_pos, (set(), set(), set(), set()))
            if fn_span
            else (set(), set(), set(), set())
        )

        if split_pm is not None:
            lhs, op, rhs = split_pm
            offsets, has_lit = _extract_numeric_offsets(rhs, known_offs, is_vtable_slot=False)
            rhs_last_sym = rhs.strip().split("::")[-1]
            rhs_val = _eval_simple_const_expr(rhs, known_consts)
            # Exclude pure image-base + RVA lookups ONLY when `rhs` carries no struct field offsets!
            # Compound global struct accesses like `exe_base + kStaticShipPtrArr + 0x08` have `offsets=[8]` and are kept!
            if not offsets and (
                EXE_BASE_EXPR_RE.search(lhs)
                or EXE_BASE_EXPR_RE.search(rhs)
                or (rhs_last_sym in known_rvas and rhs_last_sym not in known_offs)
                or (rhs_val is not None and rhs_val >= MIN_HIGH_RVA)
            ):
                continue
            # Exclude hook infra / local array / near-exec code stub casts, NEVER excluding `known_offs`!
            if is_hook_infra_file:
                continue
            lhs_base_m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*$", lhs)
            if lhs_base_m:
                bname = lhs_base_m.group(1)
                if (bname in array_vars or bname in excluded_code_vars) and not _expr_uses_known_offs(rhs, known_offs):
                    continue

            norm_off = f"{op}{_normalize_offset_tail(rhs)}"
        else:
            # `__readgsqword(...)`
            offsets, has_lit = _extract_numeric_offsets(gs_inner or "", known_offs, is_vtable_slot=False)
            norm_off = f"gs:{_normalize_offset_tail(gs_inner or '')}"

        is_write = _is_lhs_or_mutated(clean, c_start, c_end)
        access_tag = "write" if is_write else "read"
        line_no = offset_to_line(newlines, c_start)
        expr_snippet = " ".join(clean[c_start:c_end].split())
        rec = {
            "line": line_no,
            "function": fn_span.name if fn_span else None,
            "kind": "rcast_ptr_offset",
            "offsets": offsets,
            "has_raw_literal": has_lit,
            "expr": expr_snippet[:160],
            "fingerprint": f"{access_tag}:{scope_name}:rcast:{norm_off}",
        }
        if is_write:
            inline_writes.append(rec)
        else:
            inline_reads.append(rec)

    # 2. Scan byte-array & vtable subscript indexing (`icon[0x93bu]`, `g[0x1f0]`, `vt[0x58 / 8]`, `vtbl[4]`)
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[", clean):
        ident = m.group(1)
        if ident in CPP_KEYWORDS:
            continue
        if _pos_in_spans(m.start(), static_assert_spans):
            continue

        open_b = clean.find("[", m.start())
        close_b = _find_matching_delim(clean, open_b, "[", "]")
        sub_expr = " ".join(clean[open_b + 1 : close_b].split())
        if not sub_expr:
            continue

        fn_span = _find_enclosing_function(functions, m.start())
        if fn_span is None or is_hook_infra_file:
            continue
        ptr_vars, array_vars, scalar_vars, excluded_code_vars = fn_var_cache.get(
            fn_span.start_pos, (set(), set(), set(), set())
        )
        if _is_array_declaration_or_new(clean, m.start(), ptr_vars | array_vars | scalar_vars):
            continue

        has_named_off = _expr_uses_known_offs(sub_expr, known_offs)
        if (ident in array_vars or ident in excluded_code_vars) and not has_named_off:
            continue

        is_vtable = bool(VTABLE_VAR_RE.match(ident))
        has_hex_or_oct_sub = _has_hex_or_octal_literal(sub_expr)

        # Also detect `byte_ptr[decimal_const]` when `ident` is a known `uint8_t*`/`char*` byte pointer and index is a non-zero decimal literal >= 8
        dec_lit = _parse_int_literal(sub_expr) if not has_hex_or_oct_sub else None
        is_byte_ptr_dec = (
            not is_vtable
            and dec_lit is not None
            and 8 <= dec_lit < MIN_HIGH_RVA
            and (ident in ptr_vars or ident in KNOWN_PTR_VAR_NAMES)
            and ident not in ("data", "gal_data", "all_data", "siblings", "icons", "elems", "ships", "fleets", "slots")
        )

        if not (is_vtable or has_hex_or_oct_sub or has_named_off or is_byte_ptr_dec):
            if _has_suspected_offset_token(sub_expr, known_rvas, known_consts):
                ambiguous_review.append(
                    {
                        "file": rel,
                        "line": offset_to_line(newlines, m.start()),
                        "function": fn_span.name,
                        "expr": f"{ident}[{sub_expr}]"[:160],
                    }
                )
            continue

        offsets, has_lit = _extract_numeric_offsets(sub_expr, known_offs, is_vtable_slot=is_vtable)
        if is_vtable and not offsets and not has_named_off:
            if _has_suspected_offset_token(sub_expr, known_rvas, known_consts):
                ambiguous_review.append(
                    {
                        "file": rel,
                        "line": offset_to_line(newlines, m.start()),
                        "function": fn_span.name,
                        "expr": f"{ident}[{sub_expr}]"[:160],
                    }
                )
            continue

        claimed_arg_spans.append((m.start(), close_b + 1))
        is_write = _is_lhs_or_mutated(clean, m.start(), close_b + 1)
        access_tag = "write" if is_write else "read"
        sub_kind = "vtable_index" if is_vtable else "byte_index"
        norm_idx = _normalize_offset_tail(sub_expr)
        rec = {
            "line": offset_to_line(newlines, m.start()),
            "function": fn_span.name,
            "kind": sub_kind,
            "offsets": offsets,
            "has_raw_literal": has_lit,
            "expr": f"{ident}[{sub_expr}]"[:160],
            "fingerprint": f"{access_tag}:{fn_span.name}:{sub_kind}:[{norm_idx}]",
        }
        if is_write:
            inline_writes.append(rec)
        else:
            inline_reads.append(rec)

    # 2b. Scan non-type template offset call arguments (`resolve_pool_obj<0x20u>(...)`,
    # `resolve_pool_obj<daily_rva::kShipHandleOff>(...)`, `s9d_call_vt_bool<0x38>(...)`, `eval_vtable_bool_slot<4>(...)`)
    for tm in re.finditer(r"(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s*<", clean):
        if is_hook_infra_file or _pos_in_spans(tm.start(), static_assert_spans):
            continue
        fn_name = tm.group(1)
        if fn_name in CPP_KEYWORDS or fn_name in CAST_TEMPLATE_NAMES or fn_name in NON_OFFSET_STD_TEMPLATES:
            continue
        fn_span = _find_enclosing_function(functions, tm.start())
        if fn_span is None:
            continue
        if tm.start() <= fn_body_brace_cache.get(fn_span.start_pos, fn_span.start_pos):
            continue

        lt = clean.find("<", tm.start())
        gt = _find_matching_template_close(clean, lt)
        if gt < 0:
            continue
        q = gt + 1
        while q < len(clean) and clean[q].isspace():
            q += 1
        if q >= len(clean) or clean[q] != "(":
            continue

        raw_tpl_args = " ".join(clean[lt + 1 : gt].split())
        if not raw_tpl_args:
            continue
        targs = _split_top_level_template_args(raw_tpl_args)
        fn_param_map = offset_tpl_fns.get(fn_name, {})
        enclosing_outer_params = _get_enclosing_tpl_params(tpl_outer_param_spans, tm.start())

        for arg_idx, targ_raw in enumerate(targs):
            targ = targ_raw.strip()
            if not targ:
                continue
            is_reg_param = arg_idx in fn_param_map
            is_vt_slot_param = fn_param_map.get(arg_idx) == "vtable_slot"
            refs_known_off = _expr_uses_known_offs(targ, known_offs)
            refs_known_rva_only = (not refs_known_off) and any(
                sym in known_rvas for sym in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", targ)
            )
            if refs_known_rva_only and not is_reg_param:
                continue

            has_hex_or_oct = _has_hex_or_octal_literal(targ)
            val = _eval_simple_const_expr(targ, known_consts)

            if val is not None:
                if is_vt_slot_param:
                    is_valid_tpl_off = 0 <= val < (MIN_HIGH_RVA // 8)
                else:
                    is_valid_tpl_off = (refs_known_off and 0 <= val < MIN_HIGH_RVA) or (
                        4 <= val < MIN_HIGH_RVA and (has_hex_or_oct or is_reg_param)
                    )
                if not is_valid_tpl_off:
                    continue

                offsets, has_lit = _extract_numeric_offsets(
                    targ, known_offs, is_vtable_slot=is_vt_slot_param
                )
                eff_val = (val * 8) if is_vt_slot_param else val
                if 0 <= eff_val < MIN_HIGH_RVA and eff_val not in offsets:
                    offsets = sorted(set(offsets) | {eff_val})

                claimed_arg_spans.append((lt, gt + 1))
                norm_off = _normalize_offset_tail(targ)
                inline_reads.append(
                    {
                        "line": offset_to_line(newlines, tm.start()),
                        "function": fn_span.name,
                        "kind": "template_offset_arg",
                        "offsets": offsets,
                        "has_raw_literal": has_lit,
                        "expr": f"{fn_name}<{raw_tpl_args}>"[:160],
                        "fingerprint": f"read:{fn_span.name}:template_arg:{fn_name}<{norm_off}>",
                    }
                )
            else:
                ident_toks = [
                    tok
                    for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", targ)
                    if tok not in CPP_KEYWORDS
                ]
                if ident_toks and all(tok in enclosing_outer_params for tok in ident_toks):
                    continue
                if is_reg_param or _has_suspected_offset_token(targ, known_rvas, known_consts):
                    ambiguous_review.append(
                        {
                            "file": rel,
                            "line": offset_to_line(newlines, tm.start()),
                            "function": fn_span.name,
                            "expr": f"{fn_name}<{raw_tpl_args}>"[:160],
                        }
                    )

    # 3. Scan uncasted pointer/address offset arithmetic (`ptr + 0x...`, `ptr - 0x...`, `ptr + ns::kOff`, `ptr + decimal`)
    # outside already-claimed `reinterpret_cast` and template argument spans
    uncasted_pat = re.compile(
        r"(?:\b([A-Za-z_][A-Za-z0-9_]*)|"
        r"static_cast\s*<[^>]*\*[^>]*>\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s*(?:\.|->)\s*[A-Za-z_][A-Za-z0-9_]*|\s*\[[^\[\]]*\])*\s*\))"
        r"\s*([+\-])\s*"
        r"(0[xX][0-9a-fA-F']+[uUlLzZ]*|0[bB][01']+[uUlLzZ]*|(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*k[A-Za-z0-9_]+|\d[\d']*[uUlLzZ]*)\b"
    )

    for m in uncasted_pat.finditer(clean):
        if _pos_in_spans(m.start(), static_assert_spans):
            continue
        if _pos_in_spans(m.start(), claimed_arg_spans):
            continue

        fn_span = _find_enclosing_function(functions, m.start())
        if fn_span is None:
            continue
        if is_hook_infra_file:
            continue

        ident = m.group(1) or m.group(2)
        was_ptr_cast = m.group(2) is not None
        op = m.group(3)
        rhs_tok = m.group(4)

        if ident in CPP_KEYWORDS:
            continue
        if EXE_BASE_EXPR_RE.fullmatch(ident):
            continue
        if ident in known_consts or ident.startswith("k"):
            continue

        # Skip float literals like `1 + 0.5f` (followed by `.`)
        if m.end() < len(clean) and clean[m.end()] == ".":
            continue
        # Allow struct member pointers (`res.bucket + 0x10`, `ptr->bucket + 0x10`) while skipping template closing `>`
        if m.start() > 0 and clean[m.start() - 1] == ">" and (m.start() < 2 or clean[m.start() - 2] != "-"):
            continue
        # Skip alignment rounding idioms like `(sz + 0xfff) & ~0xfff` or `(n + 7) & ~7`
        after_tail = clean[m.end() : min(len(clean), m.end() + 24)].lstrip()
        if after_tail.startswith(")") and re.match(r"^\)\s*&\s*[~-]", after_tail):
            continue
        if re.match(r"^&\s*[~-]", after_tail):
            continue
        # Skip bitwise mask/shift expressions on the same sub-expression (`(x & 0xff) + 0x10` or `1u << (k + 4)`),
        # taking care NOT to skip logical `&&` or `||`!
        before_head = clean[max(0, m.start() - 20) : m.start()].rstrip()
        if before_head.endswith(("<<", ">>", "^")) or (
            before_head.endswith("&") and not before_head.endswith("&&")
        ) or (
            before_head.endswith("|") and not before_head.endswith("||")
        ):
            continue
        if re.match(r"^(?:<<|>>|&(?![&=])|\|(?![|=])|\^(?!=))", after_tail):
            continue

        rhs_sym = rhs_tok.split("::")[-1]
        if rhs_sym in known_rvas and rhs_sym not in known_offs:
            continue

        is_named_off_rhs = rhs_sym in known_offs
        ptr_vars, array_vars, scalar_vars, excluded_code_vars = fn_var_cache.get(
            fn_span.start_pos, (set(), set(), set(), set())
        )
        if (ident in array_vars or ident in excluded_code_vars) and not is_named_off_rhs:
            continue

        rhs_val = _eval_simple_const_expr(rhs_tok, known_consts)
        if rhs_val is None:
            if _has_suspected_offset_token(rhs_tok, known_rvas, known_consts):
                ambiguous_review.append(
                    {
                        "file": rel,
                        "line": offset_to_line(newlines, m.start()),
                        "function": fn_span.name,
                        "expr": " ".join(clean[m.start() : m.end()].split())[:160],
                    }
                )
            continue

        is_hex_or_oct_rhs = _has_hex_or_octal_literal(rhs_tok)
        if rhs_val < 0 or rhs_val >= MIN_HIGH_RVA:
            continue
        if rhs_val == 0 and not (is_named_off_rhs or is_hex_or_oct_rhs):
            continue

        in_mem_or_prefetch_call = _is_in_mem_or_prefetch_ptr_arg(clean, m.start())

        is_known_ptr = was_ptr_cast or (ident in ptr_vars) or in_mem_or_prefetch_call or (
            ident in KNOWN_PTR_VAR_NAMES and ident not in scalar_vars
        )
        is_known_scalar = (ident in scalar_vars and not was_ptr_cast and not in_mem_or_prefetch_call) or (
            ident in KNOWN_SCALAR_VAR_NAMES and ident not in ptr_vars
        )

        if not is_known_ptr:
            if is_known_scalar or (not is_hex_or_oct_rhs and not is_named_off_rhs):
                continue
            # Ambiguous `unknown_ident +/- 0x...` in game struct offset range -> record in `ambiguous_review`!
            if 4 <= rhs_val <= 0xFFFF or is_named_off_rhs:
                ambiguous_review.append(
                    {
                        "file": rel,
                        "line": offset_to_line(newlines, m.start()),
                        "function": fn_span.name,
                        "expr": " ".join(clean[m.start() : m.end()].split()),
                    }
                )
            continue

        # For decimal `+ N` on a known pointer, ignore `+ 1` / `- 1` element iteration on typed arrays
        # unless it's inside `memcpy`/`memset`/`_mm_prefetch` or `uint8_t*` byte offset `>= 4`
        if not is_hex_or_oct_rhs and not is_named_off_rhs and rhs_val < 4 and not in_mem_or_prefetch_call:
            continue

        claimed_arg_spans.append((m.start(), m.end()))
        offsets, has_lit = _extract_numeric_offsets(rhs_tok, known_offs, is_vtable_slot=False)
        is_write = _is_lhs_or_mutated(clean, m.start(), m.end())
        access_tag = "write" if is_write else "read"
        norm_off = f"{op}{_normalize_offset_tail(rhs_tok)}"
        rec = {
            "line": offset_to_line(newlines, m.start()),
            "function": fn_span.name,
            "kind": "ptr_arith",
            "offsets": offsets,
            "has_raw_literal": has_lit,
            "expr": " ".join(clean[m.start() : m.end()].split())[:160],
            "fingerprint": f"{access_tag}:{fn_span.name}:ptr_arith:{norm_off}",
        }
        if is_write:
            inline_writes.append(rec)
        else:
            inline_reads.append(rec)

    # 3b. Scan parenthesized uncasted offset expressions (`ptr + (ns::kOff + idx * 4)`) so complex RHS never drops silently
    paren_ptr_pat = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*([+\-])\s*\(")
    for pm in paren_ptr_pat.finditer(clean):
        if _pos_in_spans(pm.start(), static_assert_spans) or _pos_in_spans(pm.start(), claimed_arg_spans):
            continue
        if is_hook_infra_file:
            continue
        fn_span = _find_enclosing_function(functions, pm.start())
        if fn_span is None:
            continue
        ident = pm.group(1)
        op = pm.group(2)
        if ident in CPP_KEYWORDS or EXE_BASE_EXPR_RE.fullmatch(ident):
            continue
        if ident in known_consts or ident.startswith("k"):
            continue
        open_p = clean.find("(", pm.start())
        close_p = _find_matching_delim(clean, open_p, "(", ")")
        p_inner = " ".join(clean[open_p + 1 : close_p].split())
        if not p_inner or not _has_suspected_offset_token(p_inner, known_rvas, known_consts):
            continue
        after_p = clean[close_p + 1 : min(len(clean), close_p + 24)].lstrip()
        if re.match(r"^&\s*[~-]", after_p) or (after_p.startswith(")") and re.match(r"^\)\s*&\s*[~-]", after_p)):
            continue
        ptr_vars, array_vars, scalar_vars, excluded_code_vars = fn_var_cache.get(
            fn_span.start_pos, (set(), set(), set(), set())
        )
        p_uses_known_off = _expr_uses_known_offs(p_inner, known_offs)
        if ((ident in array_vars or ident in excluded_code_vars) and not p_uses_known_off) or (
            ident in scalar_vars and ident not in ptr_vars
        ):
            continue
        in_mem_call = _is_in_mem_or_prefetch_ptr_arg(clean, pm.start())
        is_known_ptr = (ident in ptr_vars) or in_mem_call or (
            ident in KNOWN_PTR_VAR_NAMES and ident not in scalar_vars
        )
        p_val = _eval_simple_const_expr(p_inner, known_consts)
        if is_known_ptr and p_val is not None and 0 <= p_val < MIN_HIGH_RVA and (p_val > 0 or p_uses_known_off):
            offsets, has_lit = _extract_numeric_offsets(p_inner, known_offs, is_vtable_slot=False)
            is_write = _is_lhs_or_mutated(clean, pm.start(), close_p + 1)
            access_tag = "write" if is_write else "read"
            norm_off = f"{op}({_normalize_offset_tail(p_inner)})"
            rec = {
                "line": offset_to_line(newlines, pm.start()),
                "function": fn_span.name,
                "kind": "ptr_arith",
                "offsets": offsets,
                "has_raw_literal": has_lit,
                "expr": " ".join(clean[pm.start() : close_p + 1].split())[:160],
                "fingerprint": f"{access_tag}:{fn_span.name}:ptr_arith:{norm_off}",
            }
            if is_write:
                inline_writes.append(rec)
            else:
                inline_reads.append(rec)
        elif is_known_ptr or ident not in KNOWN_SCALAR_VAR_NAMES:
            ambiguous_review.append(
                {
                    "file": rel,
                    "line": offset_to_line(newlines, pm.start()),
                    "function": fn_span.name,
                    "expr": " ".join(clean[pm.start() : close_p + 1].split())[:160],
                }
            )

    inline_reads.sort(key=lambda r: (r["line"], r["fingerprint"]))
    inline_writes.sort(key=lambda r: (r["line"], r["fingerprint"]))
    ambiguous_review.sort(key=lambda r: (r["line"], r["expr"]))

    return {
        "file": rel,
        "target": target,
        "functions": {fn.name: (fn.start_line, fn.end_line) for fn in functions},
        "sdk_typed_unit_defs": sdk_typed_defs,
        "named_rva_defs": named_rva_defs,
        "named_offset_defs": named_offset_defs,
        "inline_memory_reads": inline_reads,
        "inline_memory_writes": inline_writes,
        "ambiguous_review": ambiguous_review,
    }


def scan_codebase(repo_root: Path) -> Dict[str, Any]:
    src_root = repo_root / "mt" / "src"
    if not src_root.is_dir():
        raise FileNotFoundError(f"Missing production source directory: {src_root.as_posix()}")

    rvas_by_hdr, offs_by_hdr, aliases_by_hdr, tpl_fns_by_hdr = _load_header_metadata_for_dir(src_root)

    file_reports: Dict[str, Dict[str, Any]] = {}
    all_ambiguous: List[Dict[str, Any]] = []
    offset_defs_by_symbol: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for path in sorted(src_root.rglob("*")):
        if not path.is_file() or path.suffix not in (".h", ".hpp", ".cpp"):
            continue
        if "third_party" in path.parts:
            continue
        rel = path.relative_to(repo_root).as_posix()

        # Pair `.cpp` with its sibling `.h` / `.hpp` constants, plus `#include "..."` local headers
        # for SDK typed unit aliases and non-type template offset function definitions
        sib_rvas: Dict[str, int] = {}
        sib_offs: Dict[str, int] = {}
        hdr_aliases: Dict[str, str] = {}
        hdr_tpl_fns: Dict[str, Dict[int, str]] = {}

        candidate_hdrs: List[str] = []
        if path.suffix == ".cpp":
            for h_ext in (".h", ".hpp"):
                h_rel = rel[: -len(".cpp")] + h_ext
                candidate_hdrs.append(h_rel)
                if h_rel in rvas_by_hdr:
                    sib_rvas.update(rvas_by_hdr[h_rel])
                if h_rel in offs_by_hdr:
                    sib_offs.update(offs_by_hdr[h_rel])

        raw_preview = path.read_text(encoding="utf-8", errors="replace")
        for inc_rel in _extract_local_includes(raw_preview, path, repo_root):
            if inc_rel not in candidate_hdrs:
                candidate_hdrs.append(inc_rel)

        for h_rel in candidate_hdrs:
            if h_rel in aliases_by_hdr:
                hdr_aliases.update(aliases_by_hdr[h_rel])
            if h_rel in tpl_fns_by_hdr:
                for fn_k, pmap in tpl_fns_by_hdr[h_rel].items():
                    hdr_tpl_fns.setdefault(fn_k, {}).update(pmap)

        rep = scan_single_file(
            path,
            repo_root,
            sib_rvas,
            sib_offs,
            header_sdk_aliases=hdr_aliases,
            header_offset_tpl_fns=hdr_tpl_fns,
        )
        file_reports[rel] = rep
        all_ambiguous.extend(rep["ambiguous_review"])

        for d in rep["named_offset_defs"]:
            offset_defs_by_symbol[d["name"]].append(
                {
                    "file": rel,
                    "line": d["line"],
                    "hex_value": d["hex_value"],
                    "int_value": d["int_value"],
                    "target": rep["target"],
                }
            )

    # Build Duplicate Same-Name Offset Census (defined across >= 2 distinct files)
    duplicate_offsets: Dict[str, Any] = {}
    for sym in sorted(offset_defs_by_symbol.keys()):
        defs = sorted(offset_defs_by_symbol[sym], key=lambda x: (x["file"], x["line"]))
        distinct_files = sorted({d["file"] for d in defs})
        if len(distinct_files) < 2:
            continue
        by_target_counts = {t: 0 for t in TARGETS_ORDER}
        for f_rel in distinct_files:
            t = classify_target(f_rel)
            by_target_counts[t] = by_target_counts.get(t, 0) + 1
        duplicate_offsets[sym] = {
            "file_count": len(distinct_files),
            "definition_count": len(defs),
            "by_target": by_target_counts,
            "distinct_hex_values": sorted({d["hex_value"] for d in defs}),
            "definitions": defs,
        }

    # Build target summary totals
    target_totals: Dict[str, Dict[str, int]] = {
        t: {
            "files": 0,
            "sdk_typed_unit_defs": 0,
            "named_rva_defs": 0,
            "named_offset_defs": 0,
            "inline_memory_reads": 0,
            "inline_memory_writes": 0,
            "total_raw_offset_sites": 0,
            "ambiguous_review": 0,
        }
        for t in TARGETS_ORDER
    }

    grand_totals: Dict[str, int] = {
        "files": 0,
        "sdk_typed_unit_defs": 0,
        "named_rva_defs": 0,
        "named_offset_defs": 0,
        "inline_memory_reads": 0,
        "inline_memory_writes": 0,
        "total_raw_offset_sites": 0,
        "duplicate_offset_symbol_count": len(duplicate_offsets),
        "ambiguous_review": len(all_ambiguous),
    }

    for rel in sorted(file_reports.keys()):
        rep = file_reports[rel]
        t = rep["target"]
        n_sdk = len(rep["sdk_typed_unit_defs"])
        n_rva = len(rep["named_rva_defs"])
        n_off = len(rep["named_offset_defs"])
        n_rd = len(rep["inline_memory_reads"])
        n_wr = len(rep["inline_memory_writes"])
        n_raw_total = n_off + n_rd + n_wr
        n_amb = len(rep["ambiguous_review"])

        tt = target_totals[t]
        tt["files"] += 1
        tt["sdk_typed_unit_defs"] += n_sdk
        tt["named_rva_defs"] += n_rva
        tt["named_offset_defs"] += n_off
        tt["inline_memory_reads"] += n_rd
        tt["inline_memory_writes"] += n_wr
        tt["total_raw_offset_sites"] += n_raw_total
        tt["ambiguous_review"] += n_amb

        grand_totals["files"] += 1
        grand_totals["sdk_typed_unit_defs"] += n_sdk
        grand_totals["named_rva_defs"] += n_rva
        grand_totals["named_offset_defs"] += n_off
        grand_totals["inline_memory_reads"] += n_rd
        grand_totals["inline_memory_writes"] += n_wr
        grand_totals["total_raw_offset_sites"] += n_raw_total

    return {
        "file_reports": file_reports,
        "duplicate_offset_symbols": duplicate_offsets,
        "target_totals": target_totals,
        "grand_totals": grand_totals,
        "ambiguous_review": sorted(all_ambiguous, key=lambda x: (x["file"], x["line"], x["expr"])),
    }


def build_baseline_document(
    scan_result: Dict[str, Any],
    existing_enforced_scopes: Optional[List[Dict[str, Any]]] = None,
    existing_deferred_typed_offsets: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    existing_reason_by_key: Dict[Tuple[str, str, str, str], str] = {}
    existing_reason_by_file_name: Dict[Tuple[str, str], str] = {}
    if existing_deferred_typed_offsets:
        for item in existing_deferred_typed_offsets:
            if not isinstance(item, dict):
                continue
            f_rel = str(item.get("file", "")).replace("\\", "/").strip()
            fn_sc = str(item.get("function") or "<file>").strip()
            u_t = str(item.get("unit_type") or item.get("unit") or "").strip()
            nm = str(item.get("name", "")).strip()
            rsn = str(item.get("reason", "")).strip()
            if f_rel and nm and rsn:
                existing_reason_by_key[(f_rel, fn_sc, u_t, nm)] = rsn
                existing_reason_by_file_name[(f_rel, nm)] = rsn

    deferred_typed_offsets: List[Dict[str, Any]] = []
    files_doc: Dict[str, Any] = {}
    for rel in sorted(scan_result["file_reports"].keys()):
        rep = scan_result["file_reports"][rel]
        fp_counter: Counter[str] = Counter()
        for item in rep["named_offset_defs"]:
            fp_counter[item["fingerprint"]] += 1
        for item in rep["inline_memory_reads"]:
            fp_counter[item["fingerprint"]] += 1
        for item in rep["inline_memory_writes"]:
            fp_counter[item["fingerprint"]] += 1

        sdk_fp_counter: Counter[str] = Counter()
        for s_item in rep["sdk_typed_unit_defs"]:
            sdk_fp_counter[s_item["fingerprint"]] += 1
            fn_scope = s_item.get("scope") or (s_item["function"] if s_item.get("function") else "<file>")
            u_type = s_item.get("unit_type") or s_item["unit"]
            s_name = s_item["name"]
            reason_key = (rel, fn_scope, u_type, s_name)
            reason = (
                existing_reason_by_key.get(reason_key)
                or existing_reason_by_file_name.get((rel, s_name))
                or DEFAULT_DEFERRED_TYPED_OFFSET_REASONS.get(reason_key, "")
            )
            deferred_typed_offsets.append(
                {
                    "file": rel,
                    "fingerprint": s_item["fingerprint"],
                    "function": fn_scope,
                    "hex_value": s_item["hex_value"],
                    "int_value": s_item["int_value"],
                    "name": s_name,
                    "reason": reason,
                    "unit_type": u_type,
                }
            )

        counts = {
            "sdk_typed_unit_defs": len(rep["sdk_typed_unit_defs"]),
            "named_rva_defs": len(rep["named_rva_defs"]),
            "named_offset_defs": len(rep["named_offset_defs"]),
            "inline_memory_reads": len(rep["inline_memory_reads"]),
            "inline_memory_writes": len(rep["inline_memory_writes"]),
            "total_raw_offset_sites": (
                len(rep["named_offset_defs"])
                + len(rep["inline_memory_reads"])
                + len(rep["inline_memory_writes"])
            ),
        }
        files_doc[rel] = {
            "target": rep["target"],
            "counts": counts,
            "raw_offset_fingerprints": {k: fp_counter[k] for k in sorted(fp_counter.keys())},
            "sdk_typed_unit_fingerprints": {k: sdk_fp_counter[k] for k in sorted(sdk_fp_counter.keys())},
        }

    deferred_typed_offsets.sort(
        key=lambda d: (
            d["file"],
            d["function"],
            d["unit_type"],
            d["name"],
            -1 if d["int_value"] is None else int(d["int_value"]),
        )
    )

    kpool_highlight = scan_result["duplicate_offset_symbols"].get(
        "kPoolSlotsOff",
        {"file_count": 0, "definition_count": 0, "by_target": {}, "distinct_hex_values": [], "definitions": []},
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "deferred_typed_offsets": deferred_typed_offsets,
        "enforced_scopes": existing_enforced_scopes if existing_enforced_scopes is not None else [],
        "summary": {
            "grand_totals": scan_result["grand_totals"],
            "by_target": scan_result["target_totals"],
            "kPoolSlotsOff_highlight": kpool_highlight,
        },
        "duplicate_offset_symbols": scan_result["duplicate_offset_symbols"],
        "ambiguous_review": scan_result["ambiguous_review"],
        "files": files_doc,
    }


def _parse_forbid_offset_list(raw_vals: Sequence[Any]) -> Set[int]:
    out: Set[int] = set()
    for v in raw_vals:
        if isinstance(v, int):
            out.add(v)
        elif isinstance(v, str):
            parsed = _parse_int_literal(v)
            if parsed is None:
                raise ValueError(f"Invalid offset value in enforced_scopes: {v!r}")
            out.add(parsed)
        else:
            raise ValueError(f"Unsupported offset type in enforced_scopes: {v!r}")
    return out


def check_against_baseline(scan_result: Dict[str, Any], baseline_doc: Dict[str, Any]) -> List[str]:
    """
    Compare live `mt/src/` scan against `census_baseline.json`.
    Returns a list of human-readable `[FAIL] file:line: ...` error diagnostics (empty == PASS).
    Shrinking raw offset counts as modules migrate to `mts::sdk` is ALLOWED and welcomed!
    """
    errors: List[str] = []
    baseline_files: Dict[str, Any] = baseline_doc.get("files", {})
    live_reports: Dict[str, Dict[str, Any]] = scan_result["file_reports"]

    # 0. Validate baseline `deferred_typed_offsets` table & build approved handwritten SDK typed-unit index
    raw_deferred_list: List[Dict[str, Any]] = baseline_doc.get("deferred_typed_offsets", [])
    approved_deferred_fp: Counter[Tuple[str, str]] = Counter()
    deferred_by_symbol: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)

    for d_idx, d_entry in enumerate(raw_deferred_list):
        if not isinstance(d_entry, dict):
            errors.append(f"census_baseline.json:1: deferred_typed_offsets[{d_idx}] is not an object")
            continue
        d_file = str(d_entry.get("file", "")).replace("\\", "/").strip()
        d_fn = str(d_entry.get("function") or "<file>").strip()
        d_unit = str(d_entry.get("unit_type") or d_entry.get("unit") or "").strip()
        d_name = str(d_entry.get("name", "")).strip()
        d_int = d_entry.get("int_value")
        d_reason = str(d_entry.get("reason", "")).strip()

        live_line = 1
        if d_file in live_reports:
            for s_live in live_reports[d_file].get("sdk_typed_unit_defs", []):
                if s_live["name"] == d_name:
                    live_line = s_live["line"]
                    break

        if not d_file or not d_unit or not d_name or not isinstance(d_int, int):
            errors.append(
                f"{d_file or 'census_baseline.json'}:{live_line}: malformed deferred_typed_offsets[{d_idx}] "
                f"for '{d_name or '<unnamed>'}' (requires file, unit_type, name, integer int_value)"
            )
            continue
        if not d_reason:
            errors.append(
                f"{d_file}:{live_line}: deferred_typed_offsets entry '{d_name}' ({d_unit}) is missing a non-empty 'reason'"
            )
            continue

        expected_fp = f"sdk_unit:{d_fn}:{d_unit}:{d_name}={_format_hex(d_int)}"
        d_fp = str(d_entry.get("fingerprint") or expected_fp).strip()
        if d_fp != expected_fp:
            errors.append(
                f"{d_file}:{live_line}: deferred_typed_offsets entry '{d_name}' fingerprint '{d_fp}' "
                f"!= expected '{expected_fp}'"
            )
            continue
        approved_deferred_fp[(d_file, expected_fp)] += 1
        deferred_by_symbol[(d_file, d_name)].append(d_entry)

    # 1. Per-file count ceiling & fingerprint multiset allowlist check (raw offsets + handwritten SDK typed units)
    for rel in sorted(live_reports.keys()):
        rep = live_reports[rel]
        base_entry = baseline_files.get(rel)
        base_counts = (
            base_entry.get("counts", {})
            if base_entry is not None
            else {
                "sdk_typed_unit_defs": 0,
                "named_offset_defs": 0,
                "inline_memory_reads": 0,
                "inline_memory_writes": 0,
                "total_raw_offset_sites": 0,
            }
        )
        base_fps: Dict[str, int] = base_entry.get("raw_offset_fingerprints", {}) if base_entry is not None else {}
        base_sdk_fps: Optional[Dict[str, int]] = (
            base_entry.get("sdk_typed_unit_fingerprints")
            if (base_entry is not None and "sdk_typed_unit_fingerprints" in base_entry)
            else None
        )

        # 1a. Handwritten `mts::sdk::{ByteOffset,StrideBytes,FuncRva,VtableSlot}` in `mt/src/` check
        seen_sdk_fps: Counter[str] = Counter()
        for s_item in rep["sdk_typed_unit_defs"]:
            s_line = s_item["line"]
            s_unit = s_item.get("unit_type") or s_item["unit"]
            s_name = s_item["name"]
            s_scope = s_item.get("scope") or (s_item["function"] if s_item.get("function") else "<file>")
            s_val = s_item.get("int_value")
            s_fp = s_item["fingerprint"]

            if s_val is None:
                errors.append(
                    f"{rel}:{s_line}: unresolvable handwritten SDK typed offset initializer "
                    f"for {s_unit} '{s_name}' in {s_scope}: {s_item.get('raw_expr', '<unknown>')}"
                )
                continue

            seen_sdk_fps[s_fp] += 1
            allowed_def = approved_deferred_fp.get((rel, s_fp), 0)
            allowed_file = base_sdk_fps.get(s_fp, 0) if base_sdk_fps is not None else allowed_def
            allowed_sdk = min(allowed_def, allowed_file)

            if seen_sdk_fps[s_fp] > allowed_sdk:
                prior_defs = deferred_by_symbol.get((rel, s_name), [])
                if prior_defs:
                    p0 = prior_defs[0]
                    errors.append(
                        f"{rel}:{s_line}: handwritten SDK typed offset '{s_name}' "
                        f"({s_unit} in {s_scope}) changed from approved deferred_typed_offsets baseline "
                        f"({p0.get('unit_type')} in {p0.get('function')} = {p0.get('hex_value')} / {p0.get('int_value')}) "
                        f"to {s_item.get('hex_value')} / {s_val}"
                    )
                else:
                    errors.append(
                        f"{rel}:{s_line}: unregistered handwritten SDK typed offset {s_unit} '{s_name}' = "
                        f"{s_item.get('hex_value')} ({s_val}) in {s_scope} (migrate to mt/sdk/generated/ or register "
                        f"in deferred_typed_offsets with an explicit reason)"
                    )

        live_raw_items: List[Tuple[str, Dict[str, Any]]] = []
        for d in rep["named_offset_defs"]:
            live_raw_items.append(("named_offset_defs", d))
        for r in rep["inline_memory_reads"]:
            live_raw_items.append(("inline_memory_reads", r))
        for w in rep["inline_memory_writes"]:
            live_raw_items.append(("inline_memory_writes", w))

        # Check individual fingerprint counts so adding a NEW unregistered raw offset fails
        # even if another raw offset in the same file was simultaneously deleted!
        seen_fp_counts: Counter[str] = Counter()
        for cat_name, item in live_raw_items:
            fp = item["fingerprint"]
            seen_fp_counts[fp] += 1
            allowed = base_fps.get(fp, 0)
            if seen_fp_counts[fp] > allowed:
                desc = item.get("expr") or f"{item.get('name')} = {item.get('hex_value')}"
                errors.append(
                    f"{rel}:{item['line']}: new or excess raw offset site in {cat_name} "
                    f"(fingerprint '{fp}' count {seen_fp_counts[fp]} > baseline {allowed}): {desc}"
                )

        # Also enforce category count ceilings explicitly
        for cat_key in ("named_offset_defs", "inline_memory_reads", "inline_memory_writes"):
            live_n = len(rep[cat_key])
            base_n = int(base_counts.get(cat_key, 0))
            if live_n > base_n:
                first_ln = rep[cat_key][0]["line"] if rep[cat_key] else 1
                errors.append(
                    f"{rel}:{first_ln}: {cat_key} count increased from baseline {base_n} to {live_n}"
                )

    # 2. Enforced migrated scopes (`enforced_scopes`)
    enforced_scopes: List[Dict[str, Any]] = baseline_doc.get("enforced_scopes", [])
    for idx, rule in enumerate(enforced_scopes):
        rule_file = str(rule.get("file", "")).replace("\\", "/").strip()
        if not rule_file:
            errors.append(f"census_baseline.json:1: enforced_scopes[{idx}] missing required 'file'")
            continue
        if rule_file not in live_reports:
            errors.append(f"{rule_file}:1: enforced_scopes[{idx}] target file does not exist in mt/src/")
            continue

        rep = live_reports[rule_file]
        rule_fn_raw = rule.get("function")
        rule_fn = str(rule_fn_raw).strip() if rule_fn_raw not in (None, "", "*") else None
        if rule_fn is not None and rule_fn not in rep["functions"]:
            errors.append(
                f"{rule_file}:1: enforced_scopes[{idx}] target function '{rule_fn}' not found in {rule_file}"
            )
            continue

        access_mode = str(rule.get("access", "any")).strip().lower()
        if access_mode not in ("any", "read", "write", "defs"):
            errors.append(
                f"{rule_file}:1: enforced_scopes[{idx}] invalid access mode {access_mode!r} "
                "(expected 'any', 'read', 'write', or 'defs')"
            )
            continue

        raw_forbid_list: List[Any] = []
        if "forbid_raw_offsets" in rule and rule["forbid_raw_offsets"] is not None:
            raw_forbid_list.extend(rule["forbid_raw_offsets"])
        if "forbid_hex" in rule and rule["forbid_hex"] is not None:
            raw_forbid_list.extend(rule["forbid_hex"])
        if "forbid_displacements" in rule and rule["forbid_displacements"] is not None:
            raw_forbid_list.extend(rule["forbid_displacements"])
        forbid_offsets = _parse_forbid_offset_list(raw_forbid_list)

        forbid_patterns = [re.compile(str(p)) for p in rule.get("forbid_patterns", [])]
        forbid_all = bool(rule.get("forbid_all_raw_offsets", False)) or (
            not forbid_offsets and not forbid_patterns
        )

        candidates: List[Tuple[str, Dict[str, Any]]] = []
        if access_mode in ("any", "defs"):
            for d in rep["named_offset_defs"]:
                if rule_fn is None or d["function"] == rule_fn:
                    candidates.append(("named_offset_defs", d))
        if access_mode in ("any", "read"):
            for r in rep["inline_memory_reads"]:
                if rule_fn is None or r["function"] == rule_fn:
                    candidates.append(("inline_memory_reads", r))
        if access_mode in ("any", "write"):
            for w in rep["inline_memory_writes"]:
                if rule_fn is None or w["function"] == rule_fn:
                    candidates.append(("inline_memory_writes", w))

        scope_label = f"{rule_file}::{rule_fn}" if rule_fn else rule_file
        for cat_name, item in candidates:
            item_offsets: Set[int] = set()
            if "int_value" in item:
                item_offsets.add(int(item["int_value"]))
            else:
                item_offsets.update(int(x) for x in item.get("offsets", []))
            expr_text = item.get("expr") or f"{item.get('name')} = {item.get('hex_value')}"

            violated_reason: Optional[str] = None
            if forbid_all:
                violated_reason = "all raw offsets forbidden in migrated scope"
            elif forbid_offsets and (item_offsets & forbid_offsets):
                matched = sorted(item_offsets & forbid_offsets)
                matched_str = ", ".join(f"{v} ({_format_hex(v)})" for v in matched)
                violated_reason = f"forbidden raw offset(s) [{matched_str}]"
            elif forbid_patterns:
                for pat in forbid_patterns:
                    if pat.search(expr_text):
                        violated_reason = f"matches forbidden pattern '{pat.pattern}'"
                        break

            if violated_reason is not None:
                errors.append(
                    f"{rule_file}:{item['line']}: enforced_scopes violation in {scope_label} "
                    f"({cat_name}: {violated_reason}): {expr_text}"
                )

        # Also enforce `sdk_typed_unit_defs` inside migrated `enforced_scopes`:
        # any handwritten `mts::sdk` typed offset (explicit, `auto`-deduced, aliased, or inline `<temporary>`)
        # inside an enforced scope MUST match an approved entry in `deferred_typed_offsets` with its exact
        # baseline `int_value` and non-empty `reason`!
        if forbid_all or forbid_offsets or forbid_patterns:
            scope_sdk_seen: Counter[str] = Counter()
            for s_item in rep["sdk_typed_unit_defs"]:
                if rule_fn is not None and s_item["function"] != rule_fn:
                    continue
                s_fp = s_item["fingerprint"]
                scope_sdk_seen[s_fp] += 1
                s_val = s_item.get("int_value")
                if s_val is None or scope_sdk_seen[s_fp] > approved_deferred_fp.get((rule_file, s_fp), 0):
                    s_unit = s_item.get("unit_type") or s_item["unit"]
                    errors.append(
                        f"{rule_file}:{s_item['line']}: enforced_scopes violation in {scope_label} "
                        f"(sdk_typed_unit_defs: unapproved or mutated handwritten {s_unit} '{s_item['name']}' = "
                        f"{s_item.get('hex_value') or s_item.get('raw_expr')})"
                    )

    return errors


def format_summary_markdown(scan_result: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("### Phase 0 Raw Offset & RVA Census Summary (`mt/src/`)")
    lines.append("")
    lines.append(
        "| Target | Files | Named RVAs | Named Offsets | Inline Reads | Inline Writes | Total Raw Offset Sites | SDK Typed Units | Ambiguous |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for t in TARGETS_ORDER:
        tt = scan_result["target_totals"][t]
        lines.append(
            f"| `{t}` | {tt['files']} | {tt['named_rva_defs']} | {tt['named_offset_defs']} | "
            f"{tt['inline_memory_reads']} | {tt['inline_memory_writes']} | "
            f"**{tt['total_raw_offset_sites']}** | {tt['sdk_typed_unit_defs']} | {tt['ambiguous_review']} |"
        )
    gt = scan_result["grand_totals"]
    lines.append(
        f"| **Total** | **{gt['files']}** | **{gt['named_rva_defs']}** | **{gt['named_offset_defs']}** | "
        f"**{gt['inline_memory_reads']}** | **{gt['inline_memory_writes']}** | "
        f"**{gt['total_raw_offset_sites']}** | **{gt['sdk_typed_unit_defs']}** | **{gt['ambiguous_review']}** |"
    )
    lines.append("")

    dups = scan_result["duplicate_offset_symbols"]
    lines.append(f"#### Duplicate Same-Name Offset Constants Across Headers (`{len(dups)}` multi-file symbols)")
    kpool = dups.get("kPoolSlotsOff")
    if kpool:
        bt = kpool["by_target"]
        lines.append(
            f"- **`kPoolSlotsOff`**: **{kpool['file_count']} files** "
            f"(`win64_v462_9281`: {bt.get('win64_v462_9281', 0)}, "
            f"`win64_v314_b9c5`: {bt.get('win64_v314_b9c5', 0)}, "
            f"`macos_arm64_v462_9281`: {bt.get('macos_arm64_v462_9281', 0)}, "
            f"`core_infra`: {bt.get('core_infra', 0)}; values={kpool['distinct_hex_values']})"
        )

    top_dups = sorted(dups.items(), key=lambda kv: (-kv[1]["file_count"], kv[0]))[:12]
    for sym, info in top_dups:
        if sym == "kPoolSlotsOff":
            continue
        bt = info["by_target"]
        lines.append(
            f"- `{sym}`: {info['file_count']} files "
            f"(v462={bt.get('win64_v462_9281', 0)}, v314={bt.get('win64_v314_b9c5', 0)}, "
            f"mac={bt.get('macos_arm64_v462_9281', 0)}; values={info['distinct_hex_values']})"
        )
    return "\n".join(lines)


def write_deterministic_json(path: Path, doc: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.write_bytes(serialized.encode("utf-8"))


def run_selftest() -> int:
    print("=== Running audit_raw_offsets.py Synthetic Unit Self-Tests ===")
    with tempfile.TemporaryDirectory(prefix="mts_offset_census_selftest_") as tmp:
        root = Path(tmp)
        src_dir = root / "mt" / "src"
        v314_dir = src_dir / "v314"
        mac_dir = src_dir / "macos"
        tp_dir = src_dir / "third_party" / "mimalloc"
        for d in (src_dir, v314_dir, mac_dir, tp_dir):
            d.mkdir(parents=True, exist_ok=True)

        # Third-party file must be ignored completely
        (tp_dir / "ignored.cpp").write_text(
            "void tp(uint8_t* p) { *reinterpret_cast<int*>(p + 0x44) = 1; }\n",
            encoding="utf-8",
            newline="\n",
        )

        # Duplicate kPoolSlotsOff across v462, v314, and macos
        (src_dir / "opt_demo.h").write_text(
            "#pragma once\n"
            "#include <cstddef>\n"
            "#include <cstdint>\n"
            "namespace demo_rva {\n"
            "constexpr uint32_t kDemoFuncRva = 0x01dcbca0u;\n"
            "inline constexpr size_t kPoolSlotsOff = 0x18u;\n"
            "inline constexpr size_t kElemStride = 32u;\n"
            "constexpr uint32_t kBitMask = 0xFFFFu;\n"
            "}\n"
            "struct NativeStruct { int a; int b; };\n"
            "static_assert(sizeof(NativeStruct) == 0x08, \"native struct\");\n",
            encoding="utf-8",
            newline="\n",
        )
        (v314_dir / "opt_v314_demo.h").write_text(
            "#pragma once\n"
            "#include <cstddef>\n"
            "namespace v314_rva { inline constexpr size_t kPoolSlotsOff = 0x18u; }\n",
            encoding="utf-8",
            newline="\n",
        )
        (mac_dir / "opt_mac_demo.h").write_text(
            "#pragma once\n"
            "#include <cstddef>\n"
            "namespace mac_rva { inline constexpr size_t kPoolSlotsOff = 0x18u; }\n",
            encoding="utf-8",
            newline="\n",
        )

        cpp_initial = (
            '#include "opt_demo.h"\n'
            '// Fake comment with *reinterpret_cast<int*>(ptr + 0x999) = 1;\n'
            'const char* kMsg = "ptr + 0x888 and icon[0x777]";\n'
            'extern "C" void* __fastcall migrated_array_reader(const void* gui_self) {\n'
            "    auto* const self = static_cast<const uint8_t*>(gui_self);\n"
            "    auto* const* elems = *reinterpret_cast<uint8_t* const* const*>(self + 0x168u);\n"
            "    int32_t count = *reinterpret_cast<const int32_t*>(self + 372);\n"
            "    (void)elems; (void)count;\n"
            "    return nullptr;\n"
            "}\n"
            "void mixed_ops(uint8_t* icon, uintptr_t* vt, uint8_t* pool, uint32_t flags) {\n"
            "    uint32_t masked = (flags & 0x08u) | (1u << 4) ^ 0x20u;\n"
            "    uint32_t rounded = (masked + 0xfff) & ~0xfff;\n"
            "    (void)rounded;\n"
            "    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + demo_rva::kPoolSlotsOff);\n"
            "    (void)slots;\n"
            "    uint8_t vis = icon[0x93bu];\n"
            "    uintptr_t fn = vt[0x58 / 8];\n"
            "    (void)vis; (void)fn;\n"
            "    icon[0x10] = 1u;\n"
            "    *reinterpret_cast<int32_t*>(icon + 0x14u) += 1;\n"
            "    ++(*reinterpret_cast<uint32_t*>(icon + 24));\n"
            "    (void)(mystery_member_buf + 0x70u);\n"
            "}\n"
        )
        cpp_path = src_dir / "opt_demo.cpp"
        cpp_path.write_text(cpp_initial, encoding="utf-8", newline="\n")

        scan1 = scan_codebase(root)
        assert "mt/src/third_party/mimalloc/ignored.cpp" not in scan1["file_reports"], "third_party must be excluded"

        hdr_rep = scan1["file_reports"]["mt/src/opt_demo.h"]
        assert len(hdr_rep["named_rva_defs"]) == 1 and hdr_rep["named_rva_defs"][0]["name"] == "kDemoFuncRva"
        hdr_off_names = {d["name"] for d in hdr_rep["named_offset_defs"]}
        assert hdr_off_names == {"kPoolSlotsOff", "kElemStride"}, f"Unexpected offset defs: {hdr_off_names}"

        dups = scan1["duplicate_offset_symbols"]
        assert "kPoolSlotsOff" in dups and dups["kPoolSlotsOff"]["file_count"] == 3

        cpp_rep = scan1["file_reports"]["mt/src/opt_demo.cpp"]
        reads = cpp_rep["inline_memory_reads"]
        writes = cpp_rep["inline_memory_writes"]
        # Expected reads: self+0x168 (360), self+372 (372), pool+kPoolSlotsOff (24), icon[0x93b], vt[0x58/8] => 5 reads
        # Expected writes: icon[0x10] = 1, *(icon+0x14) += 1, ++(*(icon+24)) => 3 writes (bitmasks & comments excluded!)
        assert len(reads) == 5, f"Expected 5 inline reads, got {len(reads)}: {reads}"
        assert len(writes) == 3, f"Expected 3 inline writes, got {len(writes)}: {writes}"
        assert len(cpp_rep["ambiguous_review"]) == 1 and "mystery_member_buf + 0x70u" in cpp_rep["ambiguous_review"][0]["expr"]
        print("  [PASS] Hex, decimal, named-offset, vtable/byte index, read vs write, bitmask exclusion & ambiguous_review verified")

        # Write baseline and verify --check passes
        baseline_doc = build_baseline_document(scan1)
        errs_clean = check_against_baseline(scan1, baseline_doc)
        assert not errs_clean, f"Baseline self-check unexpectedly failed: {errs_clean}"

        # Test: adding a new unregistered raw offset MUST fail --check with file:line
        cpp_with_new = cpp_initial + "int bad_read(const uint8_t* p) { return *reinterpret_cast<const int*>(p + 0x48u); }\n"
        cpp_path.write_text(cpp_with_new, encoding="utf-8", newline="\n")
        scan_bad = scan_codebase(root)
        errs_bad = check_against_baseline(scan_bad, baseline_doc)
        assert errs_bad and any("mt/src/opt_demo.cpp:" in e for e in errs_bad), (
            f"Expected new raw offset failure, got: {errs_bad}"
        )
        print("  [PASS] Unregistered new raw offset strictly blocked with exact file:line diagnostic")

        # Test: migrating `migrated_array_reader` to generated SDK view (shrinking raw offset counts, 0 handwritten offsets) MUST PASS!
        cpp_migrated_gen = cpp_initial.replace(
            "    auto* const self = static_cast<const uint8_t*>(gui_self);\n"
            "    auto* const* elems = *reinterpret_cast<uint8_t* const* const*>(self + 0x168u);\n"
            "    int32_t count = *reinterpret_cast<const int32_t*>(self + 372);\n"
            "    (void)elems; (void)count;\n",
            "    (void)gui_self;\n",
        )
        cpp_path.write_text(cpp_migrated_gen, encoding="utf-8", newline="\n")
        scan_mig_gen = scan_codebase(root)
        errs_mig_gen = check_against_baseline(scan_mig_gen, baseline_doc)
        assert not errs_mig_gen, f"Shrinking raw offsets via generated SDK migration must pass, got: {errs_mig_gen}"
        print("  [PASS] Count reduction via generated SDK migration passes baseline check cleanly")

        # Test P2-02: adding an UNREGISTERED handwritten `mts::sdk::ByteOffset` in `mt/src/` MUST FAIL --check!
        cpp_unreg_sdk = cpp_initial.replace(
            "    auto* const self = static_cast<const uint8_t*>(gui_self);\n"
            "    auto* const* elems = *reinterpret_cast<uint8_t* const* const*>(self + 0x168u);\n"
            "    int32_t count = *reinterpret_cast<const int32_t*>(self + 372);\n"
            "    (void)elems; (void)count;\n",
            "    constexpr ::mts::sdk::ByteOffset kV462GuiElementsArrayOff{0x160u};\n"
            "    (void)gui_self; (void)kV462GuiElementsArrayOff;\n",
        )
        cpp_path.write_text(cpp_unreg_sdk, encoding="utf-8", newline="\n")
        scan_unreg_sdk = scan_codebase(root)
        errs_unreg_sdk = check_against_baseline(scan_unreg_sdk, baseline_doc)
        assert errs_unreg_sdk and any("unregistered handwritten SDK typed offset" in e for e in errs_unreg_sdk), (
            f"Expected unregistered handwritten ByteOffset failure, got: {errs_unreg_sdk}"
        )

        # Test P2-02: approved `deferred_typed_offsets` with non-empty `reason` PASSES at 0x160 (even in enforced_scopes),
        # FAILS immediately when mutated `0x160u -> 0x168u` (`352 -> 360`) or when `reason` is empty,
        # and PASSES when removed after migrating to a generated layout!
        enforced_rule = [
            {
                "file": "mt/src/opt_demo.cpp",
                "function": "migrated_array_reader",
                "access": "any",
                "forbid_raw_offsets": [8, 16, 20, 360, 372],
            }
        ]
        deferred_ok = [
            {
                "file": "mt/src/opt_demo.cpp",
                "function": "migrated_array_reader",
                "unit_type": "ByteOffset",
                "name": "kV462GuiElementsArrayOff",
                "int_value": 352,
                "hex_value": "0x160",
                "fingerprint": "sdk_unit:migrated_array_reader:ByteOffset:kV462GuiElementsArrayOff=0x160",
                "reason": "Deferred CGui.m_Elements embedded array member offset pending Phase 3 CGuiLayout migration",
            }
        ]
        baseline_with_deferred = build_baseline_document(
            scan_unreg_sdk,
            existing_enforced_scopes=enforced_rule,
            existing_deferred_typed_offsets=deferred_ok,
        )
        errs_def_ok = check_against_baseline(scan_unreg_sdk, baseline_with_deferred)
        assert not errs_def_ok, f"Approved deferred ByteOffset 0x160 unexpectedly failed: {errs_def_ok}"

        # Mutate `0x160u` -> `0x168u` (`352 -> 360`): MUST FAIL --check immediately with file:line!
        cpp_mutated_168 = cpp_unreg_sdk.replace("{0x160u}", "{0x168u}")
        cpp_path.write_text(cpp_mutated_168, encoding="utf-8", newline="\n")
        scan_mut_168 = scan_codebase(root)
        errs_mut_168 = check_against_baseline(scan_mut_168, baseline_with_deferred)
        assert errs_mut_168 and any("mt/src/opt_demo.cpp:" in e and "0x168" in e for e in errs_mut_168), (
            f"Mutating ByteOffset 0x160 -> 0x168 MUST fail --check, got: {errs_mut_168}"
        )

        # Empty reason in `deferred_typed_offsets`: MUST FAIL --check!
        baseline_empty_reason = json.loads(json.dumps(baseline_with_deferred))
        baseline_empty_reason["deferred_typed_offsets"][0]["reason"] = "   "
        errs_empty_rsn = check_against_baseline(scan_unreg_sdk, baseline_empty_reason)
        assert errs_empty_rsn and any("missing a non-empty 'reason'" in e for e in errs_empty_rsn), (
            f"Empty deferred reason MUST fail --check, got: {errs_empty_rsn}"
        )

        # Removing deferred `kV462GuiElementsArrayOff` (migrated to generated layout) MUST PASS --check!
        errs_removed_def = check_against_baseline(scan_mig_gen, baseline_with_deferred)
        assert not errs_removed_def, (
            f"Removing deferred ByteOffset after generated-layout migration must pass, got: {errs_removed_def}"
        )
        print("  [PASS] P2-02 deferred_typed_offsets: 0x160->0x168 mutation & empty reason blocked; removal allowed")

        # Re-introduce raw offset 0x168 (360) & 372 inside `migrated_array_reader`: `enforced_scopes` MUST block it!
        baseline_enforced = build_baseline_document(scan1, existing_enforced_scopes=enforced_rule)
        errs_enforced_fail = check_against_baseline(scan1, baseline_enforced)
        assert len(errs_enforced_fail) == 2 and all("enforced_scopes violation" in e for e in errs_enforced_fail), (
            f"Expected 2 enforced_scopes violations on 360 & 372, got: {errs_enforced_fail}"
        )
        print("  [PASS] enforced_scopes passes migrated function and blocks raw-offset regression (360 & 372)")

        # Test P1-03 exact 3 previously missed opt_s6_render.cpp read sites (`&&` subscript + `::` memcpy offsets)
        (src_dir / "opt_p103.h").write_text(
            "#pragma once\n"
            "#include <cstdint>\n"
            "namespace s6_render_rva {\n"
            "constexpr uint32_t kGraphicsActiveOff = 0x90u;\n"
            "constexpr uint32_t kIdlerCamVpOff     = 0x298u;\n"
            "constexpr uint32_t kIdlerCamPosOff    = 0x398u;\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        (src_dir / "opt_p103.cpp").write_text(
            '#include "opt_p103.h"\n'
            "#include <cstring>\n"
            "struct PaceIn { float cam_vp[16]; float cam_pos[3]; };\n"
            "bool check_p103(const uint8_t* gfx, const uint8_t* idler, PaceIn& in) {\n"
            "    if (gfx && gfx[s6_render_rva::kGraphicsActiveOff] == 0u) {\n"
            "        return false;\n"
            "    }\n"
            "    std::memcpy(in.cam_vp, idler + s6_render_rva::kIdlerCamVpOff, sizeof(in.cam_vp));\n"
            "    std::memcpy(in.cam_pos, idler + s6_render_rva::kIdlerCamPosOff, sizeof(in.cam_pos));\n"
            "    return true;\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        scan_p103 = scan_codebase(root)
        p103_rep = scan_p103["file_reports"]["mt/src/opt_p103.cpp"]
        p103_reads = p103_rep["inline_memory_reads"]
        assert len(p103_reads) == 3 and len(p103_rep["inline_memory_writes"]) == 0, (
            f"Expected exact 3 inline_memory_reads for P1-03 regression test, got: {p103_reads}"
        )
        assert [r["offsets"] for r in p103_reads] == [[0x90], [0x298], [0x398]], (
            f"Unexpected P1-03 resolved offsets: {p103_reads}"
        )

        # Also verify zero silent drops: unresolved qualified offset symbol routes to `ambiguous_review`!
        (src_dir / "opt_p103_amb.cpp").write_text(
            "#include <cstdint>\n"
            "#include <cstring>\n"
            "void copy_unresolved(float* dst, const uint8_t* idler) {\n"
            "    std::memcpy(dst, idler + unknown_ns::kIdlerUnknownOff, 16);\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        scan_amb = scan_codebase(root)
        amb_rep = scan_amb["file_reports"]["mt/src/opt_p103_amb.cpp"]
        assert len(amb_rep["ambiguous_review"]) == 1 and "unknown_ns::kIdlerUnknownOff" in amb_rep["ambiguous_review"][0]["expr"], (
            f"Expected unresolved qualified offset in ambiguous_review, got: {amb_rep}"
        )
        print("  [PASS] P1-03 regression: all 3 opt_s6_render read sites captured & unresolved offset routed to ambiguous_review")

        # ------------------------------------------------------------------
        # Test R2-1: Strict C++20 octal & integer literal parsing
        # ------------------------------------------------------------------
        assert _parse_int_literal("0") == 0
        assert _parse_int_literal("00") == 0
        assert _parse_int_literal("0u") == 0
        assert _parse_int_literal("020") == 16, f"Expected octal 020 == 16, got {_parse_int_literal('020')}"
        assert _parse_int_literal("020u") == 16
        assert _parse_int_literal("0'20ULL") == 16
        assert _parse_int_literal("-020") == -16
        assert _parse_int_literal("0b1001'0000u") == 0x90
        assert _parse_int_literal("0x1234'5678ULL") == 0x12345678
        assert _parse_int_literal("1'000") == 1000
        for bad_lit in ("018", "08", "09u", "008", "10uu", "10lL", "10lll", "0x'10", "10'u", "10''0"):
            assert _parse_int_literal(bad_lit) is None, f"Invalid C++20 integer literal {bad_lit!r} must return None"

        (src_dir / "opt_octal.cpp").write_text(
            "#include <cstdint>\n"
            "int read_octal(const uint8_t* ptr) {\n"
            "    int a = *reinterpret_cast<const int*>(ptr + 020);\n"
            "    (void)(ptr + 018);\n"
            "    return a;\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        scan_oct = scan_codebase(root)
        oct_rep = scan_oct["file_reports"]["mt/src/opt_octal.cpp"]
        assert len(oct_rep["inline_memory_reads"]) == 1 and oct_rep["inline_memory_reads"][0]["offsets"] == [16], (
            f"Expected octal 020 -> [16], got: {oct_rep}"
        )
        assert len(oct_rep["ambiguous_review"]) == 1 and "018" in oct_rep["ambiguous_review"][0]["expr"], (
            f"Expected invalid octal 018 in ambiguous_review, got: {oct_rep}"
        )
        (src_dir / "opt_octal.cpp").unlink()
        print("  [PASS] Strict C++20 octal literal parsing: 020 == 16 (0x10) & invalid 018 routed to ambiguous_review")

        # ------------------------------------------------------------------
        # Test R2-2 (P1-03): `slot` variable provenance (macOS & Windows WaitSlot,
        # CEntityPool slot+8, near-exec stub & opcode decoder exclusion, Golden Rule)
        # AND non-type template offset arguments (`resolve_pool_obj<0x20u>`, `<kShipHandleOff>`, `s9d_call_vt_bool<0x38>`)
        # ------------------------------------------------------------------
        (mac_dir / "opt_mac_sched_r2.h").write_text(
            "#pragma once\n"
            "#include <cstddef>\n"
            "namespace mac_sched_off {\n"
            "inline constexpr size_t kWaitSlotMutexOff = 0x00u;\n"
            "inline constexpr size_t kWaitSlotCondOff  = 0x40u;\n"
            "inline constexpr size_t kWaitSlotStateOff = 0x70u;\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        (mac_dir / "opt_mac_sched_r2.cpp").write_text(
            '#include "opt_mac_sched_r2.h"\n'
            "#include <atomic>\n"
            "#include <cstdint>\n"
            "#include <mutex>\n"
            "#include <condition_variable>\n"
            "struct Callbacks { void (*mtx_lock)(void*); void (*mtx_unlock)(void*); void (*cnd_signal)(void*); };\n"
            "void fallback_wait_slot_sleep(void* slot_raw) {\n"
            "    auto* slot  = static_cast<uint8_t*>(slot_raw);\n"
            "    auto* mtx   = reinterpret_cast<std::mutex*>(slot + mac_sched_off::kWaitSlotMutexOff);\n"
            "    auto* cond  = reinterpret_cast<std::condition_variable*>(slot + mac_sched_off::kWaitSlotCondOff);\n"
            "    auto* state = slot + mac_sched_off::kWaitSlotStateOff;\n"
            "    (void)mtx; (void)cond; (void)state;\n"
            "}\n"
            "bool wake_slot_mac(const Callbacks& cb, uint8_t* slot) {\n"
            "    cb.mtx_lock(slot + mac_sched_off::kWaitSlotMutexOff);\n"
            "    auto* state_ptr = reinterpret_cast<std::atomic<uint8_t>*>(slot + mac_sched_off::kWaitSlotStateOff);\n"
            "    cb.mtx_unlock(slot + mac_sched_off::kWaitSlotMutexOff);\n"
            "    cb.cnd_signal(slot + mac_sched_off::kWaitSlotCondOff);\n"
            "    return state_ptr != nullptr;\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        (src_dir / "opt_tpl_slot_r2.h").write_text(
            "#pragma once\n"
            "#include <cstddef>\n"
            "namespace daily_rva {\n"
            "inline constexpr size_t kShipHandleOff = 0x10u;\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        (src_dir / "opt_tpl_slot_r2.cpp").write_text(
            '#include "opt_tpl_slot_r2.h"\n'
            "#include <cstdint>\n"
            "#include <cstring>\n"
            "#include <tuple>\n"
            "void* mts_alloc_near_exec(uintptr_t addr, size_t sz);\n"
            "template <size_t HandleOffset>\n"
            "inline void* resolve_pool_obj(const uint8_t* pool, void* null_obj, uint32_t h) noexcept {\n"
            "    (void)pool; (void)h;\n"
            "    return null_obj;\n"
            "}\n"
            "template <size_t ByteOffset>\n"
            "inline uint8_t s9d_call_vt_bool(const void* obj) noexcept {\n"
            "    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);\n"
            "    return vt[ByteOffset / sizeof(uintptr_t)] != 0u;\n"
            "}\n"
            "template <size_t SlotIdx>\n"
            "inline bool eval_vtable_bool_slot(const void* obj) noexcept {\n"
            "    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(obj);\n"
            "    return vtbl[SlotIdx] != 0u;\n"
            "}\n"
            "void win_slot_and_templates(uint8_t* slot, const uint8_t* sb_pool, void* null_sb, uint32_t sb_h, void (*cnd_sig)(void*)) {\n"
            "    const uint8_t prev = *reinterpret_cast<volatile uint8_t*>(slot + 0x98);\n"
            "    *reinterpret_cast<volatile uint8_t*>(slot + 0x98) = 2u;\n"
            "    if (prev == 1u) cnd_sig(slot + 0x50);\n"
            "    uint8_t* ent = *reinterpret_cast<uint8_t* const*>(slot + 8u);\n"
            "    void* sb1 = resolve_pool_obj<0x20u>(sb_pool, null_sb, sb_h);\n"
            "    void* sb2 = resolve_pool_obj<daily_rva::kShipHandleOff>(sb_pool, null_sb, sb_h);\n"
            "    void* sb3 = resolve_pool_obj<32>(sb_pool, null_sb, sb_h);\n"
            "    uint8_t vb = s9d_call_vt_bool<0x38>(ent);\n"
            "    bool vs = eval_vtable_bool_slot<4>(ent);\n"
            "    auto tup = std::make_tuple(1, 2);\n"
            "    int ignored_std_get = std::get<0>(tup);\n"
            "    (void)sb1; (void)sb2; (void)sb3; (void)vb; (void)vs; (void)ignored_std_get;\n"
            "}\n"
            "bool install_near_stub_and_decode(uintptr_t site, const uint8_t* code, size_t max_len, uint64_t* out) {\n"
            "    void* const stub_mem = mts_alloc_near_exec(site, 64);\n"
            "    auto* const stub = static_cast<uint8_t*>(stub_mem);\n"
            "    uint64_t fn = 0;\n"
            "    std::memcpy(stub + 6, &fn, 8);\n"
            "    uint8_t patch[14]{};\n"
            "    std::memcpy(patch + 1, &fn, 4);\n"
            "    if (max_len >= 11u && code[0] == 0x48u && code[1] == 0xb8u && code[10] == 0xc3u) {\n"
            "        std::memcpy(out, code + 2, 8);\n"
            "        return true;\n"
            "    }\n"
            "    return patch[daily_rva::kShipHandleOff] != 0u;\n"
            "}\n"
            "void unresolved_tpl_caller(const uint8_t* pool, void* null_sb, uint32_t h) {\n"
            "    (void)resolve_pool_obj<unknown_ns::kMissingHandleOff>(pool, null_sb, h);\n"
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        scan_r2_p103 = scan_codebase(root)
        mac_sched_rep = scan_r2_p103["file_reports"]["mt/src/macos/opt_mac_sched_r2.cpp"]
        mac_sched_offs = [r["offsets"] for r in mac_sched_rep["inline_memory_reads"]]
        assert mac_sched_offs == [[0x00], [0x40], [0x70], [0x00], [0x70], [0x00], [0x40]], (
            f"Expected all 7 macOS WaitSlot `slot + ...` reads (both rcast & uncasted), got: {mac_sched_rep['inline_memory_reads']}"
        )

        tpl_slot_rep = scan_r2_p103["file_reports"]["mt/src/opt_tpl_slot_r2.cpp"]
        win_fn_reads = [r for r in tpl_slot_rep["inline_memory_reads"] if r["function"] == "win_slot_and_templates"]
        win_fn_writes = [w for w in tpl_slot_rep["inline_memory_writes"] if w["function"] == "win_slot_and_templates"]
        assert len(win_fn_writes) == 1 and win_fn_writes[0]["offsets"] == [0x98], (
            f"Expected Windows WaitSlot write at +0x98, got: {win_fn_writes}"
        )
        assert [r["offsets"] for r in win_fn_reads] == [
            [0x98],
            [0x50],
            [8],
            [0x20],
            [0x10],
            [32],
            [0x38],
            [32],
        ], f"Expected Windows slot + template_offset_arg reads, got: {win_fn_reads}"
        tpl_kinds = [r["kind"] for r in win_fn_reads[3:]]
        assert all(k == "template_offset_arg" for k in tpl_kinds), f"Expected template_offset_arg kinds, got {tpl_kinds}"

        # Verify near-exec `stub + 6`, local `patch + 1`, and opcode-decoder `code + 2` / `code[10]` were excluded,
        # while Golden Rule `patch[daily_rva::kShipHandleOff]` WAS preserved!
        stub_fn_reads = [r for r in tpl_slot_rep["inline_memory_reads"] if r["function"] == "install_near_stub_and_decode"]
        stub_fn_writes = [w for w in tpl_slot_rep["inline_memory_writes"] if w["function"] == "install_near_stub_and_decode"]
        assert len(stub_fn_writes) == 0 and len(stub_fn_reads) == 1 and stub_fn_reads[0]["offsets"] == [0x10], (
            f"Provenance + Golden Rule check failed: reads={stub_fn_reads}, writes={stub_fn_writes}"
        )

        # Verify unresolved template offset argument routes to ambiguous_review
        tpl_ambs = [a for a in tpl_slot_rep["ambiguous_review"] if a["function"] == "unresolved_tpl_caller"]
        assert len(tpl_ambs) == 1 and "unknown_ns::kMissingHandleOff" in tpl_ambs[0]["expr"], (
            f"Expected unresolved template arg in ambiguous_review, got: {tpl_slot_rep['ambiguous_review']}"
        )

        # Verify enforced_scopes catches `template_offset_arg` (e.g. `resolve_pool_obj<0x20u>`)
        tpl_enforced_base = build_baseline_document(
            scan_r2_p103,
            existing_enforced_scopes=[
                {
                    "file": "mt/src/opt_tpl_slot_r2.cpp",
                    "function": "win_slot_and_templates",
                    "access": "read",
                    "forbid_raw_offsets": [0x20, 0x38],
                }
            ],
        )
        errs_tpl_enf = check_against_baseline(scan_r2_p103, tpl_enforced_base)
        assert any("resolve_pool_obj<0x20u>" in e for e in errs_tpl_enf) and any(
            "s9d_call_vt_bool<0x38>" in e for e in errs_tpl_enf
        ), f"Expected enforced_scopes to block template_offset_arg reads, got: {errs_tpl_enf}"
        (mac_dir / "opt_mac_sched_r2.h").unlink()
        (mac_dir / "opt_mac_sched_r2.cpp").unlink()
        (src_dir / "opt_tpl_slot_r2.h").unlink()
        (src_dir / "opt_tpl_slot_r2.cpp").unlink()
        print("  [PASS] R2 P1-03: WaitSlot/CEntityPool `slot` offsets, provenance, Golden Rule & template_offset_arg verified")

        # ------------------------------------------------------------------
        # Test R2-3 (P2-03): All 3 C++ SDK typed offset forms + `using`/`typedef` aliases
        # + runtime variable initializers MUST fail check_against_baseline when unregistered
        # OR when mutated from approved 0x160u to 0x168u!
        # ------------------------------------------------------------------
        p203_variants = [
            (
                "Form 1 explicit ByteOffset{0x168u}",
                "    constexpr ::mts::sdk::ByteOffset kV462GuiElementsArrayOff{0x168u};\n"
                "    (void)gui_self; (void)kV462GuiElementsArrayOff;\n",
            ),
            (
                "Form 2 constexpr auto = ByteOffset{0x168u}",
                "    constexpr auto kV462GuiElementsArrayOff = ::mts::sdk::ByteOffset{0x168u};\n"
                "    (void)gui_self; (void)kV462GuiElementsArrayOff;\n",
            ),
            (
                "Form 2 const auto = ByteOffset(0x168u)",
                "    const auto kOff = ByteOffset(0x168u);\n"
                "    (void)gui_self; (void)kOff;\n",
            ),
            (
                "Form 2 auto brace-init auto kOff{ByteOffset{0x168u}}",
                "    auto kOff{::mts::sdk::ByteOffset{0x168u}};\n"
                "    (void)gui_self; (void)kOff;\n",
            ),
            (
                "Form 3 temporary from_embedded(gui_self, ByteOffset{0x168u})",
                "    from_embedded(gui_self, ::mts::sdk::ByteOffset{0x168u});\n",
            ),
            (
                "Form 3 temporary from_embedded(gui_self, ByteOffset((0x160u + 8u)))",
                "    from_embedded(gui_self, ByteOffset((0x160u + 8u)));\n",
            ),
            (
                "Form 3 temporary read_field<int32_t>(gui_self, ByteOffset{0x14u})",
                "    read_field<int32_t>(gui_self, ByteOffset{0x14u});\n",
            ),
            (
                "Aliased using MyOff = mts::sdk::ByteOffset; MyOff{0x168u}",
                "    using MyOff = ::mts::sdk::ByteOffset;\n"
                "    from_embedded(gui_self, MyOff{0x168u});\n",
            ),
            (
                "Typedef alias TdStride(0x20u)",
                "    typedef ::mts::sdk::StrideBytes TdStride;\n"
                "    (void)gui_self; (void)TdStride(0x20u);\n",
            ),
            (
                "Runtime variable ByteOffset{dyn_off}",
                "    size_t dyn_off = 360u;\n"
                "    from_embedded(gui_self, ::mts::sdk::ByteOffset{dyn_off});\n",
            ),
        ]
        p203_helpers = (
            "namespace mts { namespace sdk { "
            "struct ByteOffset { constexpr explicit ByteOffset(size_t) {} }; "
            "struct StrideBytes { constexpr explicit StrideBytes(size_t) {} }; "
            "} }\n"
            "using mts::sdk::ByteOffset;\n"
            "inline void from_embedded(const void*, mts::sdk::ByteOffset) {}\n"
            "template <typename T> inline T read_field(const void*, mts::sdk::ByteOffset) { return T{}; }\n"
        )
        for label, body_replacement in p203_variants:
            cpp_variant = p203_helpers + cpp_initial.replace(
                "    auto* const self = static_cast<const uint8_t*>(gui_self);\n"
                "    auto* const* elems = *reinterpret_cast<uint8_t* const* const*>(self + 0x168u);\n"
                "    int32_t count = *reinterpret_cast<const int32_t*>(self + 372);\n"
                "    (void)elems; (void)count;\n",
                body_replacement,
            )
            cpp_path.write_text(cpp_variant, encoding="utf-8", newline="\n")
            scan_v = scan_codebase(root)
            v_defs = scan_v["file_reports"]["mt/src/opt_demo.cpp"]["sdk_typed_unit_defs"]
            assert len(v_defs) == 1, f"P2-03 [{label}] must record 1 sdk_typed_unit_defs entry, got: {v_defs}"

            # 1) Must fail against clean 0-SDK baseline_doc
            errs_v_unreg = check_against_baseline(scan_v, baseline_doc)
            assert errs_v_unreg and any("mt/src/opt_demo.cpp:" in e for e in errs_v_unreg), (
                f"P2-03 [{label}] MUST fail --check when unregistered, got: {errs_v_unreg}"
            )
            # 2) Must ALSO fail against baseline_with_deferred (approved 0x160 kV462GuiElementsArrayOff + enforced_scopes)!
            errs_v_mut = check_against_baseline(scan_v, baseline_with_deferred)
            assert errs_v_mut and any("mt/src/opt_demo.cpp:" in e for e in errs_v_mut), (
                f"P2-03 [{label}] MUST fail --check when mutating approved 0x160 baseline, got: {errs_v_mut}"
            )
        print("  [PASS] R2 P2-03: All 3 SDK typed offset forms (explicit, auto, temporary), aliases & runtime vars strictly blocked")

    print("=== ALL audit_raw_offsets.py SELF-TESTS PASSED ===")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    script_path = Path(__file__).resolve()
    default_repo_root = script_path.parent.parent.parent

    ap = argparse.ArgumentParser(
        description="Phase 0 raw game-layout offset census & incremental CI gate for stellaris_mt."
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Compare live mt/src/ against mt/abi/census_baseline.json (default mode)",
    )
    mode.add_argument(
        "--write-baseline",
        action="store_true",
        help="Write deterministic mt/abi/census_baseline.json from current mt/src/",
    )
    mode.add_argument(
        "--summary",
        action="store_true",
        help="Print Markdown Phase 0 census summary table by target and category",
    )
    mode.add_argument(
        "--selftest",
        action="store_true",
        help="Run synthetic unit self-tests in an isolated temporary directory",
    )
    ap.add_argument(
        "--repo-root",
        default=str(default_repo_root),
        help="Repository root directory containing mt/src/",
    )
    ap.add_argument(
        "--baseline",
        default=None,
        help="Path to census_baseline.json (default: <repo-root>/mt/abi/census_baseline.json)",
    )
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest()

    repo_root = Path(args.repo_root).resolve()
    baseline_path = (
        Path(args.baseline).resolve()
        if args.baseline
        else (repo_root / "mt" / "abi" / "census_baseline.json")
    )

    scan_result = scan_codebase(repo_root)

    if args.summary:
        print(format_summary_markdown(scan_result))
        return 0

    if args.write_baseline:
        existing_scopes: List[Dict[str, Any]] = []
        existing_deferred: List[Dict[str, Any]] = []
        if baseline_path.is_file():
            try:
                prev_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
                if isinstance(prev_doc.get("enforced_scopes"), list):
                    existing_scopes = prev_doc["enforced_scopes"]
                if isinstance(prev_doc.get("deferred_typed_offsets"), list):
                    existing_deferred = prev_doc["deferred_typed_offsets"]
            except Exception:
                existing_scopes = []
                existing_deferred = []
        doc = build_baseline_document(
            scan_result,
            existing_enforced_scopes=existing_scopes,
            existing_deferred_typed_offsets=existing_deferred,
        )
        write_deterministic_json(baseline_path, doc)
        rel_out = (
            baseline_path.relative_to(repo_root).as_posix()
            if baseline_path.is_relative_to(repo_root)
            else baseline_path.name
        )
        gt = scan_result["grand_totals"]
        print(
            f"[OK] Wrote {rel_out}: {gt['files']} files, "
            f"{gt['named_rva_defs']} named RVAs, {gt['named_offset_defs']} named offsets, "
            f"{gt['inline_memory_reads']} inline reads, {gt['inline_memory_writes']} inline writes, "
            f"{gt['duplicate_offset_symbol_count']} duplicate offset symbols"
        )
        return 0

    # Default mode: --check
    if not baseline_path.is_file():
        print(
            f"[FAIL] Missing census baseline file: {baseline_path.as_posix()} "
            "(run with --write-baseline to initialize)",
            file=sys.stderr,
        )
        return 1

    baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    errors = check_against_baseline(scan_result, baseline_doc)
    if errors:
        print(f"[FAIL] Raw offset census check failed with {len(errors)} violation(s):", file=sys.stderr)
        for err in errors:
            print(f"  [FAIL] {err}", file=sys.stderr)
        return 1

    gt = scan_result["grand_totals"]
    enforced_cnt = len(baseline_doc.get("enforced_scopes", []))
    print(
        f"[PASS] Raw offset census check passed ({gt['files']} files audited, "
        f"{gt['total_raw_offset_sites']} raw offset sites <= baseline allowlist, "
        f"{enforced_cnt} enforced scope(s) clean)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
