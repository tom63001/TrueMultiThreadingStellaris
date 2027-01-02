#!/usr/bin/env python3
"""
Static & binary verification for stellaris_mt.dll against Stellaris v4.6.2 (9281) and v3.14.1592653 (b9c5).
Verifies:
  1. Target PE headers, PE TLS index, probe hook RVAs, 12-byte signatures, and 5-inner/18-outer partition.
  2. Every RVA + expected signature / patch byte pattern declared across all optimization modules for the selected target.
  3. ZERO RVA overlap across optimization modules (and confirms SubmitBatchTask is guarded against double-hook).
  4. .pdata function-entry alignment (rva in pdata_starts, or explicitly audited _free_base+5 / frameless leaf allowlist)
     and Capstone disassembly safety (no short branches or rets in stolen bytes) for every hooked RVA.
  5. Compiled stellaris_mt.dll PE64 headers (AMD64 + PE32+ + IMAGE_FILE_DLL), static .tls (< 8 KiB/thread),
     normal + delay-load + bound import allowlist, and all 17/17 version.dll forwarder exports (exact name,
     exact ordinal @1..@17, and exact case-sensitive forwarder symbol target).
"""
import argparse
import copy
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None  # type: ignore

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(ROOT)
TOOLS_DIR = os.path.join(ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from sdk_interface_headers import InterfaceError, load_interface_rvas  # noqa: E402
from abi_verifier_common import (  # noqa: E402
    AbiVerificationError,
    DEFAULT_ABI_DIR,
    HookPatchSiteRecord,
    LegacyTargetExtractionReport,
    TargetSpec,
    WIN64_MIN_DETOUR_LEN,
    WIN64_MIN_PATCH_LEN,
    build_legacy_extraction_report,
    build_minimal_fixture_tree,
    load_required_target_spec,
    normalize_module_name,
    normalize_repo_rel_path,
    parse_pe64_identity_from_spec,
    resolve_cli_target_name,
    resolve_target_id,
    sanitize_diagnostic_paths,
    validate_site_length_contract,
    write_legacy_extraction_report,
)


def _discover_default_stellaris_exe(env_var: str, folder_names: Tuple[str, ...]) -> str:
    env_val = os.environ.get(env_var, "").strip()
    if env_val and os.path.isfile(env_val):
        return env_val
    for drv in ("C", "D", "E", "F", "G", "H"):
        for root_rel in (
            os.path.join("SteamLibrary", "steamapps", "common"),
            os.path.join("Program Files (x86)", "Steam", "steamapps", "common"),
            os.path.join("Program Files", "Steam", "steamapps", "common"),
            os.path.join("Games", "Steam", "steamapps", "common"),
        ):
            for fn in folder_names:
                cand = f"{drv}:{os.sep}{os.path.join(root_rel, fn, 'stellaris.exe')}"
                if os.path.isfile(cand):
                    return cand
    return os.path.join("Stellaris", "stellaris.exe")


STELLARIS_EXE = _discover_default_stellaris_exe("STELLARIS_EXE", ("Stellaris",))
STELLARIS_EXE_V462 = _discover_default_stellaris_exe("STELLARIS_V462_EXE", ("Stellaris_4.6.2", "Stellaris"))
STELLARIS_EXE_V314 = _discover_default_stellaris_exe("STELLARIS_V314_EXE", ("Stellaris_3.14",))
DLLMAIN_CPP = os.path.join(ROOT, "src", "dllmain.cpp")
V314_DISPATCH_CPP = os.path.join(ROOT, "src", "v314", "v314_dispatch.cpp")
VERSION_PROXY_DEF = os.path.join(ROOT, "src", "version_proxy.def")
DEFAULT_BUILT_DLL = os.path.join(ROOT, "build", "stellaris_mt.dll")
SYS_VERSION_DLL = os.path.join(
    os.environ.get("SystemRoot") or os.environ.get("WINDIR") or os.path.join(os.sep, "Windows"),
    "System32",
    "version.dll",
)

V314_TIMESTAMP = 0x67E6BAF7
V314_SIZE_OF_IMAGE = 0x03011000
V314_ADVANCE_TICK_RVA = 0x00165E10
V314_ADVANCE_TICK_SIG = bytes(
    [0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55]
)
V314_TLS_RVA = 0x02AEFD20
V314_TLS_SIZE = 504
V314_SUBMIT_BATCH_RVA = 0x01773760

V462_TIMESTAMP = 0x6B12A621
V462_SIZE_OF_IMAGE = 0x03A68000
V462_ADVANCE_TICK_RVA = 0x002EE290
V462_ADVANCE_TICK_SIG = bytes(
    [0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55]
)
V462_TLS_RVA = 0x0334F560
V462_SUBMIT_BATCH_RVA = 0x0035C6F0

# Explicitly audited detour sites that do not start on a .pdata RUNTIME_FUNCTION BeginAddress.
# Every entry maps:
#   rva -> (expected_site_name, expected_enclosing_pdata_begin_or_None_for_frameless_leaf, audit_rationale)
# Any new non-.pdata detour not listed here is rejected as a verification error.
AUDITED_NON_PDATA_DETOURS_V462: Dict[int, Tuple[str, Optional[int], str]] = {
    0x02220CE1: (
        "_free_base_nonnull",
        0x02220CDC,
        "UCRT _free_base + 5 past 5-byte `test rcx, rcx; je short +0x37` null-check prefix (preserves Win64 entry RSP % 16 == 8)",
    ),
    0x01DE8B10: (
        "S6R1t2_GuiObjUnlink",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
    0x01DE8C40: (
        "S6R1t5_GuiObjInsertAfter",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
}

AUDITED_NON_PDATA_DETOURS_V314: Dict[int, Tuple[str, Optional[int], str]] = {
    0x01C83A25: (
        "_free_base_nonnull",
        0x01C83A20,
        "UCRT _free_base + 5 past 5-byte `test rcx, rcx; je short +0x37` null-check prefix (preserves Win64 entry RSP % 16 == 8)",
    ),
    0x01822460: (
        "S6R1t2_GuiObjUnlink",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
    0x01822580: (
        "S6R1t5_GuiObjInsertAfter",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
}

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_DLL = 0x2000
PE32_PLUS_MAGIC = 0x20B
MAX_DLL_STATIC_TLS_BYTES = 8192
ALLOWED_IMPORTS = {"KERNEL32.DLL", "USER32.DLL", "ADVAPI32.DLL"}

MIN_DETOUR_SIG_LEN = WIN64_MIN_DETOUR_LEN
MIN_PATCH_SIG_LEN = WIN64_MIN_PATCH_LEN
MIN_VALID_PE_RVA = 0x00001000
MAX_VALID_PE_RVA = 0x03900000
EXPECTED_WIN64_IMAGE_BASE = 0x140000000

KNOWN_TARGETS: Dict[str, Dict[str, Any]] = {
    "4.6.2": {
        "target_id": "win64_v462_9281",
        "time_date_stamp": V462_TIMESTAMP,
        "size_of_image": V462_SIZE_OF_IMAGE,
        "image_base": EXPECTED_WIN64_IMAGE_BASE,
        "anchor_rva": V462_ADVANCE_TICK_RVA,
        "anchor_sig": V462_ADVANCE_TICK_SIG,
    },
    "3.14": {
        "target_id": "win64_v314_b9c5",
        "time_date_stamp": V314_TIMESTAMP,
        "size_of_image": V314_SIZE_OF_IMAGE,
        "image_base": EXPECTED_WIN64_IMAGE_BASE,
        "anchor_rva": V314_ADVANCE_TICK_RVA,
        "anchor_sig": V314_ADVANCE_TICK_SIG,
    },
}

# Umbrella aggregator modules in v4.6.2 that delegate to submodule files and install 0 direct hooks.
ALLOWED_EMPTY_OPT_MODULES_V462: Set[str] = {
    "opt_s7_monthly.cpp",
    "opt_s8_daily.cpp",
    "opt_s9_combat.cpp",
    "opt_mesh_pipeline.cpp",  # Delegates 0x01c45740 exclusively via opt_mesh_dyn_cb bridge (zero RVA overlap)
}

EXPECTED_MIN_MODULE_SITES_V462: Dict[str, int] = {
    "opt_ai.cpp": 21,  # 7 detours and 14 guarded 9281 code patches
    "opt_allocator.cpp": 7,
    "opt_daily.cpp": 10,
    "opt_distmatrix.cpp": 1,
    "opt_e11_dynflag_shortstr.cpp": 1,
    "opt_j6_b38030_ro_mod_lookup.cpp": 1,
    "opt_mesh_dyn_cb.cpp": 4,
    "opt_mesh_instance.cpp": 3,
    "opt_particle_update.cpp": 4,
    "opt_particle_vb_stream.cpp": 5,
    "opt_micro.cpp": 9,
    "opt_s4_ai.cpp": 14,
    "opt_s4_daily.cpp": 12,
    "opt_s4_micro.cpp": 7,
    "opt_s5_daily.cpp": 29,
    "opt_s6_render.cpp": 15,
    "opt_s7_interior.cpp": 3,
    "opt_s7_popmod.cpp": 3,
    "opt_s7m_army.cpp": 3,
    "opt_s7m_border.cpp": 2,
    "opt_s7m_colony.cpp": 7,
    "opt_s7m_species_ethic.cpp": 4,
    "opt_s8a_popmod_lazy.cpp": 10,
    "opt_s8b_fleet_serial.cpp": 6,
    "opt_s8c_pop_daily.cpp": 2,
    "opt_s8d_storm_vis.cpp": 10,
    "opt_s9a_phase4_fleet.cpp": 6,
    "opt_s9b_weapon_target.cpp": 4,
    "opt_s9c_ship_dmgmath.cpp": 9,
    "opt_s9d_sys3d_render.cpp": 4,
    "opt_scheduler.cpp": 21,
    "opt_trail_vb.cpp": 1,
    "rv2_fx_bridge.cpp": 2,
    "rv2_pipeline_bridge.cpp": 6,
    "rv2_scene_bridge.cpp": 9,
}

EXPECTED_MIN_MODULE_SITES_V314: Dict[str, int] = {
    "opt_v314_ai.cpp": 21,
    "opt_v314_allocator.cpp": 7,
    "opt_v314_daily.cpp": 19,
    "opt_v314_distmatrix.cpp": 1,
    "opt_v314_e11_dynflag_shortstr.cpp": 1,
    "opt_v314_fastmath.cpp": 4,
    "opt_v314_micro.cpp": 6,
    "opt_v314_pops_trade.cpp": 8,
    "opt_v314_render.cpp": 15,
    "opt_v314_scheduler.cpp": 21,
}

EXPECTED_MIN_TOTAL_OPT_SITES: Dict[str, int] = {
    "4.6.2": 255,
    "3.14": 103,
}


def parse_version_proxy_def(def_path: str) -> List[Tuple[str, int, str]]:
    """
    Parse mt/src/version_proxy.def lines of the form:
        ExportName=C:\\Windows\\System32\\version.TargetName @Ordinal
    """
    if not os.path.isfile(def_path):
        raise FileNotFoundError(f"Missing proxy definition file: {def_path}")
    specs: List[Tuple[str, int, str]] = []
    pat = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*([^\s@]+)\s+@(\d+)\s*$")
    with open(def_path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.split(";", 1)[0].strip()
            if not line or line.upper().startswith(("LIBRARY", "EXPORTS")):
                continue
            m = pat.match(line)
            if not m:
                raise ValueError(f"Malformed line in {def_path}: {raw!r}")
            specs.append((m.group(1), int(m.group(3)), m.group(2)))
    if len(specs) != 17:
        raise ValueError(f"Expected 17 exports in {def_path}, got {len(specs)}")
    return specs


def parse_probe_hook_table(path: str):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    pat = re.compile(
        r'\{\s*"([^"]+)"\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*([^,]+?)\s*,\s*\{([^}]+)\}\s*,\s*(\d+)\s*\}'
    )
    hooks = []
    for m in pat.finditer(text):
        name = m.group(1)
        rva = int(m.group(2), 16)
        flags_expr = m.group(3).strip()
        sig_bytes = bytes(int(x.strip(), 16) for x in m.group(4).split(",") if x.strip())
        sig_len = int(m.group(5))
        assert len(sig_bytes) == sig_len, f"{name}: sig_len mismatch"
        hooks.append((name, rva, flags_expr, sig_bytes))
    return hooks


def _strip_cpp_comments(text: str) -> str:
    """Strip C/C++ comments while preserving string/char literals, C++14 digit separators, and exact 1-based line numbers."""
    def _repl(match: re.Match) -> str:
        s = match.group(0)
        if s.startswith('"') or s.startswith("'"):
            return s
        return "".join("\n" if ch == "\n" else " " for ch in s)

    pat = re.compile(
        r'"(?:\\.|[^"\\])*"'
        r"|(?:(?<![0-9A-Za-z_])|(?<=\bu8)|(?<=\b[uUL]))'(?:\\.|[^'\\\n])*'"
        r"|//[^\n]*|/\*.*?\*/",
        re.DOTALL,
    )
    return pat.sub(_repl, text)


def _split_top_level_args_with_pos(text: str, base_pos: int = 0) -> List[Tuple[str, int]]:
    args: List[Tuple[str, int]] = []
    cur: List[str] = []
    cur_first_non_ws: Optional[int] = None
    seg_start = 0
    depth_p = 0
    depth_b = 0
    in_str = False
    esc = False
    for idx, ch in enumerate(text):
        if in_str:
            cur.append(ch)
            if cur_first_non_ws is None and not ch.isspace():
                cur_first_non_ws = idx
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            if cur_first_non_ws is None:
                cur_first_non_ws = idx
            cur.append(ch)
        elif ch == "(":
            depth_p += 1
            if cur_first_non_ws is None:
                cur_first_non_ws = idx
            cur.append(ch)
        elif ch == ")":
            depth_p -= 1
            if cur_first_non_ws is None:
                cur_first_non_ws = idx
            cur.append(ch)
        elif ch == "{":
            depth_b += 1
            if cur_first_non_ws is None:
                cur_first_non_ws = idx
            cur.append(ch)
        elif ch == "}":
            depth_b -= 1
            if cur_first_non_ws is None:
                cur_first_non_ws = idx
            cur.append(ch)
        elif ch == "," and depth_p == 0 and depth_b == 0:
            pos_out = base_pos + (cur_first_non_ws if cur_first_non_ws is not None else seg_start)
            args.append(("".join(cur).strip(), pos_out))
            cur = []
            cur_first_non_ws = None
            seg_start = idx + 1
        else:
            if cur_first_non_ws is None and not ch.isspace():
                cur_first_non_ws = idx
            cur.append(ch)
    if cur or args:
        tail_s = "".join(cur).strip()
        if tail_s or args:
            pos_out = base_pos + (cur_first_non_ws if cur_first_non_ws is not None else seg_start)
            args.append((tail_s, pos_out))
    return args


def _split_top_level_args(text: str) -> List[str]:
    if not text.strip():
        return []
    return [a for a, _ in _split_top_level_args_with_pos(text, 0)]


def _iter_balanced_calls(clean: str, fn_pat: str):
    pat = re.compile(fn_pat)
    for m in pat.finditer(clean):
        pos = m.end()
        depth = 1
        in_str = False
        esc = False
        start = pos
        while pos < len(clean) and depth > 0:
            ch = clean[pos]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        yield m.group(0), clean[start:pos]
                        break
            pos += 1


_CPP_INT_SUFFIX_RE = re.compile(r"(?:[uU](?:ll|LL|l|L|z|Z)?|(?:ll|LL|l|L|z|Z)[uU]?)$")
_CPP_QUAL_IDENT_RE = re.compile(r"^(?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
_CPP_NON_IDENT_KEYWORDS: Set[str] = {
    "sizeof",
    "alignof",
    "true",
    "false",
    "nullptr",
    "NULL",
    "return",
    "void",
}


def _is_char_lit_start(text: str, pos: int) -> bool:
    if pos < 0 or pos >= len(text) or text[pos] != "'":
        return False
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev == "_"):
        return True
    if prev in "uUL" and (pos < 2 or not (text[pos - 2].isalnum() or text[pos - 2] == "_")):
        return True
    if pos >= 2 and text[pos - 2 : pos] == "u8" and (
        pos < 3 or not (text[pos - 3].isalnum() or text[pos - 3] == "_")
    ):
        return True
    return False


def _find_exact_matching_delim(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    """Return index of exact matching `close_ch` for `text[open_pos] == open_ch`, or -1 if unbalanced."""
    if open_pos < 0 or open_pos >= len(text) or text[open_pos] != open_ch:
        return -1
    depth = 1
    pos = open_pos + 1
    in_str = False
    esc = False
    while pos < len(text) and depth > 0:
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            pos += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "'" and _is_char_lit_start(text, pos):
            cm = re.match(r"'(?:\\.|[^'\\\n])*'", text[pos:])
            if cm:
                pos += cm.end()
                continue
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return -1


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        if _find_exact_matching_delim(s, 0, "(", ")") == len(s) - 1:
            s = s[1:-1].strip()
        else:
            break
    return s


def _parse_int_const_token(tok: str) -> Optional[int]:
    """
    Strict C++20 integer literal parser (`[lex.icon]`):
      - Optional leading `[+-]`
      - Valid C++ integer suffix ONLY (`u`, `l`, `ll`, `z` combinations; rejects `uuu`, `lll`, `ulL`, etc.)
      - C++14 digit separators `'` strictly between two valid digits of that base
      - Base 16 (`0x...`), Base 2 (`0b...`), zero (`0`), Base 8 octal (`0[0-7]+`, e.g. `012` == 10, `014` == 12),
        and Base 10 (`[1-9][0-9]*`). Leading-zero literals with `8` or `9` (e.g. `018`, `08`) return `None`.
    """
    s = tok.strip()
    if not s:
        return None
    sign = 1
    if s[0] in "+-":
        if s[0] == "-":
            sign = -1
        s = s[1:]
        if not s or s[0].isspace() or s[0] in "+-":
            return None
    m_suf = _CPP_INT_SUFFIX_RE.search(s)
    if m_suf:
        s = s[: m_suf.start()]
    if not s:
        return None
    if re.fullmatch(r"0[xX][0-9a-fA-F]+(?:'[0-9a-fA-F]+)*", s):
        return sign * int(s[2:].replace("'", ""), 16)
    if re.fullmatch(r"0[bB][01]+(?:'[01]+)*", s):
        return sign * int(s[2:].replace("'", ""), 2)
    if s == "0":
        return 0
    if re.fullmatch(r"0(?:'?[0-7]+)+", s):
        return sign * int(s.replace("'", ""), 8)
    if re.fullmatch(r"[1-9][0-9]*(?:'[0-9]+)*", s):
        return sign * int(s.replace("'", ""), 10)
    return None


def _parse_braced_bytes(raw_inner: str) -> Optional[bytes]:
    s = raw_inner.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    vals = [x.strip() for x in s.split(",") if x.strip()]
    if not vals:
        return None
    out = bytearray()
    for x in vals:
        v = _parse_int_const_token(_strip_outer_parens(x))
        if v is None or not (0 <= v <= 0xFF):
            return None
        out.append(v)
    return bytes(out)


def _resolve_rva_expr(expr: str, const_rvas: Dict[str, int]) -> Optional[int]:
    tok = _strip_outer_parens(expr)
    if "+" in tok:
        parts = [p.strip() for p in tok.split("+") if p.strip()]
        tok = parts[-1] if parts else tok
    tok = _strip_outer_parens(tok)
    # Support SDK FuncRva `.rva()` accessor
    tok = re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", tok).strip()
    if tok.lower().startswith(("0x", "+0x", "-0x")):
        val = _parse_int_const_token(tok)
        return val if (val is not None and MIN_VALID_PE_RVA <= val < MAX_VALID_PE_RVA) else None
    sym = tok.split("::")[-1].strip()
    return const_rvas.get(sym)


def _resolve_sig_expr(expr: str, const_sigs: Dict[str, bytes]) -> Optional[bytes]:
    s = expr.strip()
    if not s or s in ("nullptr", "NULL", "0"):
        return None
    if s.startswith("{") and s.endswith("}"):
        return _parse_braced_bytes(s)
    sym = re.sub(r"\.\s*data\s*\(\s*\)\s*$", "", s).strip()
    sym = sym.split("::")[-1].strip()
    return const_sigs.get(sym)


def validate_site_signature_invariant(
    mod_name: str,
    name: str,
    rva: Optional[int],
    sig: Optional[bytes],
    kind: str,
    detail_error: Optional[str] = None,
    site_loc: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Fail-closed static validation of extracted `(rva, sig, kind)` metadata BEFORE PE byte comparison.
    Enforces:
      - zero call/table/wrapper length or patch-size errors (`detail_error is None`).
      - `rva` MUST resolve to `[0x1000, 0x03900000)`.
      - `sig` MUST NEVER be `None`.
      - Detours (`kind != 'patch'`) MUST have `len(sig) >= 12` (AGENTS.md 12-byte signature invariant).
      - Code patches (`kind == 'patch'`) MUST have `len(sig) >= 5`.
    """
    loc_label = site_loc if site_loc else mod_name
    if detail_error:
        return False, detail_error
    if rva is None or not (MIN_VALID_PE_RVA <= rva < MAX_VALID_PE_RVA):
        return (
            False,
            f"Unresolved or out-of-range RVA ({rva!r}) for {kind} {loc_label}:{name}",
        )
    if sig is None:
        return (
            False,
            f"Missing or unresolved expected signature (`sig is None`) for {kind} {loc_label}:{name} @ 0x{rva:08x}",
        )
    norm_kind = "patch" if kind == "patch" else "detour"
    len_ok, _ = validate_site_length_contract("win64_v462_9281", norm_kind, len(sig), len(sig))
    if not len_ok:
        min_len = MIN_PATCH_SIG_LEN if norm_kind == "patch" else MIN_DETOUR_SIG_LEN
        rule_label = f"patch >= {MIN_PATCH_SIG_LEN}B" if norm_kind == "patch" else f"detour >= {MIN_DETOUR_SIG_LEN}B"
        return (
            False,
            f"Signature too short ({len(sig)}B < {min_len}B minimum, {rule_label}) "
            f"for {kind} {loc_label}:{name} @ 0x{rva:08x}",
        )
    return True, None


def validate_target_site_count_floors(
    target: str,
    per_module_counts: Dict[str, int],
    total_opt_sites: int,
    quiet: bool = False,
) -> int:
    """
    Fail closed if regex drift or broken extraction causes any module or target total
    hook/patch count to drop below the verified baseline floor.
    """
    errors = 0
    expected_mod_floors = (
        EXPECTED_MIN_MODULE_SITES_V314 if target == "3.14" else EXPECTED_MIN_MODULE_SITES_V462
    )
    allowed_empty = set() if target == "3.14" else ALLOWED_EMPTY_OPT_MODULES_V462

    for mod_name, count in sorted(per_module_counts.items()):
        if mod_name in expected_mod_floors:
            min_expected = expected_mod_floors[mod_name]
            if count < min_expected:
                if not quiet:
                    print(
                        f"  [FAIL] Module {mod_name} site count dropped below baseline floor: "
                        f"discovered {count} < expected >= {min_expected}"
                    )
                errors += 1
        elif mod_name not in allowed_empty and count == 0:
            if not quiet:
                print(
                    f"  [FAIL] Non-umbrella module {mod_name} (target={target}) discovered 0 hook/patch sites"
                )
            errors += 1

    for req_mod, min_expected in sorted(expected_mod_floors.items()):
        if req_mod not in per_module_counts:
            if not quiet:
                print(
                    f"  [FAIL] Expected optimization module {req_mod} missing from target={target} scan "
                    f"(expected >= {min_expected} site(s))"
                )
            errors += 1

    min_total = EXPECTED_MIN_TOTAL_OPT_SITES.get(target, 1)
    if total_opt_sites < min_total:
        if not quiet:
            print(
                f"  [FAIL] Target {target} total opt hook/patch count dropped below baseline floor: "
                f"discovered {total_opt_sites} < expected >= {min_total}"
            )
        errors += 1
    return errors


KNOWN_LEN_FIELD_NAMES: Set[str] = {
    "len",
    "sig_len",
    "expected_len",
    "byte_len",
    "patch_len",
}


class _NamespaceScopeIndex:
    """Tracks C++ namespace blocks, `using namespace` directives, and `namespace alias = ...` across `.h` + `.cpp`."""

    def __init__(self, clean: str) -> None:
        self.ns_spans: List[Tuple[int, int, Tuple[str, ...]]] = []
        self.declared_namespaces: Set[Tuple[str, ...]] = {()}
        ns_pat = re.compile(r"(?:\binline\s+)?\bnamespace(?:\s+([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*))?\s*\{")
        for nm in ns_pat.finditer(clean):
            b_open = clean.rfind("{", nm.start(), nm.end())
            if b_open < 0:
                continue
            b_close = _find_exact_matching_delim(clean, b_open, "{", "}")
            if b_close < 0:
                b_close = len(clean) - 1
            raw_ns = nm.group(1)
            segs = tuple(raw_ns.split("::")) if raw_ns else ()
            self.ns_spans.append((b_open, b_close, segs))
        self.ns_spans.sort(key=lambda x: x[0])
        for pos_open, _, _ in self.ns_spans:
            full_ns = self.enclosing_ns(pos_open + 1)
            for k in range(1, len(full_ns) + 1):
                self.declared_namespaces.add(full_ns[:k])

        # Precompute all brace blocks for scoping `using namespace` / `namespace a = b`
        brace_blocks: List[Tuple[int, int]] = []
        for idx, ch in enumerate(clean):
            if ch == "{":
                bc = _find_exact_matching_delim(clean, idx, "{", "}")
                if bc > idx:
                    brace_blocks.append((idx, bc))

        def _enclosing_scope_end(pos: int) -> int:
            best_end = len(clean)
            best_span = len(clean) + 1
            for bo, bc in brace_blocks:
                if bo < pos < bc and (bc - bo) < best_span:
                    best_span = bc - bo
                    best_end = bc
            return best_end

        self.using_directives: List[Tuple[int, int, Tuple[str, ...]]] = []
        for um in re.finditer(r"\busing\s+namespace\s+((?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*;", clean):
            target_ns = self._resolve_ns_name(um.group(1), um.start())
            if target_ns is not None:
                self.using_directives.append((um.end(), _enclosing_scope_end(um.start()), target_ns))

        self.ns_aliases: List[Tuple[int, int, str, Tuple[str, ...]]] = []
        for am in re.finditer(
            r"\bnamespace\s+([A-Za-z_]\w*)\s*=\s*((?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*;",
            clean,
        ):
            target_ns = self._resolve_ns_name(am.group(2), am.start())
            if target_ns is not None:
                self.ns_aliases.append((am.end(), _enclosing_scope_end(am.start()), am.group(1), target_ns))

    def enclosing_ns(self, pos: int) -> Tuple[str, ...]:
        out: List[str] = []
        for b_open, b_close, segs in self.ns_spans:
            if b_open < pos < b_close and segs:
                out.extend(segs)
        return tuple(out)

    def _resolve_ns_name(self, raw_ns: str, at_pos: int) -> Optional[Tuple[str, ...]]:
        if raw_ns.startswith("::"):
            cand = tuple(p for p in raw_ns[2:].split("::") if p)
            return cand if cand in self.declared_namespaces else cand
        segs = tuple(raw_ns.split("::"))
        caller_ns = self.enclosing_ns(at_pos)
        for k in range(len(caller_ns), -1, -1):
            cand = caller_ns[:k] + segs
            if cand in self.declared_namespaces:
                return cand
        return caller_ns + segs

    def lookup(
        self,
        store: Dict[Tuple[Tuple[str, ...], str], object],
        qsym: str,
        at_pos: int,
    ) -> Optional[Tuple[Tuple[str, ...], str, object]]:
        qs = _strip_outer_parens(qsym)
        if not qs or qs in _CPP_NON_IDENT_KEYWORDS or not _CPP_QUAL_IDENT_RE.fullmatch(qs):
            return None
        if qs.startswith("::"):
            parts = [p for p in qs[2:].split("::") if p]
            if not parts:
                return None
            key = (tuple(parts[:-1]), parts[-1])
            return (key[0], key[1], store[key]) if key in store else None

        caller_ns = self.enclosing_ns(at_pos)
        active_usings = [ns_t for u_s, u_e, ns_t in self.using_directives if u_s <= at_pos <= u_e]
        active_aliases = {al: ns_t for a_s, a_e, al, ns_t in self.ns_aliases if a_s <= at_pos <= a_e}

        if "::" in qs:
            parts = qs.split("::")
            ref_ns, sym = tuple(parts[:-1]), parts[-1]
            cands: List[Tuple[Tuple[str, ...], str]] = []
            if ref_ns[0] in active_aliases:
                cands.append((active_aliases[ref_ns[0]] + ref_ns[1:], sym))
            for k in range(len(caller_ns), -1, -1):
                cands.append((caller_ns[:k] + ref_ns, sym))
            for u_ns in active_usings:
                cands.append((u_ns + ref_ns, sym))
            for ck in cands:
                if ck in store:
                    return (ck[0], ck[1], store[ck])
            return None

        sym = qs
        for k in range(len(caller_ns), -1, -1):
            ck = (caller_ns[:k], sym)
            if ck in store:
                return (ck[0], ck[1], store[ck])
        for u_ns in active_usings:
            ck = (u_ns, sym)
            if ck in store:
                return (ck[0], ck[1], store[ck])
        return None


class _StructRoleInfo:
    """Classified field roles for a hook/patch specification struct."""

    def __init__(self, st_name: str, fields: List[Tuple[str, str, Optional[int]]]) -> None:
        self.st_name = st_name
        self.fields = fields
        self.name_field: Optional[str] = None
        self.rva_field: Optional[str] = None
        self.expected_sig_field: Optional[str] = None
        self.expected_sig_array_dim: Optional[int] = None
        self.patch_field: Optional[str] = None
        self.patch_array_dim: Optional[int] = None
        self.len_field: Optional[str] = None
        self.is_patch_bool_field: Optional[str] = None
        self.extra_fields: Set[str] = set()

        if len(fields) < 3:
            return
        ft0, fn0, _ = fields[0]
        ft1, fn1, _ = fields[1]
        ft2, fn2, fd2 = fields[2]
        if not ("char" in ft0 and "*" in ft0):
            return
        if "*" in ft1 or not any(
            t in ft1 for t in ("uint32_t", "uintptr_t", "uint64_t", "size_t", "ptrdiff_t", "FuncRva")
        ):
            return
        if not self._is_byte_buf_field(ft2, fd2):
            return

        self.name_field = fn0
        self.rva_field = fn1
        self.expected_sig_field = fn2
        self.expected_sig_array_dim = fd2

        if len(fields) == 4:
            ft3, fn3, _ = fields[3]
            if fn3 in KNOWN_LEN_FIELD_NAMES and self._is_int_len_field(ft3):
                self.len_field = fn3
            else:
                self.extra_fields.add(fn3)
        elif len(fields) == 5:
            ft3, fn3, fd3 = fields[3]
            ft4, fn4, _ = fields[4]
            if ft4 in ("bool", "const bool"):
                if fn3 in KNOWN_LEN_FIELD_NAMES and self._is_int_len_field(ft3):
                    self.len_field = fn3
                self.is_patch_bool_field = fn4
            elif self._is_byte_buf_field(ft3, fd3):
                self.patch_field = fn3
                self.patch_array_dim = fd3
                if fn4 in KNOWN_LEN_FIELD_NAMES and self._is_int_len_field(ft4):
                    self.len_field = fn4
            else:
                if fn3 in KNOWN_LEN_FIELD_NAMES and self._is_int_len_field(ft3):
                    self.len_field = fn3
                self.extra_fields.add(fn4)
        elif len(fields) > 5:
            for ft_k, fn_k, _ in fields[3:]:
                if self.len_field is None and fn_k in KNOWN_LEN_FIELD_NAMES and self._is_int_len_field(ft_k):
                    self.len_field = fn_k
                else:
                    self.extra_fields.add(fn_k)

    @staticmethod
    def _is_byte_buf_field(ftype: str, fdim: Optional[int]) -> bool:
        if fdim is not None:
            return "uint8_t" in ftype or "unsigned char" in ftype or "std::array" in ftype
        return (("uint8_t" in ftype or "unsigned char" in ftype) and "*" in ftype) or ("std::array" in ftype)

    @staticmethod
    def _is_int_len_field(ftype: str) -> bool:
        if "*" in ftype:
            return False
        return any(t in ftype for t in ("size_t", "uint32_t", "uint64_t", "uintptr_t", "int", "unsigned"))

    def is_valid_hook_struct(self) -> bool:
        return (
            self.name_field is not None
            and self.rva_field is not None
            and self.expected_sig_field is not None
        )


def _split_top_level_plus(expr: str) -> Optional[List[str]]:
    """Split a pure top-level `a + b` expression; returns `None` on top-level `-`, `*`, `/`, etc."""
    s = _strip_outer_parens(expr)
    if not s:
        return None
    parts: List[str] = []
    cur: List[str] = []
    depth_p = 0
    depth_b = 0
    depth_sq = 0
    in_str = False
    esc = False
    idx = 0
    while idx < len(s):
        ch = s[idx]
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            idx += 1
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "(" :
            depth_p += 1
            cur.append(ch)
        elif ch == ")":
            depth_p -= 1
            if depth_p < 0:
                return None
            cur.append(ch)
        elif ch == "{":
            depth_b += 1
            cur.append(ch)
        elif ch == "}":
            depth_b -= 1
            if depth_b < 0:
                return None
            cur.append(ch)
        elif ch == "[":
            depth_sq += 1
            cur.append(ch)
        elif ch == "]":
            depth_sq -= 1
            if depth_sq < 0:
                return None
            cur.append(ch)
        elif depth_p == 0 and depth_b == 0 and depth_sq == 0:
            if ch == "-" and idx + 1 < len(s) and s[idx + 1] == ">":
                cur.append("->")
                idx += 2
                continue
            if ch == "+":
                seg = "".join(cur).strip()
                if not seg:
                    return None
                parts.append(seg)
                cur = []
                idx += 1
                continue
            if ch in "-*/%&|^?":
                return None
            cur.append(ch)
        else:
            cur.append(ch)
        idx += 1
    tail = "".join(cur).strip()
    if not tail:
        return None
    parts.append(tail)
    return parts


def _extract_resolve_target_va_args(expr: str) -> Optional[Tuple[str, str]]:
    s = _strip_outer_parens(expr)
    m = re.match(r"^(?:::)?(?:[A-Za-z_]\w*::)*resolve_target_va\s*\(", s)
    if not m:
        return None
    op = s.find("(", m.start())
    cp = _find_exact_matching_delim(s, op, "(", ")")
    if cp != len(s) - 1:
        return None
    args = _split_top_level_args(s[op + 1 : cp])
    if len(args) != 2:
        return None
    return args[0].strip(), args[1].strip()


def _is_null_or_zero_ptr_expr(expr: str) -> bool:
    s = _strip_outer_parens(expr)
    if not s or s in ("nullptr", "NULL"):
        return True
    iv = _parse_int_const_token(s)
    return iv is not None and iv == 0


def _find_matching_brace_or_paren(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    pos = _find_exact_matching_delim(text, open_pos, open_ch, close_ch)
    return pos if pos >= 0 else (len(text) - 1)


def extract_opt_module_hooks_detailed(
    src_path: str,
) -> List[Tuple[str, Optional[int], Optional[bytes], str, str, Optional[str]]]:
    """
    Extract `(name, rva, sig_bytes, kind, file_line_loc, detail_error)` from `opt_*.cpp` (+ sibling `opt_*.h`).
    Verifies EVERY direct call, helper-wrapped call, table row, and table/struct install call for:
      - strict C++20 integer literals (including C++ octal `012` == 10, rejecting invalid octal `018`),
        balanced `sizeof(...)` / `std::size(...)` / `_countof(...)` with zero operator-loss and exact namespace checks
      - exact RVA & expected signature resolution (never masking null/unresolved call args with static table entries)
      - full per-argument validation on struct/table-driven calls (`name`, `target`, `detour`, `expected_sig`, `patch_bytes`, `len`)
      - 100% table-row-to-install-call coverage (orphan/uncalled hook/patch table rows fail closed).
    """
    hdr_path = os.path.splitext(src_path)[0] + ".h"
    hdr_clean = ""
    hdr_line_count = 0
    if os.path.exists(hdr_path):
        with open(hdr_path, "r", encoding="utf-8") as f:
            hdr_raw = f.read().replace("\r\n", "\n").replace("\r", "\n")
        hdr_clean = _strip_cpp_comments(hdr_raw)
        hdr_line_count = hdr_clean.count("\n") + 1

    with open(src_path, "r", encoding="utf-8") as f:
        cpp_raw = f.read().replace("\r\n", "\n").replace("\r", "\n")
    cpp_clean = _strip_cpp_comments(cpp_raw)

    files = {Path(src_path): cpp_clean}
    if hdr_line_count:
        files[Path(hdr_path)] = hdr_clean
    target = "win64_v314_b9c5" if Path(src_path).parent.name == "v314" else "win64_v462_9281"
    sdk_error = None
    try:
        sdk_rvas = load_interface_rvas(files, target, _strip_cpp_comments, _parse_int_const_token)
    except InterfaceError as exc:
        sdk_rvas = {}
        sdk_error = exc

    clean = (hdr_clean + "\n" + cpp_clean) if hdr_line_count > 0 else cpp_clean
    hdr_base = os.path.basename(hdr_path)
    cpp_base = os.path.basename(src_path)
    ns_idx = _NamespaceScopeIndex(clean)

    def _pos_to_loc(pos: int) -> str:
        clamped = max(0, min(pos, len(clean)))
        total_ln = clean.count("\n", 0, clamped) + 1
        if hdr_line_count > 0 and total_ln <= hdr_line_count:
            return f"{hdr_base}:{total_ln}"
        return f"{cpp_base}:{total_ln - hdr_line_count}"

    # Collect namespace-scoped named integer constants (for length constants & table indices)
    const_ints_scoped: Dict[Tuple[Tuple[str, ...], str], Optional[int]] = {}
    for m in re.finditer(
        r"\b(?:inline\s+|static\s+|constexpr\s+|const\s+)+"
        r"(?:(?:std::)?(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|int|long(?:\s+long)?|short|unsigned(?:\s+(?:int|long(?:\s+long)?|short))?)|auto)\s+"
        r"(\w+)\s*(?:=\s*([^;{}]+)|\{\s*([^;{}]+)\s*\})\s*;",
        clean,
    ):
        decl_ns = ns_idx.enclosing_ns(m.start())
        rhs_tok = _strip_outer_parens((m.group(2) if m.group(2) is not None else m.group(3)).strip())
        ival = _parse_int_const_token(rhs_tok)
        const_ints_scoped[(decl_ns, m.group(1))] = ival

    # Collect enum constants (preserving scoping and invalidating sequence on non-literal expressions)
    for em in re.finditer(r"\benum(\s+class|\s+struct)?(?:\s+(\w+))?(?:\s*:\s*[\w:]+)?\s*\{([^}]+)\}", clean):
        is_scoped_enum = bool(em.group(1))
        enum_name = em.group(2)
        decl_ns = ns_idx.enclosing_ns(em.start())
        cur_enum_val: Optional[int] = 0
        for item in em.group(3).split(","):
            it = item.strip()
            if not it:
                continue
            if "=" in it:
                en_name, en_rhs = [x.strip() for x in it.split("=", 1)]
                if not re.fullmatch(r"\w+", en_name):
                    cur_enum_val = None
                    continue
                ev = _parse_int_const_token(_strip_outer_parens(en_rhs))
                if ev is None and _CPP_QUAL_IDENT_RE.fullmatch(_strip_outer_parens(en_rhs)):
                    found_ev = ns_idx.lookup(const_ints_scoped, _strip_outer_parens(en_rhs), em.start())
                    ev = found_ev[2] if (found_ev is not None and isinstance(found_ev[2], int)) else None
                cur_enum_val = ev
                if enum_name:
                    const_ints_scoped[(decl_ns + (enum_name,), en_name)] = cur_enum_val
                if not is_scoped_enum:
                    const_ints_scoped[(decl_ns, en_name)] = cur_enum_val
                if cur_enum_val is not None:
                    cur_enum_val += 1
            elif re.fullmatch(r"\w+", it):
                if enum_name:
                    const_ints_scoped[(decl_ns + (enum_name,), it)] = cur_enum_val
                if not is_scoped_enum:
                    const_ints_scoped[(decl_ns, it)] = cur_enum_val
                if cur_enum_val is not None:
                    cur_enum_val += 1

    def _lookup_const_int(qsym: str, at_pos: int) -> Optional[int]:
        hit = ns_idx.lookup(const_ints_scoped, qsym, at_pos)
        if hit is not None and isinstance(hit[2], int):
            return hit[2]
        return None

    def _resolve_int_or_const(expr: str, at_pos: int) -> Optional[int]:
        s = _strip_outer_parens(expr)
        if not s:
            return None
        lit = _parse_int_const_token(s)
        if lit is not None:
            return lit
        if _CPP_QUAL_IDENT_RE.fullmatch(s):
            return _lookup_const_int(s, at_pos)
        return None

    const_rvas_scoped: Dict[Tuple[Tuple[str, ...], str], int] = {}
    for m in re.finditer(
        r"\b(?:inline\s+|static\s+|constexpr\s+|const\s+)*"
        r"(?:(?:std::)?(?:uint32_t|uintptr_t|uint64_t|size_t)|(?:::)?(?:mts::sdk::)?FuncRva)\s+"
        r"(\w+)\s*(?:=\s*([^;{}]+)|\{\s*([^;{}]+)\s*\}|\(\s*([^;()]+)\s*\))\s*;",
        clean,
    ):
        rhs_rva = _strip_outer_parens((m.group(2) or m.group(3) or m.group(4) or "").strip())
        if rhs_rva.lower().startswith("0x"):
            val = _parse_int_const_token(rhs_rva)
            if val is not None and MIN_VALID_PE_RVA <= val < MAX_VALID_PE_RVA:
                const_rvas_scoped[(ns_idx.enclosing_ns(m.start()), m.group(1))] = val

    def _resolve_scoped_rva_expr(expr: str, at_pos: int) -> Optional[int]:
        s = _strip_outer_parens(expr)
        if not s:
            return None
        rtv = _extract_resolve_target_va_args(s)
        if rtv is not None:
            if _is_null_or_zero_ptr_expr(rtv[0]):
                return None
            tok = _strip_outer_parens(rtv[1])
        else:
            plus_parts = _split_top_level_plus(s)
            if plus_parts is not None and len(plus_parts) == 2:
                if _is_null_or_zero_ptr_expr(plus_parts[0]):
                    return None
                tok = _strip_outer_parens(plus_parts[1])
            elif plus_parts is not None and len(plus_parts) == 1:
                tok = _strip_outer_parens(plus_parts[0])
            else:
                return None
        tok = _strip_outer_parens(re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", tok).strip())
        val = sdk_rvas.get(tok.removeprefix("::"))
        if val is not None:
            return val if MIN_VALID_PE_RVA <= val < MAX_VALID_PE_RVA else None
        if tok.lower().startswith("0x"):
            val = _parse_int_const_token(tok)
            return val if (val is not None and MIN_VALID_PE_RVA <= val < MAX_VALID_PE_RVA) else None
        if _CPP_QUAL_IDENT_RE.fullmatch(tok):
            hit = ns_idx.lookup(const_rvas_scoped, tok, at_pos)  # type: ignore[arg-type]
            if hit is not None and isinstance(hit[2], int):
                return hit[2]
        return None

    def _iter_balanced_calls_with_pos(src: str, fn_pat: str, base_offset: int = 0):
        pat = re.compile(fn_pat)
        for cm in pat.finditer(src):
            open_p = cm.end() - 1
            close_p = _find_exact_matching_delim(src, open_p, "(", ")")
            if close_p > open_p:
                yield base_offset + cm.start(), base_offset + cm.end(), src[cm.end() : close_p]

    def _extract_param_names(param_blob: str) -> List[str]:
        names: List[str] = []
        for p_raw in _split_top_level_args(param_blob):
            lhs = p_raw.split("=", 1)[0].strip()
            lhs = re.sub(r"\[\s*[^\]]*\s*\]$", "", lhs).strip()
            pm = re.search(r"(\w+)\s*$", lhs)
            names.append(pm.group(1) if pm else "")
        return names

    # Extract function spans and parameter names so local variables and pointer parameters stay scoped!
    fn_spans: List[Tuple[str, int, int, Set[str]]] = []
    fn_def_pat = re.compile(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:->\s*[\w:*&\s]+)?\{"
    )
    for fm in fn_def_pat.finditer(clean):
        fn_nm = fm.group(1)
        if fn_nm in ("if", "for", "while", "switch", "catch", "namespace", "struct", "class", "alignas"):
            continue
        b_open = clean.rfind("{", fm.start(), fm.end())
        if b_open < 0:
            continue
        b_close = _find_exact_matching_delim(clean, b_open, "{", "}")
        if b_close < 0:
            continue
        p_open = clean.find("(", fm.start(), b_open)
        p_close = _find_exact_matching_delim(clean, p_open, "(", ")") if p_open >= 0 else -1
        p_set = set(n for n in _extract_param_names(clean[p_open + 1 : p_close]) if n) if p_close > p_open else set()
        fn_spans.append((fn_nm, fm.start(), b_close, p_set))

    lam_spans: List[Tuple[str, List[str], int, int, int]] = []
    lam_pat = re.compile(
        r"\bauto\s+(\w+)\s*=\s*\[[^\]]*\]\s*\(([^)]*)\)\s*(?:mutable\s*)?(?:noexcept\s*)?(?:->\s*[\w:*&\s]+)?\{"
    )
    for lm in lam_pat.finditer(clean):
        b_open = clean.rfind("{", lm.start(), lm.end())
        if b_open < 0:
            continue
        b_close = _find_exact_matching_delim(clean, b_open, "{", "}")
        if b_close > b_open:
            lam_spans.append((lm.group(1), _extract_param_names(lm.group(2)), lm.start(), b_open, b_close))

    def _enclosing_fn_bounds(pos: int) -> Tuple[Optional[str], int, int]:
        best: Optional[Tuple[str, int, int]] = None
        for nm, s, e, _ in fn_spans:
            if s <= pos <= e:
                if best is None or (e - s) < (best[2] - best[1]):
                    best = (nm, s, e)
        return best if best is not None else (None, 0, len(clean))

    def _enclosing_code_scope_bounds(pos: int) -> Tuple[int, int, Set[str]]:
        best_s, best_e = 0, len(clean)
        params: Set[str] = set()
        for _, s, e, p_set in fn_spans:
            if s <= pos <= e and (e - s) < (best_e - best_s):
                best_s, best_e = s, e
                params = set(p_set)
        for _, l_params, _, b_open, b_close in lam_spans:
            if b_open <= pos <= b_close and (b_close - b_open) < (best_e - best_s):
                best_s, best_e = b_open, b_close
                params = params | {p for p in l_params if p}
        return best_s, best_e, params

    # Track pointer variable declarations (`const uint8_t* ptr = ...`) so `sizeof(ptr)` NEVER resolves to an array!
    ptr_var_decls: Dict[str, List[int]] = {}
    for pm in re.finditer(
        r"\b(?:inline\s+|static\s+|constexpr\s+|const\s+)*(?:std::)?(?:uint8_t|int8_t|char|unsigned\s+char|void)\s*\*"
        r"\s*(?:const\s+|constexpr\s+)*(\w+)\s*(?:=|;|\{)",
        clean,
    ):
        ptr_var_decls.setdefault(pm.group(1), []).append(pm.start())

    def _is_shadowed_by_param_or_ptr(sym: str, at_pos: int) -> bool:
        scope_s, _, scope_params = _enclosing_code_scope_bounds(at_pos)
        if sym in scope_params:
            return True
        for p_pos in ptr_var_decls.get(sym, []):
            if scope_s <= p_pos < at_pos:
                return True
        return False

    # Position-indexed local RVA alias assignments (`const uintptr_t patch_addr = exe_base + kRva;`)
    local_aliases: Dict[str, List[Tuple[int, Optional[int], str]]] = {}
    for m in re.finditer(
        r"\b(?:const\s+|constexpr\s+)?(?:std::)?(?:uintptr_t|uint64_t|uint32_t|auto)\s+(\w+)\s*=\s*([^;{}]+);",
        clean,
    ):
        rhs_raw = m.group(2).strip()
        resolved_alias = _resolve_scoped_rva_expr(rhs_raw, m.start())
        local_aliases.setdefault(m.group(1), []).append((m.start(), resolved_alias, rhs_raw))

    # Also track reassignments / compound mutations (`target_addr = ...;`, `target_addr += ...;`, `++target_addr;`)
    for m in re.finditer(r"(?<![=!<>+\-*/%&|^:])\b([A-Za-z_]\w*)\s*=\s*([^;=][^;{}]*);", clean):
        v_nm = m.group(1)
        if v_nm in local_aliases:
            rhs_raw = m.group(2).strip()
            if any(abs(m.start() - p0) <= 40 and r0 == rhs_raw for p0, _, r0 in local_aliases[v_nm]):
                continue
            resolved_alias = _resolve_scoped_rva_expr(rhs_raw, m.start())
            local_aliases[v_nm].append((m.start(), resolved_alias, rhs_raw))
    for m in re.finditer(
        r"\b([A-Za-z_]\w*)\s*(?:[+\-*/%&|^]|<<|>>)=\s*[^;{}]+;|(?:\+\+|--)\s*\b([A-Za-z_]\w*)\b|\b([A-Za-z_]\w*)\s*(?:\+\+|--)",
        clean,
    ):
        v_nm = m.group(1) or m.group(2) or m.group(3)
        if v_nm in local_aliases:
            local_aliases[v_nm].append((m.start(), None, "<mutated>"))
    for v_list in local_aliases.values():
        v_list.sort(key=lambda x: x[0])

    def _lookup_local_rhs(var_name: str, at_pos: int) -> Optional[Tuple[Optional[int], str]]:
        if var_name not in local_aliases:
            return None
        scope_s, _, _ = _enclosing_code_scope_bounds(at_pos)
        best: Optional[Tuple[Optional[int], str]] = None
        for def_pos, def_val, def_rhs in local_aliases[var_name]:
            if scope_s <= def_pos < at_pos:
                best = (def_val, def_rhs)
            elif def_pos >= at_pos:
                break
        return best

    def _has_base_plus_or_rtv(rhs_s: str) -> bool:
        rtv = _extract_resolve_target_va_args(rhs_s)
        if rtv is not None:
            return not _is_null_or_zero_ptr_expr(rtv[0])
        parts = _split_top_level_plus(rhs_s)
        return bool(parts is not None and len(parts) == 2 and not _is_null_or_zero_ptr_expr(parts[0]))

    def _resolve_rva_at(expr: str, at_pos: int, require_base_plus: bool = False) -> Optional[int]:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr(s):
            return None
        if _has_base_plus_or_rtv(s):
            return _resolve_scoped_rva_expr(s, at_pos)
        if not require_base_plus:
            direct = _resolve_scoped_rva_expr(s, at_pos)
            if direct is not None:
                return direct
        if re.fullmatch(r"[A-Za-z_]\w*", s):
            loc_hit = _lookup_local_rhs(s, at_pos)
            if loc_hit is not None:
                if require_base_plus and not _has_base_plus_or_rtv(loc_hit[1]):
                    return None
                return loc_hit[0]
        return None

    # Collect namespace-scoped named byte arrays AND function-local byte buffers
    const_sigs_scoped: Dict[Tuple[Tuple[str, ...], str], bytes] = {}
    const_sig_sizeof_scoped: Dict[Tuple[Tuple[str, ...], str], int] = {}
    const_sig_dim_err_scoped: Dict[Tuple[Tuple[str, ...], str], str] = {}
    local_byte_bufs: Dict[str, List[Tuple[int, Optional[int], Optional[bytes], Optional[str]]]] = {}

    def _is_inside_function_body(pos: int) -> bool:
        return any(s < pos < e for _, s, e, _ in fn_spans)

    for m in re.finditer(
        r"\b(?:inline\s+|constexpr\s+|static\s+|const\s+)*(?:std::)?uint8_t\s+(\w+)\s*\[\s*([^\]]*)\s*\]"
        r"(?:\s*=\s*\{([^}]*)\})?\s*;",
        clean,
    ):
        arr_name = m.group(1)
        dim_raw = m.group(2).strip()
        init_raw = m.group(3)
        has_init = init_raw is not None
        init_b = _parse_braced_bytes(init_raw) if (has_init and init_raw.strip()) else (b"" if has_init else None)
        dim_val = _resolve_int_or_const(dim_raw, m.start()) if dim_raw else None
        dim_err: Optional[str] = None
        if dim_raw and dim_val is None:
            dim_err = f"byte array '{arr_name}' has unparseable dimension [{dim_raw}]"
        elif dim_val is not None and dim_val <= 0:
            dim_err = f"byte array '{arr_name}' has non-positive dimension [{dim_val}]"
        elif dim_val is not None and init_b is not None and len(init_b) > 0 and dim_val != len(init_b):
            if not _is_inside_function_body(m.start()) or len(init_b) > dim_val:
                dim_err = f"byte array '{arr_name}' declared size [{dim_val}] != initializer length ({len(init_b)}B)"

        eff_sizeof = dim_val if dim_val is not None else (len(init_b) if (init_b is not None and len(init_b) > 0) else None)
        if _is_inside_function_body(m.start()):
            local_byte_bufs.setdefault(arr_name, []).append(
                (
                    m.start(),
                    None if dim_err else eff_sizeof,
                    init_b if (init_b is not None and len(init_b) > 0) else None,
                    dim_err,
                )
            )
        elif init_b is not None and len(init_b) > 0:
            key = (ns_idx.enclosing_ns(m.start()), arr_name)
            const_sigs_scoped[key] = init_b
            if eff_sizeof is not None:
                const_sig_sizeof_scoped[key] = eff_sizeof
            if dim_err:
                const_sig_dim_err_scoped[key] = dim_err

    for m in re.finditer(
        r"(?:::)?std::array\s*<\s*(?:std::)?uint8_t\s*,\s*([^>]+?)\s*>\s+(\w+)\s*=\s*\{\s*(?:\{([^}]+)\}|([^;{}]+))\s*\}\s*;",
        clean,
    ):
        dim_raw = m.group(1).strip()
        arr_name = m.group(2)
        inner = m.group(3) if m.group(3) is not None else m.group(4)
        b = _parse_braced_bytes(inner)
        dim_val = _resolve_int_or_const(dim_raw, m.start())
        dim_err = None
        if dim_val is None:
            dim_err = f"std::array '{arr_name}' has unparseable size <{dim_raw}>"
        elif b is not None and dim_val != len(b):
            dim_err = f"std::array '{arr_name}' declared size <{dim_val}> != initializer length ({len(b)}B)"
        if b is not None:
            if _is_inside_function_body(m.start()):
                local_byte_bufs.setdefault(arr_name, []).append((m.start(), None if dim_err else dim_val, b, dim_err))
            else:
                key = (ns_idx.enclosing_ns(m.start()), arr_name)
                const_sigs_scoped[key] = b
                if dim_val is not None:
                    const_sig_sizeof_scoped[key] = dim_val
                if dim_err:
                    const_sig_dim_err_scoped[key] = dim_err

    def _lookup_local_buf_len(
        sym: str, at_pos: int
    ) -> Tuple[bool, Optional[int], Optional[bytes], Optional[str]]:
        if sym not in local_byte_bufs:
            return False, None, None, None
        scope_s, _, _ = _enclosing_code_scope_bounds(at_pos)
        found = False
        best_len: Optional[int] = None
        best_bytes: Optional[bytes] = None
        best_err: Optional[str] = None
        for def_pos, d_len, d_bytes, d_err in local_byte_bufs[sym]:
            if scope_s <= def_pos < at_pos:
                found = True
                best_len = d_len
                best_bytes = d_bytes
                best_err = d_err
            elif def_pos >= at_pos:
                break
        return found, best_len, best_bytes, best_err

    def _unwrap_array_ptr_ident(s: str) -> Optional[str]:
        s_clean = _strip_outer_parens(s)
        if s_clean.startswith("&") and re.search(r"\[\s*0[uUlL]*\s*\]$", s_clean):
            cand = _strip_outer_parens(re.sub(r"\[\s*0[uUlL]*\s*\]$", "", s_clean[1:]).strip())
        else:
            cand = _strip_outer_parens(re.sub(r"\.\s*data\s*\(\s*\)\s*$", "", s_clean).strip())
        if cand and cand not in _CPP_NON_IDENT_KEYWORDS and _CPP_QUAL_IDENT_RE.fullmatch(cand):
            return cand
        return None

    def _resolve_sig_at(expr: str, at_pos: int) -> Tuple[Optional[bytes], Optional[str]]:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr(s) or _parse_int_const_token(s) is not None:
            return None, None
        if s.startswith("{") and s.endswith("}"):
            return _parse_braced_bytes(s), None
        qsym = _unwrap_array_ptr_ident(s)
        if qsym is None:
            return None, None
        if "::" not in qsym:
            if _is_shadowed_by_param_or_ptr(qsym, at_pos):
                return None, None
            found_loc, _, loc_b, loc_err = _lookup_local_buf_len(qsym, at_pos)
            if found_loc:
                return loc_b, loc_err
        hit = ns_idx.lookup(const_sigs_scoped, qsym, at_pos)  # type: ignore[arg-type]
        if hit is not None and isinstance(hit[2], (bytes, bytearray)):
            d_err = const_sig_dim_err_scoped.get((hit[0], hit[1]))
            return bytes(hit[2]), d_err
        return None, None

    def _resolve_patch_buf_len(expr: str, at_pos: int) -> Tuple[bool, Optional[int], Optional[str]]:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr(s) or _parse_int_const_token(s) is not None:
            return True, None, f"null or invalid patch byte pointer '{expr.strip()}'"
        if s.startswith("{") and s.endswith("}"):
            b = _parse_braced_bytes(s)
            return True, (len(b) if b is not None else None), (None if b is not None else "invalid patch byte list")
        qsym = _unwrap_array_ptr_ident(s)
        if qsym is None:
            return False, None, None
        if "::" not in qsym:
            if _is_shadowed_by_param_or_ptr(qsym, at_pos):
                return False, None, None
            found_loc, loc_len, _, loc_err = _lookup_local_buf_len(qsym, at_pos)
            if found_loc:
                return True, loc_len, loc_err
        hit = ns_idx.lookup(const_sig_sizeof_scoped, qsym, at_pos)  # type: ignore[arg-type]
        if hit is not None and isinstance(hit[2], int):
            d_err = const_sig_dim_err_scoped.get((hit[0], hit[1]))
            return True, hit[2], d_err
        if ns_idx.lookup(const_sigs_scoped, qsym, at_pos) is not None:  # type: ignore[arg-type]
            hit_s = ns_idx.lookup(const_sigs_scoped, qsym, at_pos)  # type: ignore[arg-type]
            assert hit_s is not None
            return True, None, const_sig_dim_err_scoped.get((hit_s[0], hit_s[1]))
        return False, None, None

    def _resolve_len_expr(expr: str, at_pos: int) -> Optional[int]:
        """
        Fail-closed signature/patch length resolver:
          a) Strict C++20 integer literal (`_parse_int_const_token`)
          b) Single pure (optionally namespace-qualified) constant identifier in `const_ints_scoped`
          c) Single `sizeof(...)`, `std::size(...)`, `size(...)`, or `_countof(...)` whose matching `)` is at
             `len(s) - 1` (rejecting ANY trailing operator `sizeof(a) - sizeof(b)`, `sizeof(a) - 1`, etc.),
             or `sizeof <ident>`, where the operand as a WHOLE STRING is a pure array identifier (no `*`, `+`,
             `-`, `&`, `[`, `]`, `.`, `->`, casts) in a matching declared namespace and NEVER a pointer!
        """
        s = _strip_outer_parens(expr)
        if not s:
            return None
        lit = _parse_int_const_token(s)
        if lit is not None:
            return lit
        if s not in _CPP_NON_IDENT_KEYWORDS and _CPP_QUAL_IDENT_RE.fullmatch(s):
            return _lookup_const_int(s, at_pos)

        inner: Optional[str] = None
        kw_m = re.match(r"^(sizeof|(?:(?:::)?std::)?size|_countof)\s*\(", s)
        if kw_m:
            open_p = s.find("(", kw_m.start())
            close_p = _find_exact_matching_delim(s, open_p, "(", ")")
            if close_p != len(s) - 1:
                return None
            inner = _strip_outer_parens(s[open_p + 1 : close_p])
        else:
            u_m = re.match(r"^sizeof\s+(.+)$", s)
            if u_m:
                cand_rhs = u_m.group(1).strip()
                if cand_rhs.startswith("("):
                    return None
                inner = cand_rhs

        if inner is None or not inner or inner in _CPP_NON_IDENT_KEYWORDS:
            return None
        if not _CPP_QUAL_IDENT_RE.fullmatch(inner):
            return None

        if "::" not in inner:
            if _is_shadowed_by_param_or_ptr(inner, at_pos):
                return None
            found_loc, loc_len, _, loc_err = _lookup_local_buf_len(inner, at_pos)
            if found_loc:
                return None if loc_err else loc_len

        hit = ns_idx.lookup(const_sig_sizeof_scoped, inner, at_pos)  # type: ignore[arg-type]
        if hit is not None and isinstance(hit[2], int):
            if (hit[0], hit[1]) in const_sig_dim_err_scoped:
                return None
            return hit[2]
        return None

    def _check_len_and_patch(
        loc: str,
        site_name: str,
        kind: str,
        sig: Optional[bytes],
        sig_dim_err: Optional[str],
        len_expr: str,
        passed_len: Optional[int],
        has_patch_buf: bool = False,
        patch_expr: str = "",
        patch_len: Optional[int] = None,
        patch_dim_err: Optional[str] = None,
        allow_patch_buf_oversize: bool = False,
        require_patch_buf: bool = False,
    ) -> Optional[str]:
        min_len = MIN_PATCH_SIG_LEN if kind == "patch" else MIN_DETOUR_SIG_LEN
        exp_desc = f"{len(sig)}B" if sig is not None else "<unresolved>"
        if sig_dim_err:
            return f"{loc}: {kind} '{site_name}' {sig_dim_err}"
        if patch_dim_err:
            return f"{loc}: {kind} '{site_name}' {patch_dim_err}"
        if passed_len is None:
            return (
                f"{loc}: {kind} '{site_name}' has unparseable signature length expression "
                f"'{len_expr}' (expected signature array length {exp_desc})"
            )
        if passed_len <= 0:
            return (
                f"{loc}: {kind} '{site_name}' passed zero/negative signature length {passed_len} "
                f"(expr='{len_expr}', expected signature array length {exp_desc}, >= {min_len}B)"
            )
        if sig is not None and passed_len != len(sig):
            return (
                f"{loc}: {kind} '{site_name}' passed signature length {passed_len} "
                f"(expr='{len_expr}') != expected signature array length {len(sig)}B"
            )
        if passed_len < min_len:
            return (
                f"{loc}: {kind} '{site_name}' passed signature length {passed_len}B < {min_len}B minimum "
                f"(expr='{len_expr}', expected signature array length {exp_desc})"
            )
        if kind == "patch" and (has_patch_buf or require_patch_buf):
            if not has_patch_buf or patch_len is None:
                return (
                    f"{loc}: patch '{site_name}' has unresolved or unverified patch buffer '{patch_expr}' "
                    f"(expected {exp_desc})"
                )
            if allow_patch_buf_oversize:
                if patch_len < passed_len:
                    return (
                        f"{loc}: patch '{site_name}' scratch buffer '{patch_expr}' capacity {patch_len}B "
                        f"< passed patch length {passed_len}B"
                    )
            elif sig is not None and patch_len != len(sig):
                return (
                    f"{loc}: patch '{site_name}' patch buffer '{patch_expr}' length {patch_len}B "
                    f"!= expected signature array length {len(sig)}B"
                )
        if sig is not None:
            norm_kind = "patch" if kind == "patch" else "detour"
            need_pbuf = norm_kind == "patch" and (has_patch_buf or require_patch_buf)
            c_ok, c_reason = validate_site_length_contract(
                "win64_v462_9281",
                norm_kind,
                passed_len,
                len(sig),
                patch_buf_len=(patch_len if need_pbuf else None),
                allow_patch_buf_oversize=allow_patch_buf_oversize,
                require_patch_buf=need_pbuf,
            )
            if not c_ok:
                return f"{loc}: {kind} '{site_name}' failed shared length contract: {c_reason}"
        return None

    # Parse struct definitions and per-field roles so table columns and struct calls validate every field!
    struct_defs: Dict[str, List[Tuple[str, str, Optional[int]]]] = {}
    struct_roles: Dict[str, _StructRoleInfo] = {}
    for sm in re.finditer(r"\bstruct\s+(\w+)\s*\{([^{}]+)\}", clean):
        st_name = sm.group(1)
        st_body = sm.group(2)
        fields: List[Tuple[str, str, Optional[int]]] = []
        for raw_decl in st_body.split(";"):
            decl = " ".join(raw_decl.split()).strip()
            if not decl or ("(" in decl and "(*" not in decl and "__cdecl*" not in decl and "__fastcall*" not in decl):
                continue
            decl_lhs = decl.split("=", 1)[0].strip()
            std_arr_m = re.match(
                r"^(?:::)?std::array\s*<\s*(?:std::)?uint8_t\s*,\s*([^>]+?)\s*>\s+(\w+)$",
                decl_lhs,
            )
            arr_m = re.match(r"^(.+?)\s+(\w+)\s*\[\s*([^\]]+)\s*\]$", decl_lhs)
            if std_arr_m:
                fdim = _resolve_int_or_const(std_arr_m.group(1).strip(), sm.start())
                fields.append(("std::array<uint8_t>", std_arr_m.group(2).strip(), fdim))
            elif arr_m:
                ftype = arr_m.group(1).strip()
                fname = arr_m.group(2).strip()
                fdim = _resolve_int_or_const(arr_m.group(3).strip(), sm.start())
                fields.append((ftype, fname, fdim))
            else:
                plain_m = re.match(r"^(.+?[\s*])(\w+)$", decl_lhs)
                if plain_m:
                    fields.append((plain_m.group(1).strip(), plain_m.group(2).strip(), None))
        if fields:
            struct_defs[st_name] = fields
            role_info = _StructRoleInfo(st_name, fields)
            if role_info.is_valid_hook_struct():
                struct_roles[st_name] = role_info

    # Map table variable declarations: `static const StructName kTable[] = { ... };`
    table_spans: List[Tuple[int, int, str, str]] = []
    for tm in re.finditer(
        r"\b(?:static\s+|inline\s+|constexpr\s+|const\s+)*(?:(?:::)?std::array\s*<\s*(\w+)\s*,\s*[^>]+>\s+(\w+)|(\w+)\s+(\w+)\s*\[\s*[^\]]*\s*\])\s*=\s*\{",
        clean,
    ):
        st_type = tm.group(1) or tm.group(3)
        tbl_name = tm.group(2) or tm.group(4)
        if st_type in (
            "uint8_t",
            "int8_t",
            "char",
            "wchar_t",
            "int",
            "uint16_t",
            "int16_t",
            "uint32_t",
            "int32_t",
            "uint64_t",
            "int64_t",
            "uintptr_t",
            "size_t",
            "bool",
            "float",
            "double",
        ):
            continue
        b_open = clean.rfind("{", tm.start(), tm.end())
        b_close = _find_exact_matching_delim(clean, b_open, "{", "}")
        if b_close > b_open:
            table_spans.append((b_open, b_close, tbl_name, st_type))

    def _enclosing_table(pos: int) -> Optional[Tuple[str, str]]:
        for b_open, b_close, tbl_name, st_type in table_spans:
            if b_open < pos < b_close:
                return tbl_name, st_type
        return None

    # Stored entries: [name, rva, sig, kind, loc, error_msg]
    entries: List[List[object]] = []
    index_by_name: Dict[str, int] = {}
    index_by_rva: Dict[int, int] = {}
    seen_keys: Set[Tuple[Optional[int], str]] = set()
    table_row_indices: Dict[str, List[int]] = {}
    all_table_entry_indices: Set[int] = set()
    bound_entry_indices: Set[int] = set()
    table_has_len_col: Dict[str, bool] = {}

    def _record_entry(
        name: str,
        rva: Optional[int],
        sig: Optional[bytes],
        kind: str,
        loc: str,
        err: Optional[str] = None,
        allow_rva_alias_merge: bool = False,
    ) -> int:
        target_idx: Optional[int] = None
        if name in index_by_name:
            cand_idx = index_by_name[name]
            prev_rva = entries[cand_idx][1]
            if prev_rva is not None and rva is not None and prev_rva != rva:
                err = err or (
                    f"{loc}: conflicting target RVA 0x{rva:08x} for '{name}' "
                    f"(table/previous declaration had 0x{prev_rva:08x})"
                )
            target_idx = cand_idx
        elif allow_rva_alias_merge and rva is not None and rva in index_by_rva:
            cand_idx = index_by_rva[rva]
            if cand_idx in all_table_entry_indices:
                target_idx = cand_idx

        if target_idx is not None:
            prev_name, prev_rva, prev_sig, prev_kind, prev_loc, prev_err = entries[target_idx]  # type: ignore[misc]
            merged_err = prev_err or err
            merged_loc = loc if (err and not prev_err) else prev_loc
            if prev_sig is not None and sig is not None and prev_sig != sig:
                merged_sig = None
                if not merged_err:
                    merged_err = (
                        f"{loc}: conflicting expected signatures for '{name}' / '{prev_name}' "
                        f"({prev_sig.hex()} vs {sig.hex()})"
                    )
            elif merged_err is not None and sig is None:
                merged_sig = None
            else:
                merged_sig = prev_sig if prev_sig is not None else sig
            merged_rva = prev_rva if prev_rva is not None else rva
            if prev_kind not in ("table", kind) and kind != "table" and not merged_err:
                merged_err = f"{loc}: conflicting hook/patch kind ('{prev_kind}' vs '{kind}') for '{name}'"
            merged_kind = prev_kind if prev_kind != "table" else kind
            entries[target_idx] = [prev_name, merged_rva, merged_sig, merged_kind, merged_loc, merged_err]
            index_by_name.setdefault(name, target_idx)
            if isinstance(merged_rva, int) and merged_rva not in index_by_rva:
                index_by_rva[merged_rva] = target_idx
            return target_idx

        key = (rva, name)
        if key in seen_keys:
            return index_by_name.get(name, 0)
        seen_keys.add(key)
        new_idx = len(entries)
        index_by_name[name] = new_idx
        if rva is not None and rva not in index_by_rva:
            index_by_rva[rva] = new_idx
        entries.append([name, rva, sig, kind, loc, err])
        return new_idx

    # 1. Unified Table Row Extractor (`{"Name", ...}`, supporting inline `{bytes}` AND symbolic `kSig` + length check!)
    row_head_pat = re.compile(r'\{\s*"([^"]+)"\s*,')
    scan_pos = 0
    while True:
        rm = row_head_pat.search(clean, scan_pos)
        if not rm:
            break
        row_open = rm.start()
        row_close = _find_exact_matching_delim(clean, row_open, "{", "}")
        if row_close < 0:
            break
        scan_pos = row_close + 1
        name = rm.group(1)
        tail_start = rm.end()
        tail_str = clean[tail_start:row_close]
        if ";" in tail_str:
            continue
        cols_with_pos = _split_top_level_args_with_pos(tail_str, tail_start)
        row_loc = _pos_to_loc(row_open)
        tbl_info = _enclosing_table(row_open)
        tbl_name = tbl_info[0] if tbl_info else ""
        st_fields = struct_defs.get(tbl_info[1], []) if tbl_info else []

        if len(cols_with_pos) < 2:
            idx = _record_entry(
                name,
                None,
                None,
                "table",
                row_loc,
                f"{row_loc}: malformed hook/patch table row '{name}' (expected >= 3 fields)",
            )
            if tbl_name:
                table_row_indices.setdefault(tbl_name, []).append(idx)
                all_table_entry_indices.add(idx)
            continue

        rva_expr, rva_pos = cols_with_pos[0]
        rva = _resolve_scoped_rva_expr(rva_expr, rva_pos)
        sig_expr, sig_pos = cols_with_pos[1]
        sig, sig_dim_err = _resolve_sig_at(sig_expr, sig_pos)
        row_err: Optional[str] = None
        row_kind = "table"
        row_checked_len = False

        if rva is None:
            row_err = f"{_pos_to_loc(rva_pos)}: table row '{name}' has unresolved or invalid RVA '{rva_expr}'"
        elif sig is None:
            row_err = f"{_pos_to_loc(sig_pos)}: table row '{name}' has null or unresolved signature '{sig_expr}'"

        if len(st_fields) >= 3 and st_fields[2][2] is not None and sig is not None:
            decl_arr_sz = st_fields[2][2]
            if len(sig) != decl_arr_sz:
                row_err = row_err or (
                    f"{row_loc}: table row '{name}' initializer has {len(sig)}B != "
                    f"struct field '{st_fields[2][1]}[{decl_arr_sz}]' size"
                )

        if len(cols_with_pos) == 2:
            if len(st_fields) >= 4 and st_fields[3][1] in KNOWN_LEN_FIELD_NAMES:
                row_err = row_err or (
                    f"{row_loc}: table row '{name}' omits required length field '{st_fields[3][1]}' "
                    f"(expected {len(sig) if sig else '<unresolved>'}B)"
                )
        elif len(cols_with_pos) == 3:
            col2_expr, col2_pos = cols_with_pos[2]
            col2_loc = _pos_to_loc(col2_pos)
            is_len_col = True
            if len(st_fields) >= 4 and st_fields[3][1] not in KNOWN_LEN_FIELD_NAMES:
                is_len_col = False
            if is_len_col:
                row_checked_len = True
                passed_len = _resolve_len_expr(col2_expr, col2_pos)
                row_err = row_err or _check_len_and_patch(
                    col2_loc, name, "detour", sig, sig_dim_err, col2_expr, passed_len
                )
        elif len(cols_with_pos) == 4:
            col2_expr, col2_pos = cols_with_pos[2]
            col3_expr, col3_pos = cols_with_pos[3]
            if col3_expr in ("true", "false"):
                row_kind = "patch" if col3_expr == "true" else "detour"
                row_checked_len = True
                passed_len = _resolve_len_expr(col2_expr, col2_pos)
                row_err = row_err or _check_len_and_patch(
                    _pos_to_loc(col2_pos), name, row_kind, sig, sig_dim_err, col2_expr, passed_len
                )
            else:
                row_kind = "patch"
                row_checked_len = True
                has_pbuf, plen, p_dim_err = _resolve_patch_buf_len(col2_expr, col2_pos)
                passed_len = _resolve_len_expr(col3_expr, col3_pos)
                row_err = row_err or _check_len_and_patch(
                    _pos_to_loc(col3_pos),
                    name,
                    "patch",
                    sig,
                    sig_dim_err,
                    col3_expr,
                    passed_len,
                    has_patch_buf=has_pbuf,
                    patch_expr=col2_expr,
                    patch_len=plen,
                    patch_dim_err=p_dim_err,
                    require_patch_buf=True,
                )
        else:
            row_err = row_err or (
                f"{row_loc}: unsupported hook/patch table row '{name}' with {len(cols_with_pos) + 1} columns"
            )

        idx = _record_entry(name, rva, sig, row_kind, row_loc, row_err)
        if tbl_name:
            table_row_indices.setdefault(tbl_name, []).append(idx)
            all_table_entry_indices.add(idx)
            if tbl_name not in table_has_len_col:
                table_has_len_col[tbl_name] = row_checked_len
            else:
                table_has_len_col[tbl_name] = table_has_len_col[tbl_name] and row_checked_len

    def _find_enclosing_helper_def(
        call_pos: int,
    ) -> Optional[Tuple[str, List[str], int, int, int]]:
        """
        Find an enclosing local lambda `auto helper = [...](params) { ... }` or helper function
        `bool helper(params) { ... }`.
        Returns `(helper_name, param_names, body_open_pos, scope_scan_start, scope_scan_end)`.
        """
        best_lam: Optional[Tuple[str, List[str], int, int]] = None
        for l_nm, l_pnames, l_start, b_open, b_close in lam_spans:
            if b_open < call_pos < b_close:
                if best_lam is None or (b_close - b_open) < (best_lam[3] - best_lam[2]):
                    best_lam = (l_nm, l_pnames, b_open, b_close)
        if best_lam is not None:
            _, _, outer_e = _enclosing_fn_bounds(best_lam[2])
            return best_lam[0], best_lam[1], best_lam[2], best_lam[3] + 1, outer_e

        best_fn: Optional[Tuple[str, List[str], int, int]] = None
        for fm2 in fn_def_pat.finditer(clean, 0, call_pos):
            fn_nm = fm2.group(1)
            if fn_nm in ("if", "for", "while", "switch", "catch", "namespace", "struct", "class", "alignas"):
                continue
            b_open = clean.rfind("{", fm2.start(), fm2.end())
            b_close = _find_exact_matching_delim(clean, b_open, "{", "}")
            if b_open >= 0 and b_open < call_pos < b_close:
                p_open = clean.find("(", fm2.start(), b_open)
                p_close = _find_exact_matching_delim(clean, p_open, "(", ")") if p_open >= 0 else -1
                p_list = _extract_param_names(clean[p_open + 1 : p_close]) if p_close > p_open else []
                if best_fn is None or (b_close - b_open) < (best_fn[3] - best_fn[2]):
                    best_fn = (fn_nm, p_list, b_open, b_close)
        if best_fn is not None:
            return best_fn[0], best_fn[1], best_fn[2], best_fn[3] + 1, len(clean)
        return None

    def _resolve_index_expr_rows(
        tname: str,
        idx_raw: str,
        at_pos: int,
    ) -> Tuple[List[int], bool, Optional[str]]:
        """
        Resolve `kTable[idx_raw]` at `at_pos` to `(entry_indices, is_single_const_row, idx_error)`.
        Covers constant indices, helper index parameters (`install_idx(0, ...)`), and `for` loop variables.
        """
        if tname not in table_row_indices:
            return [], False, f"{_pos_to_loc(at_pos)}: unknown hook/patch table '{tname}'"
        all_t_rows = table_row_indices[tname]
        c_idx = _resolve_int_or_const(idx_raw, at_pos)
        if c_idx is not None:
            if c_idx < 0 or c_idx >= len(all_t_rows):
                return (
                    [],
                    True,
                    f"{_pos_to_loc(at_pos)}: table index {c_idx} out of range for '{tname}' ({len(all_t_rows)} row(s))",
                )
            return [all_t_rows[c_idx]], True, None

        idx_ident = _strip_outer_parens(idx_raw)
        if not re.fullmatch(r"[A-Za-z_]\w*", idx_ident):
            return [], False, f"{_pos_to_loc(at_pos)}: unparseable table index '{idx_raw}' for '{tname}'"

        # Check enclosing `for (... idx_ident ...)` loop first
        _, fn_s, _ = _enclosing_fn_bounds(at_pos)
        for_pat = re.compile(
            r"\bfor\s*\([^;{}]*\b" + re.escape(idx_ident) + r"\b\s*=\s*([^;]+);\s*"
            + re.escape(idx_ident) + r"\s*(<=|<)\s*([^;]+);"
        )
        best_for = None
        for fm_loop in for_pat.finditer(clean, fn_s, at_pos):
            p_open = clean.find("(", fm_loop.start())
            p_close = _find_exact_matching_delim(clean, p_open, "(", ")")
            b_open = clean.find("{", p_close) if p_close > 0 else -1
            b_close = _find_exact_matching_delim(clean, b_open, "{", "}") if b_open > 0 else -1
            if b_open > 0 and b_open < at_pos < b_close:
                best_for = fm_loop
        if best_for is not None:
            lo_v = _resolve_int_or_const(best_for.group(1), best_for.start())
            op_s = best_for.group(2)
            hi_raw = _strip_outer_parens(best_for.group(3))
            hi_v = _resolve_int_or_const(hi_raw, best_for.start())
            if hi_v is not None and op_s == "<=":
                hi_v += 1
            if lo_v is not None and hi_v is not None:
                if lo_v < 0 or hi_v > len(all_t_rows) or lo_v >= hi_v:
                    return (
                        [],
                        False,
                        f"{_pos_to_loc(best_for.start())}: loop bounds [{lo_v}, {hi_v}) out of range for '{tname}' ({len(all_t_rows)} row(s))",
                    )
                return all_t_rows[lo_v:hi_v], (hi_v - lo_v == 1), None
            return list(all_t_rows), False, None

        # Check if `idx_ident` is a parameter of an enclosing helper lambda/function (`install_idx(0, ...)`)
        h_info = _find_enclosing_helper_def(at_pos)
        if h_info is not None:
            h_name, p_names, _, scan_s, scan_e = h_info
            if idx_ident in p_names:
                p_idx = p_names.index(idx_ident)
                resolved: List[int] = []
                for h_call_pos, h_arg_start, h_blob in _iter_balanced_calls_with_pos(
                    clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
                ):
                    h_args = _split_top_level_args_with_pos(h_blob, h_arg_start)
                    if len(h_args) <= p_idx:
                        continue
                    arg_expr, arg_pos = h_args[p_idx]
                    sub_rows, _, sub_err = _resolve_index_expr_rows(tname, arg_expr, arg_pos)
                    if sub_err is not None:
                        return [], False, sub_err
                    for r_i in sub_rows:
                        if r_i not in resolved:
                            resolved.append(r_i)
                return resolved, False, None

        return [], False, f"{_pos_to_loc(at_pos)}: unresolved index variable '{idx_raw}' into '{tname}'"

    def _resolve_obj_table_binding(
        first_arg: str,
        at_pos: int,
    ) -> Optional[Tuple[str, Optional[str], Optional[str], List[int], bool, Optional[str]]]:
        """
        Inspect `first_arg` of `mts_install_detour` / `mts_apply_code_patch`:
          - Direct indexed form: `kTable[idx].field`
          - Struct variable form: `spec.field` or `spec->field`
        Returns `(obj_pat, table_name, struct_name, bound_row_indices, is_single_const_row, binding_err)`
        or `None` if `first_arg` is NOT a struct/table member expression.
        """
        s0 = _strip_outer_parens(first_arg)
        dir_m = re.fullmatch(r"(\w+)\s*\[\s*([^\]]+)\s*\]\s*(?:\.|->)\s*\w+", s0)
        if dir_m:
            tname = dir_m.group(1)
            idx_raw = dir_m.group(2).strip()
            st_nm = next((st for _, _, tn, st in table_spans if tn == tname), None)
            obj_pat = re.escape(tname) + r"\s*\[\s*" + re.escape(idx_raw) + r"\s*\]"
            rows, is_single, b_err = _resolve_index_expr_rows(tname, idx_raw, at_pos)
            return obj_pat, tname, st_nm, rows, is_single, b_err

        var_m = re.fullmatch(r"(\w+)\s*(?:\.|->)\s*\w+", s0)
        if not var_m:
            return None
        var_name = var_m.group(1)
        obj_pat = re.escape(var_name)
        _, fn_s, _ = _enclosing_fn_bounds(at_pos)
        scope_s, _, _ = _enclosing_code_scope_bounds(at_pos)

        # Search innermost scope first, then outer function window
        for win_s in ([scope_s, fn_s] if scope_s != fn_s else [fn_s]):
            window = clean[win_s:at_pos]
            # Pattern 1: `const StructOrAuto& var = kTable[idx];`
            idx_pat = re.compile(
                r"\b(?:const\s+|constexpr\s+)?(\w+)\s*(?:&\s*|\*\s*|\s+)"
                + re.escape(var_name)
                + r"\s*=\s*(\w+)\s*\[\s*([^\]]+)\s*\]"
            )
            best_im = None
            for im in idx_pat.finditer(window):
                best_im = im
            if best_im is not None:
                decl_t = best_im.group(1)
                tname = best_im.group(2)
                idx_raw = best_im.group(3).strip()
                st_nm = next((st for _, _, tn, st in table_spans if tn == tname), decl_t)
                rows, is_single, b_err = _resolve_index_expr_rows(tname, idx_raw, win_s + best_im.start())
                return obj_pat, tname, st_nm, rows, is_single, b_err

            # Pattern 2: `for (const StructOrAuto& var : kTable)`
            rng_pat = re.compile(
                r"\bfor\s*\(\s*(?:const\s+|constexpr\s+)?(\w+)\s*(?:&\s*|\s+)"
                + re.escape(var_name)
                + r"\s*:\s*(\w+)\s*\)"
            )
            best_rm = None
            for rm2 in rng_pat.finditer(window):
                best_rm = rm2
            if best_rm is not None:
                decl_t = best_rm.group(1)
                tname = best_rm.group(2)
                st_nm = next((st for _, _, tn, st in table_spans if tn == tname), decl_t)
                if tname not in table_row_indices:
                    return obj_pat, None, st_nm, [], False, f"{_pos_to_loc(at_pos)}: unknown table '{tname}'"
                return obj_pat, tname, st_nm, list(table_row_indices[tname]), False, None

        # Pattern 3: helper parameter `const StructName& spec` forwarded from `helper(kTable[idx], ...)`
        h_info = _find_enclosing_helper_def(at_pos)
        if h_info is not None:
            h_name, p_names, _, scan_s, scan_e = h_info
            if var_name in p_names:
                p_idx = p_names.index(var_name)
                header_win = clean[fn_s:at_pos]
                par_pat = re.compile(r"\b(?:const\s+)?(\w+)\s*(?:&\s*|\*\s*|\s+)" + re.escape(var_name) + r"\b")
                cand_st: Optional[str] = None
                for pm2 in par_pat.finditer(header_win):
                    if pm2.group(1) in struct_defs:
                        cand_st = pm2.group(1)
                if cand_st is not None:
                    bound_rows: List[int] = []
                    resolved_tname: Optional[str] = None
                    for h_call_pos, h_arg_start, h_blob in _iter_balanced_calls_with_pos(
                        clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
                    ):
                        h_args = _split_top_level_args_with_pos(h_blob, h_arg_start)
                        if len(h_args) <= p_idx:
                            continue
                        caller_arg, caller_pos = h_args[p_idx]
                        c_strip = _strip_outer_parens(caller_arg)
                        im_c = re.fullmatch(r"(\w+)\s*\[\s*([^\]]+)\s*\]", c_strip)
                        if im_c:
                            tn_c = im_c.group(1)
                            resolved_tname = resolved_tname or tn_c
                            sub_rows, _, sub_err = _resolve_index_expr_rows(tn_c, im_c.group(2).strip(), caller_pos)
                            if sub_err is not None:
                                return obj_pat, tn_c, cand_st, [], False, sub_err
                            for r_i in sub_rows:
                                if r_i not in bound_rows:
                                    bound_rows.append(r_i)
                        elif re.fullmatch(r"\w+", c_strip):
                            sub_bind = _resolve_obj_table_binding(f"{c_strip}.name", caller_pos)
                            if sub_bind is not None:
                                _, sub_tn, _, sub_rows, _, sub_err = sub_bind
                                if sub_err is not None:
                                    return obj_pat, sub_tn, cand_st, [], False, sub_err
                                resolved_tname = resolved_tname or sub_tn
                                for r_i in sub_rows:
                                    if r_i not in bound_rows:
                                        bound_rows.append(r_i)
                    if resolved_tname is None:
                        resolved_tname = next((tn for _, _, tn, st in table_spans if st == cand_st), None)
                    return obj_pat, resolved_tname, cand_st, bound_rows, False, None

        return (
            obj_pat,
            None,
            None,
            [],
            False,
            f"{_pos_to_loc(at_pos)}: cannot bind struct variable '{var_name}' to any declared hook/patch table",
        )

    def _extract_obj_member(expr: str, obj_pat: str, allow_data_ptr: bool = False) -> Optional[str]:
        s = _strip_outer_parens(expr)
        m_plain = re.fullmatch(obj_pat + r"\s*(?:\.|->)\s*(\w+)", s)
        if m_plain:
            return m_plain.group(1)
        if allow_data_ptr:
            m_data = re.fullmatch(obj_pat + r"\s*(?:\.|->)\s*(\w+)\s*\.\s*data\s*\(\s*\)", s)
            if m_data:
                return m_data.group(1)
            m_addr0 = re.fullmatch(r"&\s*" + obj_pat + r"\s*(?:\.|->)\s*(\w+)\s*\[\s*0[uUlL]*\s*\]", s)
            if m_addr0:
                return m_addr0.group(1)
        return None

    def _is_valid_base_plus_obj_rva(expr: str, obj_pat: str, rva_field: str, at_pos: int) -> bool:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr(s):
            return False

        def _check_direct_sum(rhs_s: str) -> bool:
            rtv = _extract_resolve_target_va_args(rhs_s)
            cand_pairs: List[Tuple[str, str]] = []
            if rtv is not None:
                cand_pairs.append((rtv[0], rtv[1]))
            else:
                parts = _split_top_level_plus(rhs_s)
                if parts is not None and len(parts) == 2:
                    cand_pairs.append((parts[0], parts[1]))
                    cand_pairs.append((parts[1], parts[0]))
            for base_raw, rva_raw in cand_pairs:
                rva_side = _strip_outer_parens(rva_raw)
                base_side = _strip_outer_parens(base_raw)
                sc_m = re.match(r"^static_cast\s*<\s*(?:std::)?(?:uintptr_t|uint64_t|size_t)\s*>\s*\(", rva_side)
                if sc_m:
                    open_p = rva_side.find("(", sc_m.start())
                    close_p = _find_exact_matching_delim(rva_side, open_p, "(", ")")
                    if close_p == len(rva_side) - 1:
                        rva_side = _strip_outer_parens(rva_side[open_p + 1 : close_p])
                rva_side = _strip_outer_parens(re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", rva_side).strip())
                fld = _extract_obj_member(rva_side, obj_pat, allow_data_ptr=False)
                if fld == rva_field:
                    if (
                        not _is_null_or_zero_ptr_expr(base_side)
                        and _parse_int_const_token(base_side) is None
                        and re.fullmatch(
                            r"(?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)*",
                            base_side,
                        )
                    ):
                        return True
            return False

        if _check_direct_sum(s):
            return True
        if re.fullmatch(r"[A-Za-z_]\w*", s):
            loc_hit = _lookup_local_rhs(s, at_pos)
            if loc_hit is not None:
                return _check_direct_sum(loc_hit[1])
        return False

    def _validate_struct_wrapper_call(
        binding: Tuple[str, Optional[str], Optional[str], List[int], bool, Optional[str]],
        kind: str,
        args_with_pos: List[Tuple[str, int]],
        call_pos: int,
        prechecked_base_plus_rva: bool = False,
    ) -> None:
        obj_pat, tname, st_name, row_idxs, is_single_const_row, bind_err = binding
        call_loc = _pos_to_loc(call_pos)
        err_msg: Optional[str] = None
        err_loc: str = call_loc

        def _set_err(loc_s: str, msg_s: str) -> None:
            nonlocal err_msg, err_loc
            if err_msg is None:
                err_loc = loc_s
                err_msg = f"{loc_s}: {msg_s}"

        if bind_err is not None:
            err_msg = bind_err
            err_loc = bind_err.split(":", 2)[0] + ":" + bind_err.split(":", 2)[1] if ":" in bind_err else call_loc
        elif not tname or tname not in table_row_indices or not st_name or st_name not in struct_roles:
            _set_err(
                call_loc,
                f"{kind} struct call '{args_with_pos[0][0]}' does not resolve to a valid hook/patch table & struct",
            )

        roles = struct_roles.get(st_name or "")
        if err_msg is None and roles is not None:
            # 1. Validate arg0 (`name`): must access `<obj>.<name_field>`
            arg0_expr, arg0_pos = args_with_pos[0]
            fld0 = _extract_obj_member(arg0_expr, obj_pat, allow_data_ptr=False)
            if fld0 != roles.name_field:
                _set_err(
                    _pos_to_loc(arg0_pos),
                    f"{kind} call name argument '{arg0_expr}' must access '{st_name}::{roles.name_field}'",
                )

            # 2. Validate arg1 (`target`): must bind to `<base> + <obj>.<rva_field>`
            arg1_expr, arg1_pos = args_with_pos[1]
            assert roles.rva_field is not None
            if prechecked_base_plus_rva:
                rva_stripped = _strip_outer_parens(re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", arg1_expr.strip()))
                if _extract_obj_member(rva_stripped, obj_pat, allow_data_ptr=False) != roles.rva_field:
                    _set_err(
                        _pos_to_loc(arg1_pos),
                        f"{kind} call RVA argument '{arg1_expr}' must access '{st_name}::{roles.rva_field}'",
                    )
            elif not _is_valid_base_plus_obj_rva(arg1_expr, obj_pat, roles.rva_field, call_pos):
                _set_err(
                    _pos_to_loc(arg1_pos),
                    f"{kind} call target argument '{arg1_expr}' does not bind to '<base> + <row>.{roles.rva_field}'",
                )

            # 3. Validate row kind compatibility (never pass patch row to detour or detour row to patch)
            for r_i in row_idxs:
                r_kind = str(entries[r_i][3])
                if kind == "detour" and r_kind == "patch":
                    _set_err(
                        call_loc,
                        f"detour call binds to patch-marked table row '{entries[r_i][0]}' in '{tname}'",
                    )
                elif kind == "patch" and r_kind == "detour":
                    _set_err(
                        call_loc,
                        f"patch call binds to detour-marked table row '{entries[r_i][0]}' in '{tname}'",
                    )

            # 4. Validate detour / expected_sig / patch_bytes arguments
            if kind == "detour":
                det_expr, det_pos = args_with_pos[2]
                if _is_null_or_zero_ptr_expr(det_expr):
                    _set_err(_pos_to_loc(det_pos), f"detour call passes null detour function '{det_expr}'")
                else:
                    det_fld = _extract_obj_member(det_expr, obj_pat, allow_data_ptr=False)
                    if det_fld is not None and (
                        det_fld not in roles.extra_fields
                        or det_fld in (roles.name_field, roles.rva_field, roles.expected_sig_field, roles.len_field)
                    ):
                        _set_err(
                            _pos_to_loc(det_pos),
                            f"detour call passes invalid struct member '{det_expr}' as detour function",
                        )

                sig_expr, sig_pos = args_with_pos[4]
                sig_loc = _pos_to_loc(sig_pos)
                if _is_null_or_zero_ptr_expr(sig_expr) or _parse_int_const_token(_strip_outer_parens(sig_expr)) is not None:
                    _set_err(sig_loc, f"detour call passes null/integer expected signature '{sig_expr}'")
                else:
                    sig_fld = _extract_obj_member(sig_expr, obj_pat, allow_data_ptr=True)
                    if sig_fld is not None:
                        if sig_fld != roles.expected_sig_field:
                            _set_err(
                                sig_loc,
                                f"detour call expected_sig '{sig_expr}' accesses '{st_name}::{sig_fld}' "
                                f"instead of '{st_name}::{roles.expected_sig_field}'",
                            )
                    elif is_single_const_row and len(row_idxs) == 1:
                        qsym = _unwrap_array_ptr_ident(sig_expr)
                        hit_s = (
                            ns_idx.lookup(const_sigs_scoped, qsym, sig_pos)  # type: ignore[arg-type]
                            if (qsym is not None and ("::" in qsym or not _is_shadowed_by_param_or_ptr(qsym, sig_pos)))
                            else None
                        )
                        row_sig = entries[row_idxs[0]][2]
                        if hit_s is None or not isinstance(hit_s[2], (bytes, bytearray)):
                            _set_err(
                                sig_loc,
                                f"detour call passes unverified expected_sig '{sig_expr}' "
                                f"(expected '<row>.{roles.expected_sig_field}')",
                            )
                        elif (hit_s[0], hit_s[1]) in const_sig_dim_err_scoped:
                            _set_err(sig_loc, const_sig_dim_err_scoped[(hit_s[0], hit_s[1])])
                        elif row_sig is not None and bytes(hit_s[2]) != row_sig:
                            _set_err(
                                sig_loc,
                                f"detour call expected_sig '{sig_expr}' does not match table row "
                                f"'{entries[row_idxs[0]][0]}' expected signature bytes",
                            )
                    else:
                        _set_err(
                            sig_loc,
                            f"detour call expected_sig '{sig_expr}' must access '<row>.{roles.expected_sig_field}'",
                        )
            else:
                # `mts_apply_code_patch(name, target, expected_bytes, patch_bytes, patch_len)`
                exp_expr, exp_pos = args_with_pos[2]
                exp_loc = _pos_to_loc(exp_pos)
                if _is_null_or_zero_ptr_expr(exp_expr) or _parse_int_const_token(_strip_outer_parens(exp_expr)) is not None:
                    _set_err(exp_loc, f"patch call passes null/integer expected_bytes '{exp_expr}'")
                else:
                    exp_fld = _extract_obj_member(exp_expr, obj_pat, allow_data_ptr=True)
                    if exp_fld is not None:
                        if exp_fld != roles.expected_sig_field:
                            _set_err(
                                exp_loc,
                                f"patch call expected_bytes '{exp_expr}' accesses '{st_name}::{exp_fld}' "
                                f"instead of '{st_name}::{roles.expected_sig_field}'",
                            )
                    elif is_single_const_row and len(row_idxs) == 1:
                        qsym = _unwrap_array_ptr_ident(exp_expr)
                        hit_s = (
                            ns_idx.lookup(const_sigs_scoped, qsym, exp_pos)  # type: ignore[arg-type]
                            if (qsym is not None and ("::" in qsym or not _is_shadowed_by_param_or_ptr(qsym, exp_pos)))
                            else None
                        )
                        row_sig = entries[row_idxs[0]][2]
                        if hit_s is None or not isinstance(hit_s[2], (bytes, bytearray)):
                            _set_err(
                                exp_loc,
                                f"patch call passes unverified expected_bytes '{exp_expr}' "
                                f"(expected '<row>.{roles.expected_sig_field}')",
                            )
                        elif row_sig is not None and bytes(hit_s[2]) != row_sig:
                            _set_err(
                                exp_loc,
                                f"patch call expected_bytes '{exp_expr}' != table row '{entries[row_idxs[0]][0]}' bytes",
                            )
                    else:
                        _set_err(
                            exp_loc,
                            f"patch call expected_bytes '{exp_expr}' must access '<row>.{roles.expected_sig_field}'",
                        )

                pat_expr, pat_pos = args_with_pos[3]
                pat_loc = _pos_to_loc(pat_pos)
                if _is_null_or_zero_ptr_expr(pat_expr) or _parse_int_const_token(_strip_outer_parens(pat_expr)) is not None:
                    _set_err(pat_loc, f"patch call passes null/integer patch_bytes '{pat_expr}'")
                else:
                    pat_fld = _extract_obj_member(pat_expr, obj_pat, allow_data_ptr=True)
                    if pat_fld is not None:
                        if pat_fld == roles.expected_sig_field or pat_fld != roles.patch_field:
                            _set_err(
                                pat_loc,
                                f"patch call patch_bytes '{pat_expr}' accesses '{st_name}::{pat_fld}' "
                                f"(must access distinct verified patch field '{roles.patch_field}')",
                            )
                    else:
                        has_pbuf, plen, p_dim_err = _resolve_patch_buf_len(pat_expr, pat_pos)
                        if p_dim_err:
                            _set_err(pat_loc, f"patch call {p_dim_err}")
                        elif not has_pbuf or plen is None:
                            _set_err(pat_loc, f"patch call passes unverified patch_bytes buffer '{pat_expr}'")
                        else:
                            for r_i in row_idxs:
                                r_sig = entries[r_i][2]
                                if isinstance(r_sig, (bytes, bytearray)) and len(r_sig) != plen:
                                    _set_err(
                                        pat_loc,
                                        f"patch buffer '{pat_expr}' ({plen}B) != "
                                        f"table row '{entries[r_i][0]}' expected signature ({len(r_sig)}B)",
                                    )
                                    break

            # 5. Validate length argument (`sig_len` / `patch_len`)
            len_expr, len_pos = args_with_pos[5] if kind == "detour" else args_with_pos[4]
            len_loc = _pos_to_loc(len_pos)
            min_len = MIN_PATCH_SIG_LEN if kind == "patch" else MIN_DETOUR_SIG_LEN
            s_len = _strip_outer_parens(len_expr)

            len_fld = _extract_obj_member(s_len, obj_pat, allow_data_ptr=False)
            sz_fld: Optional[str] = None
            kw_m = re.match(r"^(sizeof|(?:(?:::)?std::)?size|_countof)\s*\(", s_len)
            if kw_m:
                open_p = s_len.find("(", kw_m.start())
                close_p = _find_exact_matching_delim(s_len, open_p, "(", ")")
                if close_p == len(s_len) - 1:
                    sz_fld = _extract_obj_member(s_len[open_p + 1 : close_p], obj_pat, allow_data_ptr=False)

            if len_fld is not None:
                if len_fld != roles.len_field or len_fld not in KNOWN_LEN_FIELD_NAMES:
                    _set_err(len_loc, f"{kind} call passes non-length struct member '{len_expr}'")
                elif not tname or not table_has_len_col.get(tname, False):
                    _set_err(
                        len_loc,
                        f"{kind} call passes '{len_expr}' but table '{tname}' has no verified length column",
                    )
            elif sz_fld is not None:
                arr_dim: Optional[int] = None
                if sz_fld == roles.expected_sig_field:
                    arr_dim = roles.expected_sig_array_dim
                elif kind == "patch" and sz_fld == roles.patch_field:
                    arr_dim = roles.patch_array_dim
                if arr_dim is None:
                    _set_err(
                        len_loc,
                        f"{kind} call uses '{len_expr}' on non-array or non-signature field '{st_name}::{sz_fld}'",
                    )
                elif arr_dim < min_len:
                    _set_err(
                        len_loc,
                        f"{kind} call array '{st_name}::{sz_fld}[{arr_dim}]' < {min_len}B minimum",
                    )
                else:
                    for r_i in row_idxs:
                        r_sig = entries[r_i][2]
                        if isinstance(r_sig, (bytes, bytearray)) and len(r_sig) != arr_dim:
                            _set_err(
                                len_loc,
                                f"{kind} call '{len_expr}' ({arr_dim}B) != row '{entries[r_i][0]}' ({len(r_sig)}B)",
                            )
                            break
            else:
                passed_len = _resolve_len_expr(len_expr, len_pos)
                if passed_len is None:
                    _set_err(len_loc, f"{kind} call has unparseable signature length expression '{len_expr}'")
                elif passed_len <= 0:
                    _set_err(
                        len_loc,
                        f"{kind} call passed zero/negative signature length {passed_len} (expr='{len_expr}')",
                    )
                elif passed_len < min_len:
                    _set_err(
                        len_loc,
                        f"{kind} call passed signature length {passed_len}B < {min_len}B minimum (expr='{len_expr}')",
                    )
                elif not row_idxs:
                    _set_err(len_loc, f"{kind} call passed length {passed_len} with 0 bound {kind} table rows")
                else:
                    for r_i in row_idxs:
                        r_sig = entries[r_i][2]
                        if isinstance(r_sig, (bytes, bytearray)) and len(r_sig) != passed_len:
                            _set_err(
                                len_loc,
                                f"{kind} call passed length {passed_len} (expr='{len_expr}') "
                                f"!= table row '{entries[r_i][0]}' signature length {len(r_sig)}B",
                            )
                            break

        if err_msg is not None:
            if row_idxs:
                for i in row_idxs:
                    bound_entry_indices.add(i)
                    if entries[i][5] is None:
                        entries[i][4] = err_loc
                        entries[i][5] = err_msg
            else:
                _record_entry(f"<invalid_{kind}_wrapper>", None, None, kind, err_loc, err_msg)
        else:
            for i in row_idxs:
                bound_entry_indices.add(i)
                if entries[i][3] == "table":
                    entries[i][3] = kind

    # Helper for checking non-null detour arguments forwarded through helper functions (e.g. `install_idx(0, fn, orig)`)
    def _check_helper_caller_detour_args(call_pos: int, det_expr: str) -> Optional[Tuple[str, str]]:
        h_info = _find_enclosing_helper_def(call_pos)
        if h_info is None:
            return None
        h_name, p_names, _, scan_s, scan_e = h_info
        s_det = _strip_outer_parens(det_expr)
        # Strip cast `reinterpret_cast<void*>(detour_fn)`
        rc_m = re.match(r"^(?:reinterpret_cast|static_cast)\s*<[^>]+>\s*\(", s_det)
        if rc_m:
            op = s_det.find("(", rc_m.start())
            cp = _find_exact_matching_delim(s_det, op, "(", ")")
            if cp == len(s_det) - 1:
                s_det = _strip_outer_parens(s_det[op + 1 : cp])
        if s_det not in p_names:
            return None
        det_p_idx = p_names.index(s_det)
        for _, h_arg_start, h_blob in _iter_balanced_calls_with_pos(
            clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
        ):
            h_args = _split_top_level_args_with_pos(h_blob, h_arg_start)
            if len(h_args) > det_p_idx and _is_null_or_zero_ptr_expr(h_args[det_p_idx][0]):
                loc_bad = _pos_to_loc(h_args[det_p_idx][1])
                return loc_bad, f"{loc_bad}: helper call to '{h_name}' passes null detour function"
        return None

    processed_helpers: Set[Tuple[str, int]] = set()

    def _handle_helper_wrapper_call(
        kind: str,
        args_with_pos: List[Tuple[str, int]],
        call_pos: int,
    ) -> None:
        call_loc = _pos_to_loc(call_pos)
        outer_fn_name, _, _ = _enclosing_fn_bounds(call_pos)
        helper_info = _find_enclosing_helper_def(call_pos)
        if helper_info is None:
            _record_entry(
                f"<unextracted_{kind}_wrapper>",
                None,
                None,
                kind,
                call_loc,
                f"{call_loc}: could not resolve enclosing helper for non-literal {kind} call",
            )
            return

        h_name, p_names, h_body_open, scan_s, scan_e = helper_info
        # Explicitly skip unit-test-only custom mock harness `init_opt_allocator_for_test`
        if outer_fn_name and outer_fn_name.endswith("_for_test"):
            all_test_calls = True
            saw_call = False
            for _, _, h_blob in _iter_balanced_calls_with_pos(
                clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
            ):
                h_args = _split_top_level_args(h_blob)
                if h_args:
                    saw_call = True
                    if not re.fullmatch(r'"test_[^"]+"', h_args[0].strip()):
                        all_test_calls = False
                        break
            if saw_call and all_test_calls:
                return

        name_arg = args_with_pos[0][0].strip()
        rva_arg = args_with_pos[1][0].strip()
        det_arg, det_pos = args_with_pos[2] if kind == "detour" else ("", call_pos)
        sig_arg, sig_pos_in_h = args_with_pos[4] if kind == "detour" else args_with_pos[2]
        patch_arg, patch_pos_in_h = args_with_pos[3] if kind == "patch" else ("", call_pos)
        len_arg, len_pos = args_with_pos[5] if kind == "detour" else args_with_pos[4]
        len_loc = _pos_to_loc(len_pos)

        def _direct_param_idx(expr_s: str) -> Optional[int]:
            s_clean = _strip_outer_parens(expr_s)
            return p_names.index(s_clean) if s_clean in p_names else None

        def _rva_param_idx(expr_s: str) -> Tuple[Optional[int], bool]:
            s_clean = _strip_outer_parens(expr_s)
            if s_clean in p_names:
                return p_names.index(s_clean), False
            parts = _split_top_level_plus(s_clean)
            if parts is not None and len(parts) == 2:
                rhs_p = _strip_outer_parens(parts[1])
                lhs_p = _strip_outer_parens(parts[0])
                if rhs_p in p_names and not _is_null_or_zero_ptr_expr(lhs_p):
                    return p_names.index(rhs_p), True
            if re.fullmatch(r"[A-Za-z_]\w*", s_clean):
                loc_hit = _lookup_local_rhs(s_clean, call_pos)
                if loc_hit is not None:
                    l_parts = _split_top_level_plus(loc_hit[1])
                    if l_parts is not None and len(l_parts) == 2:
                        rhs_p = _strip_outer_parens(l_parts[1])
                        lhs_p = _strip_outer_parens(l_parts[0])
                        if rhs_p in p_names and not _is_null_or_zero_ptr_expr(lhs_p):
                            return p_names.index(rhs_p), True
            return None, False

        name_idx = _direct_param_idx(name_arg)
        rva_idx, helper_adds_base = _rva_param_idx(rva_arg)
        sig_idx = _direct_param_idx(sig_arg)
        patch_idx = _direct_param_idx(patch_arg) if kind == "patch" else None
        len_idx = _direct_param_idx(len_arg)

        fixed_helper_len: Optional[int] = None
        helper_err: Optional[str] = None
        min_len = MIN_PATCH_SIG_LEN if kind == "patch" else MIN_DETOUR_SIG_LEN
        if kind == "detour" and _is_null_or_zero_ptr_expr(det_arg):
            helper_err = f"{_pos_to_loc(det_pos)}: detour helper '{h_name}' passes null detour function"
        if _is_null_or_zero_ptr_expr(sig_arg):
            helper_err = helper_err or (
                f"{_pos_to_loc(sig_pos_in_h)}: {kind} helper '{h_name}' passes null expected signature"
            )

        fixed_patch_buf: Tuple[bool, Optional[int], Optional[str], bool] = (False, None, None, False)
        if kind == "patch" and patch_idx is None:
            if _is_null_or_zero_ptr_expr(patch_arg):
                helper_err = helper_err or (
                    f"{_pos_to_loc(patch_pos_in_h)}: patch helper '{h_name}' passes null patch_bytes"
                )
            else:
                hp_ok, hp_len, hp_err = _resolve_patch_buf_len(patch_arg, call_pos)
                is_local_scratch = (
                    "::" not in _strip_outer_parens(patch_arg)
                    and _lookup_local_buf_len(_strip_outer_parens(patch_arg), call_pos)[0]
                )
                fixed_patch_buf = (hp_ok, hp_len, hp_err, is_local_scratch)

        if len_idx is None:
            fixed_helper_len = _resolve_len_expr(len_arg, len_pos)
            if fixed_helper_len is None:
                helper_err = helper_err or (
                    f"{len_loc}: {kind} helper '{h_name}' passes unparseable signature length expression '{len_arg}'"
                )
            elif fixed_helper_len <= 0:
                helper_err = helper_err or (
                    f"{len_loc}: {kind} helper '{h_name}' passes zero/negative signature length "
                    f"{fixed_helper_len} (expr='{len_arg}', expected >= {min_len}B)"
                )
            elif fixed_helper_len < min_len:
                helper_err = helper_err or (
                    f"{len_loc}: {kind} helper '{h_name}' passes signature length {fixed_helper_len}B "
                    f"< {min_len}B minimum (expr='{len_arg}')"
                )

        if name_idx is None or rva_idx is None or sig_idx is None:
            _record_entry(
                f"<unmapped_{kind}_helper:{h_name}>",
                None,
                None,
                kind,
                call_loc,
                helper_err
                or f"{call_loc}: {kind} helper '{h_name}' does not forward name/rva/sig parameters cleanly",
            )
            return

        h_key = (h_name, h_body_open)
        if h_key in processed_helpers:
            return
        processed_helpers.add(h_key)

        det_bad = _check_helper_caller_detour_args(call_pos, det_arg) if kind == "detour" else None
        if det_bad is not None and helper_err is None:
            helper_err = det_bad[1]

        saw_helper_call = False
        for h_call_pos, h_arg_start, h_blob in _iter_balanced_calls_with_pos(
            clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
        ):
            h_args = _split_top_level_args_with_pos(h_blob, h_arg_start)
            req_max = max(i for i in (name_idx, rva_idx, sig_idx, patch_idx, len_idx) if i is not None)
            if len(h_args) <= req_max:
                continue

            first_h_arg = h_args[name_idx][0].strip()
            lit_m = re.fullmatch(r'"([^"]+)"', first_h_arg)
            if not lit_m:
                # Check if helper is called with a struct/table row (e.g. `install_sched_patch(pd.name, pd.rva, ...)`)
                sub_bind = _resolve_obj_table_binding(first_h_arg, h_call_pos)
                if sub_bind is not None:
                    saw_helper_call = True
                    c_len_pair = h_args[len_idx] if len_idx is not None else (len_arg, len_pos)
                    if kind == "detour":
                        synth_args = [
                            h_args[name_idx],
                            h_args[rva_idx],
                            ("helper_detour_fn", h_call_pos),
                            ("helper_out_orig", h_call_pos),
                            h_args[sig_idx],
                            c_len_pair,
                        ]
                    else:
                        c_pat_pair = h_args[patch_idx] if patch_idx is not None else (patch_arg, patch_pos_in_h)
                        synth_args = [
                            h_args[name_idx],
                            h_args[rva_idx],
                            h_args[sig_idx],
                            c_pat_pair,
                            c_len_pair,
                        ]
                    _validate_struct_wrapper_call(
                        sub_bind,
                        kind,
                        synth_args,
                        h_call_pos,
                        prechecked_base_plus_rva=helper_adds_base,
                    )
                continue

            saw_helper_call = True
            site_name = lit_m.group(1)
            c_rva_expr, c_rva_pos = h_args[rva_idx]
            c_rva = _resolve_rva_at(c_rva_expr, h_call_pos, require_base_plus=not helper_adds_base)
            c_sig_expr, c_sig_pos = h_args[sig_idx]
            c_sig, c_sig_dim_err = _resolve_sig_at(c_sig_expr, c_sig_pos)

            if len_idx is not None:
                c_len_expr, c_len_pos = h_args[len_idx]
                c_len_loc = _pos_to_loc(c_len_pos)
                c_passed_len = _resolve_len_expr(c_len_expr, c_len_pos)
            else:
                c_len_expr = len_arg
                c_len_loc = len_loc
                c_passed_len = fixed_helper_len

            has_pbuf = False
            p_expr = ""
            plen: Optional[int] = None
            p_dim_err: Optional[str] = None
            allow_oversize = False
            if kind == "patch":
                if patch_idx is not None:
                    p_expr, p_pos = h_args[patch_idx]
                    has_pbuf, plen, p_dim_err = _resolve_patch_buf_len(p_expr, p_pos)
                else:
                    p_expr = patch_arg
                    has_pbuf, plen, p_dim_err, allow_oversize = fixed_patch_buf

            c_err: Optional[str] = helper_err
            c_err_loc = c_len_loc
            if c_err is None and c_rva is None:
                c_err_loc = _pos_to_loc(c_rva_pos)
                c_err = f"{c_err_loc}: {kind} '{site_name}' has unresolved or invalid target RVA '{c_rva_expr}'"
            if c_err is None and c_sig is None:
                c_err_loc = _pos_to_loc(c_sig_pos)
                c_err = f"{c_err_loc}: {kind} '{site_name}' has null or unresolved expected signature '{c_sig_expr}'"
            if c_err is None:
                c_err = _check_len_and_patch(
                    c_len_loc,
                    site_name,
                    kind,
                    c_sig,
                    c_sig_dim_err,
                    c_len_expr,
                    c_passed_len,
                    has_patch_buf=has_pbuf,
                    patch_expr=p_expr,
                    patch_len=plen,
                    patch_dim_err=p_dim_err,
                    allow_patch_buf_oversize=allow_oversize,
                    require_patch_buf=True,
                )
            e_idx = _record_entry(
                site_name,
                c_rva,
                c_sig,
                kind,
                c_err_loc if c_err else _pos_to_loc(h_call_pos),
                c_err,
                allow_rva_alias_merge=True,
            )
            bound_entry_indices.add(e_idx)

        if helper_err and not saw_helper_call:
            _record_entry(f"<invalid_{kind}_helper:{h_name}>", None, None, kind, len_loc, helper_err)

    # 2. Balanced calls to `mts_install_detour(name, target, detour, orig, expected_sig, sig_len)`
    saw_any_install_call = False
    for call_pos, arg_start, arg_blob in _iter_balanced_calls_with_pos(clean, r"\bmts_install_detour\s*\("):
        args_with_pos = _split_top_level_args_with_pos(arg_blob, arg_start)
        if not args_with_pos:
            continue
        first_arg = args_with_pos[0][0]
        if re.match(r"^(?:const\s+)?char\s*\*", first_arg):
            continue
        saw_any_install_call = True
        call_loc = _pos_to_loc(call_pos)
        if len(args_with_pos) != 6:
            bad_nm = first_arg.strip('"') or "<bad_arity_detour>"
            _record_entry(
                bad_nm,
                None,
                None,
                "detour",
                call_loc,
                f"{call_loc}: mts_install_detour('{bad_nm}') takes 6 arguments, got {len(args_with_pos)}",
            )
            continue

        lit_m = re.fullmatch(r'"([^"]+)"', first_arg)
        if lit_m:
            name = lit_m.group(1)
            rva_expr, rva_pos = args_with_pos[1]
            rva = _resolve_rva_at(rva_expr, call_pos, require_base_plus=True)
            det_expr, det_pos = args_with_pos[2]
            sig_expr, sig_pos = args_with_pos[4]
            sig, sig_dim_err = _resolve_sig_at(sig_expr, sig_pos)
            len_expr, len_pos = args_with_pos[5]
            len_loc = _pos_to_loc(len_pos)
            passed_len = _resolve_len_expr(len_expr, len_pos)

            err: Optional[str] = None
            err_loc = len_loc
            if rva is None:
                err_loc = _pos_to_loc(rva_pos)
                err = f"{err_loc}: detour '{name}' has unresolved or invalid target RVA '{rva_expr}'"
            elif _is_null_or_zero_ptr_expr(det_expr):
                err_loc = _pos_to_loc(det_pos)
                err = f"{err_loc}: detour '{name}' passes null detour function '{det_expr}'"
            elif sig is None:
                err_loc = _pos_to_loc(sig_pos)
                err = f"{err_loc}: detour '{name}' has null or unresolved expected signature '{sig_expr}'"
            else:
                err = _check_len_and_patch(len_loc, name, "detour", sig, sig_dim_err, len_expr, passed_len)
            e_idx = _record_entry(
                name,
                rva,
                sig,
                "detour",
                err_loc if err else call_loc,
                err,
                allow_rva_alias_merge=True,
            )
            bound_entry_indices.add(e_idx)
            continue

        st_bind = _resolve_obj_table_binding(first_arg, call_pos)
        if st_bind is not None:
            det_bad = _check_helper_caller_detour_args(call_pos, args_with_pos[2][0])
            _validate_struct_wrapper_call(st_bind, "detour", args_with_pos, call_pos)
            if det_bad is not None:
                for r_i in st_bind[3]:
                    if entries[r_i][5] is None:
                        entries[r_i][4] = det_bad[0]
                        entries[r_i][5] = det_bad[1]
        else:
            _handle_helper_wrapper_call("detour", args_with_pos, call_pos)

    # 3. Balanced calls to `mts_apply_code_patch(name, target, expected_bytes, patch_bytes, len)`
    for call_pos, arg_start, arg_blob in _iter_balanced_calls_with_pos(clean, r"\bmts_apply_code_patch\s*\("):
        args_with_pos = _split_top_level_args_with_pos(arg_blob, arg_start)
        if not args_with_pos:
            continue
        first_arg = args_with_pos[0][0]
        if re.match(r"^(?:const\s+)?char\s*\*", first_arg):
            continue
        saw_any_install_call = True
        call_loc = _pos_to_loc(call_pos)
        if len(args_with_pos) != 5:
            bad_nm = first_arg.strip('"') or "<bad_arity_patch>"
            _record_entry(
                bad_nm,
                None,
                None,
                "patch",
                call_loc,
                f"{call_loc}: mts_apply_code_patch('{bad_nm}') takes 5 arguments, got {len(args_with_pos)}",
            )
            continue

        lit_m = re.fullmatch(r'"([^"]+)"', first_arg)
        if lit_m:
            name = lit_m.group(1)
            rva_expr, rva_pos = args_with_pos[1]
            rva = _resolve_rva_at(rva_expr, call_pos, require_base_plus=True)
            sig_expr, sig_pos = args_with_pos[2]
            sig, sig_dim_err = _resolve_sig_at(sig_expr, sig_pos)
            patch_expr, patch_pos = args_with_pos[3]
            has_pbuf, plen, p_dim_err = _resolve_patch_buf_len(patch_expr, patch_pos)
            len_expr, len_pos = args_with_pos[4]
            len_loc = _pos_to_loc(len_pos)
            passed_len = _resolve_len_expr(len_expr, len_pos)

            err = None
            err_loc = len_loc
            if rva is None:
                err_loc = _pos_to_loc(rva_pos)
                err = f"{err_loc}: patch '{name}' has unresolved or invalid target RVA '{rva_expr}'"
            elif sig is None:
                err_loc = _pos_to_loc(sig_pos)
                err = f"{err_loc}: patch '{name}' has null or unresolved expected signature '{sig_expr}'"
            elif not has_pbuf or plen is None or p_dim_err:
                err_loc = _pos_to_loc(patch_pos)
                err = _check_len_and_patch(
                    err_loc,
                    name,
                    "patch",
                    sig,
                    sig_dim_err,
                    len_expr,
                    passed_len,
                    has_patch_buf=has_pbuf,
                    patch_expr=patch_expr,
                    patch_len=plen,
                    patch_dim_err=p_dim_err,
                    require_patch_buf=True,
                )
            else:
                err = _check_len_and_patch(
                    len_loc,
                    name,
                    "patch",
                    sig,
                    sig_dim_err,
                    len_expr,
                    passed_len,
                    has_patch_buf=has_pbuf,
                    patch_expr=patch_expr,
                    patch_len=plen,
                    patch_dim_err=p_dim_err,
                    require_patch_buf=True,
                )
            e_idx = _record_entry(
                name,
                rva,
                sig,
                "patch",
                err_loc if err else call_loc,
                err,
                allow_rva_alias_merge=True,
            )
            bound_entry_indices.add(e_idx)
            continue

        st_bind = _resolve_obj_table_binding(first_arg, call_pos)
        if st_bind is not None:
            _validate_struct_wrapper_call(st_bind, "patch", args_with_pos, call_pos)
        else:
            _handle_helper_wrapper_call("patch", args_with_pos, call_pos)

    # 4. Enforce 100% table-row-to-install-call binding (orphan/uncalled table rows FAIL CLOSED!)
    for tname, t_rows in table_row_indices.items():
        for r_idx in t_rows:
            if r_idx not in bound_entry_indices:
                if entries[r_idx][5] is None:
                    r_loc = str(entries[r_idx][4])
                    r_nm = str(entries[r_idx][0])
                    entries[r_idx][5] = (
                        f"{r_loc}: table row '{r_nm}' in '{tname}' is never passed to any valid detour/patch install call"
                    )

    if saw_any_install_call and not entries:
        entries.append(
            [
                "<unextracted_hook_wrapper>",
                None,
                None,
                "detour",
                f"{cpp_base}:1",
                f"{cpp_base}:1: module calls mts_install_detour/mts_apply_code_patch but 0 sites were extracted",
            ]
        )

    if sdk_error:
        entries.append(["<sdk_interface>", None, None, "detour", sdk_error.loc, str(sdk_error)])

    return [
        (
            str(e[0]),
            e[1] if isinstance(e[1], int) else None,
            bytes(e[2]) if isinstance(e[2], (bytes, bytearray)) else None,
            str(e[3]),
            str(e[4]),
            str(e[5]) if e[5] is not None else None,
        )
        for e in entries
    ]


def extract_opt_module_hooks(
    src_path: str,
) -> List[Tuple[str, Optional[int], Optional[bytes], str]]:
    """
    Extract `(name, rva, sig_bytes, kind)` from `opt_*.cpp` (+ sibling `opt_*.h`) for static verification.
    Fail-closed: any signature length / patch buffer mismatch or unparseable length expression
    invalidates `sig_bytes` to `None` so callers checking 4-tuples also fail closed immediately.
    """
    detailed = extract_opt_module_hooks_detailed(src_path)
    return [
        (name, rva, (None if err is not None else sig), kind)
        for name, rva, sig, kind, _loc, err in detailed
    ]


def detect_exe_target(pe: pefile.PE) -> str:
    """
    Strictly classify known Stellaris PE64 executables (matching mt/src/target_detect.cpp).
    Returns '3.14', '4.6.2', or 'unsupported' (never defaults unknown binaries to '4.6.2').
    """
    if (
        pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_AMD64
        or pe.OPTIONAL_HEADER.Magic != PE32_PLUS_MAGIC
    ):
        return "unsupported"

    ts = pe.FILE_HEADER.TimeDateStamp
    sz = pe.OPTIONAL_HEADER.SizeOfImage
    if ts == V314_TIMESTAMP and sz == V314_SIZE_OF_IMAGE:
        try:
            sig = pe.get_data(V314_ADVANCE_TICK_RVA, len(V314_ADVANCE_TICK_SIG))
            if sig == V314_ADVANCE_TICK_SIG:
                return "3.14"
        except Exception:
            return "unsupported"

    if ts == V462_TIMESTAMP and sz == V462_SIZE_OF_IMAGE:
        try:
            sig = pe.get_data(V462_ADVANCE_TICK_RVA, len(V462_ADVANCE_TICK_SIG))
            if sig == V462_ADVANCE_TICK_SIG:
                return "4.6.2"
        except Exception:
            return "unsupported"

    return "unsupported"


def verify_built_dll_bytes(
    raw_bytes: bytes,
    label_path: str,
    def_specs: List[Tuple[str, int, str]],
    quiet: bool = False,
) -> int:
    """
    Validate PE64 structure, static .tls size, normal/delay/bound imports, and all 17
    version.dll proxy exports (name, ordinal @1..@17, and exact forwarder target).
    Returns the number of verification errors (0 == pass).
    """
    if pefile is None:
        if not quiet:
            print("  [FAIL] Python package 'pefile' is required for PE64 DLL verification")
        return 1
    errors = 0
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    if not quiet:
        print(f"  DLL Path   : {label_path}")
        print(f"  DLL SHA256 : {sha256_hex}")
        print(f"  File size  : {len(raw_bytes):,} bytes")

    try:
        dll = pefile.PE(data=raw_bytes, fast_load=True)
        dll.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            ]
        )
    except Exception as exc:
        if not quiet:
            print(f"  [FAIL] Not a valid PE image ({label_path}): {exc}")
        return 1

    machine = dll.FILE_HEADER.Machine
    magic = dll.OPTIONAL_HEADER.Magic
    is_dll = bool(dll.FILE_HEADER.Characteristics & IMAGE_FILE_DLL)
    if not quiet:
        print(f"  Machine    : 0x{machine:04x} (expected 0x8664 AMD64), Magic=0x{magic:03x}, IsDLL={is_dll}")

    if machine != IMAGE_FILE_MACHINE_AMD64:
        if not quiet:
            print(f"  [FAIL] Expected AMD64 Machine 0x8664, got 0x{machine:04x}")
        errors += 1
    if magic != PE32_PLUS_MAGIC:
        if not quiet:
            print(f"  [FAIL] Expected PE32+ OptionalHeader.Magic 0x20b, got 0x{magic:03x}")
        errors += 1
    if not is_dll:
        if not quiet:
            print("  [FAIL] IMAGE_FILE_DLL (0x2000) characteristic flag is NOT set")
        errors += 1

    # Static .tls template check (< 8 KiB/thread invariant for 16 GB RAM + heavy modpacks)
    tls_bytes = 0
    if hasattr(dll, "DIRECTORY_ENTRY_TLS") and dll.DIRECTORY_ENTRY_TLS is not None:
        ts = dll.DIRECTORY_ENTRY_TLS.struct
        if ts.EndAddressOfRawData >= ts.StartAddressOfRawData:
            tls_bytes = int(ts.EndAddressOfRawData - ts.StartAddressOfRawData)
    if not quiet:
        print(f"  Static TLS : {tls_bytes} bytes/thread (budget < {MAX_DLL_STATIC_TLS_BYTES} B)")
    if tls_bytes >= MAX_DLL_STATIC_TLS_BYTES:
        if not quiet:
            print(f"  [FAIL] Static PE .tls template ({tls_bytes} B) exceeds {MAX_DLL_STATIC_TLS_BYTES} B budget")
        errors += 1

    # Normal, delay-load, and bound imports
    imports = [imp.dll.decode("utf-8", errors="replace") for imp in getattr(dll, "DIRECTORY_ENTRY_IMPORT", [])]
    delay_imports = [
        imp.dll.decode("utf-8", errors="replace") for imp in getattr(dll, "DIRECTORY_ENTRY_DELAY_IMPORT", [])
    ]
    bound_imports = [
        imp.name.decode("utf-8", errors="replace") for imp in getattr(dll, "DIRECTORY_ENTRY_BOUND_IMPORT", [])
    ]
    if not quiet:
        print(f"  Imports ({len(imports)}): {imports} | DelayImports ({len(delay_imports)}): {delay_imports}")

    if not imports:
        if not quiet:
            print("  [FAIL] Import table is unexpectedly empty")
        errors += 1

    extra_imports = [i for i in imports if i.upper() not in ALLOWED_IMPORTS]
    if extra_imports:
        if not quiet:
            print(f"  [FAIL] Disallowed DLL import(s): {extra_imports}")
        errors += 1
    if delay_imports:
        if not quiet:
            print(f"  [FAIL] Unexpected delay-load DLL import(s): {delay_imports}")
        errors += 1
    extra_bound = [i for i in bound_imports if i.upper() not in ALLOWED_IMPORTS]
    if extra_bound:
        if not quiet:
            print(f"  [FAIL] Disallowed bound DLL import(s): {extra_bound}")
        errors += 1
    if not extra_imports and not delay_imports and not extra_bound and imports:
        if not quiet:
            print("  [PASS] Normal, delay-load, and bound imports strictly within KERNEL32/USER32/ADVAPI32")

    # Export table verification against version_proxy.def (+ System32\version.dll when available)
    if not hasattr(dll, "DIRECTORY_ENTRY_EXPORT") or dll.DIRECTORY_ENTRY_EXPORT is None:
        if not quiet:
            print("  [FAIL] Missing IMAGE_DIRECTORY_ENTRY_EXPORT")
        return errors + 1

    if os.path.isfile(SYS_VERSION_DLL):
        sys_ver = pefile.PE(SYS_VERSION_DLL, fast_load=True)
        sys_ver.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        sys_names = sorted(e.name.decode() for e in sys_ver.DIRECTORY_ENTRY_EXPORT.symbols if e.name)
        def_names = sorted(name for name, _, _ in def_specs)
        if sys_names != def_names:
            if not quiet:
                print(f"  [FAIL] version_proxy.def export set {def_names} != System32\\version.dll {sys_names}")
            errors += 1

    raw_symbols = dll.DIRECTORY_ENTRY_EXPORT.symbols
    if len(raw_symbols) != len(def_specs):
        if not quiet:
            print(f"  [FAIL] Expected {len(def_specs)} total export entries, got {len(raw_symbols)}")
        errors += 1

    dll_exports: Dict[str, Tuple[int, Optional[str]]] = {}
    for sym in raw_symbols:
        if not sym.name:
            if not quiet:
                print(f"  [FAIL] Unnamed export at ordinal {sym.ordinal}")
            errors += 1
            continue
        sym_name = sym.name.decode("utf-8", errors="replace")
        fwd = sym.forwarder.decode("utf-8", errors="replace") if sym.forwarder else None
        if sym_name in dll_exports:
            if not quiet:
                print(f"  [FAIL] Duplicate export symbol: {sym_name}")
            errors += 1
        dll_exports[sym_name] = (sym.ordinal, fwd)

    for exp_name, exp_ord, exp_fwd in def_specs:
        if exp_name not in dll_exports:
            if not quiet:
                print(f"  [FAIL] Missing export: {exp_name} (@{exp_ord})")
            errors += 1
            continue
        actual_ord, actual_fwd = dll_exports[exp_name]
        if actual_ord != exp_ord:
            if not quiet:
                print(f"  [FAIL] Ordinal mismatch for {exp_name}: expected @{exp_ord}, got @{actual_ord}")
            errors += 1
        if not actual_fwd:
            if not quiet:
                print(f"  [FAIL] Export {exp_name} (@{actual_ord}) is NOT a forwarder (expected {exp_fwd})")
            errors += 1
            continue

        # Normalize slash separators, compare module prefix case-insensitively and target symbol case-sensitively
        exp_mod, _, exp_sym = exp_fwd.replace("/", "\\").rpartition(".")
        act_mod, dot, act_sym = actual_fwd.replace("/", "\\").rpartition(".")
        if not dot or act_mod.lower() != exp_mod.lower() or act_sym != exp_sym:
            if not quiet:
                print(
                    f"  [FAIL] Forwarder target mismatch for {exp_name} (@{actual_ord}): "
                    f"expected '{exp_fwd}', got '{actual_fwd}'"
                )
            errors += 1

    extra_exports = sorted(set(dll_exports.keys()) - {n for n, _, _ in def_specs})
    if extra_exports:
        if not quiet:
            print(f"  [FAIL] Unexpected extra export(s): {extra_exports}")
        errors += 1

    if errors == 0 and not quiet:
        print(
            f"  [PASS] All {len(def_specs)}/{len(def_specs)} System32\\version.dll proxy exports "
            "(names, ordinals @1..@17, and exact forwarder targets) verified"
        )
    return errors


def verify_built_dll_file(dll_path: str, run_negative_selftest: bool = False) -> int:
    abs_dll = os.path.abspath(dll_path)
    print(f"\n=== PE64 Export/Import/Forwarder Verification of {abs_dll} ===")
    if not os.path.isfile(abs_dll):
        print(f"  [FAIL] Built DLL file not found: {abs_dll}")
        return 1

    def_specs = parse_version_proxy_def(VERSION_PROXY_DEF)
    with open(abs_dll, "rb") as f:
        raw_bytes = f.read()

    errors = verify_built_dll_bytes(raw_bytes, abs_dll, def_specs, quiet=False)
    if errors == 0 and run_negative_selftest:
        # Negative self-test 1: non-PE text payload MUST fail
        if verify_built_dll_bytes(b"MIT License - not a PE binary", "<negative:non-pe>", def_specs, quiet=True) == 0:
            print("  [FAIL] Negative self-test failed: non-PE payload unexpectedly passed!")
            errors += 1

        # Negative self-test 2: keep all 17 export names & ordinals, corrupt 1 forwarder target byte
        needle = b"version.VerQueryValueW\x00"
        corrupted_target = b"version.VerQueryValueA\x00"
        idx = raw_bytes.find(needle)
        if idx < 0:
            print("  [FAIL] Negative self-test could not locate forwarder string 'version.VerQueryValueW' in DLL")
            errors += 1
        else:
            mutated = raw_bytes[:idx] + corrupted_target + raw_bytes[idx + len(needle) :]
            if verify_built_dll_bytes(mutated, "<negative:corrupted-forwarder>", def_specs, quiet=True) == 0:
                print("  [FAIL] Negative self-test failed: corrupted forwarder target unexpectedly passed!")
                errors += 1
            else:
                print("  [PASS] Negative PE self-test: non-PE file and 1-byte forwarder target mutation both rejected")
    return errors


def verify_source_hook_contracts(quiet: bool = False) -> int:
    """
    Source-only static audit of all `4.6.2` and `3.14` optimization modules (requires NO stellaris.exe):
      - Verifies 0 unresolved RVAs or signatures (`rva is not None`, `sig is not None`)
      - Verifies signature lengths (`>= 12B` for detours, `>= 4B` for patches)
      - Verifies cross-module RVA uniqueness per target
      - Verifies module and target site counts against the configured floors
    """
    errors = 0
    for target in ("4.6.2", "3.14"):
        opt_files = win64_opt_files(target)
        per_mod_counts: Dict[str, int] = {}
        rva_owners: Dict[int, Tuple[str, str]] = {}
        total_sites = 0
        for src_path in opt_files:
            mod_name = os.path.basename(src_path)
            sites = extract_opt_module_hooks_detailed(src_path)
            per_mod_counts[mod_name] = len(sites)
            for name, rva, sig, kind, site_loc, detail_err in sites:
                total_sites += 1
                inv_ok, inv_err = validate_site_signature_invariant(
                    mod_name, name, rva, sig, kind, detail_error=detail_err, site_loc=site_loc
                )
                if not inv_ok:
                    if not quiet:
                        print(f"  [FAIL] {inv_err}")
                    errors += 1
                    continue
                assert rva is not None
                if rva in rva_owners and rva_owners[rva][0] != mod_name:
                    prev_mod, prev_name = rva_owners[rva]
                    if not quiet:
                        print(
                            f"  [FAIL] Source RVA COLLISION ({target}) 0x{rva:08x}: "
                            f"{mod_name}:{name} collides with {prev_mod}:{prev_name}"
                        )
                    errors += 1
                else:
                    rva_owners[rva] = (mod_name, name)
        errors += validate_target_site_count_floors(target, per_mod_counts, total_sites, quiet=quiet)
        if not quiet and errors == 0:
            print(
                f"  [PASS] Source hook contract ({target}): {total_sites} verified site(s) across "
                f"{len(opt_files)} module(s) (>= {EXPECTED_MIN_TOTAL_OPT_SITES[target]} floor, 0 unresolved/short sigs)"
            )
    return errors


def verify_abi_target_identity(
    target_key: str,
    abi_dir: str = str(DEFAULT_ABI_DIR),
    src_dir: Optional[str] = None,
    quiet: bool = False,
) -> Tuple[Optional[TargetSpec], int]:
    """
    Fail-closed ABI manifest & PE64 binary_identity cross-check against `KNOWN_TARGETS`.
    """
    eff_src = src_dir if src_dir is not None else os.path.join(ROOT, "src")
    try:
        cli_target = resolve_cli_target_name(target_key)
        tspec = load_required_target_spec(cli_target, abi_dir=abi_dir, src_dir=eff_src)
        pe_id = parse_pe64_identity_from_spec(tspec)
    except AbiVerificationError as exc:
        if not quiet:
            for msg in exc.errors:
                print(f"  [FAIL] ABI manifest verification failed ({target_key}): {msg}")
        return None, 1

    known = KNOWN_TARGETS.get(cli_target)
    if known is None:
        if not quiet:
            print(f"  [FAIL] Unsupported Win64 target '{cli_target}' for KNOWN_TARGETS identity check")
        return None, 1

    mismatches: List[str] = []
    if tspec.target_id != known["target_id"]:
        mismatches.append(f"target_id '{tspec.target_id}' != '{known['target_id']}'")
    if pe_id.machine != IMAGE_FILE_MACHINE_AMD64:
        mismatches.append(f"machine 0x{pe_id.machine:04x} != 0x{IMAGE_FILE_MACHINE_AMD64:04x}")
    if pe_id.magic != PE32_PLUS_MAGIC:
        mismatches.append(f"magic 0x{pe_id.magic:04x} != 0x{PE32_PLUS_MAGIC:04x}")
    if pe_id.time_date_stamp != known["time_date_stamp"]:
        mismatches.append(
            f"time_date_stamp 0x{pe_id.time_date_stamp:08x} != 0x{int(known['time_date_stamp']):08x}"
        )
    if pe_id.size_of_image != known["size_of_image"]:
        mismatches.append(
            f"size_of_image 0x{pe_id.size_of_image:08x} != 0x{int(known['size_of_image']):08x}"
        )
    if pe_id.image_base != known["image_base"]:
        mismatches.append(f"image_base 0x{pe_id.image_base:x} != 0x{int(known['image_base']):x}")
    if pe_id.anchor_rva != known["anchor_rva"]:
        mismatches.append(f"anchor_rva 0x{pe_id.anchor_rva:08x} != 0x{int(known['anchor_rva']):08x}")
    if pe_id.anchor_sig_bytes != known["anchor_sig"]:
        mismatches.append(
            f"anchor_sig_hex '{pe_id.anchor_sig_hex}' != '{bytes(known['anchor_sig']).hex()}'"
        )

    if mismatches:
        if not quiet:
            print(
                f"  [FAIL] ABI target.json binary_identity drift for {tspec.target_id}: "
                + "; ".join(mismatches)
            )
        return None, 1

    if not quiet:
        verified_cnt = sum(1 for r in tspec.records.values() if r.status == "verified")
        print(
            f"  [PASS] ABI manifest & PE64 identity verified ({tspec.target_id}: "
            f"ts=0x{pe_id.time_date_stamp:08x}, size=0x{pe_id.size_of_image:08x}, "
            f"anchor=0x{pe_id.anchor_rva:08x}, verified_layouts={verified_cnt})"
        )
    return tspec, 0


def _resolve_site_loc_file_and_line(site_loc: str, src_path: str, repo_root: str = REPO_ROOT) -> Tuple[str, int]:
    src_dir = os.path.dirname(os.path.abspath(src_path))
    if ":" in site_loc:
        fname_part, ln_part = site_loc.rsplit(":", 1)
        cand_path = os.path.join(src_dir, os.path.basename(fname_part))
        if not os.path.isfile(cand_path):
            cand_path = src_path
        try:
            ln_val = max(1, int(ln_part))
        except ValueError:
            ln_val = 1
        return normalize_repo_rel_path(cand_path, repo_root=repo_root), ln_val
    return normalize_repo_rel_path(src_path, repo_root=repo_root), 1


def win64_opt_files(target_cli: str, mt_root: str = ROOT) -> List[str]:
    """List modules for the source, PE and Clang reconciliation checks."""
    if target_cli == "3.14":
        return sorted(
            p
            for p in glob.glob(os.path.join(mt_root, "src", "v314", "*.cpp"))
            if os.path.basename(p) != "v314_dispatch.cpp"
        )
    # The RV2 bridges also install hooks. Include them in the same collision
    # and signature audit as the top-level modules on the 9281 target.
    return sorted(
        glob.glob(os.path.join(mt_root, "src", "opt_*.cpp"))
        + glob.glob(os.path.join(mt_root, "src", "render_v2", "bridge", "*.cpp"))
    )


def collect_win64_target_hook_records(
    target_key: str,
    mt_root: str = ROOT,
    quiet: bool = True,
) -> Tuple[List[HookPatchSiteRecord], Dict[str, int], List[str], int]:
    """
    Extract canonical `HookPatchSiteRecord` entries for a Win64 target (`4.6.2` or `3.14`),
    performing full static signature, RVA collision, byte-range overlap, and site-floor checks.
    """
    cli_target = resolve_cli_target_name(target_key)
    target_id = resolve_target_id(cli_target)
    repo_root = os.path.dirname(os.path.abspath(mt_root))
    opt_files = win64_opt_files(cli_target, mt_root=mt_root)

    records: List[HookPatchSiteRecord] = []
    per_mod_counts: Dict[str, int] = {}
    error_msgs: List[str] = []
    errors = 0
    rva_owners: Dict[int, Tuple[str, str]] = {}
    opt_ranges: List[Tuple[int, int, str, str]] = []
    total_sites = 0

    for src_path in opt_files:
        mod_file = os.path.basename(src_path)
        mod_stem = normalize_module_name(src_path)
        sites = extract_opt_module_hooks_detailed(src_path)
        per_mod_counts[mod_file] = len(sites)
        if not quiet:
            print(f"  Module {mod_file}: discovered {len(sites)} verified hook/patch site(s)")

        for name, rva, sig, kind, site_loc, detail_err in sites:
            total_sites += 1
            norm_kind = "patch" if kind == "patch" else "detour"
            rel_file, line_no = _resolve_site_loc_file_and_line(site_loc, src_path, repo_root=repo_root)
            inv_ok, inv_err = validate_site_signature_invariant(
                mod_file, name, rva, sig, kind, detail_error=detail_err, site_loc=site_loc
            )
            site_diag = ""
            site_ok = inv_ok
            if not inv_ok:
                site_diag = sanitize_diagnostic_paths(inv_err or "signature invariant failed", repo_root=repo_root)
                error_msgs.append(site_diag)
                if not quiet:
                    print(f"  [FAIL] {inv_err}")
                errors += 1
            else:
                assert rva is not None
                if rva in rva_owners and rva_owners[rva][0] != mod_file:
                    prev_mod, prev_name = rva_owners[rva]
                    col_msg = (
                        f"Source RVA COLLISION ({cli_target}) 0x{rva:08x}: "
                        f"{mod_file}:{name} collides with {prev_mod}:{prev_name}"
                    )
                    site_ok = False
                    site_diag = col_msg
                    error_msgs.append(col_msg)
                    if not quiet:
                        print(f"  [FAIL] {col_msg}")
                    errors += 1
                else:
                    rva_owners[rva] = (mod_file, name)

                site_span = len(sig) if (norm_kind == "patch" and sig is not None) else 5
                r_end = rva + site_span
                for p_start, p_end, p_mod, p_name in opt_ranges:
                    if p_mod != mod_file and rva < p_end and p_start < r_end and rva != p_start:
                        ov_msg = (
                            f"BYTE-RANGE OVERLAP ({cli_target}): {mod_file}:{name} [0x{rva:08x}, 0x{r_end:08x}) "
                            f"overlaps {p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                        )
                        site_ok = False
                        site_diag = site_diag or ov_msg
                        error_msgs.append(ov_msg)
                        if not quiet:
                            print(f"  [FAIL] {ov_msg}")
                        errors += 1
                opt_ranges.append((rva, r_end, mod_file, name))

            records.append(
                HookPatchSiteRecord(
                    target_id=target_id,
                    module=mod_stem,
                    file=rel_file,
                    line=line_no,
                    site_name=name,
                    kind=norm_kind,
                    rva=rva,
                    rva_hex=f"0x{rva:08x}" if rva is not None else None,
                    expected_sig_hex=sig.hex() if sig is not None else None,
                    expected_sig_len=len(sig) if sig is not None else None,
                    evidence_basis="legacy_regex",
                    status="verified" if site_ok else "failed",
                    diagnostic=site_diag,
                    passed_len=len(sig) if (sig is not None and inv_ok) else None,
                )
            )

    floor_errs = validate_target_site_count_floors(cli_target, per_mod_counts, total_sites, quiet=quiet)
    if floor_errs:
        errors += floor_errs
        error_msgs.append(f"Target {cli_target} failed site-count floor validation ({floor_errs} error(s))")
    return records, per_mod_counts, error_msgs, errors


def verify_source_only_target(
    target_key: str,
    abi_dir: str = str(DEFAULT_ABI_DIR),
    export_records_json: Optional[str] = None,
) -> Tuple[Optional[LegacyTargetExtractionReport], int]:
    """
    Full source-only verification for a single Win64 target (`4.6.2` or `3.14`) without `stellaris.exe`.
    """
    cli_target = resolve_cli_target_name(target_key)
    print(f"=== [1] Source-Only ABI Manifest & Probe Table Audit (target={cli_target}) ===")
    tspec, abi_errs = verify_abi_target_identity(cli_target, abi_dir=abi_dir, quiet=False)
    if tspec is None or abi_errs != 0:
        return None, max(1, abi_errs)

    errors = 0
    report_errors: List[str] = []
    known = KNOWN_TARGETS[cli_target]
    hook_table_src = V314_DISPATCH_CPP if cli_target == "3.14" else DLLMAIN_CPP

    probe_hooks = parse_probe_hook_table(hook_table_src)
    inner_names = [name for name, _, flags_expr, _ in probe_hooks if "kHookFlagInner" in flags_expr]
    expected_inner = [
        "CModifierNodeManager::Update",
        "CCombatSerial",
        "ShipMicroSerial",
        "CMissile::MicroUpdateSerial",
        "ShipDailyRegen",
    ]
    if inner_names == expected_inner and len(probe_hooks) - len(inner_names) == 18:
        print(f"  [PASS] MTS_SKIP_INNER_HOOKS partition: 5 inner / 18 outer ({inner_names})")
    else:
        msg = f"Unexpected inner hook partition: {inner_names} (total={len(probe_hooks)})"
        print(f"  [FAIL] {msg}")
        report_errors.append(msg)
        errors += 1

    if not probe_hooks or probe_hooks[0][0] != "AdvanceTick" or "kHookFlagAdvanceTick" not in probe_hooks[0][2]:
        msg = "Probe hook index 0 must be AdvanceTick with kHookFlagAdvanceTick"
        print(f"  [FAIL] {msg}")
        report_errors.append(msg)
        errors += 1
    else:
        adv_rva = probe_hooks[0][1]
        adv_sig = probe_hooks[0][3]
        if adv_rva != known["anchor_rva"] or adv_sig != known["anchor_sig"]:
            msg = (
                f"Probe AdvanceTick (0x{adv_rva:08x}, {adv_sig.hex()}) != "
                f"ABI anchor (0x{int(known['anchor_rva']):08x}, {bytes(known['anchor_sig']).hex()})"
            )
            print(f"  [FAIL] {msg}")
            report_errors.append(msg)
            errors += 1

    seen_probe_rvas: Dict[int, str] = {}
    for p_name, p_rva, _, p_sig in probe_hooks:
        if len(p_sig) < MIN_DETOUR_SIG_LEN or not (MIN_VALID_PE_RVA <= p_rva < MAX_VALID_PE_RVA):
            msg = f"Probe hook {p_name} @ 0x{p_rva:08x} failed static RVA/12B signature check"
            print(f"  [FAIL] {msg}")
            report_errors.append(msg)
            errors += 1
        elif p_rva in seen_probe_rvas:
            msg = f"Duplicate probe hook RVA 0x{p_rva:08x}: {p_name} vs {seen_probe_rvas[p_rva]}"
            print(f"  [FAIL] {msg}")
            report_errors.append(msg)
            errors += 1
        else:
            seen_probe_rvas[p_rva] = p_name
    print(f"  [PASS] Statically verified {len(probe_hooks)} probe hooks in {os.path.relpath(hook_table_src, ROOT)}")

    print(f"\n=== [2] Optimization Module RVA, Signature & Collision Audit (target={cli_target}) ===")
    records, per_mod_counts, rec_err_msgs, rec_errs = collect_win64_target_hook_records(
        cli_target, mt_root=ROOT, quiet=False
    )
    errors += rec_errs
    report_errors.extend(rec_err_msgs)
    print(
        f"  Total opt module hook/patch sites statically checked: {len(records)} "
        f"(floor >= {EXPECTED_MIN_TOTAL_OPT_SITES.get(cli_target, 1)}; source-only mode)"
    )

    report = build_legacy_extraction_report(
        tspec,
        records,
        tool="verify_all.py",
        verification_mode="source_only",
        binary_verified=False,
        per_module_counts=per_mod_counts,
        errors=report_errors,
        repo_root=REPO_ROOT,
    )
    if export_records_json:
        write_legacy_extraction_report(export_records_json, report)
        print(
            f"  [PASS] Exported {report.total_sites} {report.target_id} hook/patch record(s) to {export_records_json}"
        )
    return report, errors


def run_hook_signature_negative_selftests(abi_dir: str = str(DEFAULT_ABI_DIR)) -> int:
    """
    Exercise fail-closed signature, length, unresolved symbolic constant, and site-count floor
    guards without requiring `stellaris.exe` (safe on hosted CI runners).
    """
    print("\n=== Hook & Signature Fail-Closed Negative Self-Tests ===")
    errors = 0

    # 1. `sig=None` detour MUST fail
    ok, _ = validate_site_signature_invariant("opt_test.cpp", "NullSigDetour", 0x002EE290, None, "detour")
    if ok:
        print("  [FAIL] Negative self-test failed: sig=None detour unexpectedly passed!")
        errors += 1

    # 2. `sig=None` patch MUST fail
    ok, _ = validate_site_signature_invariant("opt_test.cpp", "NullSigPatch", 0x002F00CC, None, "patch")
    if ok:
        print("  [FAIL] Negative self-test failed: sig=None patch unexpectedly passed!")
        errors += 1

    # 3. `<12B` detour signature (both 'detour' and 'table' kinds) MUST fail
    for det_kind in ("detour", "table"):
        ok, _ = validate_site_signature_invariant(
            "opt_test.cpp", "Short8ByteDetour", 0x002EE290, bytes([0x48] * 8), det_kind
        )
        if ok:
            print(f"  [FAIL] Negative self-test failed: 8-byte {det_kind} signature (<12B) unexpectedly passed!")
            errors += 1

    # 4. `<5B` patch signature MUST fail (Win64 patch contract >= 5B)
    for short_patch_len in (3, 4):
        ok, _ = validate_site_signature_invariant(
            "opt_test.cpp",
            f"Tiny{short_patch_len}BytePatch",
            0x002F00CC,
            bytes([0x90] * short_patch_len),
            "patch",
        )
        if ok:
            print(
                f"  [FAIL] Negative self-test failed: {short_patch_len}-byte patch signature (<5B) unexpectedly passed!"
            )
            errors += 1

    # 4b. Direct unit tests for strict C++20 integer literals (`_parse_int_const_token`) & `_strip_outer_parens`
    int_lit_cases: List[Tuple[str, Optional[int]]] = [
        ("12", 12),
        ("12u", 12),
        ("12ULL", 12),
        ("12llu", 12),
        ("12uz", 12),
        ("12ZU", 12),
        ("1'2", 12),
        ("0", 0),
        ("012", 10),
        ("014", 12),
        ("0'14u", 12),
        ("-012", -10),
        ("0x0c", 12),
        ("0x0'c", 12),
        ("0b1100", 12),
        ("0b11'00u", 12),
        ("018", None),
        ("08", None),
        ("09", None),
        ("0'8", None),
        ("1''2", None),
        ("'12", None),
        ("12'", None),
        ("12'u", None),
        ("0x'c", None),
        ("0'xc", None),
        ("0xc'", None),
        ("0b'1100", None),
        ("12uuu", None),
        ("12lll", None),
        ("12ulL", None),
    ]
    for lit_s, exp_v in int_lit_cases:
        got_v = _parse_int_const_token(lit_s)
        if got_v != exp_v:
            print(f"  [FAIL] _parse_int_const_token({lit_s!r}) == {got_v!r}, expected {exp_v!r}")
            errors += 1
    if _strip_outer_parens("(sizeof(ns::kSig)) - (0)") != "(sizeof(ns::kSig)) - (0)":
        print("  [FAIL] _strip_outer_parens falsely stripped non-matching outer parens!")
        errors += 1

    # 5. Unresolved symbolic constants, P1-01 octal/sizeof operator loss, P1-02 struct/table call arg & orphan checks
    with tempfile.TemporaryDirectory(prefix="mts_verify_neg_selftest_") as tmp:
        bad_cpp = Path(tmp) / "opt_broken_synthetic.cpp"
        bad_cpp.write_text(
            "#include <cstdint>\n"
            "namespace test_ns {\n"
            "constexpr uint8_t kValidSig12[12] = {0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b};\n"
            "constexpr uint8_t kOtherSig12[12] = {0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x48, 0x83, 0xf9};\n"
            "constexpr uint8_t kValidPatch8[8] = {0x48, 0x8b, 0xcf, 0xe8, 0x00, 0x00, 0x00, 0x00};\n"
            "constexpr uint8_t kValidPatchBytes8[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};\n"
            "constexpr uint8_t kWrongPatch6[6] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};\n"
            "constexpr size_t kOctal10 = 012;\n"
            "constexpr size_t kOctal12 = 014;\n"
            "constexpr size_t kBadZeroExpr = sizeof(kValidSig12) - sizeof(kValidSig12);\n"
            "}\n"
            "const uint8_t* kPtrSig = test_ns::kValidSig12;\n"
            "constexpr uint8_t kShortDetourSig[8] = {0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83};\n"
            "struct Row { const char* name; uint32_t rva; const uint8_t* s; size_t len; bool p; };\n"
            "static const Row kTbl[] = {\n"
            '    { "BrokenTableRow", ext_ns::kMissingTableRva, test_ns::kValidSig12, 12, false },\n'
            '    { "MismatchedTableLen8", 0x002ee300u, test_ns::kValidSig12, 8, false },\n'
            '    { "OrphanValidTableRow", 0x002ee310u, test_ns::kValidSig12, 12, false },\n'
            '    { "VerifyTblMaskedNullCall", 0x002ee318u, test_ns::kValidSig12, 12, false },\n'
            "};\n"
            "struct LoopRow { const char* name; uint32_t rva; const uint8_t* sig; size_t sig_len; };\n"
            "static const LoopRow kBadLoopTbl[] = {\n"
            '    { "LoopHardcodedLen1", 0x002ee320u, test_ns::kValidSig12, sizeof(test_ns::kValidSig12) }\n'
            "};\n"
            "struct PatchSpec { const char* name; uint32_t rva; const uint8_t* expected; const uint8_t* patched; size_t len; };\n"
            "static const PatchSpec kBadPatchSwapTbl[] = {\n"
            '    { "SwappedPatchExpectedAsPatch", 0x002f0200u, test_ns::kValidPatch8, test_ns::kValidPatchBytes8, 8 }\n'
            "};\n"
            "void install(uintptr_t exe_base, void* fn, void** orig, const uint8_t* patch) {\n"
            '    mts_install_detour("UnresolvedDetourSym", exe_base + ext_ns::kMissingRva, fn, orig, ext_ns::kMissingSig, 12);\n'
            '    mts_install_detour("ShortDetourSym", exe_base + 0x002ee290u, fn, orig, kShortDetourSig, 8);\n'
            '    mts_install_detour("ZeroLenDetour", exe_base + 0x002ee400u, fn, orig, test_ns::kValidSig12, 0);\n'
            '    mts_install_detour("OneByteLenDetour", exe_base + 0x002ee420u, fn, orig, test_ns::kValidSig12, 1);\n'
            '    mts_install_detour("Oob16ByteLenDetour", exe_base + 0x002ee440u, fn, orig, test_ns::kValidSig12, 16);\n'
            '    mts_install_detour("UnparseableLenDetour", exe_base + 0x002ee460u, fn, orig, test_ns::kValidSig12, get_len());\n'
            '    mts_install_detour("P101_Octal012", exe_base + 0x002ee600u, fn, orig, test_ns::kValidSig12, 012);\n'
            '    mts_install_detour("P101_InvalidOctal018", exe_base + 0x002ee610u, fn, orig, test_ns::kValidSig12, 018);\n'
            '    mts_install_detour("P101_BadSepDouble", exe_base + 0x002ee620u, fn, orig, test_ns::kValidSig12, 1\'\'2);\n'
            '    mts_install_detour("P101_BadSepHex", exe_base + 0x002ee630u, fn, orig, test_ns::kValidSig12, 0x\'c);\n'
            '    mts_install_detour("P101_SizeofDeref", exe_base + 0x002ee640u, fn, orig, test_ns::kValidSig12, sizeof(*test_ns::kValidSig12));\n'
            '    mts_install_detour("P101_SizeofUnaryPlus", exe_base + 0x002ee650u, fn, orig, test_ns::kValidSig12, sizeof(+test_ns::kValidSig12));\n'
            '    mts_install_detour("P101_SizeofSubZero", exe_base + 0x002ee660u, fn, orig, test_ns::kValidSig12, sizeof(test_ns::kValidSig12) - sizeof(test_ns::kValidSig12));\n'
            '    mts_install_detour("P101_ParenSizeofSub", exe_base + 0x002ee670u, fn, orig, test_ns::kValidSig12, (sizeof(test_ns::kValidSig12)) - (0));\n'
            '    mts_install_detour("P101_WrongNsSizeof", exe_base + 0x002ee680u, fn, orig, test_ns::kValidSig12, sizeof(wrong_ns::kValidSig12));\n'
            '    mts_install_detour("P101_PtrSizeof", exe_base + 0x002ee690u, fn, orig, test_ns::kValidSig12, sizeof(kPtrSig));\n'
            '    mts_install_detour("P101_ConstOctal10", exe_base + 0x002ee6a0u, fn, orig, test_ns::kValidSig12, test_ns::kOctal10);\n'
            '    mts_install_detour("P101_ConstZeroExpr", exe_base + 0x002ee6b0u, fn, orig, test_ns::kValidSig12, test_ns::kBadZeroExpr);\n'
            '    mts_install_detour("VerifyTblMaskedNullCall", exe_base + 0x002ee318u, fn, orig, nullptr, 12);\n'
            '    mts_apply_code_patch("UnresolvedPatchSym", exe_base + 0x002f00ccu, ext_ns::kMissingPatchSig, patch, 8);\n'
            '    mts_apply_code_patch("PatchLenMismatch", exe_base + 0x002f0100u, test_ns::kValidPatch8, test_ns::kValidPatch8, 4);\n'
            '    mts_apply_code_patch("PatchBufSizeMismatch", exe_base + 0x002f0120u, test_ns::kValidPatch8, test_ns::kWrongPatch6, 8);\n'
            "    for (const auto& h : kBadLoopTbl) {\n"
            "        mts_install_detour(h.name, exe_base + h.rva, fn, orig, h.sig, 1);\n"
            "    }\n"
            "    for (const auto& ps : kBadPatchSwapTbl) {\n"
            "        mts_apply_code_patch(ps.name, exe_base + ps.rva, ps.expected, ps.expected, ps.len);\n"
            "    }\n"
            '    mts_install_detour("ValidQualifiedSizeof", exe_base + 0x002ee500u, fn, orig, test_ns::kValidSig12, sizeof(test_ns::kValidSig12));\n'
            '    mts_install_detour("ValidLiteral12", exe_base + 0x002ee520u, fn, orig, test_ns::kValidSig12, 12);\n'
            '    mts_install_detour("ValidOctal014", exe_base + 0x002ee540u, fn, orig, test_ns::kValidSig12, 014);\n'
            '    mts_install_detour("ValidConstOctal12", exe_base + 0x002ee560u, fn, orig, test_ns::kValidSig12, test_ns::kOctal12);\n'
            '    mts_apply_code_patch("ValidPatch8", exe_base + 0x002f0140u, test_ns::kValidPatch8, test_ns::kValidPatchBytes8, sizeof(test_ns::kValidPatchBytes8));\n'
            "}\n",
            encoding="utf-8",
            newline="\n",
        )
        detailed = extract_opt_module_hooks_detailed(str(bad_cpp))
        by_name_det = {e[0]: e for e in detailed}
        extracted_4 = extract_opt_module_hooks(str(bad_cpp))
        by_name_4 = {e[0]: e for e in extracted_4}

        must_fail_names = (
            "BrokenTableRow",
            "MismatchedTableLen8",
            "OrphanValidTableRow",
            "VerifyTblMaskedNullCall",
            "LoopHardcodedLen1",
            "SwappedPatchExpectedAsPatch",
            "UnresolvedDetourSym",
            "ShortDetourSym",
            "ZeroLenDetour",
            "OneByteLenDetour",
            "Oob16ByteLenDetour",
            "UnparseableLenDetour",
            "P101_Octal012",
            "P101_InvalidOctal018",
            "P101_BadSepDouble",
            "P101_BadSepHex",
            "P101_SizeofDeref",
            "P101_SizeofUnaryPlus",
            "P101_SizeofSubZero",
            "P101_ParenSizeofSub",
            "P101_WrongNsSizeof",
            "P101_PtrSizeof",
            "P101_ConstOctal10",
            "P101_ConstZeroExpr",
            "UnresolvedPatchSym",
            "PatchLenMismatch",
            "PatchBufSizeMismatch",
        )
        for req_name in must_fail_names:
            if req_name not in by_name_det:
                print(f"  [FAIL] Negative self-test failed: '{req_name}' was silently dropped!")
                errors += 1
            else:
                nm, rva, sig, knd, loc, derr = by_name_det[req_name]
                inv_ok, inv_msg = validate_site_signature_invariant(
                    "opt_broken_synthetic.cpp", nm, rva, sig, knd, detail_error=derr, site_loc=loc
                )
                if inv_ok:
                    print(f"  [FAIL] Negative self-test failed: broken site '{req_name}' unexpectedly validated OK!")
                    errors += 1
                elif not inv_msg or "opt_broken_synthetic.cpp:" not in inv_msg:
                    print(f"  [FAIL] Negative self-test diagnostic missing file:line for '{req_name}': {inv_msg!r}")
                    errors += 1
                nm4, rva4, sig4, knd4 = by_name_4[req_name]
                ok4, _ = validate_site_signature_invariant("opt_broken_synthetic.cpp", nm4, rva4, sig4, knd4)
                if ok4:
                    print(f"  [FAIL] 4-tuple extract_opt_module_hooks failed to invalidate '{req_name}'!")
                    errors += 1

        for pos_name in (
            "ValidQualifiedSizeof",
            "ValidLiteral12",
            "ValidOctal014",
            "ValidConstOctal12",
            "ValidPatch8",
        ):
            if pos_name not in by_name_det:
                print(f"  [FAIL] Positive self-test site '{pos_name}' missing from extraction!")
                errors += 1
            else:
                nm, rva, sig, knd, loc, derr = by_name_det[pos_name]
                inv_ok, inv_msg = validate_site_signature_invariant(
                    "opt_broken_synthetic.cpp", nm, rva, sig, knd, detail_error=derr, site_loc=loc
                )
                if not inv_ok:
                    print(f"  [FAIL] Positive self-test site '{pos_name}' unexpectedly failed: {inv_msg}")
                    errors += 1

        # P1-01 direct reproduction guard on a temp copy of opt_s6_render.{h,cpp}
        real_s6_cpp = Path(ROOT) / "src" / "opt_s6_render.cpp"
        real_s6_h = Path(ROOT) / "src" / "opt_s6_render.h"
        if real_s6_cpp.is_file() and real_s6_h.is_file():
            tmp_s6_h = Path(tmp) / "opt_s6_render.h"
            tmp_s6_cpp = Path(tmp) / "opt_s6_render.cpp"
            tmp_s6_h.write_bytes(real_s6_h.read_bytes())
            orig_s6_lines = real_s6_cpp.read_text(encoding="utf-8").splitlines()
            target_needle = "sizeof(s6_render_rva::kSigCollectRenderObjects)"
            hit_line_idx = next(
                (idx for idx, ln in enumerate(orig_s6_lines) if target_needle in ln),
                None,
            )
            if hit_line_idx is None:
                print(f"  [FAIL] Could not locate '{target_needle}' in opt_s6_render.cpp for P1-01 self-test")
                errors += 1
            else:
                expected_ln_1based = hit_line_idx + 1
                p101_bad_exprs = (
                    "0",
                    "1",
                    "012",
                    "018",
                    "sizeof(*s6_render_rva::kSigCollectRenderObjects)",
                    "sizeof(+s6_render_rva::kSigCollectRenderObjects)",
                    "sizeof(s6_render_rva::kSigCollectRenderObjects) - sizeof(s6_render_rva::kSigCollectRenderObjects)",
                    "(sizeof(s6_render_rva::kSigCollectRenderObjects)) - (0)",
                    "sizeof(wrong_ns::kSigCollectRenderObjects)",
                )
                for bad_lit in p101_bad_exprs:
                    mut_lines = list(orig_s6_lines)
                    mut_lines[hit_line_idx] = mut_lines[hit_line_idx].replace(target_needle, bad_lit, 1)
                    tmp_s6_cpp.write_text("\n".join(mut_lines) + "\n", encoding="utf-8", newline="\n")
                    s6_det = {e[0]: e for e in extract_opt_module_hooks_detailed(str(tmp_s6_cpp))}
                    s6_4 = {e[0]: e for e in extract_opt_module_hooks(str(tmp_s6_cpp))}
                    rec = s6_det.get("S6R1_CollectRenderObjects")
                    rec4 = s6_4.get("S6R1_CollectRenderObjects")
                    exp_loc = f"opt_s6_render.cpp:{expected_ln_1based}"
                    if rec is None or rec[5] is None or exp_loc not in rec[5]:
                        print(
                            f"  [FAIL] P1-01 opt_s6_render mutation to '{bad_lit}' did not report {exp_loc}: {rec!r}"
                        )
                        errors += 1
                    if rec4 is None or rec4[2] is not None:
                        print(
                            f"  [FAIL] P1-01 opt_s6_render mutation to '{bad_lit}' was not invalidated in 4-tuple output!"
                        )
                        errors += 1

        # P1-02 direct reproduction guard on a temp copy of opt_distmatrix.{h,cpp} (line 1183 & table binding!)
        real_dm_cpp = Path(ROOT) / "src" / "opt_distmatrix.cpp"
        real_dm_h = Path(ROOT) / "src" / "opt_distmatrix.h"
        if real_dm_cpp.is_file() and real_dm_h.is_file():
            tmp_dm_h = Path(tmp) / "opt_distmatrix.h"
            tmp_dm_cpp = Path(tmp) / "opt_distmatrix.cpp"
            tmp_dm_h.write_bytes(real_dm_h.read_bytes())
            orig_dm_lines = real_dm_cpp.read_text(encoding="utf-8").splitlines()

            sig_line_idx = next(
                (idx for idx, ln in enumerate(orig_dm_lines) if "spec.expected_sig," in ln),
                None,
            )
            tgt_decl_idx = next(
                (idx for idx, ln in enumerate(orig_dm_lines) if "const uintptr_t target_addr = ctx.exe_base + spec.rva;" in ln),
                None,
            )
            tgt_arg_idx = next(
                (idx for idx, ln in enumerate(orig_dm_lines) if ln.strip() == "target_addr,"),
                None,
            )
            tbl_end_idx = next(
                (
                    idx
                    for idx, ln in enumerate(orig_dm_lines)
                    if ln.strip() == "};" and idx > 20 and "kDistMatrixHookSpecs" in "\n".join(orig_dm_lines[max(0, idx - 12) : idx])
                ),
                None,
            )
            if None in (sig_line_idx, tgt_decl_idx, tgt_arg_idx, tbl_end_idx):
                print("  [FAIL] Could not locate target lines in opt_distmatrix.cpp for P1-02 self-test")
                errors += 1
            else:
                assert sig_line_idx is not None
                assert tgt_decl_idx is not None
                assert tgt_arg_idx is not None
                assert tbl_end_idx is not None

                # (a) Exact opt_distmatrix.cpp:1183 expected_sig mutations
                sig_ln_1b = sig_line_idx + 1
                exp_sig_loc = f"opt_distmatrix.cpp:{sig_ln_1b}"
                for label_m, extra_decl, bad_sig_arg in (
                    ("nullptr", "", "nullptr,"),
                    (
                        "kWrongSig",
                        "constexpr uint8_t kWrongSig[12] = {0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90}; ",
                        "kWrongSig,",
                    ),
                    (
                        "rcast_spec_name",
                        "",
                        "reinterpret_cast<const uint8_t*>(spec.name),",
                    ),
                ):
                    mut_dm = list(orig_dm_lines)
                    if extra_decl:
                        mut_dm[tgt_decl_idx] = extra_decl + mut_dm[tgt_decl_idx]
                    mut_dm[sig_line_idx] = mut_dm[sig_line_idx].replace("spec.expected_sig,", bad_sig_arg, 1)
                    tmp_dm_cpp.write_text("\n".join(mut_dm) + "\n", encoding="utf-8", newline="\n")
                    dm_det = {e[0]: e for e in extract_opt_module_hooks_detailed(str(tmp_dm_cpp))}
                    dm_4 = {e[0]: e for e in extract_opt_module_hooks(str(tmp_dm_cpp))}
                    dm_rec = dm_det.get("RecalcGalacticDistanceMatrix")
                    dm_rec4 = dm_4.get("RecalcGalacticDistanceMatrix")
                    if dm_rec is None or dm_rec[5] is None or exp_sig_loc not in dm_rec[5]:
                        print(
                            f"  [FAIL] P1-02 opt_distmatrix expected_sig -> {label_m} did not report {exp_sig_loc}: {dm_rec!r}"
                        )
                        errors += 1
                    if dm_rec4 is None or dm_rec4[2] is not None:
                        print(
                            f"  [FAIL] P1-02 opt_distmatrix expected_sig -> {label_m} was not invalidated in 4-tuple output!"
                        )
                        errors += 1

                # (b) target_addr -> ctx.exe_base + 0x1234
                mut_dm_tgt = list(orig_dm_lines)
                mut_dm_tgt[tgt_decl_idx] = mut_dm_tgt[tgt_decl_idx].replace(
                    "ctx.exe_base + spec.rva", "ctx.exe_base + 0x1234u", 1
                )
                tmp_dm_cpp.write_text("\n".join(mut_dm_tgt) + "\n", encoding="utf-8", newline="\n")
                dm_det_t = {e[0]: e for e in extract_opt_module_hooks_detailed(str(tmp_dm_cpp))}
                dm_4_t = {e[0]: e for e in extract_opt_module_hooks(str(tmp_dm_cpp))}
                exp_tgt_loc = f"opt_distmatrix.cpp:{tgt_arg_idx + 1}"
                rec_t = dm_det_t.get("RecalcGalacticDistanceMatrix")
                rec4_t = dm_4_t.get("RecalcGalacticDistanceMatrix")
                if rec_t is None or rec_t[5] is None or exp_tgt_loc not in rec_t[5]:
                    print(
                        f"  [FAIL] P1-02 opt_distmatrix target_addr mutation did not report {exp_tgt_loc}: {rec_t!r}"
                    )
                    errors += 1
                if rec4_t is None or rec4_t[2] is not None:
                    print("  [FAIL] P1-02 opt_distmatrix target_addr mutation was not invalidated in 4-tuple output!")
                    errors += 1

                # (c) Unused/orphan table row [1] in kDistMatrixHookSpecs[]
                mut_dm_orph = list(orig_dm_lines)
                orphan_row_ln = tbl_end_idx + 1
                mut_dm_orph.insert(
                    tbl_end_idx,
                    '    { "OrphanDistMatrixRow1", 0x00b50060u, {0x48,0x89,0x4C,0x24,0x08,0x55,0x41,0x54,0x41,0x55,0x41,0x56}, 12 },',
                )
                tmp_dm_cpp.write_text("\n".join(mut_dm_orph) + "\n", encoding="utf-8", newline="\n")
                dm_det_o = {e[0]: e for e in extract_opt_module_hooks_detailed(str(tmp_dm_cpp))}
                dm_4_o = {e[0]: e for e in extract_opt_module_hooks(str(tmp_dm_cpp))}
                exp_orph_loc = f"opt_distmatrix.cpp:{orphan_row_ln}"
                rec_o = dm_det_o.get("OrphanDistMatrixRow1")
                rec4_o = dm_4_o.get("OrphanDistMatrixRow1")
                if rec_o is None or rec_o[5] is None or exp_orph_loc not in rec_o[5]:
                    print(
                        f"  [FAIL] P1-02 opt_distmatrix orphan row [1] did not report {exp_orph_loc}: {rec_o!r}"
                    )
                    errors += 1
                if rec4_o is None or rec4_o[2] is not None:
                    print("  [FAIL] P1-02 opt_distmatrix orphan row [1] was not invalidated in 4-tuple output!")
                    errors += 1

    # 6. Site-count floor drop MUST fail closed
    sim_v462 = dict(EXPECTED_MIN_MODULE_SITES_V462)
    sim_v462["opt_s6_render.cpp"] = sim_v462["opt_s6_render.cpp"] - 1
    if validate_target_site_count_floors("4.6.2", sim_v462, EXPECTED_MIN_TOTAL_OPT_SITES["4.6.2"] - 1, quiet=True) == 0:
        print("  [FAIL] Negative self-test failed: site-count floor drop on 4.6.2 unexpectedly passed!")
        errors += 1

    # A missing RV2 site must also fail when the total is still high enough.
    for mod in ("rv2_fx_bridge.cpp", "rv2_pipeline_bridge.cpp", "rv2_scene_bridge.cpp"):
        sim_v462 = dict(EXPECTED_MIN_MODULE_SITES_V462)
        sim_v462[mod] -= 1
        sim_v462["opt_s6_render.cpp"] += 1
        if not validate_target_site_count_floors("4.6.2", sim_v462, EXPECTED_MIN_TOTAL_OPT_SITES["4.6.2"], quiet=True):
            print(f"  [FAIL] Negative self-test failed: missing site in {mod} unexpectedly passed!")
            errors += 1

    # 6b. Missing / corrupt `--abi-dir` fail-closed tests + `--export-records-json` round-trip
    with tempfile.TemporaryDirectory(prefix="mts_verify_abi_selftest_") as abi_tmp:
        troot = Path(abi_tmp)
        _, miss_err = verify_abi_target_identity("4.6.2", abi_dir=str(troot / "missing_abi"), quiet=True)
        if miss_err == 0:
            print("  [FAIL] Negative self-test failed: missing --abi-dir unexpectedly passed!")
            errors += 1

        # Missing target.json
        fx_abi_no_t = troot / "no_tjson" / "abi"
        fx_src_no_t = troot / "no_tjson" / "src"
        build_minimal_fixture_tree(fx_abi_no_t, fx_src_no_t)
        (fx_abi_no_t / "win64" / "v462_9281" / "target.json").unlink()
        _, no_t_err = verify_abi_target_identity("4.6.2", abi_dir=str(fx_abi_no_t), src_dir=str(fx_src_no_t), quiet=True)
        if no_t_err == 0:
            print("  [FAIL] Negative self-test failed: missing target.json unexpectedly passed!")
            errors += 1

        # Tampered PE64 timestamp drifting from KNOWN_TARGETS
        fx_abi_drift = troot / "drift" / "abi"
        fx_src_drift = troot / "drift" / "src"
        fx_docs = build_minimal_fixture_tree(fx_abi_drift, fx_src_drift)
        drifted_t = copy.deepcopy(fx_docs["win462_target"])
        drifted_t["binary_identity"]["time_date_stamp"] = "0x12345678"
        (fx_abi_drift / "win64" / "v462_9281" / "target.json").write_bytes(
            (json.dumps(drifted_t, indent=2) + "\n").encode("utf-8")
        )
        _, drift_err = verify_abi_target_identity(
            "4.6.2", abi_dir=str(fx_abi_drift), src_dir=str(fx_src_drift), quiet=True
        )
        if drift_err == 0:
            print("  [FAIL] Negative self-test failed: drifted PE64 time_date_stamp in target.json unexpectedly passed!")
            errors += 1

        # Deleted clausewitz.CPdxArrayHeader from win64_v462_9281
        fx_abi_norec = troot / "norec" / "abi"
        fx_src_norec = troot / "norec" / "src"
        build_minimal_fixture_tree(fx_abi_norec, fx_src_norec)
        empty_c = copy.deepcopy(fx_docs["win462_containers"])
        empty_c["records"] = []
        (fx_abi_norec / "win64" / "v462_9281" / "layouts" / "containers.json").write_bytes(
            (json.dumps(empty_c, indent=2) + "\n").encode("utf-8")
        )
        (fx_src_norec / "opt_s6_render.cpp").write_bytes(b"// synthetic opt_s6_render without layout include\n")
        _, norec_err = verify_abi_target_identity(
            "4.6.2", abi_dir=str(fx_abi_norec), src_dir=str(fx_src_norec), quiet=True
        )
        if norec_err == 0:
            print(
                "  [FAIL] Negative self-test failed: deleted clausewitz.CPdxArrayHeader on win64_v462_9281 unexpectedly passed!"
            )
            errors += 1

        # Positive round-trip export of v4.6.2 and v3.14 sites against active `abi_dir`
        for cli_t, exp_tid, exp_cnt in (
            ("4.6.2", "win64_v462_9281", EXPECTED_MIN_TOTAL_OPT_SITES["4.6.2"]),
            ("3.14", "win64_v314_b9c5", EXPECTED_MIN_TOTAL_OPT_SITES["3.14"]),
        ):
            ts_rt, ts_err = verify_abi_target_identity(cli_t, abi_dir=abi_dir, quiet=True)
            if ts_rt is None or ts_err != 0:
                print(f"  [FAIL] Active ABI manifest check failed for {cli_t} during round-trip self-test")
                errors += 1
                continue
            recs_rt, counts_rt, errs_msg_rt, errs_cnt_rt = collect_win64_target_hook_records(
                cli_t, mt_root=ROOT, quiet=True
            )
            if errs_cnt_rt != 0 or len(recs_rt) != exp_cnt:
                print(
                    f"  [FAIL] Export round-trip site count mismatch for {cli_t}: "
                    f"got {len(recs_rt)} (errs={errs_cnt_rt}), expected {exp_cnt}"
                )
                errors += 1
                continue
            rep_rt = build_legacy_extraction_report(
                ts_rt,
                recs_rt,
                tool="verify_all.py",
                verification_mode="source_only",
                binary_verified=False,
                per_module_counts=counts_rt,
                errors=errs_msg_rt,
                repo_root=REPO_ROOT,
            )
            out_json = troot / f"roundtrip_{exp_tid}.json"
            write_legacy_extraction_report(out_json, rep_rt)
            raw_rt = out_json.read_bytes()
            if raw_rt.startswith(b"\xef\xbb\xbf") or b"\r" in raw_rt:
                print(f"  [FAIL] Exported JSON for {exp_tid} violated UTF-8 no-BOM / LF contract")
                errors += 1
                continue
            loaded_rt = LegacyTargetExtractionReport.from_dict(json.loads(raw_rt.decode("utf-8")))
            if (
                loaded_rt.target_id != exp_tid
                or loaded_rt.total_sites != exp_cnt
                or loaded_rt.verified_sites != exp_cnt
                or loaded_rt.failed_sites != 0
                or len(loaded_rt.hook_patch_sites) != exp_cnt
            ):
                print(f"  [FAIL] Exported JSON round-trip payload mismatch for {exp_tid}")
                errors += 1

    if errors == 0:
        print(
            "  [PASS] Negative hook/sig & ABI manifest self-tests: sig=None, <12B detour, <5B patch, "
            "unresolved RVA/sig, site-count drop, missing/corrupt --abi-dir & "
            f"{EXPECTED_MIN_TOTAL_OPT_SITES['4.6.2']}/{EXPECTED_MIN_TOTAL_OPT_SITES['3.14']} JSON round-trip all verified"
        )

    # 7. Also verify live repository source hook contracts (205 v4.6.2 + 102 v3.14 sites)
    errors += verify_source_hook_contracts(quiet=False)
    return errors


def verify_stellaris_target(
    exe_path: str,
    requested_target: str,
    abi_dir: str = str(DEFAULT_ABI_DIR),
    export_records_json: Optional[str] = None,
) -> int:
    if pefile is None:
        print("  [FAIL] Python package 'pefile' is required for stellaris.exe PE64 verification")
        return 1
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    errors = 0
    abs_exe = os.path.abspath(exe_path)
    print(f"=== [1] Static Verification against {abs_exe} ===")
    if not os.path.isfile(abs_exe):
        print(f"  [FAIL] Target stellaris.exe not found: {abs_exe}")
        return 1

    try:
        pe = pefile.PE(abs_exe, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
            ]
        )
    except Exception as exc:
        print(f"  [FAIL] Target executable is not a valid PE64 binary ({abs_exe}): {exc}")
        return 1

    ib = pe.OPTIONAL_HEADER.ImageBase
    ts = pe.FILE_HEADER.TimeDateStamp
    sz = pe.OPTIONAL_HEADER.SizeOfImage

    detected_target = detect_exe_target(pe)
    print(f"  PE Header : TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x}, ImageBase=0x{ib:x}")
    print(f"  Target    : requested={requested_target}, detected={detected_target}")

    if detected_target == "unsupported":
        print(
            f"  [FAIL] Unsupported or unrecognized stellaris.exe binary "
            f"(TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x})"
        )
        return 1

    norm_requested = "auto" if requested_target == "auto" else resolve_cli_target_name(requested_target)
    target = detected_target if norm_requested == "auto" else norm_requested
    if target != detected_target:
        print(
            f"  [FAIL] Target mismatch: requested --target {target}, but binary is {detected_target} "
            f"(TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x})"
        )
        return 1

    tspec, abi_errs = verify_abi_target_identity(target, abi_dir=abi_dir, quiet=False)
    if tspec is None or abi_errs != 0:
        return max(1, abi_errs)
    pe_ident = parse_pe64_identity_from_spec(tspec)
    if ts != pe_ident.time_date_stamp or sz != pe_ident.size_of_image or ib != pe_ident.image_base:
        print(
            f"  [FAIL] PE64 header does not match ABI target.json ({tspec.target_id}): "
            f"got (0x{ts:08x}, 0x{sz:08x}, 0x{ib:x})"
        )
        return 1

    # Build .pdata lookup
    pdata_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    pdata_raw = pe.get_data(pdata_dir.VirtualAddress, pdata_dir.Size)
    pdata = {}
    pdata_ranges: List[Tuple[int, int]] = []
    for off in range(0, len(pdata_raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", pdata_raw, off)
        if b:
            pdata[b] = (e, u)
            pdata_ranges.append((b, e))
    pdata_starts = set(pdata.keys())

    def find_enclosing_pdata_begin(query_rva: int) -> Optional[int]:
        for b_rva, e_rva in pdata_ranges:
            if b_rva <= query_rva < e_rva:
                return b_rva
        return None

    # Core engine invariants
    tls_struct = pe.DIRECTORY_ENTRY_TLS.struct
    tls_rva = tls_struct.AddressOfIndex - ib
    tls_size = tls_struct.EndAddressOfRawData - tls_struct.StartAddressOfRawData

    if target == "3.14":
        if tls_rva == V314_TLS_RVA and tls_size == V314_TLS_SIZE:
            print(f"  [PASS] v3.14 PE TLS AddressOfIndex RVA == 0x{tls_rva:08x}, template size == {tls_size} B")
        else:
            print(f"  [FAIL] v3.14 PE TLS mismatch: RVA=0x{tls_rva:08x} size={tls_size}")
            errors += 1
        hook_table_src = V314_DISPATCH_CPP
        submit_batch_rva = V314_SUBMIT_BATCH_RVA
        audited_non_pdata = AUDITED_NON_PDATA_DETOURS_V314
    else:
        if tls_rva == V462_TLS_RVA:
            print(f"  [PASS] v4.6.2 PE TLS AddressOfIndex RVA == 0x{tls_rva:08x}")
        else:
            print(f"  [FAIL] v4.6.2 PE TLS AddressOfIndex RVA mismatch: 0x{tls_rva:08x}")
            errors += 1
        hook_table_src = DLLMAIN_CPP
        submit_batch_rva = V462_SUBMIT_BATCH_RVA
        audited_non_pdata = AUDITED_NON_PDATA_DETOURS_V462

    opt_files = win64_opt_files(target)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    # Probe hook table verification
    probe_hooks = parse_probe_hook_table(hook_table_src)
    inner_names = [name for name, _, flags_expr, _ in probe_hooks if "kHookFlagInner" in flags_expr]
    expected_inner = [
        "CModifierNodeManager::Update",
        "CCombatSerial",
        "ShipMicroSerial",
        "CMissile::MicroUpdateSerial",
        "ShipDailyRegen",
    ]
    if inner_names == expected_inner and len(probe_hooks) - len(inner_names) == 18:
        print(f"  [PASS] MTS_SKIP_INNER_HOOKS partition: 5 inner / 18 outer ({inner_names})")
    else:
        print(f"  [FAIL] Unexpected inner hook partition: {inner_names} (total={len(probe_hooks)})")
        errors += 1

    if not probe_hooks or probe_hooks[0][0] != "AdvanceTick" or "kHookFlagAdvanceTick" not in probe_hooks[0][2]:
        print("  [FAIL] Probe hook index 0 must be AdvanceTick with kHookFlagAdvanceTick")
        errors += 1

    probe_rva_map = {}
    for _, (name, rva, _, expected_sig) in enumerate(probe_hooks):
        probe_rva_map[rva] = name
        actual = pe.get_data(rva, 32)
        in_pdata = rva in pdata
        sig_ok = actual[: len(expected_sig)] == expected_sig
        stolen = 0
        short_br = False
        ret_in = False
        for ins in md.disasm(actual, ib + rva):
            if stolen >= 5:
                break
            b0 = ins.bytes[0]
            if (0x70 <= b0 <= 0x7F) or (0xE0 <= b0 <= 0xE3) or b0 == 0xEB:
                short_br = True
            if b0 in (0xC2, 0xC3, 0xCA, 0xCB):
                ret_in = True
            stolen += ins.size
        if not (in_pdata and sig_ok and stolen >= 5 and not short_br and not ret_in):
            print(
                f"  [FAIL] Probe hook {name} @ 0x{rva:08x}: "
                f"pdata={in_pdata} sig={sig_ok} stolen={stolen} shbr={short_br} ret={ret_in}"
            )
            errors += 1
    print(f"  [PASS] Verified {len(probe_hooks)} probe hooks in {os.path.relpath(hook_table_src, ROOT)}")

    # Optimization module hook & patch verification + cross-module RVA collision detection
    print(f"\n=== [2] Optimization Module RVA, Signature & Collision Audit (target={target}) ===")
    opt_rva_owners = {}  # rva -> (module_file, name)
    opt_ranges = []      # (start_rva, end_rva, module_file, name)
    per_module_site_counts: Dict[str, int] = {}
    total_opt_sites = 0
    pdata_entry_detours = 0
    pdata_allowlisted_detours = 0
    binary_site_failures: Dict[Tuple[str, str], str] = {}

    for src_path in opt_files:
        mod_name = os.path.basename(src_path)
        mod_stem = normalize_module_name(src_path)
        sites = extract_opt_module_hooks_detailed(src_path)
        per_module_site_counts[mod_name] = len(sites)
        print(f"  Module {mod_name}: discovered {len(sites)} verified hook/patch site(s)")
        for name, rva, sig, kind, site_loc, detail_err in sites:
            total_opt_sites += 1
            inv_ok, inv_err = validate_site_signature_invariant(
                mod_name, name, rva, sig, kind, detail_error=detail_err, site_loc=site_loc
            )
            if rva is None or not (MIN_VALID_PE_RVA <= rva < MAX_VALID_PE_RVA):
                print(f"    [FAIL] {kind:<6} {name:<34} <unresolved RVA>")
                print(f"           [FAIL] {inv_err}")
                errors += 1
                continue

            if rva in opt_rva_owners:
                prev_mod, prev_name = opt_rva_owners[rva]
                if prev_mod != mod_name:
                    print(
                        f"  [FAIL] RVA COLLISION 0x{rva:08x}: "
                        f"{mod_name}:{name} collides with {prev_mod}:{prev_name}"
                    )
                    errors += 1
            else:
                opt_rva_owners[rva] = (mod_name, name)

            if rva in probe_rva_map and rva != submit_batch_rva:
                print(
                    f"  [WARN] Opt site {mod_name}:{name} @ 0x{rva:08x} overlaps probe hook "
                    f"{probe_rva_map[rva]} (probe will auto-skip via mts_is_target_detoured)"
                )

            actual = pe.get_data(rva, 32)
            # Fail closed: sig is None or short signature (<12B detour / <4B patch) ALWAYS fails!
            sig_bytes_match = (sig is not None) and (actual[: len(sig)] == sig)
            sig_ok = inv_ok and sig_bytes_match
            site_span = len(sig) if (kind == "patch" and sig is not None) else 5

            if kind != "patch":
                stolen = 0
                short_br = False
                ret_in = False
                for ins in md.disasm(actual, ib + rva):
                    if stolen >= 5:
                        break
                    b0 = ins.bytes[0]
                    if (0x70 <= b0 <= 0x7F) or (0xE0 <= b0 <= 0xE3) or b0 == 0xEB:
                        short_br = True
                    if b0 in (0xC2, 0xC3, 0xCA, 0xCB):
                        ret_in = True
                    stolen += ins.size
                site_span = max(5, stolen)

                if rva in pdata_starts:
                    pdata_ok = True
                    pdata_tag = "ENTRY"
                    pdata_entry_detours += 1
                elif rva in audited_non_pdata:
                    exp_name, exp_encl, _ = audited_non_pdata[rva]
                    actual_encl = find_enclosing_pdata_begin(rva)
                    if exp_encl is not None:
                        pdata_ok = (name == exp_name) and (actual_encl == exp_encl)
                        pdata_tag = f"ALLOW(+0x{rva - exp_encl:x})" if pdata_ok else "ALLOW_MISMATCH"
                    else:
                        pdata_ok = (name == exp_name) and (actual_encl is None) and ((rva & 0xF) == 0)
                        pdata_tag = "ALLOW(LEAF)" if pdata_ok else "ALLOW_MISMATCH"
                    if pdata_ok:
                        pdata_allowlisted_detours += 1
                else:
                    pdata_ok = False
                    actual_encl = find_enclosing_pdata_begin(rva)
                    pdata_tag = (
                        f"UNAUDITED(+0x{rva - actual_encl:x})"
                        if actual_encl is not None
                        else "UNAUDITED_NO_PDATA"
                    )

                ok = pdata_ok and sig_ok and (stolen >= 5) and (not short_br) and (not ret_in)
                status = "OK" if ok else "FAIL"
                print(
                    f"    [{status}] {kind:<6} {name:<34} 0x{rva:08x} "
                    f"pdata={pdata_tag:<14} sig={'OK' if sig_ok else 'FAIL'} stolen={stolen}B"
                )
                if not ok:
                    fail_reasons: List[str] = []
                    if not pdata_ok:
                        p_msg = (
                            f"Detour {mod_name}:{name} @ 0x{rva:08x} is NOT a .pdata "
                            f"BeginAddress and failed audited non-.pdata allowlist ({pdata_tag})"
                        )
                        print(f"           [FAIL] {p_msg}")
                        fail_reasons.append(p_msg)
                    if not inv_ok:
                        print(f"           [FAIL] {inv_err}")
                        fail_reasons.append(inv_err or "signature invariant failed")
                    elif not sig_bytes_match and sig is not None:
                        b_msg = f"expected={sig.hex()} actual={actual[:len(sig)].hex()}"
                        print(f"           [FAIL] {b_msg}")
                        fail_reasons.append(b_msg)
                    if stolen < 5 or short_br or ret_in:
                        fail_reasons.append(f"unsafe stolen bytes (stolen={stolen}B, short_br={short_br}, ret={ret_in})")
                    binary_site_failures[(mod_stem, name)] = "; ".join(fail_reasons)
                    errors += 1
            else:
                status = "OK" if sig_ok else "FAIL"
                print(
                    f"    [{status}] patch  {name:<34} 0x{rva:08x} "
                    f"bytes={'OK' if sig_ok else 'FAIL'} len={len(sig) if sig else 0}B"
                )
                if not sig_ok:
                    if not inv_ok:
                        print(f"           [FAIL] {inv_err}")
                        binary_site_failures[(mod_stem, name)] = inv_err or "patch invariant failed"
                    elif sig is not None:
                        b_msg = f"expected={sig.hex()} actual={actual[:len(sig)].hex()}"
                        print(f"           [FAIL] {b_msg}")
                        binary_site_failures[(mod_stem, name)] = b_msg
                    errors += 1

            r_end = rva + site_span
            for p_start, p_end, p_mod, p_name in opt_ranges:
                if p_mod != mod_name and rva < p_end and p_start < r_end and rva != p_start:
                    print(
                        f"  [FAIL] BYTE-RANGE OVERLAP: {mod_name}:{name} [0x{rva:08x}, 0x{r_end:08x}) "
                        f"overlaps {p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                    )
                    errors += 1
            opt_ranges.append((rva, r_end, mod_name, name))

    errors += validate_target_site_count_floors(target, per_module_site_counts, total_opt_sites, quiet=False)
    print(
        f"  Total opt module hook/patch sites statically checked: {total_opt_sites} "
        f"(floor >= {EXPECTED_MIN_TOTAL_OPT_SITES.get(target, 1)}; "
        f"detours: {pdata_entry_detours} .pdata ENTRY + {pdata_allowlisted_detours} audited allowlist)"
    )

    if export_records_json:
        src_records, src_counts, src_err_msgs, _ = collect_win64_target_hook_records(
            target, mt_root=ROOT, quiet=True
        )
        merged_records: List[HookPatchSiteRecord] = []
        for rec in src_records:
            bin_err = binary_site_failures.get((rec.module, rec.site_name))
            if bin_err and rec.status == "verified":
                merged_records.append(
                    HookPatchSiteRecord(
                        target_id=rec.target_id,
                        module=rec.module,
                        file=rec.file,
                        line=rec.line,
                        site_name=rec.site_name,
                        kind=rec.kind,
                        rva=rec.rva,
                        rva_hex=rec.rva_hex,
                        expected_sig_hex=rec.expected_sig_hex,
                        expected_sig_len=rec.expected_sig_len,
                        evidence_basis=rec.evidence_basis,
                        status="failed",
                        diagnostic=sanitize_diagnostic_paths(bin_err, repo_root=REPO_ROOT),
                        passed_len=rec.passed_len,
                    )
                )
            else:
                merged_records.append(rec)
        all_errs = list(src_err_msgs) + [
            f"{m}:{s}: {d}" for (m, s), d in sorted(binary_site_failures.items())
        ]
        report = build_legacy_extraction_report(
            tspec,
            merged_records,
            tool="verify_all.py",
            verification_mode="target_binary",
            binary_verified=(errors == 0),
            per_module_counts=src_counts,
            errors=all_errs,
            repo_root=REPO_ROOT,
        )
        write_legacy_extraction_report(export_records_json, report)
        print(
            f"  [PASS] Exported {report.total_sites} {report.target_id} hook/patch record(s) to {export_records_json}"
        )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Static & binary verification for stellaris_mt.dll")
    parser.add_argument(
        "--target",
        choices=["auto", "4.6.2", "3.14", "win64_v462_9281", "win64_v314_b9c5"],
        default="auto",
        help="Target Stellaris version to verify (default: auto-detect from stellaris.exe PE signature)",
    )
    parser.add_argument(
        "--exe",
        default=None,
        help="Path to stellaris.exe (default: auto-resolved from Stellaris_4.6.2 / Stellaris_3.14 / Stellaris)",
    )
    parser.add_argument(
        "--dll",
        default=DEFAULT_BUILT_DLL,
        help="Path to compiled stellaris_mt.dll / version.dll to verify (default: mt/build/stellaris_mt.dll)",
    )
    parser.add_argument(
        "--dll-only",
        action="store_true",
        help="Run strict PE64 DLL export/ordinal/forwarder/import/TLS verification without stellaris.exe",
    )
    parser.add_argument(
        "--exe-only",
        action="store_true",
        help="Run target stellaris.exe RVA/signature/.pdata/collision verification without requiring a built DLL",
    )
    parser.add_argument(
        "--source-only",
        action="store_true",
        help="Run source-only ABI manifest & opt-module hook/patch verification without stellaris.exe or built DLL",
    )
    parser.add_argument(
        "--abi-dir",
        default=str(DEFAULT_ABI_DIR),
        help="Path to mt/abi manifest directory (default: mt/abi)",
    )
    parser.add_argument(
        "--export-records-json",
        default=None,
        help="Export deterministic UTF-8 LF JSON report of extracted hook/patch sites and ABI layout summary",
    )
    parser.add_argument(
        "--selftest-negative",
        action="store_true",
        help="Also run negative PE, hook/signature, ABI manifest, and JSON round-trip self-tests",
    )
    args = parser.parse_args()

    if args.source_only and args.dll_only:
        print("[FAIL] --source-only and --dll-only are mutually exclusive")
        return 2

    norm_target = "auto" if args.target == "auto" else resolve_cli_target_name(args.target)
    errors = 0

    if args.source_only:
        if norm_target == "auto":
            multi_targets: Dict[str, Any] = {}
            combined_sites: List[Dict[str, Any]] = []
            combined_layouts: List[Dict[str, Any]] = []
            for t_cli in ("4.6.2", "3.14"):
                rep_t, err_t = verify_source_only_target(t_cli, abi_dir=args.abi_dir, export_records_json=None)
                errors += err_t
                if rep_t is not None:
                    rep_dict = rep_t.to_dict()
                    multi_targets[rep_t.target_id] = rep_dict
                    combined_sites.extend(rep_dict["hook_patch_sites"])
                    combined_layouts.extend(rep_dict["layout_field_checks"])
            if args.export_records_json and multi_targets:
                write_legacy_extraction_report(
                    args.export_records_json,
                    {
                        "schema_version": 1,
                        "tool": "verify_all.py",
                        "verification_mode": "multi_target_source_only",
                        "binary_verified": False,
                        "targets": multi_targets,
                        "layout_field_checks": combined_layouts,
                        "hook_patch_sites": combined_sites,
                    },
                )
                print(
                    f"  [PASS] Exported multi-target source report ({len(combined_sites)} sites) to {args.export_records_json}"
                )
        else:
            _, err_s = verify_source_only_target(
                norm_target, abi_dir=args.abi_dir, export_records_json=args.export_records_json
            )
            errors += err_s
    else:
        if args.dll_only:
            check_targets = ("4.6.2", "3.14") if norm_target == "auto" else (norm_target,)
            for t_cli in check_targets:
                ts_d, abi_e = verify_abi_target_identity(t_cli, abi_dir=args.abi_dir, quiet=False)
                errors += abi_e
                if args.export_records_json and norm_target != "auto" and ts_d is not None:
                    recs_d, counts_d, err_msgs_d, rec_e_d = collect_win64_target_hook_records(
                        t_cli, mt_root=ROOT, quiet=True
                    )
                    errors += rec_e_d
                    rep_d = build_legacy_extraction_report(
                        ts_d,
                        recs_d,
                        tool="verify_all.py",
                        verification_mode="dll_only",
                        binary_verified=False,
                        per_module_counts=counts_d,
                        errors=err_msgs_d,
                        repo_root=REPO_ROOT,
                    )
                    write_legacy_extraction_report(args.export_records_json, rep_d)
        else:
            if args.exe:
                exe_path = args.exe
            elif norm_target == "4.6.2" and os.path.exists(STELLARIS_EXE_V462):
                exe_path = STELLARIS_EXE_V462
            elif norm_target == "3.14" and os.path.exists(STELLARIS_EXE_V314):
                exe_path = STELLARIS_EXE_V314
            else:
                exe_path = STELLARIS_EXE
            errors += verify_stellaris_target(
                exe_path,
                norm_target,
                abi_dir=args.abi_dir,
                export_records_json=args.export_records_json,
            )

        if not args.exe_only:
            errors += verify_built_dll_file(args.dll, run_negative_selftest=args.selftest_negative)

    if args.selftest_negative:
        errors += run_hook_signature_negative_selftests(abi_dir=args.abi_dir)
    print(f"\n=== Verification Summary: {errors} error(s) ===")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
