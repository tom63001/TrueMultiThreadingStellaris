#!/usr/bin/env python3
"""
Static & Mach-O arm64 verification for libstellaris_mt.dylib against Stellaris v4.6.2 (arm64).
Works on both Windows Python (with Capstone) and macOS Python 3.9+ (with or without Capstone).

Verifies:
  1. Target stellaris Mach-O binary (thin arm64 0xfeedfacf OR Universal Fat 0xcafebabe/0xbebafeca),
     auto-slicing to CPU_TYPE_ARM64 (0x0100000c), checking LC_UUID == 7187791D-5227-3B7C-A4D1-E39760ED1DA2
     and __TEXT,__text bounds (0x00008490..0x02bda32c).
  2. Scans all mt/src/macos/*.{h,cpp} for 12-byte ARM64 hook signatures & RVAs (named kRva/kSig pairs,
     inline/symbolic/designated hook spec tables, and install_detour/apply_patch calls), checking
     4-byte alignment inside __TEXT,__text, exact byte-for-byte match, and ZERO RVA or 4-byte
     stolen-range overlap across all files/modules.
  3. Disassembles the first stolen 4-byte instruction at every hooked RVA (Capstone CS_ARCH_ARM64 if
     installed, with built-in ARM64 decoder fallback) and fails on ret/br/blr or unhandled pac*.
  4. Verifies all *.sh and *.command files under mt/ have strict LF (zero CR) and valid bash syntax.
  5. Enforces Apple Silicon anti-regression rules in mt/src/macos/:
     - ZERO QOS_CLASS_USER_INTERACTIVE promotions on Task_N
     - ZERO MI_OSX_ZONE / mimalloc allocator overrides
  6. Optional --dylib <path>: verifies libstellaris_mt.dylib is a valid 64-bit arm64 MH_DYLIB.
"""
import argparse
import copy
import glob
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs  # type: ignore
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

DEFAULT_MT_ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REPO_ROOT = os.path.dirname(DEFAULT_MT_ROOT)
TOOLS_DIR = os.path.join(DEFAULT_MT_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from sdk_interface_headers import InterfaceError, load_interface_rvas  # noqa: E402
from abi_verifier_common import (  # noqa: E402
    AbiVerificationError,
    DEFAULT_ABI_DIR,
    HookPatchSiteRecord,
    LegacyTargetExtractionReport,
    MACOS_ARM64_DETOUR_LEN,
    MACOS_ARM64_INSN_ALIGN,
    MACOS_ARM64_MIN_PATCH_LEN,
    TargetSpec,
    build_legacy_extraction_report,
    build_minimal_fixture_tree,
    load_required_target_spec,
    normalize_module_name,
    normalize_repo_rel_path,
    parse_macho_identity_from_spec,
    sanitize_diagnostic_paths,
    validate_site_length_contract,
    write_legacy_extraction_report,
)

EXPECTED_UUID_STR = "7187791D-5227-3B7C-A4D1-E39760ED1DA2"
EXPECTED_UUID_BYTES = bytes.fromhex("7187791D52273B7CA4D1E39760ED1DA2")

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 0x2
MH_DYLIB = 0x6

LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_ID_DYLIB = 0x0D
LC_LOAD_DYLIB = 0x0C

EXPECTED_TEXT_RVA_START = 0x00008490
EXPECTED_TEXT_RVA_END = 0x02BDA32C
EXPECTED_TEXT_VMADDR = 0x100000000

EXPECTED_MIN_MACOS_MODULE_SITES: Dict[str, int] = {
    "opt_mac_ai": 8,
    "opt_mac_daily_micro": 12,
    "opt_mac_distmatrix": 1,
    "opt_mac_popmod": 22,
    "opt_mac_render": 15,
    "opt_mac_scheduler": 17,
}
EXPECTED_MIN_MACOS_TOTAL_SITES = 75


class MachOArm64:
    """Zero-dependency Mach-O thin/universal parser sliced to CPU_TYPE_ARM64."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            raw = f.read()
        if len(raw) < 32:
            raise ValueError(f"File too small to be Mach-O: {path}")

        magic_le = struct.unpack_from("<I", raw, 0)[0]
        magic_be = struct.unpack_from(">I", raw, 0)[0]

        self.is_fat = False
        self.slice_offset = 0
        self.slice_size = len(raw)

        if magic_le == MH_MAGIC_64:
            self.slice = raw
        elif magic_be in (FAT_MAGIC, FAT_MAGIC_64) or magic_le in (FAT_MAGIC, FAT_MAGIC_64):
            self.is_fat = True
            endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else "<"
            is_fat64 = (magic_be == FAT_MAGIC_64) or (magic_le == FAT_MAGIC_64)
            _, nfat = struct.unpack_from(f"{endian}II", raw, 0)
            if nfat == 0 or nfat > 32:
                raise ValueError(f"Suspicious fat header nfat={nfat} in {path}")
            found = None
            entry_fmt = f"{endian}IIQQII" if is_fat64 else f"{endian}IIIII"
            entry_sz = struct.calcsize(entry_fmt)
            for i in range(nfat):
                pos = 8 + i * entry_sz
                if pos + entry_sz > len(raw):
                    break
                fields = struct.unpack_from(entry_fmt, raw, pos)
                cputype, _, offset, size = fields[0], fields[1], fields[2], fields[3]
                if cputype == CPU_TYPE_ARM64:
                    found = (offset, size)
                    break
            if found is None:
                raise ValueError(f"Universal binary has no CPU_TYPE_ARM64 (0x{CPU_TYPE_ARM64:08x}) slice: {path}")
            off, sz = found
            if off + sz > len(raw):
                raise ValueError(f"Corrupt arm64 fat slice [{off}, {off + sz}) exceeds file size {len(raw)}")
            self.slice_offset = off
            self.slice_size = sz
            self.slice = raw[off : off + sz]
        else:
            raise ValueError(
                f"Unrecognized Mach-O magic 0x{magic_le:08x} (BE 0x{magic_be:08x}) in {path}"
            )

        if len(self.slice) < 32:
            raise ValueError(f"Sliced arm64 Mach-O too small: {len(self.slice)} bytes")

        (
            self.magic,
            self.cputype,
            self.cpusubtype,
            self.filetype,
            self.ncmds,
            self.sizeofcmds,
            self.flags,
            _,
        ) = struct.unpack_from("<IIIIIIII", self.slice, 0)

        if self.magic != MH_MAGIC_64 or self.cputype != CPU_TYPE_ARM64:
            raise ValueError(
                f"Expected 64-bit arm64 Mach-O (0x{MH_MAGIC_64:08x}, 0x{CPU_TYPE_ARM64:08x}), "
                f"got (0x{self.magic:08x}, 0x{self.cputype:08x})"
            )

        self.uuid: Optional[bytes] = None
        self.segments: List[Tuple[str, int, int, int, int]] = []
        self.sections: List[Tuple[str, str, int, int, int]] = []
        self.text_base_vmaddr: Optional[int] = None
        self.text_sec_rva_start: Optional[int] = None
        self.text_sec_rva_end: Optional[int] = None
        self.id_dylib: Optional[str] = None
        self.load_dylibs: List[str] = []

        off = 32
        cmd_end = min(len(self.slice), 32 + self.sizeofcmds)
        for _ in range(self.ncmds):
            if off + 8 > cmd_end:
                break
            cmd, cmdsize = struct.unpack_from("<II", self.slice, off)
            if cmdsize < 8 or off + cmdsize > len(self.slice):
                raise ValueError(f"Invalid Mach-O load command size {cmdsize} at offset 0x{off:x}")

            if cmd == LC_UUID and cmdsize >= 24:
                self.uuid = self.slice[off + 8 : off + 24]
            elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
                segname_b, vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from(
                    "<16sQQQQIIII", self.slice, off + 8
                )
                segname = segname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                self.segments.append((segname, vmaddr, vmsize, fileoff, filesize))
                if segname == "__TEXT":
                    self.text_base_vmaddr = vmaddr
                so = off + 72
                for _s in range(nsects):
                    if so + 80 > off + cmdsize:
                        break
                    secname_b, segname2_b, addr, size, sec_off = struct.unpack_from(
                        "<16s16sQQI", self.slice, so
                    )[:5]
                    secname = secname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    segname2 = segname2_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    self.sections.append((segname2, secname, addr, size, sec_off))
                    so += 80
            elif cmd in (LC_ID_DYLIB, LC_LOAD_DYLIB) and cmdsize >= 24:
                str_off = struct.unpack_from("<I", self.slice, off + 8)[0]
                if 24 <= str_off < cmdsize:
                    raw_s = self.slice[off + str_off : off + cmdsize]
                    dylib_name = raw_s.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    if cmd == LC_ID_DYLIB:
                        self.id_dylib = dylib_name
                    else:
                        self.load_dylibs.append(dylib_name)

            off += cmdsize

        base = self.text_base_vmaddr if self.text_base_vmaddr is not None else EXPECTED_TEXT_VMADDR
        for segname, secname, addr, size, _ in self.sections:
            if segname == "__TEXT" and secname == "__text":
                self.text_sec_rva_start = addr - base
                self.text_sec_rva_end = (addr - base) + size
                break

    def uuid_str(self) -> str:
        if not self.uuid or len(self.uuid) != 16:
            return "<none>"
        u = self.uuid
        return (
            f"{u[0:4].hex().upper()}-{u[4:6].hex().upper()}-"
            f"{u[6:8].hex().upper()}-{u[8:10].hex().upper()}-{u[10:16].hex().upper()}"
        )

    def rva_to_slice_offset(self, rva: int) -> Optional[Tuple[int, int]]:
        base = self.text_base_vmaddr if self.text_base_vmaddr is not None else EXPECTED_TEXT_VMADDR
        va = base + rva
        for segname, vmaddr, vmsize, fileoff, filesize in self.segments:
            if segname == "__PAGEZERO":
                continue
            if vmaddr <= va < vmaddr + filesize:
                delta = va - vmaddr
                return fileoff + delta, filesize - delta
        return None

    def get_rva_data(self, rva: int, length: int) -> bytes:
        res = self.rva_to_slice_offset(rva)
        if res is None:
            raise ValueError(f"RVA 0x{rva:08x} is not backed by file data in arm64 slice")
        off, avail = res
        return self.slice[off : off + min(length, avail)]


def discover_stellaris_bin() -> str:
    home = os.path.expanduser("~")
    candidates = [
        os.environ.get("STELLARIS_MAC_BIN", "").strip(),
        os.path.join(
            home,
            "Library",
            "Application Support",
            "Steam",
            "steamapps",
            "common",
            "Stellaris",
            "stellaris.app",
            "Contents",
            "MacOS",
            "stellaris",
        ),
        os.path.join(
            home,
            "Library",
            "Application Support",
            "Steam",
            "steamapps",
            "common",
            "Stellaris",
            "Stellaris.app",
            "Contents",
            "MacOS",
            "stellaris",
        ),
        "/Applications/Stellaris.app/Contents/MacOS/stellaris",
        "/Applications/stellaris.app/Contents/MacOS/stellaris",
    ]
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        candidates.append(os.path.join(local_app, "Temp", "mts_arm64_bin", "stellaris_arm64"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return ""


def strip_cpp_comments(text: str) -> str:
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


def strip_cpp_strings_preserving_includes(text: str) -> Tuple[str, List[str]]:
    includes: List[str] = []
    for m in re.finditer(r'^\s*#\s*include\s*([<"][^>"]+[>"])', text, flags=re.M):
        includes.append(m.group(1))
    no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return no_str, includes


def _normalize_rva_sig_stem(name: str, is_rva: bool) -> Optional[str]:
    low = name.lower()
    if is_rva:
        prefixes = ("k_hook_rva_", "k_patch_rva_", "khookrva", "kpatchrva", "krva_", "krva", "rva_")
        suffixes = ("_hook_rva", "_patch_rva", "_rva", "rva")
    else:
        prefixes = (
            "k_expected_sig_",
            "k_hook_sig_",
            "k_patch_sig_",
            "kexpected_sig",
            "kexpectedsig",
            "khooksig",
            "kpatchsig",
            "ksig_",
            "ksig",
            "expected_sig_",
            "sig_",
        )
        suffixes = ("_expected_sig", "_hook_sig", "_patch_sig", "_sig", "expectedsig", "sig", "_expected", "expected")

    stem = None
    for p in prefixes:
        if low.startswith(p) and len(low) > len(p):
            stem = low[len(p) :]
            break
    if stem is None:
        for s in suffixes:
            if low.endswith(s) and len(low) > len(s):
                stem = low[: -len(s)]
                break
    if stem is None:
        return None
    stem = re.sub(r"_+", "", stem)
    return stem or None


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


def _is_char_lit_start_mac(text: str, pos: int) -> bool:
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


def _find_exact_matching_delim_mac(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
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
        elif ch == "'" and _is_char_lit_start_mac(text, pos):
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
        if _find_exact_matching_delim_mac(s, 0, "(", ")") == len(s) - 1:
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


def _parse_hex_rva_expr(expr: str, const_rvas: Dict[str, int]) -> Optional[int]:
    tok = _strip_outer_parens(expr)
    if "+" in tok:
        parts = [p.strip() for p in tok.split("+") if p.strip()]
        tok = parts[-1] if parts else tok
    tok = _strip_outer_parens(re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", tok).strip())
    if tok.lower().startswith("0x"):
        val = _parse_int_const_token(tok)
        if val is None:
            return None
        if val >= EXPECTED_TEXT_VMADDR:
            val -= EXPECTED_TEXT_VMADDR
        return val if (0x1000 <= val < 0x04000000) else None
    tok = tok.split("::")[-1].strip()
    return const_rvas.get(tok)


def _parse_bytes_braced(inner: str) -> Optional[bytes]:
    s = inner.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    vals = [x.strip() for x in s.split(",") if x.strip()]
    if not vals:
        return None
    out = bytearray()
    for v in vals:
        b = _parse_int_const_token(_strip_outer_parens(v))
        if b is None or not (0 <= b <= 0xFF):
            return None
        out.append(b)
    return bytes(out)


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


def _find_matching_delim_mac(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    pos = _find_exact_matching_delim_mac(text, open_pos, open_ch, close_ch)
    return pos if pos >= 0 else (len(text) - 1)


KNOWN_MAC_LEN_FIELD_NAMES: Set[str] = {
    "len",
    "sig_len",
    "expected_len",
    "byte_len",
    "patch_len",
}


def _iter_balanced_calls(clean: str, fn_pat: str, base_offset: int = 0):
    pat = re.compile(fn_pat)
    for m in pat.finditer(clean):
        open_p = m.end() - 1
        close_p = _find_exact_matching_delim_mac(clean, open_p, "(", ")")
        if close_p > open_p:
            yield base_offset + m.start(), base_offset + m.end(), clean[m.end() : close_p]


class _MacNamespaceScopeIndex:
    """Tracks C++ namespace blocks, `using namespace` directives, and `namespace alias = ...` across `.h` + `.cpp`."""

    def __init__(self, clean: str) -> None:
        self.ns_spans: List[Tuple[int, int, Tuple[str, ...]]] = []
        self.declared_namespaces: Set[Tuple[str, ...]] = {()}
        ns_pat = re.compile(r"(?:\binline\s+)?\bnamespace(?:\s+([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*))?\s*\{")
        for nm in ns_pat.finditer(clean):
            b_open = clean.rfind("{", nm.start(), nm.end())
            if b_open < 0:
                continue
            b_close = _find_exact_matching_delim_mac(clean, b_open, "{", "}")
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

        brace_blocks: List[Tuple[int, int]] = []
        for idx, ch in enumerate(clean):
            if ch == "{":
                bc = _find_exact_matching_delim_mac(clean, idx, "{", "}")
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
            return tuple(p for p in raw_ns[2:].split("::") if p)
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


class _MacStructRoleInfo:
    """Classified field roles for a macOS hook/patch specification struct."""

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
            if fn3 in KNOWN_MAC_LEN_FIELD_NAMES and self._is_int_len_field(ft3):
                self.len_field = fn3
            else:
                self.extra_fields.add(fn3)
        elif len(fields) == 5:
            ft3, fn3, fd3 = fields[3]
            ft4, fn4, _ = fields[4]
            if ft4 in ("bool", "const bool"):
                if fn3 in KNOWN_MAC_LEN_FIELD_NAMES and self._is_int_len_field(ft3):
                    self.len_field = fn3
                self.is_patch_bool_field = fn4
            elif self._is_byte_buf_field(ft3, fd3):
                self.patch_field = fn3
                self.patch_array_dim = fd3
                if fn4 in KNOWN_MAC_LEN_FIELD_NAMES and self._is_int_len_field(ft4):
                    self.len_field = fn4
            else:
                if fn3 in KNOWN_MAC_LEN_FIELD_NAMES and self._is_int_len_field(ft3):
                    self.len_field = fn3
                self.extra_fields.add(fn4)
        elif len(fields) > 5:
            for ft_k, fn_k, _ in fields[3:]:
                if self.len_field is None and fn_k in KNOWN_MAC_LEN_FIELD_NAMES and self._is_int_len_field(ft_k):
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


def _split_top_level_plus_mac(expr: str) -> Optional[List[str]]:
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
        elif ch == "(":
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


def _extract_resolve_target_va_args_mac(expr: str) -> Optional[Tuple[str, str]]:
    s = _strip_outer_parens(expr)
    m = re.match(r"^(?:::)?(?:[A-Za-z_]\w*::)*resolve_target_va\s*\(", s)
    if not m:
        return None
    op = s.find("(", m.start())
    cp = _find_exact_matching_delim_mac(s, op, "(", ")")
    if cp != len(s) - 1:
        return None
    args = _split_top_level_args(s[op + 1 : cp])
    if len(args) != 2:
        return None
    return args[0].strip(), args[1].strip()


def _is_null_or_zero_ptr_expr_mac(expr: str) -> bool:
    s = _strip_outer_parens(expr)
    if not s or s in ("nullptr", "NULL"):
        return True
    iv = _parse_int_const_token(s)
    return iv is not None and iv == 0


def _extract_macos_module_entries(
    module_name: str,
    paths: List[str],
    global_rvas: Dict[str, int],
    global_sigs: Dict[str, bytes],
    quiet: bool = False,
) -> Tuple[List[Tuple[str, Optional[int], Optional[bytes], str, str, Optional[str]]], int, List[str]]:
    """
    Internal detailed extractor returning `(entries_6tuple, parse_errors, error_messages)` where each entry is:
        `(site_name, rva, sig_bytes, kind, file_line_loc, detail_error)`.
    """
    if module_name in ("mac_hook", "mac_entry", "mac_config", "mac_topology"):
        return [], 0, []

    file_segments: List[Tuple[str, int, int]] = []
    clean_parts: List[str] = []
    files: Dict[Path, str] = {}
    cur_line_base = 0
    for p in sorted(paths):
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            raw_txt = f.read().replace("\r\n", "\n").replace("\r", "\n")
        c_part = strip_cpp_comments(raw_txt)
        part_lines = c_part.count("\n") + 1
        file_segments.append((os.path.basename(p), cur_line_base + 1, cur_line_base + part_lines))
        cur_line_base += part_lines
        clean_parts.append(c_part)
        files[Path(p)] = c_part
    clean = "\n".join(clean_parts)
    ns_idx = _MacNamespaceScopeIndex(clean)

    def _pos_to_loc(pos: int) -> str:
        clamped = max(0, min(pos, len(clean)))
        total_ln = clean.count("\n", 0, clamped) + 1
        for fname, s_ln, e_ln in file_segments:
            if s_ln <= total_ln <= e_ln:
                return f"{fname}:{total_ln - s_ln + 1}"
        fallback = file_segments[-1][0] if file_segments else module_name
        return f"{fallback}:{total_ln}"

    parse_errors = 0
    error_messages: List[str] = []

    def _fail(msg: str) -> None:
        nonlocal parse_errors
        if msg not in error_messages:
            error_messages.append(msg)
            if not quiet:
                print(f"  [FAIL] {msg}")
            parse_errors += 1

    sdk_error = None
    try:
        sdk_rvas = load_interface_rvas(files, "macos_arm64_v462_9281", strip_cpp_comments, _parse_int_const_token)
    except InterfaceError as exc:
        sdk_rvas = {}
        sdk_error = exc
        _fail(str(exc))

    # Collect namespace-scoped named integer constants & enum constants
    const_ints_scoped: Dict[Tuple[Tuple[str, ...], str], Optional[int]] = {}
    for m in re.finditer(
        r"\b(?:inline\s+|static\s+|constexpr\s+|const\s+)+"
        r"(?:(?:std::)?(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|int|long(?:\s+long)?|short|unsigned(?:\s+(?:int|long(?:\s+long)?|short))?)|auto)\s+"
        r"(\w+)\s*(?:=\s*([^;{}]+)|\{\s*([^;{}]+)\s*\})\s*;",
        clean,
    ):
        decl_ns = ns_idx.enclosing_ns(m.start())
        rhs_tok = _strip_outer_parens((m.group(2) if m.group(2) is not None else m.group(3)).strip())
        const_ints_scoped[(decl_ns, m.group(1))] = _parse_int_const_token(rhs_tok)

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

    # Collect namespace-scoped RVA constants
    const_rvas_scoped: Dict[Tuple[Tuple[str, ...], str], int] = {}
    local_rva_names: Set[str] = set()
    rva_decl_pat = re.compile(
        r"\b(?:inline\s+)?(?:constexpr\s+|static\s+|const\s+)*"
        r"(?:(?:std::)?(?:uintptr_t|uint64_t|uint32_t|size_t|ptrdiff_t)|(?:::)?(?:mts::sdk::)?FuncRva)\s+(\w+)\s*"
        r"(?:=\s*([^;{}]+)|\{\s*([^;{}]+)\s*\}|\(\s*([^;()]+)\s*\))\s*;"
    )
    for m in rva_decl_pat.finditer(clean):
        r_name = m.group(1)
        rhs_rva = _strip_outer_parens((m.group(2) or m.group(3) or m.group(4) or "").strip())
        # Support `0x1002c5120ULL - 0x100000000ULL`
        sub_m = re.fullmatch(r"(0[xX][0-9a-fA-F'uUlLzZ]+)\s*-\s*(0[xX][0-9a-fA-F'uUlLzZ]+)", rhs_rva)
        val: Optional[int] = None
        if sub_m:
            v_lhs = _parse_int_const_token(sub_m.group(1))
            v_rhs = _parse_int_const_token(sub_m.group(2))
            if v_lhs is not None and v_rhs == EXPECTED_TEXT_VMADDR:
                val = v_lhs - v_rhs
        elif rhs_rva.lower().startswith("0x"):
            val = _parse_int_const_token(rhs_rva)
            if val is not None and EXPECTED_TEXT_VMADDR <= val < EXPECTED_TEXT_VMADDR + 0x04000000:
                val -= EXPECTED_TEXT_VMADDR
        if val is not None and 0x1000 <= val < 0x04000000:
            const_rvas_scoped[(ns_idx.enclosing_ns(m.start()), r_name)] = val
            local_rva_names.add(r_name)

    for gk, gv in global_rvas.items():
        if gk not in local_rva_names:
            const_rvas_scoped[((), gk)] = gv

    def _resolve_scoped_mac_rva_token(tok_raw: str, at_pos: int) -> Optional[int]:
        tok = _strip_outer_parens(re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", _strip_outer_parens(tok_raw)).strip())
        val = sdk_rvas.get(tok.removeprefix("::"))
        if val is not None:
            return val if 0x1000 <= val < 0x04000000 else None
        if not tok:
            return None
        if tok.lower().startswith("0x"):
            val = _parse_int_const_token(tok)
            if val is None:
                return None
            if EXPECTED_TEXT_VMADDR <= val < EXPECTED_TEXT_VMADDR + 0x04000000:
                val -= EXPECTED_TEXT_VMADDR
            return val if (0x1000 <= val < 0x04000000) else None
        if _CPP_QUAL_IDENT_RE.fullmatch(tok):
            hit = ns_idx.lookup(const_rvas_scoped, tok, at_pos)  # type: ignore[arg-type]
            if hit is not None and isinstance(hit[2], int):
                return hit[2]
        return None

    def _resolve_scoped_mac_rva_expr(expr: str, at_pos: int) -> Optional[int]:
        s = _strip_outer_parens(expr)
        if not s:
            return None
        rtv = _extract_resolve_target_va_args_mac(s)
        if rtv is not None:
            if _is_null_or_zero_ptr_expr_mac(rtv[0]):
                return None
            return _resolve_scoped_mac_rva_token(rtv[1], at_pos)
        plus_parts = _split_top_level_plus_mac(s)
        if plus_parts is not None and len(plus_parts) == 2:
            if _is_null_or_zero_ptr_expr_mac(plus_parts[0]):
                return None
            return _resolve_scoped_mac_rva_token(plus_parts[1], at_pos)
        if plus_parts is not None and len(plus_parts) == 1:
            return _resolve_scoped_mac_rva_token(plus_parts[0], at_pos)
        return None

    def _extract_param_names(param_blob: str) -> List[str]:
        names: List[str] = []
        for p_raw in _split_top_level_args(param_blob):
            lhs = p_raw.split("=", 1)[0].strip()
            lhs = re.sub(r"\[\s*[^\]]*\s*\]$", "", lhs).strip()
            pm = re.search(r"(\w+)\s*$", lhs)
            names.append(pm.group(1) if pm else "")
        return names

    # Extract function and lambda spans
    fn_spans: List[Tuple[str, int, int, Set[str]]] = []
    fn_def_pat = re.compile(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:->\s*[\w:*&\s]+)?\{"
    )
    for fm in fn_def_pat.finditer(clean):
        fn_nm = fm.group(1)
        if fn_nm in ("if", "for", "while", "switch", "catch", "namespace", "struct", "class", "alignas"):
            continue
        b_open = clean.rfind("{", fm.start(), fm.end())
        if b_open >= 0:
            b_close = _find_exact_matching_delim_mac(clean, b_open, "{", "}")
            if b_close > b_open:
                p_open = clean.find("(", fm.start(), b_open)
                p_close = _find_exact_matching_delim_mac(clean, p_open, "(", ")") if p_open >= 0 else -1
                p_set = (
                    set(n for n in _extract_param_names(clean[p_open + 1 : p_close]) if n)
                    if p_close > p_open
                    else set()
                )
                fn_spans.append((fn_nm, fm.start(), b_close, p_set))

    lam_spans: List[Tuple[str, List[str], int, int, int]] = []
    lam_pat = re.compile(
        r"\bauto\s+(\w+)\s*=\s*\[[^\]]*\]\s*\(([^)]*)\)\s*(?:mutable\s*)?(?:noexcept\s*)?(?:->\s*[\w:*&\s]+)?\{"
    )
    for lm in lam_pat.finditer(clean):
        b_open = clean.rfind("{", lm.start(), lm.end())
        if b_open >= 0:
            b_close = _find_exact_matching_delim_mac(clean, b_open, "{", "}")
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

    # Position-indexed local RVA alias assignments + reassignments
    local_aliases: Dict[str, List[Tuple[int, Optional[int], str]]] = {}
    for m in re.finditer(
        r"\b(?:const\s+|constexpr\s+)?(?:std::)?(?:uintptr_t|uint64_t|uint32_t|auto)\s+(\w+)\s*=\s*([^;{}]+);",
        clean,
    ):
        rhs_raw = m.group(2).strip()
        resolved = _resolve_scoped_mac_rva_expr(rhs_raw, m.start())
        local_aliases.setdefault(m.group(1), []).append((m.start(), resolved, rhs_raw))

    for m in re.finditer(r"(?<![=!<>+\-*/%&|^:])\b([A-Za-z_]\w*)\s*=\s*([^;=][^;{}]*);", clean):
        v_nm = m.group(1)
        if v_nm in local_aliases:
            rhs_raw = m.group(2).strip()
            if any(abs(m.start() - p0) <= 40 and r0 == rhs_raw for p0, _, r0 in local_aliases[v_nm]):
                continue
            resolved = _resolve_scoped_mac_rva_expr(rhs_raw, m.start())
            local_aliases[v_nm].append((m.start(), resolved, rhs_raw))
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
        rtv = _extract_resolve_target_va_args_mac(rhs_s)
        if rtv is not None:
            return not _is_null_or_zero_ptr_expr_mac(rtv[0])
        parts = _split_top_level_plus_mac(rhs_s)
        return bool(parts is not None and len(parts) == 2 and not _is_null_or_zero_ptr_expr_mac(parts[0]))

    def _resolve_mac_rva_at(expr: str, at_pos: int, require_base_plus: bool = False) -> Optional[int]:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr_mac(s):
            return None
        if _has_base_plus_or_rtv(s):
            return _resolve_scoped_mac_rva_expr(s, at_pos)
        if not require_base_plus:
            direct = _resolve_scoped_mac_rva_expr(s, at_pos)
            if direct is not None:
                return direct
        if re.fullmatch(r"[A-Za-z_]\w*", s):
            loc_hit = _lookup_local_rhs(s, at_pos)
            if loc_hit is not None:
                if require_base_plus and not _has_base_plus_or_rtv(loc_hit[1]):
                    return None
                return loc_hit[0]
        return None

    # Collect namespace-scoped C-array and std::array byte signatures + local byte buffers
    const_sigs_scoped: Dict[Tuple[Tuple[str, ...], str], bytes] = {}
    const_sig_sizeof_scoped: Dict[Tuple[Tuple[str, ...], str], int] = {}
    const_sig_dim_err_scoped: Dict[Tuple[Tuple[str, ...], str], str] = {}
    local_sig_names: Set[str] = set()
    local_byte_bufs: Dict[str, List[Tuple[int, Optional[int], Optional[bytes], Optional[str]]]] = {}

    def _is_inside_function_body(pos: int) -> bool:
        return any(s < pos < e for _, s, e, _ in fn_spans)

    for m in re.finditer(
        r"\b(?:inline\s+|static\s+|constexpr\s+|const\s+)*(?:std::)?uint8_t\s+(\w+)\s*\[\s*([^\]]*)\s*\]"
        r"(?:\s*=\s*\{([^}]*)\})?\s*;",
        clean,
    ):
        arr_name = m.group(1)
        dim_raw = m.group(2).strip()
        init_raw = m.group(3)
        has_init = init_raw is not None
        init_b = _parse_bytes_braced(init_raw) if (has_init and init_raw.strip()) else (b"" if has_init else None)
        dim_v = _resolve_int_or_const(dim_raw, m.start()) if dim_raw else None
        dim_err: Optional[str] = None
        if dim_raw and dim_v is None:
            dim_err = f"byte array '{arr_name}' has unparseable size [{dim_raw}]"
        elif dim_v is not None and dim_v <= 0:
            dim_err = f"byte array '{arr_name}' has non-positive size [{dim_v}]"
        elif dim_v is not None and init_b is not None and len(init_b) > 0 and dim_v != len(init_b):
            if not _is_inside_function_body(m.start()) or len(init_b) > dim_v:
                dim_err = f"byte array '{arr_name}' declared size [{dim_v}] != initializer length ({len(init_b)}B)"

        eff_sizeof = dim_v if dim_v is not None else (len(init_b) if (init_b is not None and len(init_b) > 0) else None)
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
            local_sig_names.add(arr_name)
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
        b = _parse_bytes_braced(inner)
        dim_v = _resolve_int_or_const(dim_raw, m.start())
        dim_err = None
        if dim_v is None:
            dim_err = f"std::array '{arr_name}' has unparseable size <{dim_raw}>"
        elif b is not None and dim_v != len(b):
            dim_err = f"std::array '{arr_name}' declared size <{dim_v}> != initializer length ({len(b)}B)"
        if b is not None:
            if _is_inside_function_body(m.start()):
                local_byte_bufs.setdefault(arr_name, []).append((m.start(), None if dim_err else dim_v, b, dim_err))
            else:
                key = (ns_idx.enclosing_ns(m.start()), arr_name)
                const_sigs_scoped[key] = b
                local_sig_names.add(arr_name)
                if dim_v is not None:
                    const_sig_sizeof_scoped[key] = dim_v
                if dim_err:
                    const_sig_dim_err_scoped[key] = dim_err

    for gk_s, gv_s in global_sigs.items():
        if gk_s not in local_sig_names:
            const_sigs_scoped[((), gk_s)] = gv_s
            const_sig_sizeof_scoped[((), gk_s)] = len(gv_s)

    def _lookup_local_buf(sym: str, at_pos: int) -> Tuple[bool, Optional[int], Optional[bytes], Optional[str]]:
        if sym not in local_byte_bufs:
            return False, None, None, None
        scope_s, _, _ = _enclosing_code_scope_bounds(at_pos)
        found = False
        best_len: Optional[int] = None
        best_b: Optional[bytes] = None
        best_err: Optional[str] = None
        for def_pos, d_len, d_b, d_err in local_byte_bufs[sym]:
            if scope_s <= def_pos < at_pos:
                found = True
                best_len = d_len
                best_b = d_b
                best_err = d_err
            elif def_pos >= at_pos:
                break
        return found, best_len, best_b, best_err

    def _unwrap_array_ptr_ident(s: str) -> Optional[str]:
        s_clean = _strip_outer_parens(s)
        if s_clean.startswith("&") and re.search(r"\[\s*0[uUlL]*\s*\]$", s_clean):
            cand = _strip_outer_parens(re.sub(r"\[\s*0[uUlL]*\s*\]$", "", s_clean[1:]).strip())
        else:
            cand = _strip_outer_parens(re.sub(r"\.\s*data\s*\(\s*\)\s*$", "", s_clean).strip())
        if cand and cand not in _CPP_NON_IDENT_KEYWORDS and _CPP_QUAL_IDENT_RE.fullmatch(cand):
            return cand
        return None

    def _resolve_mac_sig(expr: str, at_pos: int) -> Tuple[Optional[bytes], Optional[str]]:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr_mac(s) or _parse_int_const_token(s) is not None:
            return None, None
        if s.startswith("{") and s.endswith("}"):
            inner = s[1:-1].strip()
            if inner.startswith("{") and inner.endswith("}"):
                inner = inner[1:-1].strip()
            return _parse_bytes_braced(inner), None
        qsym = _unwrap_array_ptr_ident(s)
        if qsym is None:
            return None, None
        if "::" not in qsym:
            if _is_shadowed_by_param_or_ptr(qsym, at_pos):
                return None, None
            found_l, _, loc_b, loc_err = _lookup_local_buf(qsym, at_pos)
            if found_l:
                return loc_b, loc_err
        hit = ns_idx.lookup(const_sigs_scoped, qsym, at_pos)  # type: ignore[arg-type]
        if hit is not None and isinstance(hit[2], (bytes, bytearray)):
            return bytes(hit[2]), const_sig_dim_err_scoped.get((hit[0], hit[1]))
        return None, None

    def _resolve_mac_patch_buf_len(expr: str, at_pos: int) -> Tuple[bool, Optional[int], Optional[str]]:
        s = _strip_outer_parens(expr)
        if not s or _is_null_or_zero_ptr_expr_mac(s) or _parse_int_const_token(s) is not None:
            return True, None, f"null or invalid patch byte pointer '{expr.strip()}'"
        if s.startswith("{") and s.endswith("}"):
            b, _ = _resolve_mac_sig(s, at_pos)
            return True, (len(b) if b is not None else None), (None if b is not None else "invalid patch byte list")
        qsym = _unwrap_array_ptr_ident(s)
        if qsym is None:
            return False, None, None
        if "::" not in qsym:
            if _is_shadowed_by_param_or_ptr(qsym, at_pos):
                return False, None, None
            found_l, loc_len, _, loc_err = _lookup_local_buf(qsym, at_pos)
            if found_l:
                return True, loc_len, loc_err
        hit = ns_idx.lookup(const_sig_sizeof_scoped, qsym, at_pos)  # type: ignore[arg-type]
        if hit is not None and isinstance(hit[2], int):
            return True, hit[2], const_sig_dim_err_scoped.get((hit[0], hit[1]))
        hit_s = ns_idx.lookup(const_sigs_scoped, qsym, at_pos)  # type: ignore[arg-type]
        if hit_s is not None:
            return True, None, const_sig_dim_err_scoped.get((hit_s[0], hit_s[1]))
        return False, None, None

    def _resolve_mac_len_expr(expr: str, at_pos: int) -> Optional[int]:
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
            close_p = _find_exact_matching_delim_mac(s, open_p, "(", ")")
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
            found_l, loc_len, _, loc_err = _lookup_local_buf(inner, at_pos)
            if found_l:
                return None if loc_err else loc_len

        hit = ns_idx.lookup(const_sig_sizeof_scoped, inner, at_pos)  # type: ignore[arg-type]
        if hit is not None and isinstance(hit[2], int):
            if (hit[0], hit[1]) in const_sig_dim_err_scoped:
                return None
            return hit[2]
        return None

    def _check_mac_len_err(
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
                f"(expr='{len_expr}', expected {exp_desc})"
            )
        if sig is not None and passed_len != len(sig):
            return (
                f"{loc}: {kind} '{site_name}' passed signature length {passed_len} "
                f"(expr='{len_expr}') != expected signature array length {len(sig)}B"
            )
        if kind == "patch":
            if passed_len < 4 or (passed_len % 4 != 0):
                return (
                    f"{loc}: patch '{site_name}' passed length {passed_len}B (expr='{len_expr}') "
                    f"violates ARM64 4N-byte patch invariant (>= 4B, multiple of 4)"
                )
            if has_patch_buf or require_patch_buf:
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
                        f"!= expected signature array length {exp_desc}"
                    )
        else:
            if passed_len != MACOS_ARM64_DETOUR_LEN:
                return (
                    f"{loc}: detour '{site_name}' passed signature length {passed_len}B "
                    f"(expr='{len_expr}', expected 12B ARM64 3-instruction signature)"
                )
        if sig is not None:
            norm_kind = "patch" if kind == "patch" else "detour"
            need_pbuf = norm_kind == "patch" and (has_patch_buf or require_patch_buf)
            c_ok, c_reason = validate_site_length_contract(
                "macos_arm64_v462_9281",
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

    # Parse struct definitions & per-field roles
    struct_defs: Dict[str, List[Tuple[str, str, Optional[int]]]] = {}
    struct_roles: Dict[str, _MacStructRoleInfo] = {}
    for sm in re.finditer(r"\bstruct\s+(\w+)\s*\{([^{}]+)\}", clean):
        st_name = sm.group(1)
        fields: List[Tuple[str, str, Optional[int]]] = []
        for raw_decl in sm.group(2).split(";"):
            decl = " ".join(raw_decl.split()).strip()
            if not decl or ("(" in decl and "(*" not in decl):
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
                fdim = _resolve_int_or_const(arr_m.group(3).strip(), sm.start())
                fields.append((arr_m.group(1).strip(), arr_m.group(2).strip(), fdim))
            else:
                plain_m = re.match(r"^(.+?[\s*])(\w+)$", decl_lhs)
                if plain_m:
                    fields.append((plain_m.group(1).strip(), plain_m.group(2).strip(), None))
        if fields:
            struct_defs[st_name] = fields
            role_info = _MacStructRoleInfo(st_name, fields)
            if role_info.is_valid_hook_struct():
                struct_roles[st_name] = role_info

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
        b_close = _find_exact_matching_delim_mac(clean, b_open, "{", "}")
        if b_close > b_open:
            table_spans.append((b_open, b_close, tbl_name, st_type))

    def _enclosing_table(pos: int) -> Optional[Tuple[str, str]]:
        for b_open, b_close, tbl_name, st_type in table_spans:
            if b_open < pos < b_close:
                return tbl_name, st_type
        return None

    # Stored entries: [name, rva, sig, kind, loc, err]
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
        if err:
            _fail(err)
        target_idx: Optional[int] = None
        if name in index_by_name:
            cand_idx = index_by_name[name]
            prev_rva = entries[cand_idx][1]
            if prev_rva is not None and rva is not None and prev_rva != rva:
                c_err = (
                    f"{loc}: conflicting target RVA 0x{rva:08x} for '{name}' "
                    f"(table/previous declaration had 0x{prev_rva:08x})"
                )
                err = err or c_err
                _fail(c_err)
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
                c_err = (
                    f"{loc}: conflicting signatures at RVA 0x{(prev_rva or rva or 0):08x} "
                    f"({prev_name}: {prev_sig.hex()} vs {name}: {sig.hex()})"
                )
                if not merged_err:
                    merged_err = c_err
                _fail(c_err)
            elif merged_err is not None:
                merged_sig = None
            else:
                merged_sig = prev_sig if prev_sig is not None else sig
            merged_rva = prev_rva if prev_rva is not None else rva
            if prev_kind not in ("table", kind) and kind != "table" and not merged_err:
                c_err = f"{loc}: conflicting hook/patch kind ('{prev_kind}' vs '{kind}') for '{name}'"
                merged_err = c_err
                merged_sig = None
                _fail(c_err)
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
        entries.append([name, rva, None if err else sig, kind, loc, err])
        return new_idx

    # Pattern 1: Positional table rows `{"Name", rva, sig_or_braced, [len_or_meta], ...}`
    row_head_pat = re.compile(r'\{\s*"([^"]+)"\s*,')
    scan_pos = 0
    while True:
        rm = row_head_pat.search(clean, scan_pos)
        if not rm:
            break
        row_open = rm.start()
        row_close = _find_exact_matching_delim_mac(clean, row_open, "{", "}")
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
            idx = _record_entry(name, None, None, "table", row_loc, f"{row_loc}: malformed table entry '{name}'")
            if tbl_name:
                table_row_indices.setdefault(tbl_name, []).append(idx)
                all_table_entry_indices.add(idx)
            continue

        rva_expr, rva_pos = cols_with_pos[0]
        rva = _resolve_scoped_mac_rva_expr(rva_expr, rva_pos)
        sig_expr, sig_pos = cols_with_pos[1]
        sig, sig_dim_err = _resolve_mac_sig(sig_expr, sig_pos)
        row_err: Optional[str] = None
        if sig_dim_err:
            row_err = f"{row_loc}: table entry '{name}' {sig_dim_err}"
        elif rva is None:
            row_err = f"{_pos_to_loc(rva_pos)}: unresolved or invalid RVA '{rva_expr}' in table entry '{name}'"
        elif sig is None:
            row_err = f"{_pos_to_loc(sig_pos)}: null or unresolved signature '{sig_expr}' in table entry '{name}'"

        if len(st_fields) >= 3 and st_fields[2][2] is not None and sig is not None:
            if len(sig) != st_fields[2][2]:
                row_err = row_err or (
                    f"{row_loc}: table entry '{name}' signature length {len(sig)}B != "
                    f"struct field '{st_fields[2][1]}[{st_fields[2][2]}]' size"
                )

        row_kind = "table"
        row_checked_len = False
        if len(cols_with_pos) == 2:
            if len(st_fields) >= 4 and st_fields[3][1] in KNOWN_MAC_LEN_FIELD_NAMES:
                row_err = row_err or (
                    f"{row_loc}: table entry '{name}' omits required length field '{st_fields[3][1]}'"
                )
        elif len(cols_with_pos) == 3:
            col2_expr, col2_pos = cols_with_pos[2]
            is_len_col = True
            if len(st_fields) >= 4:
                is_len_col = st_fields[3][1] in KNOWN_MAC_LEN_FIELD_NAMES
            if is_len_col:
                row_checked_len = True
                passed_len = _resolve_mac_len_expr(col2_expr, col2_pos)
                row_err = row_err or _check_mac_len_err(
                    _pos_to_loc(col2_pos), name, "detour", sig, sig_dim_err, col2_expr, passed_len
                )
        elif len(cols_with_pos) == 4:
            col2_expr, col2_pos = cols_with_pos[2]
            col3_expr, col3_pos = cols_with_pos[3]
            if col3_expr in ("true", "false"):
                row_kind = "patch" if col3_expr == "true" else "detour"
                row_checked_len = True
                passed_len = _resolve_mac_len_expr(col2_expr, col2_pos)
                row_err = row_err or _check_mac_len_err(
                    _pos_to_loc(col2_pos),
                    name,
                    "patch" if row_kind == "patch" else "detour",
                    sig,
                    sig_dim_err,
                    col2_expr,
                    passed_len,
                )
            else:
                row_kind = "patch"
                row_checked_len = True
                has_pbuf, plen, p_dim_err = _resolve_mac_patch_buf_len(col2_expr, col2_pos)
                passed_len = _resolve_mac_len_expr(col3_expr, col3_pos)
                row_err = row_err or _check_mac_len_err(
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

    # Pattern 1c: C++20 designated initializers { .name = "Name", .rva = ..., .sig = ..., [.sig_len = ...] }
    desig_pat = re.compile(
        r'\{\s*\.\w+\s*=\s*"([^"]+)"\s*,[^{};]*?\.(?:rva|addr|target_rva|offset)\s*=\s*([^,;}]+)'
        r'[^{};]*?\.(?:sig|expected_sig|expected_bytes|bytes)\s*=\s*(?:\{\s*\{([^}]+)\}\s*\}|\{([^}]+)\}|([A-Za-z0-9_:]+))'
        r'(?:[^{};]*?\.(?:sig_len|len|expected_len|byte_len)\s*=\s*([^,;}]+))?[^{};]*\}'
    )
    for m in desig_pat.finditer(clean):
        name = m.group(1)
        d_loc = _pos_to_loc(m.start())
        rva = _resolve_scoped_mac_rva_expr(m.group(2), m.start(2))
        d_dim_err: Optional[str] = None
        if m.group(3) is not None:
            sig = _parse_bytes_braced(m.group(3))
        elif m.group(4) is not None:
            sig = _parse_bytes_braced(m.group(4))
        else:
            sig, d_dim_err = _resolve_mac_sig(m.group(5), m.start(5))
        d_err: Optional[str] = None
        d_checked_len = False
        if rva is None or sig is None:
            d_err = f"{d_loc}: unresolved RVA or signature in designated initializer '{name}'"
        elif d_dim_err:
            d_err = f"{d_loc}: {d_dim_err}"
        if m.group(6) is not None:
            d_checked_len = True
            d_len_expr = m.group(6).strip()
            d_passed_len = _resolve_mac_len_expr(d_len_expr, m.start(6))
            d_err = d_err or _check_mac_len_err(
                _pos_to_loc(m.start(6)), name, "detour", sig, d_dim_err, d_len_expr, d_passed_len
            )
        idx = _record_entry(name, rva, sig, "table", d_loc, d_err)
        tbl_info = _enclosing_table(m.start())
        if tbl_info:
            t_nm = tbl_info[0]
            table_row_indices.setdefault(t_nm, []).append(idx)
            all_table_entry_indices.add(idx)
            if t_nm not in table_has_len_col:
                table_has_len_col[t_nm] = d_checked_len
            else:
                table_has_len_col[t_nm] = table_has_len_col[t_nm] and d_checked_len

    def _find_enclosing_helper_def(
        call_pos: int,
    ) -> Optional[Tuple[str, List[str], int, int, int]]:
        best_lam: Optional[Tuple[str, List[str], int, int]] = None
        for l_nm, l_pnames, _, b_open, b_close in lam_spans:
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
            b_close = _find_exact_matching_delim_mac(clean, b_open, "{", "}")
            if b_open >= 0 and b_open < call_pos < b_close:
                p_open = clean.find("(", fm2.start(), b_open)
                p_close = _find_exact_matching_delim_mac(clean, p_open, "(", ")") if p_open >= 0 else -1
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

        _, fn_s, _ = _enclosing_fn_bounds(at_pos)
        for_pat = re.compile(
            r"\bfor\s*\([^;{}]*\b" + re.escape(idx_ident) + r"\b\s*=\s*([^;]+);\s*"
            + re.escape(idx_ident) + r"\s*(<=|<)\s*([^;]+);"
        )
        best_for = None
        for fm_loop in for_pat.finditer(clean, fn_s, at_pos):
            p_open = clean.find("(", fm_loop.start())
            p_close = _find_exact_matching_delim_mac(clean, p_open, "(", ")")
            b_open = clean.find("{", p_close) if p_close > 0 else -1
            b_close = _find_exact_matching_delim_mac(clean, b_open, "{", "}") if b_open > 0 else -1
            if b_open > 0 and b_open < at_pos < b_close:
                best_for = fm_loop
        if best_for is not None:
            lo_v = _resolve_int_or_const(best_for.group(1), best_for.start())
            op_s = best_for.group(2)
            hi_v = _resolve_int_or_const(_strip_outer_parens(best_for.group(3)), best_for.start())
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

        h_info = _find_enclosing_helper_def(at_pos)
        if h_info is not None:
            h_name, p_names, _, scan_s, scan_e = h_info
            if idx_ident in p_names:
                p_idx = p_names.index(idx_ident)
                resolved: List[int] = []
                for _, h_arg_start, h_blob in _iter_balanced_calls(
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

        for win_s in ([scope_s, fn_s] if scope_s != fn_s else [fn_s]):
            window = clean[win_s:at_pos]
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
                    for _, h_arg_start, h_blob in _iter_balanced_calls(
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
        if not s or _is_null_or_zero_ptr_expr_mac(s):
            return False

        def _is_valid_base_tok(b_tok: str) -> bool:
            bs = _strip_outer_parens(b_tok)
            return bool(
                not _is_null_or_zero_ptr_expr_mac(bs)
                and _parse_int_const_token(bs) is None
                and re.fullmatch(
                    r"(?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)*",
                    bs,
                )
            )

        def _is_rva_member(r_tok: str) -> bool:
            rs = _strip_outer_parens(r_tok)
            sc_m = re.match(r"^static_cast\s*<\s*(?:std::)?(?:uintptr_t|uint64_t|size_t)\s*>\s*\(", rs)
            if sc_m:
                op = rs.find("(", sc_m.start())
                cp = _find_exact_matching_delim_mac(rs, op, "(", ")")
                if cp == len(rs) - 1:
                    rs = _strip_outer_parens(rs[op + 1 : cp])
            rs = _strip_outer_parens(re.sub(r"\.\s*rva\s*\(\s*\)\s*$", "", rs).strip())
            return _extract_obj_member(rs, obj_pat, allow_data_ptr=False) == rva_field

        def _check_direct(rhs_s: str) -> bool:
            rtv = _extract_resolve_target_va_args_mac(rhs_s)
            if rtv is not None:
                return _is_valid_base_tok(rtv[0]) and _is_rva_member(rtv[1])
            parts = _split_top_level_plus_mac(rhs_s)
            if parts is None or len(parts) != 2:
                return False
            return (_is_valid_base_tok(parts[0]) and _is_rva_member(parts[1])) or (
                _is_valid_base_tok(parts[1]) and _is_rva_member(parts[0])
            )

        if _check_direct(s):
            return True
        if re.fullmatch(r"[A-Za-z_]\w*", s):
            loc_hit = _lookup_local_rhs(s, at_pos)
            if loc_hit is not None:
                return _check_direct(loc_hit[1])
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
        err_loc = call_loc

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
            arg0_expr, arg0_pos = args_with_pos[0]
            if _extract_obj_member(arg0_expr, obj_pat, allow_data_ptr=False) != roles.name_field:
                _set_err(
                    _pos_to_loc(arg0_pos),
                    f"{kind} call name argument '{arg0_expr}' must access '{st_name}::{roles.name_field}'",
                )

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

            for r_i in row_idxs:
                r_kind = str(entries[r_i][3])
                if kind == "detour" and r_kind == "patch":
                    _set_err(call_loc, f"detour call binds to patch-marked table row '{entries[r_i][0]}' in '{tname}'")
                elif kind == "patch" and r_kind == "detour":
                    _set_err(call_loc, f"patch call binds to detour-marked table row '{entries[r_i][0]}' in '{tname}'")

            if kind == "detour":
                is_five_arg = len(args_with_pos) == 5
                sig_expr, sig_pos = args_with_pos[2] if is_five_arg else args_with_pos[4]
                det_expr, det_pos = args_with_pos[3] if is_five_arg else args_with_pos[2]

                if _is_null_or_zero_ptr_expr_mac(det_expr):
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

                sig_loc = _pos_to_loc(sig_pos)
                if _is_null_or_zero_ptr_expr_mac(sig_expr) or _parse_int_const_token(_strip_outer_parens(sig_expr)) is not None:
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

                if is_five_arg:
                    for r_i in row_idxs:
                        r_sig = entries[r_i][2]
                        if isinstance(r_sig, (bytes, bytearray)) and len(r_sig) != 12:
                            _set_err(
                                sig_loc,
                                f"detour row '{entries[r_i][0]}' signature length {len(r_sig)}B != 12B ARM64 requirement",
                            )
                            break
                else:
                    len_expr, len_pos = args_with_pos[5]
                    len_loc = _pos_to_loc(len_pos)
                    s_len = _strip_outer_parens(len_expr)
                    len_fld = _extract_obj_member(s_len, obj_pat, allow_data_ptr=False)
                    sz_fld: Optional[str] = None
                    kw_m = re.match(r"^(sizeof|(?:(?:::)?std::)?size|_countof)\s*\(", s_len)
                    if kw_m:
                        op = s_len.find("(", kw_m.start())
                        cp = _find_exact_matching_delim_mac(s_len, op, "(", ")")
                        if cp == len(s_len) - 1:
                            sz_fld = _extract_obj_member(s_len[op + 1 : cp], obj_pat, allow_data_ptr=False)
                    if len_fld is not None:
                        if len_fld != roles.len_field or len_fld not in KNOWN_MAC_LEN_FIELD_NAMES:
                            _set_err(len_loc, f"detour call passes non-length struct member '{len_expr}'")
                        elif not tname or not table_has_len_col.get(tname, False):
                            _set_err(
                                len_loc,
                                f"detour call passes '{len_expr}' but table '{tname}' has no verified length column",
                            )
                    elif sz_fld is not None:
                        arr_dim = roles.expected_sig_array_dim if sz_fld == roles.expected_sig_field else None
                        if arr_dim is None:
                            _set_err(
                                len_loc,
                                f"detour call uses '{len_expr}' on non-array or non-signature field '{st_name}::{sz_fld}'",
                            )
                        elif arr_dim != 12:
                            _set_err(len_loc, f"detour call array '{st_name}::{sz_fld}[{arr_dim}]' != 12B")
                    else:
                        passed_len = _resolve_mac_len_expr(len_expr, len_pos)
                        if passed_len is None:
                            _set_err(len_loc, f"detour wrapper has unparseable signature length expression '{len_expr}'")
                        elif passed_len != 12:
                            _set_err(
                                len_loc,
                                f"detour wrapper passed invalid signature length {passed_len}B (expr='{len_expr}', expected 12B)",
                            )
            else:
                # 5-arg `apply_patch(name, target, expected_bytes, patch_bytes, patch_len)`
                exp_expr, exp_pos = args_with_pos[2]
                exp_loc = _pos_to_loc(exp_pos)
                if _is_null_or_zero_ptr_expr_mac(exp_expr) or _parse_int_const_token(_strip_outer_parens(exp_expr)) is not None:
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
                            _set_err(exp_loc, f"patch call passes unverified expected_bytes '{exp_expr}'")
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
                if _is_null_or_zero_ptr_expr_mac(pat_expr) or _parse_int_const_token(_strip_outer_parens(pat_expr)) is not None:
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
                        has_pbuf, plen, p_dim_err = _resolve_mac_patch_buf_len(pat_expr, pat_pos)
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

                len_expr, len_pos = args_with_pos[4]
                len_loc = _pos_to_loc(len_pos)
                s_len = _strip_outer_parens(len_expr)
                len_fld = _extract_obj_member(s_len, obj_pat, allow_data_ptr=False)
                sz_fld = None
                kw_m = re.match(r"^(sizeof|(?:(?:::)?std::)?size|_countof)\s*\(", s_len)
                if kw_m:
                    op = s_len.find("(", kw_m.start())
                    cp = _find_exact_matching_delim_mac(s_len, op, "(", ")")
                    if cp == len(s_len) - 1:
                        sz_fld = _extract_obj_member(s_len[op + 1 : cp], obj_pat, allow_data_ptr=False)
                if len_fld is not None:
                    if len_fld != roles.len_field or len_fld not in KNOWN_MAC_LEN_FIELD_NAMES:
                        _set_err(len_loc, f"patch call passes non-length struct member '{len_expr}'")
                    elif not tname or not table_has_len_col.get(tname, False):
                        _set_err(
                            len_loc,
                            f"patch call passes '{len_expr}' but table '{tname}' has no verified length column",
                        )
                elif sz_fld is not None:
                    arr_dim = (
                        roles.expected_sig_array_dim
                        if sz_fld == roles.expected_sig_field
                        else (roles.patch_array_dim if sz_fld == roles.patch_field else None)
                    )
                    if arr_dim is None:
                        _set_err(len_loc, f"patch call uses '{len_expr}' on non-array field '{st_name}::{sz_fld}'")
                    elif arr_dim < 4 or (arr_dim % 4 != 0):
                        _set_err(len_loc, f"patch call array '{st_name}::{sz_fld}[{arr_dim}]' violates 4N-byte invariant")
                else:
                    passed_len = _resolve_mac_len_expr(len_expr, len_pos)
                    if passed_len is None:
                        _set_err(len_loc, f"patch wrapper has unparseable length expression '{len_expr}'")
                    elif passed_len < 4 or (passed_len % 4 != 0):
                        _set_err(len_loc, f"patch wrapper passed invalid length {passed_len}B (expr='{len_expr}')")
                    else:
                        for r_i in row_idxs:
                            r_sig = entries[r_i][2]
                            if isinstance(r_sig, (bytes, bytearray)) and len(r_sig) != passed_len:
                                _set_err(
                                    len_loc,
                                    f"patch wrapper passed length {passed_len}B != row '{entries[r_i][0]}' ({len(r_sig)}B)",
                                )
                                break

        if err_msg is not None:
            _fail(err_msg)
            for i in row_idxs:
                bound_entry_indices.add(i)
                entries[i][2] = None
                if entries[i][5] is None:
                    entries[i][4] = err_loc
                    entries[i][5] = err_msg
        else:
            for i in row_idxs:
                bound_entry_indices.add(i)
                if entries[i][3] == "table":
                    entries[i][3] = kind

    def _check_helper_caller_detour_args(call_pos: int, det_expr: str) -> Optional[Tuple[str, str]]:
        h_info = _find_enclosing_helper_def(call_pos)
        if h_info is None:
            return None
        h_name, p_names, _, scan_s, scan_e = h_info
        s_det = _strip_outer_parens(det_expr)
        rc_m = re.match(r"^(?:reinterpret_cast|static_cast)\s*<[^>]+>\s*\(", s_det)
        if rc_m:
            op = s_det.find("(", rc_m.start())
            cp = _find_exact_matching_delim_mac(s_det, op, "(", ")")
            if cp == len(s_det) - 1:
                s_det = _strip_outer_parens(s_det[op + 1 : cp])
        if s_det not in p_names:
            return None
        det_p_idx = p_names.index(s_det)
        for _, h_arg_start, h_blob in _iter_balanced_calls(
            clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
        ):
            h_args = _split_top_level_args_with_pos(h_blob, h_arg_start)
            if len(h_args) > det_p_idx and _is_null_or_zero_ptr_expr_mac(h_args[det_p_idx][0]):
                loc_bad = _pos_to_loc(h_args[det_p_idx][1])
                return loc_bad, f"{loc_bad}: helper call to '{h_name}' passes null detour function"
        return None

    processed_helpers: Set[Tuple[str, int]] = set()

    def _handle_mac_helper_wrapper_call(
        kind: str,
        args_with_pos: List[Tuple[str, int]],
        call_pos: int,
    ) -> None:
        call_loc = _pos_to_loc(call_pos)
        helper_info = _find_enclosing_helper_def(call_pos)
        if helper_info is None:
            _fail(f"{call_loc}: could not resolve enclosing helper for non-literal {kind} call")
            return

        h_name, p_names, h_body_open, scan_s, scan_e = helper_info
        is_five_arg_detour = kind == "detour" and len(args_with_pos) == 5

        name_arg = args_with_pos[0][0].strip()
        rva_arg = args_with_pos[1][0].strip()
        if kind == "detour":
            sig_arg, sig_pos_in_h = args_with_pos[2] if is_five_arg_detour else args_with_pos[4]
            det_arg, det_pos = args_with_pos[3] if is_five_arg_detour else args_with_pos[2]
            patch_arg, patch_pos_in_h = ("", call_pos)
            len_arg, len_pos = ("12", call_pos) if is_five_arg_detour else args_with_pos[5]
        else:
            sig_arg, sig_pos_in_h = args_with_pos[2]
            det_arg, det_pos = ("", call_pos)
            patch_arg, patch_pos_in_h = args_with_pos[3]
            len_arg, len_pos = args_with_pos[4]
        len_loc = _pos_to_loc(len_pos)

        def _direct_param_idx(expr_s: str) -> Optional[int]:
            s_clean = _strip_outer_parens(expr_s)
            return p_names.index(s_clean) if s_clean in p_names else None

        def _rva_param_idx(expr_s: str) -> Tuple[Optional[int], bool]:
            s_clean = _strip_outer_parens(expr_s)
            if s_clean in p_names:
                return p_names.index(s_clean), False
            rtv = _extract_resolve_target_va_args_mac(s_clean)
            if rtv is not None:
                rhs_p = _strip_outer_parens(rtv[1])
                if rhs_p in p_names and not _is_null_or_zero_ptr_expr_mac(rtv[0]):
                    return p_names.index(rhs_p), True
            parts = _split_top_level_plus_mac(s_clean)
            if parts is not None and len(parts) == 2:
                rhs_p = _strip_outer_parens(parts[1])
                lhs_p = _strip_outer_parens(parts[0])
                if rhs_p in p_names and not _is_null_or_zero_ptr_expr_mac(lhs_p):
                    return p_names.index(rhs_p), True
            if re.fullmatch(r"[A-Za-z_]\w*", s_clean):
                loc_hit = _lookup_local_rhs(s_clean, call_pos)
                if loc_hit is not None:
                    rtv_l = _extract_resolve_target_va_args_mac(loc_hit[1])
                    if rtv_l is not None:
                        rhs_p = _strip_outer_parens(rtv_l[1])
                        if rhs_p in p_names and not _is_null_or_zero_ptr_expr_mac(rtv_l[0]):
                            return p_names.index(rhs_p), True
                    l_parts = _split_top_level_plus_mac(loc_hit[1])
                    if l_parts is not None and len(l_parts) == 2:
                        rhs_p = _strip_outer_parens(l_parts[1])
                        lhs_p = _strip_outer_parens(l_parts[0])
                        if rhs_p in p_names and not _is_null_or_zero_ptr_expr_mac(lhs_p):
                            return p_names.index(rhs_p), True
            return None, False

        name_idx = _direct_param_idx(name_arg)
        rva_idx, helper_adds_base = _rva_param_idx(rva_arg)
        sig_idx = _direct_param_idx(sig_arg)
        patch_idx = _direct_param_idx(patch_arg) if kind == "patch" else None
        len_idx = None if is_five_arg_detour else _direct_param_idx(len_arg)

        helper_err: Optional[str] = None
        if kind == "detour" and _is_null_or_zero_ptr_expr_mac(det_arg):
            helper_err = f"{_pos_to_loc(det_pos)}: detour helper '{h_name}' passes null detour function"
        if _is_null_or_zero_ptr_expr_mac(sig_arg):
            helper_err = helper_err or (
                f"{_pos_to_loc(sig_pos_in_h)}: {kind} helper '{h_name}' passes null expected signature"
            )

        fixed_patch_buf: Tuple[bool, Optional[int], Optional[str], bool] = (False, None, None, False)
        if kind == "patch" and patch_idx is None:
            if _is_null_or_zero_ptr_expr_mac(patch_arg):
                helper_err = helper_err or (
                    f"{_pos_to_loc(patch_pos_in_h)}: patch helper '{h_name}' passes null patch_bytes"
                )
            else:
                hp_ok, hp_len, hp_err = _resolve_mac_patch_buf_len(patch_arg, call_pos)
                is_local_scratch = (
                    "::" not in _strip_outer_parens(patch_arg)
                    and _lookup_local_buf(_strip_outer_parens(patch_arg), call_pos)[0]
                )
                fixed_patch_buf = (hp_ok, hp_len, hp_err, is_local_scratch)

        fixed_helper_len: Optional[int] = 12 if is_five_arg_detour else None
        if not is_five_arg_detour and len_idx is None:
            fixed_helper_len = _resolve_mac_len_expr(len_arg, len_pos)
            if fixed_helper_len is None:
                helper_err = helper_err or (
                    f"{len_loc}: {kind} helper '{h_name}' passes unparseable signature length expression '{len_arg}'"
                )
            elif kind == "patch" and (fixed_helper_len < 4 or fixed_helper_len % 4 != 0):
                helper_err = helper_err or (
                    f"{len_loc}: patch helper '{h_name}' passes invalid length {fixed_helper_len}B (expr='{len_arg}')"
                )
            elif kind != "patch" and fixed_helper_len != 12:
                helper_err = helper_err or (
                    f"{len_loc}: detour helper '{h_name}' passes invalid length {fixed_helper_len}B (expr='{len_arg}')"
                )

        if name_idx is None or rva_idx is None or sig_idx is None:
            _fail(
                helper_err
                or f"{call_loc}: {kind} helper '{h_name}' does not forward name/rva/sig parameters cleanly"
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
        for h_call_pos, h_arg_start, h_blob in _iter_balanced_calls(
            clean[scan_s:scan_e], r"\b" + re.escape(h_name) + r"\s*\(", scan_s
        ):
            h_args = _split_top_level_args_with_pos(h_blob, h_arg_start)
            req_max = max(i for i in (name_idx, rva_idx, sig_idx, patch_idx, len_idx) if i is not None)
            if len(h_args) <= req_max:
                continue

            first_h_arg = h_args[name_idx][0].strip()
            lit_m = re.fullmatch(r'"([^"]+)"', first_h_arg)
            if not lit_m:
                sub_bind = _resolve_obj_table_binding(first_h_arg, h_call_pos)
                if sub_bind is not None:
                    saw_helper_call = True
                    if kind == "detour":
                        if is_five_arg_detour:
                            synth_args = [
                                h_args[name_idx],
                                h_args[rva_idx],
                                h_args[sig_idx],
                                ("helper_detour_fn", h_call_pos),
                                ("helper_out_orig", h_call_pos),
                            ]
                        else:
                            c_len_pair = h_args[len_idx] if len_idx is not None else (len_arg, len_pos)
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
                        c_len_pair = h_args[len_idx] if len_idx is not None else (len_arg, len_pos)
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
            c_rva = _resolve_mac_rva_at(c_rva_expr, h_call_pos, require_base_plus=not helper_adds_base)
            c_sig_expr, c_sig_pos = h_args[sig_idx]
            c_sig, c_sig_dim_err = _resolve_mac_sig(c_sig_expr, c_sig_pos)

            if len_idx is not None:
                c_len_expr, c_len_pos = h_args[len_idx]
                c_len_loc = _pos_to_loc(c_len_pos)
                c_passed_len = _resolve_mac_len_expr(c_len_expr, c_len_pos)
            else:
                c_len_expr = len_arg
                c_len_loc = _pos_to_loc(c_sig_pos) if is_five_arg_detour else len_loc
                c_passed_len = fixed_helper_len

            has_pbuf = False
            p_expr = ""
            plen: Optional[int] = None
            p_dim_err: Optional[str] = None
            allow_oversize = False
            if kind == "patch":
                if patch_idx is not None:
                    p_expr, p_pos = h_args[patch_idx]
                    has_pbuf, plen, p_dim_err = _resolve_mac_patch_buf_len(p_expr, p_pos)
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
                c_err = _check_mac_len_err(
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
                    require_patch_buf=(kind == "patch"),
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
            _fail(helper_err)

    saw_any_install_call = False
    # Pattern 2: Calls to install_detour(...) (5-arg MacInstallDetourFn OR 6-arg mts_install_detour)
    for call_pos, arg_start, arg_blob in _iter_balanced_calls(
        clean, r"\b(?:(?:\w+\s*(?:\.|->)\s*)|mac_|mts_)?install_detour\s*\("
    ):
        args_with_pos = _split_top_level_args_with_pos(arg_blob, arg_start)
        if not args_with_pos:
            continue
        first_arg = args_with_pos[0][0]
        if re.match(r"^(?:const\s+)?char\s*\*", first_arg):
            continue
        saw_any_install_call = True
        call_loc = _pos_to_loc(call_pos)
        if len(args_with_pos) not in (5, 6):
            _fail(f"{call_loc}: install_detour('{first_arg}') expected 5 or 6 arguments, got {len(args_with_pos)}")
            continue

        nm_m = re.fullmatch(r'"([^"]+)"', first_arg)
        if nm_m:
            name = nm_m.group(1)
            rva_expr, rva_pos = args_with_pos[1]
            rva = _resolve_mac_rva_at(rva_expr, call_pos, require_base_plus=True)
            if len(args_with_pos) == 5:
                sig_expr, sig_pos = args_with_pos[2]
                det_expr, det_pos = args_with_pos[3]
                sig, sig_dim_err = _resolve_mac_sig(sig_expr, sig_pos)
                len_expr, len_pos = ("12", sig_pos)
                passed_len: Optional[int] = 12
            else:
                det_expr, det_pos = args_with_pos[2]
                sig_expr, sig_pos = args_with_pos[4]
                sig, sig_dim_err = _resolve_mac_sig(sig_expr, sig_pos)
                len_expr, len_pos = args_with_pos[5]
                passed_len = _resolve_mac_len_expr(len_expr, len_pos)

            err: Optional[str] = None
            err_loc = _pos_to_loc(len_pos)
            if rva is None:
                err_loc = _pos_to_loc(rva_pos)
                err = f"{err_loc}: detour '{name}' has unresolved or invalid target RVA '{rva_expr}'"
            elif _is_null_or_zero_ptr_expr_mac(det_expr):
                err_loc = _pos_to_loc(det_pos)
                err = f"{err_loc}: detour '{name}' passes null detour function '{det_expr}'"
            elif sig is None:
                err_loc = _pos_to_loc(sig_pos)
                err = f"{err_loc}: detour '{name}' has null or unresolved expected signature '{sig_expr}'"
            else:
                err = _check_mac_len_err(err_loc, name, "detour", sig, sig_dim_err, len_expr, passed_len)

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
            det_arg_for_chk = args_with_pos[3][0] if len(args_with_pos) == 5 else args_with_pos[2][0]
            det_bad = _check_helper_caller_detour_args(call_pos, det_arg_for_chk)
            _validate_struct_wrapper_call(st_bind, "detour", args_with_pos, call_pos)
            if det_bad is not None:
                _fail(det_bad[1])
                for r_i in st_bind[3]:
                    entries[r_i][2] = None
                    if entries[r_i][5] is None:
                        entries[r_i][4] = det_bad[0]
                        entries[r_i][5] = det_bad[1]
        else:
            _handle_mac_helper_wrapper_call("detour", args_with_pos, call_pos)

    # Pattern 3: Calls to apply_patch(...) / mac_apply_patch(...) / mts_apply_code_patch(...)
    for call_pos, arg_start, arg_blob in _iter_balanced_calls(
        clean, r"\b(?:(?:\w+\s*(?:\.|->)\s*)|mac_|mts_)?apply_(?:code_)?patch\s*\("
    ):
        args_with_pos = _split_top_level_args_with_pos(arg_blob, arg_start)
        if not args_with_pos:
            continue
        first_arg = args_with_pos[0][0]
        if re.match(r"^(?:const\s+)?char\s*\*", first_arg):
            continue
        saw_any_install_call = True
        call_loc = _pos_to_loc(call_pos)
        if len(args_with_pos) != 5:
            _fail(f"{call_loc}: apply_patch('{first_arg}') takes 5 arguments, got {len(args_with_pos)}")
            continue

        nm_m = re.fullmatch(r'"([^"]+)"', first_arg)
        if nm_m:
            name = nm_m.group(1)
            rva_expr, rva_pos = args_with_pos[1]
            rva = _resolve_mac_rva_at(rva_expr, call_pos, require_base_plus=True)
            sig_expr, sig_pos = args_with_pos[2]
            sig, sig_dim_err = _resolve_mac_sig(sig_expr, sig_pos)
            patch_expr, patch_pos = args_with_pos[3]
            has_pbuf, plen, p_dim_err = _resolve_mac_patch_buf_len(patch_expr, patch_pos)
            len_expr, len_pos = args_with_pos[4]
            len_loc = _pos_to_loc(len_pos)
            passed_len = _resolve_mac_len_expr(len_expr, len_pos)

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
                err = _check_mac_len_err(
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
                err = _check_mac_len_err(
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
            _handle_mac_helper_wrapper_call("patch", args_with_pos, call_pos)

    # Report any static byte array dimension mismatch errors even if unreferenced
    for (_, arr_nm), dim_e in const_sig_dim_err_scoped.items():
        _fail(f"{module_name}: {dim_e}")

    # Enforce 100% table-row-to-install-call binding (orphan/uncalled table rows FAIL CLOSED!)
    for tname, t_rows in table_row_indices.items():
        for r_idx in t_rows:
            if r_idx not in bound_entry_indices:
                entries[r_idx][2] = None
                if entries[r_idx][5] is None:
                    r_loc = str(entries[r_idx][4])
                    r_nm = str(entries[r_idx][0])
                    o_err = (
                        f"{r_loc}: table row '{r_nm}' in '{tname}' is never passed to any valid detour/patch install call"
                    )
                    entries[r_idx][5] = o_err
                    _fail(o_err)

    detailed_entries: List[Tuple[str, Optional[int], Optional[bytes], str, str, Optional[str]]] = []
    if sdk_error:
        detailed_entries.append(("<sdk_interface>", None, None, "detour", sdk_error.loc, str(sdk_error)))
    for e in entries:
        e_nm, e_rva, e_sig, e_kind, e_loc, e_err = e
        detailed_entries.append(
            (
                str(e_nm),
                e_rva if isinstance(e_rva, int) else None,
                None if e_err is not None else (bytes(e_sig) if isinstance(e_sig, (bytes, bytearray)) else None),
                str(e_kind),
                str(e_loc),
                str(e_err) if e_err is not None else None,
            )
        )

    has_rva_sites = any(e[1] is not None for e in detailed_entries)
    if module_name.startswith("opt_mac_") and saw_any_install_call and not has_rva_sites and parse_errors == 0:
        _fail(f"{module_name}: calls install_detour/apply_patch but 0 sites were extracted")

    return detailed_entries, parse_errors, error_messages


def extract_macos_module_hooks_detailed(
    module_name: str,
    paths: List[str],
    global_rvas: Dict[str, int],
    global_sigs: Dict[str, bytes],
    quiet: bool = False,
) -> Tuple[List[Tuple[str, int, Optional[bytes], str]], int, List[str]]:
    """
    Extract `(site_name, rva, sig_bytes, kind)` from a module's `.h` + `.cpp` files,
    returning `(sites, parse_errors, error_messages)`.
    Enforces strict C++20 integer literals, balanced `sizeof`/`std::size`/`_countof`,
    namespace-scoped symbol lookup, full per-argument struct/table-driven call validation,
    and 100% table-row-to-install-call coverage.
    """
    entries_6, parse_errors, error_messages = _extract_macos_module_entries(
        module_name, paths, global_rvas, global_sigs, quiet=quiet
    )
    sites_out: List[Tuple[str, int, Optional[bytes], str]] = [
        (nm, rva, sig, knd)
        for nm, rva, sig, knd, _loc, _err in entries_6
        if isinstance(rva, int)
    ]
    return sites_out, parse_errors, error_messages


def extract_macos_module_hooks(
    module_name: str,
    paths: List[str],
    global_rvas: Dict[str, int],
    global_sigs: Dict[str, bytes],
    quiet: bool = False,
) -> Tuple[List[Tuple[str, int, Optional[bytes], str]], int]:
    """
    Extract `(site_name, rva, sig_bytes, kind)` from a module's `.h` + `.cpp` files.
    Returns `(sites, parse_errors)`.
    """
    sites, parse_errs, _ = extract_macos_module_hooks_detailed(
        module_name, paths, global_rvas, global_sigs, quiet=quiet
    )
    return sites, parse_errs


def check_arm64_first_instruction(rva: int, code: bytes, md) -> Tuple[bool, str]:
    """
    Disassemble first 4-byte instruction at rva and reject ret/br/blr/pac*.
    Uses Capstone CS_ARCH_ARM64 when available, plus pure-Python ARM64 fallback.
    """
    if len(code) < 4:
        return False, "<truncated <4B>"

    word = struct.unpack_from("<I", code, 0)[0]

    if md is not None:
        insns = list(md.disasm(code[:4], EXPECTED_TEXT_VMADDR + rva))
        if not insns:
            return False, f"<undecodable 0x{word:08x}>"
        ins = insns[0]
        mnem = ins.mnemonic.lower()
        text = f"{ins.mnemonic} {ins.op_str}".strip()
        bad = (
            mnem.startswith("ret")
            or mnem in ("br", "braa", "brab", "braaz", "brabz")
            or mnem in ("blr", "blraa", "blrab", "blraaz", "blrabz")
            or mnem.startswith("pac")
        )
        return (not bad), text

    # Pure-Python ARM64 A64 instruction safety fallback
    if (word & 0xFFFFFC1F) == 0xD65F0000 or word in (0xD65F0BFF, 0xD65F0FFF):
        return False, f"ret* (0x{word:08x})"
    if (word & 0xFEFFF000) == 0xD61F0000:
        return False, f"br* (0x{word:08x})"
    if (word & 0xFEFFF000) == 0xD63F0000:
        return False, f"blr* (0x{word:08x})"
    is_pac_hint = word in (0xD503231F, 0xD503233F, 0xD503235F, 0xD503237F, 0xD503211F, 0xD503215F)
    is_pac_dp1 = (word & 0xFFFFFC00) in (
        0xDAC10000,
        0xDAC10400,
        0xDAC10800,
        0xDAC10C00,
        0xDAC12000,
        0xDAC12400,
        0xDAC12800,
        0xDAC12C00,
    )
    is_pac_ga = (word & 0xFFE0FC00) == 0x9AC03000
    if is_pac_hint or is_pac_dp1 or is_pac_ga:
        return False, f"pac* (0x{word:08x})"
    return True, f"word=0x{word:08x} (no capstone)"


def find_working_bash() -> Optional[str]:
    if sys.platform != "win32":
        b = shutil.which("bash")
        if b:
            return b
        return None
    pf64 = os.environ.get("ProgramFiles", "")
    pf86 = os.environ.get("ProgramFiles(x86)", "")
    candidates: List[str] = []
    if pf64:
        candidates.append(os.path.join(pf64, "Git", "bin", "bash.exe"))
        candidates.append(os.path.join(pf64, "Git", "usr", "bin", "bash.exe"))
    if pf86:
        candidates.append(os.path.join(pf86, "Git", "bin", "bash.exe"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return shutil.which("bash")


def check_shell_syntax_fallback(text: str, path: str) -> Optional[str]:
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#!"):
        return f"Missing #! shebang in {path}"
    if "bash" not in lines[0] and "sh" not in lines[0]:
        return f"Unexpected shebang '{lines[0]}' in {path}"
    return None


def verify_shell_scripts(mt_root: str) -> int:
    errors = 0
    bash_exe = find_working_bash()
    scripts: List[str] = []
    for root, _, files in os.walk(mt_root):
        for fn in sorted(files):
            if fn.endswith(".sh") or fn.endswith(".command"):
                scripts.append(os.path.join(root, fn))
    scripts.sort()

    if not scripts:
        print(f"  [WARN] No .sh or .command scripts found under {mt_root}")
        return 0

    for path in scripts:
        rel = os.path.relpath(path, mt_root)
        with open(path, "rb") as f:
            raw = f.read()
        if b"\r" in raw:
            pos = raw.index(b"\r")
            print(f"  [FAIL] {rel}: contains CR (0x0D) byte at offset {pos} (must be strict LF!)")
            errors += 1
            continue
        if not raw.endswith(b"\n"):
            print(f"  [FAIL] {rel}: missing trailing LF newline")
            errors += 1
            continue

        text = raw.decode("utf-8", errors="replace")
        fallback_err = check_shell_syntax_fallback(text, rel)
        if fallback_err:
            print(f"  [FAIL] {fallback_err}")
            errors += 1
            continue

        if bash_exe:
            proc = subprocess.run(
                [bash_exe, "-n", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if proc.returncode != 0:
                print(f"  [FAIL] {rel}: bash -n failed: {proc.stderr.strip()}")
                errors += 1
                continue
            print(f"  [PASS] {rel}: strict LF ({len(raw)} B) + bash -n OK")
        else:
            print(f"  [PASS] {rel}: strict LF ({len(raw)} B) + shebang OK (bash -n skipped: no bash)")

    return errors


def validate_macos_site_signature_len(sig: Optional[bytes], kind: str) -> bool:
    if sig is None:
        return False
    norm_kind = "patch" if kind == "patch" else "detour"
    ok, _ = validate_site_length_contract("macos_arm64_v462_9281", norm_kind, len(sig), len(sig))
    return ok


def validate_macos_site_count_floors(
    per_module_counts: Dict[str, int],
    total_sites: int,
    quiet: bool = False,
) -> int:
    errors = 0
    for mod_name, min_expected in sorted(EXPECTED_MIN_MACOS_MODULE_SITES.items()):
        actual = per_module_counts.get(mod_name, 0)
        if actual < min_expected:
            if not quiet:
                print(
                    f"  [FAIL] macOS module {mod_name} site count dropped below baseline floor: "
                    f"discovered {actual} < expected >= {min_expected}"
                )
            errors += 1
    for mod_name, actual in sorted(per_module_counts.items()):
        if mod_name.startswith("opt_mac_") and mod_name not in EXPECTED_MIN_MACOS_MODULE_SITES and actual == 0:
            if not quiet:
                print(f"  [FAIL] macOS module {mod_name} discovered 0 hook/patch sites")
            errors += 1
    if total_sites < EXPECTED_MIN_MACOS_TOTAL_SITES:
        if not quiet:
            print(
                f"  [FAIL] macOS total hook/patch site count dropped below baseline floor: "
                f"discovered {total_sites} < expected >= {EXPECTED_MIN_MACOS_TOTAL_SITES}"
            )
        errors += 1
    return errors


def collect_macos_modules_and_globals(
    src_files: List[str],
) -> Tuple[Dict[str, List[str]], Dict[str, int], Dict[str, bytes]]:
    global_rvas: Dict[str, int] = {}
    global_sigs: Dict[str, bytes] = {}
    modules: Dict[str, List[str]] = {}
    for p in src_files:
        stem = os.path.splitext(os.path.basename(p))[0]
        modules.setdefault(stem, []).append(p)
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            c = strip_cpp_comments(f.read())
        for m in re.finditer(
            r'\b(?:inline\s+)?(?:constexpr\s+|static\s+|const\s+)*'
            r'(?:(?:std::)?(?:uintptr_t|uint64_t|uint32_t|size_t|ptrdiff_t)|(?:::)?(?:mts::sdk::)?FuncRva)\s+(\w+)\s*'
            r'(?:=\s*(0x[0-9a-fA-F\']+)[uUlL]*(?:\s*-\s*0x100000000[uUlL]*)?|\{\s*(0x[0-9a-fA-F\']+)[uUlL]*\s*\}|\(\s*(0x[0-9a-fA-F\']+)[uUlL]*\s*\))\s*;',
            c,
        ):
            hex_tok = m.group(2) or m.group(3) or m.group(4)
            val = int(hex_tok.replace("'", ""), 16)
            if EXPECTED_TEXT_VMADDR <= val < EXPECTED_TEXT_VMADDR + 0x04000000:
                val -= EXPECTED_TEXT_VMADDR
            if 0x1000 <= val < 0x04000000:
                global_rvas[m.group(1)] = val
        for m in re.finditer(
            r'\b(?:inline\s+|static\s+|constexpr\s+|const\s+)*uint8_t\s+(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{([^}]+)\}\s*;',
            c,
        ):
            b = _parse_bytes_braced(m.group(2))
            if b is not None:
                global_sigs[m.group(1)] = b
        for m in re.finditer(
            r'std::array\s*<\s*uint8_t\s*,\s*\d+\s*>\s+(\w+)\s*=\s*\{\s*(?:\{([^}]+)\}|([^;{}]+))\s*\}\s*;',
            c,
        ):
            inner = m.group(2) if m.group(2) is not None else m.group(3)
            b = _parse_bytes_braced(inner)
            if b is not None:
                global_sigs[m.group(1)] = b
    return modules, global_rvas, global_sigs


def verify_macos_source_hook_contracts(src_files: List[str], quiet: bool = False) -> int:
    """
    Source-only macOS arm64 hook/patch contract audit (runs even in `--dylib-only` CI mode without Stellaris.app).
    Verifies 0 parse errors, `sig is not None`, 12B detour / 4N B patch signature lengths, 4-byte alignment,
    `__TEXT,__text` bounds (`0x00008490..0x02bda32c`), zero RVA / 4-byte range overlaps, and 75-site floor.
    """
    modules, global_rvas, global_sigs = collect_macos_modules_and_globals(src_files)
    if not any(m.startswith("opt_mac_") for m in modules):
        return 0

    errors = 0
    rva_owners: Dict[int, Tuple[str, str]] = {}
    hook_ranges: List[Tuple[int, int, str, str]] = []
    per_mod_counts: Dict[str, int] = {}
    total_sites = 0

    for mod_name in sorted(modules.keys()):
        sites, parse_errs = extract_macos_module_hooks(
            mod_name, modules[mod_name], global_rvas, global_sigs
        )
        errors += parse_errs
        per_mod_counts[mod_name] = len(sites)
        for name, rva, sig, kind in sorted(sites, key=lambda x: x[1]):
            total_sites += 1
            aligned_ok = (rva & 3) == 0
            in_text = EXPECTED_TEXT_RVA_START <= rva < EXPECTED_TEXT_RVA_END
            sig_len_ok = validate_macos_site_signature_len(sig, kind)
            span = len(sig) if (kind == "patch" and sig is not None) else 4
            end_in_text = (rva + span) <= EXPECTED_TEXT_RVA_END

            if not (aligned_ok and in_text and end_in_text and sig_len_ok):
                if not quiet:
                    print(
                        f"  [FAIL] {mod_name}:{name} @ 0x{rva:08x} ({kind}): "
                        f"aligned={aligned_ok} in_text={in_text and end_in_text} "
                        f"sig_len={len(sig) if sig is not None else None}"
                    )
                errors += 1

            if rva in rva_owners:
                p_mod, p_name = rva_owners[rva]
                if not quiet:
                    print(f"  [FAIL] RVA COLLISION 0x{rva:08x}: {mod_name}:{name} collides with {p_mod}:{p_name}")
                errors += 1
            else:
                rva_owners[rva] = (mod_name, name)

            r_end = rva + span
            for p_start, p_end, p_mod, p_name in hook_ranges:
                if rva < p_end and p_start < r_end and rva != p_start:
                    if not quiet:
                        print(
                            f"  [FAIL] 4-BYTE RANGE OVERLAP: {mod_name}:{name} [0x{rva:08x}, 0x{r_end:08x}) "
                            f"overlaps {p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                        )
                    errors += 1
            hook_ranges.append((rva, r_end, mod_name, name))

    errors += validate_macos_site_count_floors(per_mod_counts, total_sites, quiet=quiet)
    if not quiet and errors == 0:
        print(
            f"  [PASS] Static macOS source hook contract: {total_sites} verified site(s) "
            f"(>= {EXPECTED_MIN_MACOS_TOTAL_SITES} floor, 0 collisions, all 12B/4B-aligned)"
        )
    return errors


def verify_macos_abi_identity(
    abi_dir: str = str(DEFAULT_ABI_DIR),
    src_dir: Optional[str] = None,
    quiet: bool = False,
) -> Tuple[Optional[TargetSpec], int]:
    """
    Fail-closed ABI manifest & Mach-O arm64 binary_identity cross-check against `EXPECTED_*` constants.
    """
    eff_src = src_dir if src_dir is not None else os.path.join(DEFAULT_MT_ROOT, "src")
    try:
        tspec = load_required_target_spec("macos-arm64", abi_dir=abi_dir, src_dir=eff_src)
        macho_id = parse_macho_identity_from_spec(tspec)
    except AbiVerificationError as exc:
        if not quiet:
            for msg in exc.errors:
                print(f"  [FAIL] macOS ABI manifest verification failed: {msg}")
        return None, 1

    mismatches: List[str] = []
    if tspec.target_id != "macos_arm64_v462_9281":
        mismatches.append(f"target_id '{tspec.target_id}' != 'macos_arm64_v462_9281'")
    if macho_id.magic != MH_MAGIC_64:
        mismatches.append(f"magic 0x{macho_id.magic:08x} != 0x{MH_MAGIC_64:08x}")
    if macho_id.cpu_type != CPU_TYPE_ARM64:
        mismatches.append(f"cpu_type 0x{macho_id.cpu_type:08x} != 0x{CPU_TYPE_ARM64:08x}")
    if macho_id.lc_uuid != EXPECTED_UUID_STR or macho_id.lc_uuid_bytes != EXPECTED_UUID_BYTES:
        mismatches.append(f"lc_uuid '{macho_id.lc_uuid}' != '{EXPECTED_UUID_STR}'")
    if macho_id.text_vmaddr != EXPECTED_TEXT_VMADDR:
        mismatches.append(f"text_vmaddr 0x{macho_id.text_vmaddr:x} != 0x{EXPECTED_TEXT_VMADDR:x}")
    if macho_id.text_rva_start != EXPECTED_TEXT_RVA_START:
        mismatches.append(f"text_rva_start 0x{macho_id.text_rva_start:08x} != 0x{EXPECTED_TEXT_RVA_START:08x}")
    if macho_id.text_rva_end != EXPECTED_TEXT_RVA_END:
        mismatches.append(f"text_rva_end 0x{macho_id.text_rva_end:08x} != 0x{EXPECTED_TEXT_RVA_END:08x}")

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
            f"  [PASS] ABI manifest & Mach-O identity verified ({tspec.target_id}: "
            f"uuid={macho_id.lc_uuid}, __text=0x{macho_id.text_rva_start:08x}..0x{macho_id.text_rva_end:08x}, "
            f"verified_layouts={verified_cnt})"
        )
    return tspec, 0


def _resolve_mac_loc_file_and_line(
    site_loc: str,
    mod_paths: List[str],
    repo_root: str = DEFAULT_REPO_ROOT,
) -> Tuple[str, int]:
    by_base = {os.path.basename(p): p for p in mod_paths}
    default_path = next((p for p in sorted(mod_paths) if p.endswith(".cpp")), mod_paths[0] if mod_paths else "")
    if ":" in site_loc:
        fname_part, ln_part = site_loc.rsplit(":", 1)
        cand = by_base.get(os.path.basename(fname_part), default_path)
        try:
            ln_val = max(1, int(ln_part))
        except ValueError:
            ln_val = 1
        return normalize_repo_rel_path(cand, repo_root=repo_root), ln_val
    return normalize_repo_rel_path(default_path, repo_root=repo_root), 1


def collect_macos_hook_records(
    src_files: List[str],
    repo_root: str = DEFAULT_REPO_ROOT,
    quiet: bool = True,
) -> Tuple[List[HookPatchSiteRecord], Dict[str, int], List[str], int]:
    """
    Extract canonical `HookPatchSiteRecord` entries across `mt/src/macos/*.{h,hpp,cpp}`,
    validating 4B alignment, `__TEXT,__text` bounds, 12B/4N signature lengths, RVA collisions,
    4B stolen-range overlaps, and the 75-site floor.
    """
    modules, global_rvas, global_sigs = collect_macos_modules_and_globals(src_files)
    if not any(m.startswith("opt_mac_") for m in modules):
        return [], {}, [], 0

    records: List[HookPatchSiteRecord] = []
    per_mod_counts: Dict[str, int] = {}
    error_msgs: List[str] = []
    errors = 0
    rva_owners: Dict[int, Tuple[str, str]] = {}
    hook_ranges: List[Tuple[int, int, str, str]] = []
    total_sites = 0

    for mod_name in sorted(modules.keys()):
        mod_paths = modules[mod_name]
        entries_6, parse_errs, mod_err_msgs = _extract_macos_module_entries(
            mod_name, mod_paths, global_rvas, global_sigs, quiet=quiet
        )
        errors += parse_errs
        for em in mod_err_msgs:
            error_msgs.append(sanitize_diagnostic_paths(em, repo_root=repo_root))

        rva_entries = [e for e in entries_6 if isinstance(e[1], int)]
        non_rva_entries = [e for e in entries_6 if not isinstance(e[1], int)]
        per_mod_counts[mod_name] = len(rva_entries)

        for nm, _none_rva, _sig, knd, loc, derr in non_rva_entries:
            norm_kind = "patch" if knd == "patch" else "detour"
            rel_file, line_no = _resolve_mac_loc_file_and_line(loc, mod_paths, repo_root=repo_root)
            diag = sanitize_diagnostic_paths(derr or f"{loc}: unresolved RVA for '{nm}'", repo_root=repo_root)
            records.append(
                HookPatchSiteRecord(
                    target_id="macos_arm64_v462_9281",
                    module=normalize_module_name(mod_name),
                    file=rel_file,
                    line=line_no,
                    site_name=nm,
                    kind=norm_kind,
                    rva=None,
                    rva_hex=None,
                    expected_sig_hex=None,
                    expected_sig_len=None,
                    evidence_basis="legacy_regex",
                    status="failed",
                    diagnostic=diag,
                    passed_len=None,
                )
            )

        for name, rva, sig, kind, loc, derr in sorted(rva_entries, key=lambda x: int(x[1] or 0)):
            assert isinstance(rva, int)
            total_sites += 1
            norm_kind = "patch" if kind == "patch" else "detour"
            rel_file, line_no = _resolve_mac_loc_file_and_line(loc, mod_paths, repo_root=repo_root)

            aligned_ok = (rva & 3) == 0
            in_text = EXPECTED_TEXT_RVA_START <= rva < EXPECTED_TEXT_RVA_END
            sig_len_ok = validate_macos_site_signature_len(sig, kind)
            span = len(sig) if (norm_kind == "patch" and sig is not None) else 4
            end_in_text = (rva + span) <= EXPECTED_TEXT_RVA_END

            site_ok = (derr is None) and aligned_ok and in_text and end_in_text and sig_len_ok
            diag_parts: List[str] = []
            if derr:
                diag_parts.append(sanitize_diagnostic_paths(derr, repo_root=repo_root))
            if not (aligned_ok and in_text and end_in_text and sig_len_ok):
                b_msg = (
                    f"{mod_name}:{name} @ 0x{rva:08x} ({kind}): "
                    f"aligned={aligned_ok} in_text={in_text and end_in_text} "
                    f"sig_len={len(sig) if sig is not None else None}"
                )
                diag_parts.append(b_msg)
                error_msgs.append(b_msg)
                if not quiet:
                    print(f"  [FAIL] {b_msg}")
                errors += 1

            if rva in rva_owners:
                p_mod, p_name = rva_owners[rva]
                c_msg = f"RVA COLLISION 0x{rva:08x}: {mod_name}:{name} collides with {p_mod}:{p_name}"
                site_ok = False
                diag_parts.append(c_msg)
                error_msgs.append(c_msg)
                if not quiet:
                    print(f"  [FAIL] {c_msg}")
                errors += 1
            else:
                rva_owners[rva] = (mod_name, name)

            r_end = rva + span
            for p_start, p_end, p_mod, p_name in hook_ranges:
                if rva < p_end and p_start < r_end and rva != p_start:
                    o_msg = (
                        f"4-BYTE RANGE OVERLAP: {mod_name}:{name} [0x{rva:08x}, 0x{r_end:08x}) "
                        f"overlaps {p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                    )
                    site_ok = False
                    diag_parts.append(o_msg)
                    error_msgs.append(o_msg)
                    if not quiet:
                        print(f"  [FAIL] {o_msg}")
                    errors += 1
            hook_ranges.append((rva, r_end, mod_name, name))

            records.append(
                HookPatchSiteRecord(
                    target_id="macos_arm64_v462_9281",
                    module=normalize_module_name(mod_name),
                    file=rel_file,
                    line=line_no,
                    site_name=name,
                    kind=norm_kind,
                    rva=rva,
                    rva_hex=f"0x{rva:08x}",
                    expected_sig_hex=sig.hex() if sig is not None else None,
                    expected_sig_len=len(sig) if sig is not None else None,
                    evidence_basis="legacy_regex",
                    status="verified" if site_ok else "failed",
                    diagnostic="; ".join(diag_parts),
                    passed_len=len(sig) if (sig is not None and site_ok) else None,
                )
            )

    floor_errs = validate_macos_site_count_floors(per_mod_counts, total_sites, quiet=quiet)
    if floor_errs:
        errors += floor_errs
        error_msgs.append(f"macOS hook/patch site count dropped below floor ({floor_errs} error(s))")
    return records, per_mod_counts, error_msgs, errors


def extract_mac_hooks(
    mt_root_or_src_dir: Optional[Union[str, Path]] = None,
) -> List[HookPatchSiteRecord]:
    """
    Direct Python helper returning all canonical macOS arm64 `HookPatchSiteRecord` entries.
    Accepts `None` (defaults to `mt/`), `mt/`, or `mt/src/macos/`.
    """
    base = os.path.abspath(str(mt_root_or_src_dir)) if mt_root_or_src_dir is not None else DEFAULT_MT_ROOT
    if os.path.isdir(os.path.join(base, "src", "macos")):
        mac_dir = os.path.join(base, "src", "macos")
        repo_root = os.path.dirname(base)
    else:
        mac_dir = base
        repo_root = DEFAULT_REPO_ROOT
    src_files = sorted(
        glob.glob(os.path.join(mac_dir, "*.h"))
        + glob.glob(os.path.join(mac_dir, "*.hpp"))
        + glob.glob(os.path.join(mac_dir, "*.cpp"))
    )
    records, _, _, _ = collect_macos_hook_records(src_files, repo_root=repo_root, quiet=True)
    return records


def run_macos_negative_selftests(
    src_files: List[str],
    abi_dir: str = str(DEFAULT_ABI_DIR),
    repo_root: str = DEFAULT_REPO_ROOT,
) -> int:
    print("\n=== macOS Hook & Signature Fail-Closed Negative Self-Tests ===")
    errors = 0

    if validate_macos_site_signature_len(None, "detour"):
        print("  [FAIL] sig=None detour unexpectedly passed!")
        errors += 1
    if validate_macos_site_signature_len(None, "patch"):
        print("  [FAIL] sig=None patch unexpectedly passed!")
        errors += 1
    for knd in ("detour", "table", "const_pair"):
        if validate_macos_site_signature_len(bytes([0xFD] * 8), knd):
            print(f"  [FAIL] 8-byte {knd} signature (<12B) unexpectedly passed!")
            errors += 1
    if validate_macos_site_signature_len(bytes([0x1F] * 3), "patch"):
        print("  [FAIL] 3-byte patch signature (<4B) unexpectedly passed!")
        errors += 1

    # Direct unit tests for strict C++20 integer literals (`_parse_int_const_token`) & `_strip_outer_parens`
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

    with tempfile.TemporaryDirectory(prefix="mts_mac_neg_selftest_") as tmp:
        neg_cases = [
            (
                "unresolved_rva_and_sig",
                'void init(uintptr_t base, void* fn, void** orig) {\n'
                '    install_detour("BrokenMacHook", base + kMissingRva, fn, orig, kMissingSig, 12);\n'
                '}\n',
            ),
            (
                "detour_len_0",
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                'void init(uintptr_t base, void* fn, void** orig) {\n'
                '    mts_install_detour("ZeroLenMacHook", base + 0x002c5120u, fn, orig, kValid12, 0);\n'
                '}\n',
            ),
            (
                "detour_len_1",
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                'void init(uintptr_t base, void* fn, void** orig) {\n'
                '    mts_install_detour("OneLenMacHook", base + 0x002c5120u, fn, orig, kValid12, 1);\n'
                '}\n',
            ),
            (
                "detour_len_16_oob",
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                'void init(uintptr_t base, void* fn, void** orig) {\n'
                '    mts_install_detour("OobLenMacHook", base + 0x002c5120u, fn, orig, kValid12, 16);\n'
                '}\n',
            ),
            (
                "detour_len_unparseable",
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                'void init(uintptr_t base, void* fn, void** orig) {\n'
                '    mts_install_detour("DynLenMacHook", base + 0x002c5120u, fn, orig, kValid12, get_len());\n'
                '}\n',
            ),
            (
                "p101_octal_012",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("Octal012MacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, 012);\n'
                "}\n",
            ),
            (
                "p101_invalid_octal_018",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("InvalidOctal018MacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, 018);\n'
                "}\n",
            ),
            (
                "p101_bad_digit_sep_double",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("BadSepMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, 1\'\'2);\n'
                "}\n",
            ),
            (
                "p101_bad_digit_sep_hex",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("BadHexSepMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, 0x\'c);\n'
                "}\n",
            ),
            (
                "p101_sizeof_deref",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("DerefSizeofMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, sizeof(*mac_ns::kValid12));\n'
                "}\n",
            ),
            (
                "p101_sizeof_unary_plus",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("PlusSizeofMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, sizeof(+mac_ns::kValid12));\n'
                "}\n",
            ),
            (
                "p101_sizeof_sub_zero",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("SubSizeofMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, sizeof(mac_ns::kValid12) - sizeof(mac_ns::kValid12));\n'
                "}\n",
            ),
            (
                "p101_paren_sizeof_sub",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("ParenSubSizeofMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, (sizeof(mac_ns::kValid12)) - (0));\n'
                "}\n",
            ),
            (
                "p101_wrong_ns_sizeof",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("WrongNsSizeofMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, sizeof(wrong_ns::kValid12));\n'
                "}\n",
            ),
            (
                "p101_ptr_sizeof",
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "}\n"
                "const uint8_t* kPtr12 = mac_ns::kValid12;\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    mts_install_detour("PtrSizeofMacHook", base + 0x002c5120u, fn, orig, mac_ns::kValid12, sizeof(kPtr12));\n'
                "}\n",
            ),
            (
                "table_row_len_8_vs_12",
                "struct Spec { const char* name; uintptr_t rva; uint8_t expected_sig[12]; size_t sig_len; };\n"
                "static const Spec kSpecs[] = {\n"
                '    { "BadTblLen8", 0x002c5120u, {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9}, 8 }\n'
                "};\n",
            ),
            (
                "loop_wrapper_hardcoded_len_1",
                "struct Spec { const char* name; uintptr_t rva; uint8_t expected_sig[12]; size_t sig_len; };\n"
                "static const Spec kSpecs[] = {\n"
                '    { "LoopHook", 0x002c5120u, {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9}, 12 }\n'
                "};\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                "    for (const auto& s : kSpecs) {\n"
                "        mts_install_detour(s.name, base + s.rva, fn, orig, s.expected_sig, 1);\n"
                "    }\n"
                "}\n",
            ),
            (
                "p102_orphan_valid_table_row",
                "struct Spec { const char* name; uintptr_t rva; uint8_t expected_sig[12]; size_t sig_len; };\n"
                "static const Spec kSpecs[] = {\n"
                '    { "UsedRow", 0x002c5120u, {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9}, 12 },\n'
                '    { "OrphanRow", 0x002c53e8u, {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9}, 12 }\n'
                "};\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                "    const auto& s = kSpecs[0];\n"
                "    ctx.install_detour(s.name, base + s.rva, s.expected_sig, fn, orig);\n"
                "}\n",
            ),
            (
                "p102_verify_tbl_masked_null_call",
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "struct VEntry { const char* name; uintptr_t rva; const uint8_t* sig; size_t sig_len; };\n"
                "static const VEntry kVerify[] = { { \"MacHook0\", 0x002c5120u, kValid12, 12 } };\n"
                "void init(uintptr_t base, void* fn, void** orig) {\n"
                '    ctx.install_detour("MacHook0", base + 0x002c5120u, nullptr, fn, orig);\n'
                "}\n",
            ),
            (
                "p102_patch_swapped_expected_as_patch",
                "constexpr uint8_t kExp8[8] = {0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5};\n"
                "constexpr uint8_t kPat8[8] = {0xFF,0x83,0x02,0xD1,0x1F,0x20,0x03,0xD5};\n"
                "struct PSpec { const char* name; uintptr_t rva; const uint8_t* exp; const uint8_t* pat; size_t len; };\n"
                "static const PSpec kPatches[] = { { \"SwapPatch\", 0x002c5120u, kExp8, kPat8, 8 } };\n"
                "void init(uintptr_t base) {\n"
                "    for (const auto& p : kPatches) {\n"
                "        ctx.apply_patch(p.name, base + p.rva, p.exp, p.exp, p.len);\n"
                "    }\n"
                "}\n",
            ),
            (
                "patch_len_mismatch",
                "constexpr uint8_t kExp8[8] = {0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5};\n"
                "constexpr uint8_t kPat8[8] = {0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5};\n"
                "void init(uintptr_t base) {\n"
                '    ctx.apply_patch("BadMacPatchLen", base + 0x002c5120u, kExp8, kPat8, 4);\n'
                "}\n",
            ),
            (
                "patch_buf_size_mismatch",
                "constexpr uint8_t kExp8[8] = {0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5};\n"
                "constexpr uint8_t kPat4[4] = {0x1F,0x20,0x03,0xD5};\n"
                "void init(uintptr_t base) {\n"
                '    ctx.apply_patch("BadMacPatchBuf", base + 0x002c5120u, kExp8, kPat4, 8);\n'
                "}\n",
            ),
        ]
        for label, src_body in neg_cases:
            bad_fname = f"opt_mac_{label}.cpp"
            bad_cpp = os.path.join(tmp, bad_fname)
            with open(bad_cpp, "w", encoding="utf-8", newline="\n") as f:
                f.write(src_body)
            _, perrs, msgs = extract_macos_module_hooks_detailed(
                f"opt_mac_{label}", [bad_cpp], {}, {}, quiet=True
            )
            if perrs == 0:
                print(f"  [FAIL] Negative macOS self-test '{label}' unexpectedly produced 0 parse_errors!")
                errors += 1
            elif not any(f"{bad_fname}:" in m for m in msgs):
                print(f"  [FAIL] Negative macOS self-test '{label}' missing file:line diagnostic: {msgs!r}")
                errors += 1

        # P1-02 direct reproduction guard on a temp copy of opt_mac_distmatrix.{h,cpp}
        mac_root_dir = os.path.dirname(src_files[0]) if src_files else ""
        real_mdm_cpp = os.path.join(mac_root_dir, "opt_mac_distmatrix.cpp") if mac_root_dir else ""
        real_mdm_h = os.path.join(mac_root_dir, "opt_mac_distmatrix.h") if mac_root_dir else ""
        if real_mdm_cpp and os.path.isfile(real_mdm_cpp) and os.path.isfile(real_mdm_h):
            tmp_mdm_h = os.path.join(tmp, "opt_mac_distmatrix.h")
            tmp_mdm_cpp = os.path.join(tmp, "opt_mac_distmatrix.cpp")
            with open(real_mdm_h, "rb") as fh_in, open(tmp_mdm_h, "wb") as fh_out:
                fh_out.write(fh_in.read())
            with open(real_mdm_cpp, "r", encoding="utf-8") as fc_in:
                orig_mdm_lines = fc_in.read().splitlines()

            sig_idx_m = next(
                (idx for idx, ln in enumerate(orig_mdm_lines) if "spec.expected_sig," in ln),
                None,
            )
            tgt_idx_m = next(
                (idx for idx, ln in enumerate(orig_mdm_lines) if "ctx.exe_base + spec.rva," in ln),
                None,
            )
            spec_decl_idx_m = next(
                (idx for idx, ln in enumerate(orig_mdm_lines) if "const auto& spec = kMacDistMatrixHookSpecs[0];" in ln),
                None,
            )
            tbl_end_idx_m = next(
                (
                    idx
                    for idx, ln in enumerate(orig_mdm_lines)
                    if ln.strip() == "};"
                    and idx > 20
                    and "kMacDistMatrixHookSpecs" in "\n".join(orig_mdm_lines[max(0, idx - 12) : idx])
                ),
                None,
            )
            if None in (sig_idx_m, tgt_idx_m, spec_decl_idx_m, tbl_end_idx_m):
                print("  [FAIL] Could not locate target lines in opt_mac_distmatrix.cpp for P1-02 self-test")
                errors += 1
            else:
                assert sig_idx_m is not None
                assert tgt_idx_m is not None
                assert spec_decl_idx_m is not None
                assert tbl_end_idx_m is not None

                exp_sig_loc_m = f"opt_mac_distmatrix.cpp:{sig_idx_m + 1}"
                for label_m, extra_decl, bad_sig_arg in (
                    ("nullptr", "", "nullptr,"),
                    (
                        "kWrongSig",
                        "constexpr uint8_t kWrongSig[12] = {0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5}; ",
                        "kWrongSig,",
                    ),
                    (
                        "rcast_spec_name",
                        "",
                        "reinterpret_cast<const uint8_t*>(spec.name),",
                    ),
                ):
                    mut_mdm = list(orig_mdm_lines)
                    if extra_decl:
                        mut_mdm[spec_decl_idx_m] = extra_decl + mut_mdm[spec_decl_idx_m]
                    mut_mdm[sig_idx_m] = mut_mdm[sig_idx_m].replace("spec.expected_sig,", bad_sig_arg, 1)
                    with open(tmp_mdm_cpp, "w", encoding="utf-8", newline="\n") as fm_out:
                        fm_out.write("\n".join(mut_mdm) + "\n")
                    m_sites, m_errs, m_msgs = extract_macos_module_hooks_detailed(
                        "opt_mac_distmatrix", [tmp_mdm_h, tmp_mdm_cpp], {}, {}, quiet=True
                    )
                    if m_errs == 0 or not any(exp_sig_loc_m in msg for msg in m_msgs):
                        print(
                            f"  [FAIL] P1-02 opt_mac_distmatrix expected_sig -> {label_m} did not report {exp_sig_loc_m}: {m_msgs!r}"
                        )
                        errors += 1
                    if any(s[2] is not None for s in m_sites):
                        print(f"  [FAIL] P1-02 opt_mac_distmatrix expected_sig -> {label_m} did not invalidate sig!")
                        errors += 1

                # target_addr -> ctx.exe_base + 0x1234 (both direct arg1 and local target_addr alias)
                exp_tgt_loc_m = f"opt_mac_distmatrix.cpp:{tgt_idx_m + 1}"
                for use_local_alias in (False, True):
                    mut_mdm_t = list(orig_mdm_lines)
                    if use_local_alias:
                        mut_mdm_t[spec_decl_idx_m] = (
                            mut_mdm_t[spec_decl_idx_m] + " const uintptr_t target_addr = ctx.exe_base + 0x1234u;"
                        )
                        mut_mdm_t[tgt_idx_m] = mut_mdm_t[tgt_idx_m].replace("ctx.exe_base + spec.rva,", "target_addr,", 1)
                    else:
                        mut_mdm_t[tgt_idx_m] = mut_mdm_t[tgt_idx_m].replace(
                            "ctx.exe_base + spec.rva,", "ctx.exe_base + 0x1234u,", 1
                        )
                    with open(tmp_mdm_cpp, "w", encoding="utf-8", newline="\n") as fm_out:
                        fm_out.write("\n".join(mut_mdm_t) + "\n")
                    m_sites_t, m_errs_t, m_msgs_t = extract_macos_module_hooks_detailed(
                        "opt_mac_distmatrix", [tmp_mdm_h, tmp_mdm_cpp], {}, {}, quiet=True
                    )
                    if m_errs_t == 0 or not any(exp_tgt_loc_m in msg for msg in m_msgs_t):
                        print(
                            f"  [FAIL] P1-02 opt_mac_distmatrix target mutation (alias={use_local_alias}) "
                            f"did not report {exp_tgt_loc_m}: {m_msgs_t!r}"
                        )
                        errors += 1
                    if any(s[2] is not None for s in m_sites_t):
                        print("  [FAIL] P1-02 opt_mac_distmatrix target mutation did not invalidate sig!")
                        errors += 1

                # Unused/orphan row [1] in kMacDistMatrixHookSpecs[]
                mut_mdm_o = list(orig_mdm_lines)
                orphan_ln_m = tbl_end_idx_m + 1
                exp_orph_loc_m = f"opt_mac_distmatrix.cpp:{orphan_ln_m}"
                mut_mdm_o.insert(
                    tbl_end_idx_m,
                    '    { "OrphanMacDistMatrixRow1", 0x002c5120u, {0xE9,0x23,0xB9,0x6D,0xFC,0x6F,0x01,0xA9,0xFA,0x67,0x02,0xA9}, 12 },',
                )
                with open(tmp_mdm_cpp, "w", encoding="utf-8", newline="\n") as fm_out:
                    fm_out.write("\n".join(mut_mdm_o) + "\n")
                m_sites_o, m_errs_o, m_msgs_o = extract_macos_module_hooks_detailed(
                    "opt_mac_distmatrix", [tmp_mdm_h, tmp_mdm_cpp], {}, {}, quiet=True
                )
                if m_errs_o == 0 or not any(exp_orph_loc_m in msg for msg in m_msgs_o):
                    print(
                        f"  [FAIL] P1-02 opt_mac_distmatrix orphan row [1] did not report {exp_orph_loc_m}: {m_msgs_o!r}"
                    )
                    errors += 1
                if any(s[0] == "OrphanMacDistMatrixRow1" and s[2] is not None for s in m_sites_o):
                    print("  [FAIL] P1-02 opt_mac_distmatrix orphan row [1] was not invalidated!")
                    errors += 1

        # Positive valid macOS cases (5-arg ctx.install_detour, 6-arg sizeof(ns::kSig), octal 014, resolve_target_va, 5-arg ctx.apply_patch)
        good_cpp = os.path.join(tmp, "opt_mac_valid_pos.cpp")
        with open(good_cpp, "w", encoding="utf-8", newline="\n") as f:
            f.write(
                "namespace mac_ns {\n"
                "constexpr uint8_t kValid12[12] = {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9};\n"
                "constexpr uint8_t kExp8[8] = {0x1F,0x20,0x03,0xD5,0x1F,0x20,0x03,0xD5};\n"
                "constexpr uint8_t kPat8[8] = {0xFF,0x83,0x02,0xD1,0x1F,0x20,0x03,0xD5};\n"
                "}\n"
                "struct MacSpec { const char* name; uintptr_t rva; uint8_t expected_sig[12]; size_t sig_len; };\n"
                "static const MacSpec kMacPosSpecs[] = {\n"
                '    { "ValidMacTableRtv", 0x002c5b00u, {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9}, 014 }\n'
                "};\n"
                "void init(uintptr_t base, uintptr_t slide, void* fn, void** orig) {\n"
                '    ctx.install_detour("ValidMac5Arg", base + 0x002c5120u, mac_ns::kValid12, fn, orig);\n'
                '    mts_install_detour("ValidMac6Arg", base + 0x002c53e8u, fn, orig, mac_ns::kValid12, sizeof(mac_ns::kValid12));\n'
                '    mts_install_detour("ValidMacOctal014", base + 0x002c5600u, fn, orig, mac_ns::kValid12, 014);\n'
                '    ctx.apply_patch("ValidMacPatch", base + 0x002c5978u, mac_ns::kExp8, mac_ns::kPat8, sizeof(mac_ns::kPat8));\n'
                "    const auto& sp = kMacPosSpecs[0];\n"
                "    mts_install_detour(sp.name, mac_hook::resolve_target_va(slide, sp.rva), fn, orig, sp.expected_sig, sp.sig_len);\n"
                "}\n"
            )
        good_sites, good_errs = extract_macos_module_hooks("opt_mac_valid_pos", [good_cpp], {}, {}, quiet=True)
        if good_errs != 0 or len(good_sites) != 5 or any(s[2] is None for s in good_sites):
            print(
                f"  [FAIL] Positive macOS self-test unexpectedly failed: errs={good_errs}, sites={good_sites!r}"
            )
            errors += 1

    sim_counts = dict(EXPECTED_MIN_MACOS_MODULE_SITES)
    sim_counts["opt_mac_render"] -= 1
    if validate_macos_site_count_floors(sim_counts, EXPECTED_MIN_MACOS_TOTAL_SITES - 1, quiet=True) == 0:
        print("  [FAIL] macOS site-count floor drop unexpectedly passed!")
        errors += 1

    # Missing / corrupt `--abi-dir` fail-closed tests + 75-site `--export-records-json` round-trip
    with tempfile.TemporaryDirectory(prefix="mts_mac_abi_selftest_") as abi_tmp:
        troot = Path(abi_tmp)
        _, miss_e = verify_macos_abi_identity(abi_dir=str(troot / "missing_abi"), quiet=True)
        if miss_e == 0:
            print("  [FAIL] Negative macOS self-test failed: missing --abi-dir unexpectedly passed!")
            errors += 1

        fx_abi_not = troot / "no_tjson" / "abi"
        fx_src_not = troot / "no_tjson" / "src"
        build_minimal_fixture_tree(fx_abi_not, fx_src_not)
        (fx_abi_not / "macos_arm64" / "v462_9281" / "target.json").unlink()
        _, not_e = verify_macos_abi_identity(abi_dir=str(fx_abi_not), src_dir=str(fx_src_not), quiet=True)
        if not_e == 0:
            print("  [FAIL] Negative macOS self-test failed: missing macOS target.json unexpectedly passed!")
            errors += 1

        fx_abi_drift = troot / "drift" / "abi"
        fx_src_drift = troot / "drift" / "src"
        build_minimal_fixture_tree(fx_abi_drift, fx_src_drift)
        mac_t_path = fx_abi_drift / "macos_arm64" / "v462_9281" / "target.json"
        mac_t_doc = json.loads(mac_t_path.read_text(encoding="utf-8"))
        mac_t_doc["binary_identity"]["lc_uuid"] = "00000000-0000-0000-0000-000000000000"
        mac_t_path.write_bytes((json.dumps(mac_t_doc, indent=2) + "\n").encode("utf-8"))
        _, drift_e = verify_macos_abi_identity(abi_dir=str(fx_abi_drift), src_dir=str(fx_src_drift), quiet=True)
        if drift_e == 0:
            print("  [FAIL] Negative macOS self-test failed: drifted LC_UUID in target.json unexpectedly passed!")
            errors += 1

        if src_files:
            ts_rt, ts_e = verify_macos_abi_identity(abi_dir=abi_dir, quiet=True)
            if ts_rt is None or ts_e != 0:
                print("  [FAIL] Active macOS ABI manifest check failed during round-trip self-test")
                errors += 1
            else:
                recs_rt, counts_rt, msgs_rt, rec_e_rt = collect_macos_hook_records(
                    src_files, repo_root=repo_root, quiet=True
                )
                if rec_e_rt != 0 or len(recs_rt) != EXPECTED_MIN_MACOS_TOTAL_SITES:
                    print(
                        f"  [FAIL] macOS JSON round-trip site count mismatch: "
                        f"got {len(recs_rt)} (errs={rec_e_rt}), expected {EXPECTED_MIN_MACOS_TOTAL_SITES}"
                    )
                    errors += 1
                else:
                    rep_rt = build_legacy_extraction_report(
                        ts_rt,
                        recs_rt,
                        tool="verify_macos.py",
                        verification_mode="source_only",
                        binary_verified=False,
                        per_module_counts=counts_rt,
                        errors=msgs_rt,
                        repo_root=repo_root,
                    )
                    out_json = troot / "roundtrip_macos_arm64_v462_9281.json"
                    write_legacy_extraction_report(out_json, rep_rt)
                    raw_rt = out_json.read_bytes()
                    if raw_rt.startswith(b"\xef\xbb\xbf") or b"\r" in raw_rt:
                        print("  [FAIL] Exported macOS JSON violated UTF-8 no-BOM / LF contract")
                        errors += 1
                    else:
                        loaded_rt = LegacyTargetExtractionReport.from_dict(json.loads(raw_rt.decode("utf-8")))
                        if (
                            loaded_rt.target_id != "macos_arm64_v462_9281"
                            or loaded_rt.total_sites != EXPECTED_MIN_MACOS_TOTAL_SITES
                            or loaded_rt.verified_sites != EXPECTED_MIN_MACOS_TOTAL_SITES
                            or loaded_rt.failed_sites != 0
                            or len(loaded_rt.hook_patch_sites) != EXPECTED_MIN_MACOS_TOTAL_SITES
                        ):
                            print("  [FAIL] Exported macOS JSON round-trip payload mismatch")
                            errors += 1

    if errors == 0:
        print(
            "  [PASS] Negative macOS hook/sig & ABI manifest self-tests: sig=None, <12B table/detour, <4B patch, "
            "unresolved RVA/sig, site-count drop, missing/corrupt --abi-dir & 75-site JSON round-trip all verified"
        )
    if src_files:
        errors += verify_macos_source_hook_contracts(src_files, quiet=False)
    return errors


def verify_anti_regression_rules(mac_src_dir: str) -> int:
    errors = 0
    files = sorted(
        glob.glob(os.path.join(mac_src_dir, "*.h"))
        + glob.glob(os.path.join(mac_src_dir, "*.hpp"))
        + glob.glob(os.path.join(mac_src_dir, "*.cpp"))
    )
    if not files:
        return 0

    for path in files:
        rel = os.path.basename(path)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        clean = strip_cpp_comments(raw)
        no_str, includes = strip_cpp_strings_preserving_includes(clean)

        if re.search(r"\bQOS_CLASS_USER_INTERACTIVE\b", no_str):
            print(
                f"  [FAIL] {rel}: forbidden QOS_CLASS_USER_INTERACTIVE found in active code "
                "(starves AppleMetalOpenGLRenderer GCD workqueues!)"
            )
            errors += 1

        for inc in includes:
            if "mimalloc" in inc.lower():
                print(f"  [FAIL] {rel}: forbidden mimalloc #include {inc} in macOS source")
                errors += 1

        if re.search(r"\bMI_OSX_ZONE\b", no_str) or re.search(r"\bmi_(?:malloc|calloc|realloc|free)_?\b", no_str):
            print(
                f"  [FAIL] {rel}: forbidden MI_OSX_ZONE / mimalloc override found "
                "(keep native Darwin nanov2 allocator!)"
            )
            errors += 1

    if errors == 0:
        print(
            f"  [PASS] Anti-regression scan ({len(files)} file(s)): "
            "0 QOS_CLASS_USER_INTERACTIVE promotions, 0 MI_OSX_ZONE/mimalloc overrides"
        )
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Static & Mach-O arm64 verifier for TrueMultiThreadingStellaris (macOS)"
    )
    ap.add_argument(
        "--stellaris-bin",
        default=None,
        help="Path to Stellaris macOS Mach-O binary (thin arm64 OR universal fat binary)",
    )
    ap.add_argument(
        "--dylib",
        default=None,
        help="Optional path to built libstellaris_mt.dylib for Mach-O arm64 MH_DYLIB verification",
    )
    ap.add_argument(
        "--dylib-only",
        action="store_true",
        help="Run shell LF audit, Apple Silicon anti-regression audit, and built dylib Mach-O verification without Stellaris.app",
    )
    ap.add_argument(
        "--source-only",
        action="store_true",
        help="Run ABI manifest, static macOS source hook contract, shell LF, and anti-regression verification without Stellaris.app or dylib",
    )
    ap.add_argument(
        "--mt-root",
        default=os.path.dirname(os.path.abspath(__file__)),
        help="Path to mt/ directory (default: directory containing verify_macos.py)",
    )
    ap.add_argument(
        "--abi-dir",
        default=None,
        help="Path to mt/abi manifest directory (default: <mt-root>/abi)",
    )
    ap.add_argument(
        "--export-records-json",
        default=None,
        help="Export deterministic UTF-8 LF JSON report of extracted macOS arm64 hook/patch sites and ABI summary",
    )
    ap.add_argument(
        "--require-sources",
        action="store_true",
        help="Fail if mt/src/macos contains 0 .h/.cpp source files",
    )
    ap.add_argument(
        "--selftest-negative",
        action="store_true",
        help="Run fail-closed negative hook/signature/ABI self-tests and static source contract checks",
    )
    args = ap.parse_args()

    if args.dylib_only and not args.dylib:
        print("[FAIL] --dylib-only requires --dylib <path>")
        return 2
    if args.source_only and args.dylib_only:
        print("[FAIL] --source-only and --dylib-only are mutually exclusive")
        return 2

    mt_root = os.path.abspath(args.mt_root)
    repo_root = os.path.dirname(mt_root)
    abi_dir = os.path.abspath(args.abi_dir) if args.abi_dir else os.path.join(mt_root, "abi")
    src_root = os.path.join(mt_root, "src")
    mac_src_dir = os.path.join(mt_root, "src", "macos")
    src_files = sorted(
        glob.glob(os.path.join(mac_src_dir, "*.h"))
        + glob.glob(os.path.join(mac_src_dir, "*.hpp"))
        + glob.glob(os.path.join(mac_src_dir, "*.cpp"))
    )
    errors = 0

    print("=== [0] macOS arm64 ABI Manifest & Identity Verification ===")
    tspec, abi_errs = verify_macos_abi_identity(
        abi_dir=abi_dir,
        src_dir=src_root if os.path.isdir(src_root) else None,
        quiet=False,
    )
    if tspec is None or abi_errs != 0:
        return 1

    def _export_mac_json(mode_label: str, bin_verified: bool, extra_bin_failures: Optional[Dict[Tuple[str, str], str]] = None) -> int:
        if not args.export_records_json:
            return 0
        recs_ex, counts_ex, msgs_ex, rec_e_ex = collect_macos_hook_records(
            src_files, repo_root=repo_root, quiet=True
        )
        merged_recs: List[HookPatchSiteRecord] = []
        for rec in recs_ex:
            b_err = (extra_bin_failures or {}).get((rec.module, rec.site_name))
            if b_err and rec.status == "verified":
                merged_recs.append(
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
                        diagnostic=sanitize_diagnostic_paths(b_err, repo_root=repo_root),
                        passed_len=rec.passed_len,
                    )
                )
            else:
                merged_recs.append(rec)
        all_msgs = list(msgs_ex) + [
            f"{m}:{s}: {d}" for (m, s), d in sorted((extra_bin_failures or {}).items())
        ]
        rep = build_legacy_extraction_report(
            tspec,
            merged_recs,
            tool="verify_macos.py",
            verification_mode=mode_label,
            binary_verified=bin_verified,
            per_module_counts=counts_ex,
            errors=all_msgs,
            repo_root=repo_root,
        )
        write_legacy_extraction_report(args.export_records_json, rep)
        print(
            f"  [PASS] Exported {rep.total_sites} {rep.target_id} hook/patch record(s) to {args.export_records_json}"
        )
        return rec_e_ex

    if (args.source_only or args.selftest_negative) and not args.dylib_only and not args.stellaris_bin and not args.dylib:
        if args.source_only and not args.selftest_negative:
            print(f"\n=== [2] Static macOS Source Hook Contract & Floor Audit ({mac_src_dir}) ===")
            if not src_files and args.require_sources:
                print("  [FAIL] No files found under mt/src/macos/*.{h,cpp} (--require-sources)")
                errors += 1
            elif src_files:
                recs_so, _, _, rec_e_so = collect_macos_hook_records(src_files, repo_root=repo_root, quiet=False)
                errors += rec_e_so
                if rec_e_so == 0:
                    print(
                        f"  [PASS] Static macOS source hook contract: {len(recs_so)} verified site(s) "
                        f"(>= {EXPECTED_MIN_MACOS_TOTAL_SITES} floor, 0 collisions, all 12B/4B-aligned)"
                    )
                print(
                    f"  Total macOS arm64 hook/patch sites audited: {len(recs_so)} "
                    f"(floor >= {EXPECTED_MIN_MACOS_TOTAL_SITES})"
                )
        if args.selftest_negative:
            errors += run_macos_negative_selftests(src_files, abi_dir=abi_dir, repo_root=repo_root)
        errors += verify_shell_scripts(mt_root)
        if os.path.isdir(mac_src_dir) and src_files:
            errors += verify_anti_regression_rules(mac_src_dir)
        _export_mac_json("source_only", False)
        print(f"\n=== macOS Verification Summary: {errors} error(s) ===")
        return 0 if errors == 0 else 1

    binary_site_failures: Dict[Tuple[str, str], str] = {}
    if not args.dylib_only:
        stellaris_bin = args.stellaris_bin or discover_stellaris_bin()
        if not stellaris_bin or not os.path.isfile(stellaris_bin):
            print(f"[FAIL] Target Stellaris arm64 binary not found: {stellaris_bin or '<auto-discovery failed>'}")
            return 1

        print(f"=== [1] Mach-O arm64 Target Binary Verification: {stellaris_bin} ===")
        try:
            macho = MachOArm64(stellaris_bin)
        except Exception as exc:
            print(f"  [FAIL] Mach-O parse failed: {exc}")
            return 1

        slice_desc = (
            f"Universal Fat sliced -> arm64 @ offset {macho.slice_offset:,} ({macho.slice_size:,} B)"
            if macho.is_fat
            else f"Thin arm64 ({macho.slice_size:,} B)"
        )
        print(f"  Binary    : {slice_desc}")
        print(f"  Header    : magic=0x{macho.magic:08x}, cputype=0x{macho.cputype:08x}, filetype={macho.filetype}")
        print(f"  LC_UUID   : {macho.uuid_str()}")

        if macho.filetype != MH_EXECUTE:
            print(f"  [FAIL] Expected MH_EXECUTE (2), got filetype={macho.filetype}")
            errors += 1

        if macho.uuid != EXPECTED_UUID_BYTES:
            print(f"  [FAIL] LC_UUID mismatch: expected {EXPECTED_UUID_STR}, got {macho.uuid_str()}")
            errors += 1
        else:
            print(f"  [PASS] LC_UUID matches Stellaris v4.6.2 (9281) arm64: {EXPECTED_UUID_STR}")

        if (
            macho.text_sec_rva_start == EXPECTED_TEXT_RVA_START
            and macho.text_sec_rva_end == EXPECTED_TEXT_RVA_END
        ):
            print(
                f"  [PASS] __TEXT,__text bounds verified: "
                f"0x{macho.text_sec_rva_start:08x}..0x{macho.text_sec_rva_end:08x} "
                f"(size=0x{macho.text_sec_rva_end - macho.text_sec_rva_start:x})"
            )
        else:
            print(
                f"  [FAIL] __TEXT,__text bounds mismatch: got "
                f"0x{(macho.text_sec_rva_start or 0):08x}..0x{(macho.text_sec_rva_end or 0):08x}, "
                f"expected 0x{EXPECTED_TEXT_RVA_START:08x}..0x{EXPECTED_TEXT_RVA_END:08x}"
            )
            errors += 1

        # [2] Scan mt/src/macos/*.{h,cpp} for 12-byte hook signatures, RVAs, disassembly & overlaps
        print(f"\n=== [2] macOS arm64 Hook Signature, Disassembly & Collision Audit ({mac_src_dir}) ===")
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if HAS_CAPSTONE else None
        print(f"  Disasm    : {'Capstone CS_ARCH_ARM64' if md else 'Built-in ARM64 opcode safety decoder (capstone not installed)'}")

        if not src_files:
            msg = "No files found under mt/src/macos/*.{h,cpp}"
            if args.require_sources:
                print(f"  [FAIL] {msg} (--require-sources)")
                errors += 1
            else:
                print(f"  [INFO] {msg} (0 hook sites audited)")
        else:
            modules, global_rvas, global_sigs = collect_macos_modules_and_globals(src_files)
            rva_owners: Dict[int, Tuple[str, str]] = {}
            hook_ranges: List[Tuple[int, int, str, str]] = []
            per_mod_counts: Dict[str, int] = {}
            total_sites = 0

            for mod_name in sorted(modules.keys()):
                sites, parse_errs = extract_macos_module_hooks(
                    mod_name, modules[mod_name], global_rvas, global_sigs
                )
                errors += parse_errs
                per_mod_counts[mod_name] = len(sites)
                print(f"  Module {mod_name}: discovered {len(sites)} hook/patch site(s)")
                for name, rva, sig, kind in sorted(sites, key=lambda x: x[1]):
                    total_sites += 1
                    aligned_ok = (rva & 3) == 0
                    in_text = (
                        macho.text_sec_rva_start is not None
                        and macho.text_sec_rva_end is not None
                        and macho.text_sec_rva_start <= rva < macho.text_sec_rva_end
                    )
                    sig_len_ok = validate_macos_site_signature_len(sig, kind)
                    span = len(sig) if (kind == "patch" and sig is not None) else 4
                    end_in_text = (
                        macho.text_sec_rva_end is not None and (rva + span) <= macho.text_sec_rva_end
                    )

                    if rva in rva_owners:
                        p_mod, p_name = rva_owners[rva]
                        print(
                            f"  [FAIL] RVA COLLISION 0x{rva:08x}: {mod_name}:{name} "
                            f"collides with {p_mod}:{p_name}"
                        )
                        errors += 1
                    else:
                        rva_owners[rva] = (mod_name, name)

                    r_end = rva + span
                    for p_start, p_end, p_mod, p_name in hook_ranges:
                        if rva < p_end and p_start < r_end and rva != p_start:
                            print(
                                f"  [FAIL] 4-BYTE RANGE OVERLAP: {mod_name}:{name} "
                                f"[0x{rva:08x}, 0x{r_end:08x}) overlaps "
                                f"{p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                            )
                            errors += 1
                    hook_ranges.append((rva, r_end, mod_name, name))

                    if not (aligned_ok and in_text and end_in_text):
                        b_msg = f"aligned={aligned_ok} in_text={in_text and end_in_text}"
                        print(
                            f"    [FAIL] {kind:<10} {name:<32} 0x{rva:08x} "
                            f"{b_msg}"
                        )
                        binary_site_failures[(normalize_module_name(mod_name), name)] = b_msg
                        errors += 1
                        continue

                    actual = macho.get_rva_data(rva, max(16, len(sig) if sig else 12))
                    sig_match = (sig is not None) and (actual[: len(sig)] == sig)
                    insn_ok, insn_desc = check_arm64_first_instruction(rva, actual, md)

                    ok = sig_len_ok and sig_match and insn_ok
                    tag = "OK" if ok else "FAIL"
                    print(
                        f"    [{tag}] {kind:<10} {name:<32} 0x{rva:08x} "
                        f"sig={'OK' if (sig_len_ok and sig_match) else 'FAIL'} "
                        f"insn0='{insn_desc}'"
                    )
                    if not ok:
                        fail_parts: List[str] = []
                        if sig is None:
                            print("           missing expected signature byte array")
                            fail_parts.append("missing expected signature byte array")
                        elif not sig_len_ok:
                            l_msg = f"bad signature length {len(sig)}B (expected 12B for detour, 4N B for patch)"
                            print(f"           {l_msg}")
                            fail_parts.append(l_msg)
                        elif not sig_match:
                            m_msg = f"expected={sig.hex()} actual={actual[:len(sig)].hex()}"
                            print(f"           {m_msg}")
                            fail_parts.append(m_msg)
                        if not insn_ok:
                            i_msg = f"unsafe first stolen instruction: {insn_desc}"
                            print(f"           {i_msg}")
                            fail_parts.append(i_msg)
                        binary_site_failures[(normalize_module_name(mod_name), name)] = "; ".join(fail_parts)
                        errors += 1

            errors += validate_macos_site_count_floors(per_mod_counts, total_sites, quiet=False)
            print(
                f"  Total macOS arm64 hook/patch sites audited: {total_sites} "
                f"(floor >= {EXPECTED_MIN_MACOS_TOTAL_SITES})"
            )
    elif os.path.isdir(mac_src_dir) and src_files:
        print(f"\n=== [2] Static macOS Source Hook Contract & Floor Audit ({mac_src_dir}) ===")
        errors += verify_macos_source_hook_contracts(src_files, quiet=False)

    if args.selftest_negative:
        errors += run_macos_negative_selftests(src_files, abi_dir=abi_dir, repo_root=repo_root)

    # [3] Shell script strict LF + syntax checks
    print(f"\n=== [3] Shell Script Strict LF & Syntax Audit ({mt_root}) ===")
    errors += verify_shell_scripts(mt_root)

    # [4] Anti-regression checks
    print(f"\n=== [4] Apple Silicon Anti-Regression Code Audit ({mac_src_dir}) ===")
    if os.path.isdir(mac_src_dir) and src_files:
        errors += verify_anti_regression_rules(mac_src_dir)
    else:
        print("  [INFO] No mt/src/macos sources to scan yet")

    # [5] Optional dylib Mach-O verification
    if args.dylib:
        print(f"\n=== [5] Built Dylib Mach-O Verification: {args.dylib} ===")
        if not os.path.isfile(args.dylib):
            print(f"  [FAIL] Dylib not found: {args.dylib}")
            errors += 1
        else:
            try:
                dy = MachOArm64(args.dylib)
                print(
                    f"  File size : {os.path.getsize(args.dylib):,} bytes | "
                    f"magic=0x{dy.magic:08x} cputype=0x{dy.cputype:08x} filetype={dy.filetype}"
                )
                if dy.filetype != MH_DYLIB:
                    print(f"  [FAIL] Expected MH_DYLIB ({MH_DYLIB}), got filetype={dy.filetype}")
                    errors += 1
                else:
                    print(f"  [PASS] Valid 64-bit arm64 MH_DYLIB (id={dy.id_dylib or '<none>'})")
                if dy.id_dylib != "@rpath/libstellaris_mt.dylib":
                    print(
                        f"  [FAIL] Expected LC_ID_DYLIB '@rpath/libstellaris_mt.dylib', "
                        f"got '{dy.id_dylib or '<none>'}'"
                    )
                    errors += 1
                bad_deps = [d for d in dy.load_dylibs if "mimalloc" in d.lower()]
                if bad_deps:
                    print(f"  [FAIL] Unexpected mimalloc dynamic linkage: {bad_deps}")
                    errors += 1
                non_sys_deps = [
                    d
                    for d in dy.load_dylibs
                    if not (d.startswith("/usr/lib/") or d.startswith("/System/Library/Frameworks/"))
                ]
                if non_sys_deps:
                    print(f"  [FAIL] Disallowed non-system Mach-O dependency: {non_sys_deps}")
                    errors += 1
            except Exception as exc:
                print(f"  [FAIL] Dylib Mach-O parse failed: {exc}")
                errors += 1

    _export_mac_json(
        "dylib_only" if args.dylib_only else "target_binary",
        (not args.dylib_only) and (errors == 0),
        extra_bin_failures=binary_site_failures,
    )

    print(f"\n=== macOS Verification Summary: {errors} error(s) ===")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
