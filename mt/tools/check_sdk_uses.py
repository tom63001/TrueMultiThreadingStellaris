#!/usr/bin/env python3
"""
Phase 5B-2: Two-tree SDK/ABI change-to-consumption & unresolved/exception tracer.

Traces changes from a trusted base repository checkout (--base-root / --base-db)
to a candidate checkout (--candidate-root / --candidate-db) using the pinned Clang
LibTooling extractor (--clang-extractor) plus real compile-dependency graph tracing
and separate legacy ambiguous-review tracking.

Outputs (deterministic UTF-8 no BOM, LF, zero wall-clock timestamps, zero personal paths):
  - uses_delta.json       : TU completeness, include dependency chains, multiset deltas
                            for sdk_interface_facts, raw_offset_accesses, sdk_layout_usages,
                            handwritten_sdk_offsets, hook_patch_sites, local vcall/TLS deltas,
                            line-shift re-pairings, ambiguous pairings, and optional abi_diff cross-ref.
  - unresolved.csv        : Per-item unresolved ledger keeping Clang `address_escape_unknown`
                            and legacy `ambiguous_review` strictly separate (never merged).
  - exceptions_delta.json : Structured exceptions & unresolved delta with required 12-field
                            exception schema and evidence-basis split (source / target_binary /
                            live_runtime).

Exit codes:
  0 : Valid input and zero blocking consumption, consumer, or exception regressions.
  1 : Blocking regression or unexplained new/widened unresolved item.
  2 : Invalid input, missing compile DB, extractor failure, or malformed JSON.

Pure Python 3 standard library only (reuses read-only repo modules when available).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import audit_raw_offsets  # type: ignore  # noqa: E402
import verify_sdk_interfaces  # type: ignore  # noqa: E402

SCHEMA_VERSION = 1
TOOL_ID = "mt/tools/check_sdk_uses.py"

TRACK_CLANG_ESCAPE = "clang_address_escape_unknown"
TRACK_LEGACY_AMBIGUOUS = "legacy_ambiguous_review"

REQUIRED_EXCEPTION_FIELDS: Tuple[str, ...] = (
    "target",
    "file",
    "symbol",
    "object_and_operation",
    "count",
    "reason",
    "evidence_and_digest",
    "risk",
    "owner",
    "existing_review_ref",
    "review_trigger",
    "expiry_handling",
)

SAFETY_WAIVER_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bwaiv(?:e|ed|er|ing)\b.{0,30}\b(?:safety|equivalence|parity|checksum|hook)\b"),
    re.compile(r"(?i)\bbypass\b.{0,30}\b(?:safety|equivalence|parity|verifier)\b"),
)

# Source-scanning regexes (applied ONLY on comment- and string-stripped C++ text)
INCLUDE_DIRECTIVE_RE = re.compile(r"^[ \t]*#[ \t]*include[ \t]+(.+?)[ \t]*$")
DEFINE_DIRECTIVE_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?:\(([^)]*)\))?(?:[ \t]+(.*))?$"
)
UNDEF_DIRECTIVE_RE = re.compile(r"^[ \t]*#[ \t]*undef[ \t]+([A-Za-z_]\w*)\b")
PRAGMA_ONCE_RE = re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+once\b")
COND_DIRECTIVE_RE = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
MSVC_LINE_MARKER_RE = re.compile(r'^#line\s+(\d+)\s+"([^"]+)"')
MSVC_LINE_NUM_ONLY_RE = re.compile(r"^#line\s+(\d+)\s*$")
GCC_LINE_MARKER_RE = re.compile(r'^#\s+(\d+)\s+"([^"]+)"(?:\s|$)')
HEX64_RE = r"[0-9a-fA-F]{64}"
EVIDENCE_PATH_SHA_RE = re.compile(rf"^(.+?)\s+sha256=({HEX64_RE})$", re.I)
EVIDENCE_PATH_COLON_SHA_RE = re.compile(rf"^(.+?):({HEX64_RE})$")
EVIDENCE_FILE_URI_SHA_RE = re.compile(rf"^file:(.+?)#sha256=({HEX64_RE})$", re.I)
EVIDENCE_ONLY_SHA_RE = re.compile(rf"^sha256=({HEX64_RE})$", re.I)
SDK_HEADER_PATH_RE = re.compile(
    r"(?:^|/)mt/sdk/include/mts_sdk/(?P<tid>(?:win64|macos)_[A-Za-z0-9_]+)/(?P<mod>[A-Za-z_][A-Za-z0-9_]*)\.h$"
)
LEGACY_CONSUMER_INCLUDE_RE = re.compile(
    r'^\s*#\s*include\s*[<"]mts_sdk/((?:win64|macos)_\w+/\w+)\.h[>"]'
)
INTERFACE_HEADER_REL_RE = re.compile(
    r"^mt/sdk/include/mts_sdk/((?:win64|macos)_\w+)/(\w+)\.h$"
)

# Local virtual call & TLS write detectors (syntactic delta fallback because
# mts_clang_extractor does not yet emit dedicated non-SDK vcall / TLS-write facts).
LOCAL_VCALL_RE = re.compile(
    r"(?:reinterpret_cast\s*<[^;{}()]*>\s*\(\s*[A-Za-z_]\w*\s*\[[^\]]+\]\s*\)\s*\("
    r"|\(\s*\*\s*reinterpret_cast\s*<\s*void\s*\*\s*\*\s*\*\s*>\s*\([^;{}]+\)\s*\)\s*\[[^\]]+\])"
)
SDK_SCOPED_RE = re.compile(r"(?:::)?mts::sdk::(?:win64|macos)_\w+::")

TLS_CALL_RE = re.compile(r"\b(?:TlsSetValue|FlsSetValue|__writegsqword|__writegsdword|__writefsdword)\s*\(")
TLS_RAW_GS_READ_RE = re.compile(r"\b__readgsqword\s*\(\s*0x58[uUlL]*\s*\)")
TLS_PTR_SYMBOL_RE = re.compile(r"\bThreadLocalStoragePointer\b")
TLS_PE_SLOT_WRITE_RE = re.compile(
    r"(?:\*\s*reinterpret_cast\s*<[^;\n]*>\s*\([^;\n]*\bkPeTls[A-Za-z0-9_]*[^;\n]*\)\s*(?:[+\-|^&]?=)(?!=)"
    r"|\b[A-Za-z_]\w*\s*\[\s*[A-Za-z0-9_:]*kPeTls[A-Za-z0-9_]*[^\]\n]*\]\s*(?:[+\-|^&]?=)(?!=))"
)

FUNC_DEF_HEADER_RE = re.compile(
    r"([A-Za-z_~]\w*(?:::[A-Za-z_~]\w*)*)\s*\([^;{}]*\)\s*(?:const\b|noexcept\b|override\b|final\b|\s)*\{"
)
CONTROL_KEYWORDS = {"if", "for", "while", "switch", "catch", "else", "do", "namespace", "class", "struct", "union", "enum"}

SENSITIVE_PATH_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\[Uu]sers\\[^\\\"\s']+"),
    re.compile(r"(?i)[A-Za-z]:/[Uu]sers/[^/\"\s']+"),
    re.compile(r"(?i)/Users/[^/\"\s']+"),
    re.compile(r"(?i)/home/[^/\"\s']+"),
    re.compile(r"(?i)[A-Za-z]:\\PycharmProjects\\[^\\\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:/PycharmProjects/[^/\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:\\SteamLibrary\\[^\\\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:/SteamLibrary/[^/\"\s']*"),
)

LEGACY_WIN_SOURCE_SUFFIXES = {".cpp", ".h", ".hpp", ".inc"}
DECLARATION_FACT_KINDS = {"prototype", "rva", "byte_offset", "slot"}
STD_CXX_MACROS: Dict[str, str] = {
    "c++11": "201103L",
    "c++14": "201402L",
    "c++17": "201703L",
    "c++20": "202002L",
    "c++23": "202302L",
    "c++latest": "202302L",
    "gnu++17": "201703L",
    "gnu++20": "202002L",
    "gnu++23": "202302L",
}
PP_MAX_INCLUDE_DEPTH = 32
PP_MAX_MACRO_STEPS = 32


class FatalInputError(RuntimeError):
    """Exit code 2 condition (invalid CLI, missing DB, malformed JSON, extractor failure)."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _format_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _write_utf8_lf(path: Path, text: str) -> None:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(norm.encode("utf-8"))


def _norm_path_for_cmp(p: Path) -> Path:
    return Path(os.path.normcase(os.path.normpath(str(p))))


def _is_same_or_subpath(candidate: Path, protected: Path) -> bool:
    c_norm = _norm_path_for_cmp(candidate)
    p_norm = _norm_path_for_cmp(protected)
    return c_norm == p_norm or p_norm in c_norm.parents


def _validate_out_dir(out_dir: Path, roots: Sequence[Path]) -> None:
    if not str(out_dir).strip():
        raise FatalInputError("--out-dir cannot be empty")
    if out_dir.exists() and not out_dir.is_dir():
        raise FatalInputError("--out-dir exists and is not a directory")
    resolved_out = out_dir.resolve()
    for root in roots:
        if not root.exists():
            continue
        r = root.resolve()
        for rel in ("mt/abi", "mt/src", "mt/sdk", "mt/tools", "mt/test", ".git", ".github"):
            sub = (r / rel).resolve()
            if _is_same_or_subpath(resolved_out, sub):
                raise FatalInputError(f"refusing to write outputs inside protected directory {rel}")


def _sanitize_text(text: str, extra_roots: Sequence[Tuple[Path, str]] = ()) -> str:
    out = str(text)
    for root_p, label in extra_roots:
        variants = set()
        for candidate in (root_p,):
            variants.add(str(candidate))
            variants.add(candidate.as_posix())
            try:
                res = candidate.resolve()
                variants.add(str(res))
                variants.add(res.as_posix())
            except OSError:
                pass
        for v in sorted(variants, key=len, reverse=True):
            if v:
                out = out.replace(v + "\\", label + "/")
                out = out.replace(v + "/", label + "/")
                out = out.replace(v, label)
    out = out.replace("\\", "/")
    for pat in SENSITIVE_PATH_PATTERNS:
        out = pat.sub("<external_path>", out)
    return out


def _sanitize_obj(obj: Any, extra_roots: Sequence[Tuple[Path, str]] = ()) -> Any:
    """Recursively sanitize strings inside Python structures before JSON serialization."""
    if isinstance(obj, str):
        return _sanitize_text(obj, extra_roots)
    if isinstance(obj, dict):
        return {k: _sanitize_obj(v, extra_roots) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_obj(x, extra_roots) for x in obj]
    if isinstance(obj, tuple):
        return [_sanitize_obj(x, extra_roots) for x in obj]
    return obj


def _read_strict_json(path: Path, label: str, *, allow_crlf: bool = True) -> Any:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise FatalInputError(f"{label}: unable to read file ({exc.__class__.__name__})") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        raise FatalInputError(f"{label}: UTF-8 BOM is forbidden")
    if not allow_crlf and b"\r" in raw:
        raise FatalInputError(f"{label}: CR line ending is forbidden")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FatalInputError(f"{label}: invalid UTF-8 at byte {exc.start}") from exc

    dup_keys: List[str] = []

    def _no_dup(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                dup_keys.append(k)
            obj[k] = v
        return obj

    try:
        data = json.loads(text, object_pairs_hook=_no_dup)
    except json.JSONDecodeError as exc:
        raise FatalInputError(f"{label}:{exc.lineno}:{exc.colno}: malformed JSON ({exc.msg})") from exc
    if dup_keys:
        raise FatalInputError(f"{label}: duplicate JSON key(s): {', '.join(sorted(set(dup_keys)))}")
    return data


def _strip_comments_and_strings(text: str, *, keep_strings: bool = False) -> str:
    """Strip C/C++ comments (and optionally string/char literals) while preserving line count."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    n = len(norm)
    out: List[str] = []
    i = 0
    while i < n:
        ch = norm[i]
        if ch == "/" and i + 1 < n and norm[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and norm[i] != "\n":
                if norm[i] == "\\" and i + 1 < n and norm[i + 1] == "\n":
                    out.append(" \n")
                    i += 2
                else:
                    out.append(" ")
                    i += 1
            continue
        if ch == "/" and i + 1 < n and norm[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if norm[i] == "*" and i + 1 < n and norm[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if norm[i] == "\n" else " ")
                i += 1
            continue
        # Raw string literal R"delim(...)delim"
        if ch == "R" and i + 1 < n and norm[i + 1] == '"':
            close_paren = norm.find("(", i + 2)
            if close_paren != -1 and close_paren - (i + 2) <= 16:
                delim = norm[i + 2 : close_paren]
                end_tok = ")" + delim + '"'
                end_idx = norm.find(end_tok, close_paren + 1)
                if end_idx != -1:
                    seg = norm[i : end_idx + len(end_tok)]
                    if keep_strings:
                        out.append(seg)
                    else:
                        out.append(re.sub(r"[^\n]", " ", seg))
                    i = end_idx + len(end_tok)
                    continue
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if norm[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if norm[i] == '"':
                    i += 1
                    break
                i += 1
            seg = norm[start:i]
            out.append(seg if keep_strings else re.sub(r"[^\n]", " ", seg))
            continue
        if ch == "'" and (i == 0 or not (norm[i - 1].isalnum() or norm[i - 1] == "_")):
            start = i
            i += 1
            while i < n and norm[i] != "\n":
                if norm[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if norm[i] == "'":
                    i += 1
                    break
                i += 1
            seg = norm[start:i]
            out.append(seg if keep_strings else re.sub(r"[^\n]", " ", seg))
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _to_repo_rel(path: Path, root: Path) -> Optional[str]:
    try:
        rel = path.resolve().relative_to(root.resolve())
        return rel.as_posix()
    except (ValueError, OSError):
        return None


def _parse_compile_entry_args(entry: Dict[str, Any]) -> List[str]:
    if isinstance(entry.get("arguments"), list):
        return [str(a) for a in entry["arguments"]]
    cmd = entry.get("command")
    if isinstance(cmd, str) and cmd.strip():
        # Preserve Windows backslashes using posix=False and strip outer quotes.
        raw_tokens = shlex.split(cmd, posix=False)
        tokens: List[str] = []
        for t in raw_tokens:
            if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
                t = t[1:-1]
            tokens.append(t)
        return tokens
    raise FatalInputError("compile_commands.json entry missing both 'arguments' and 'command'")


def _extract_flags_from_args(args: Sequence[str], directory: Path) -> Dict[str, Any]:
    include_dirs: List[Path] = []
    defines: Dict[str, str] = {}
    undefines: List[str] = []
    force_includes: List[str] = []
    std_flag: Optional[str] = None
    target_triple: Optional[str] = None
    switches: List[str] = []
    compiler_exe = args[0] if args else ""
    i = 1  # skip compiler executable
    while i < len(args):
        tok = args[i]
        next_tok = args[i + 1] if i + 1 < len(args) else None
        # Include directory flags
        if tok in ("-I", "/I", "-isystem", "/imsvc", "/external:I") and next_tok is not None:
            p = Path(next_tok)
            include_dirs.append(p if p.is_absolute() else (directory / p))
            i += 2
            continue
        if tok.startswith(("-I", "/I")) and len(tok) > 2:
            val = tok[2:].strip('"')
            p = Path(val)
            include_dirs.append(p if p.is_absolute() else (directory / p))
            i += 1
            continue
        if tok.startswith("/external:I") and len(tok) > len("/external:I"):
            val = tok[len("/external:I") :].strip('"')
            p = Path(val)
            include_dirs.append(p if p.is_absolute() else (directory / p))
            i += 1
            continue
        if tok.startswith("/imsvc") and len(tok) > len("/imsvc"):
            val = tok[len("/imsvc") :].strip('"')
            p = Path(val)
            include_dirs.append(p if p.is_absolute() else (directory / p))
            i += 1
            continue
        # Forced includes
        if tok in ("/FI", "-include") and next_tok is not None:
            force_includes.append(next_tok.strip('"'))
            switches.append(f"-include{next_tok}")
            i += 2
            continue
        if tok.startswith("/FI") and len(tok) > 3:
            val = tok[3:].strip('"')
            force_includes.append(val)
            switches.append(f"-include{val}")
            i += 1
            continue
        # Target triple / C++ standard
        if tok in ("-target", "--target") and next_tok is not None:
            target_triple = next_tok
            switches.append(f"-target={next_tok}")
            i += 2
            continue
        if tok.startswith("--target="):
            target_triple = tok.split("=", 1)[1]
            switches.append(tok)
            i += 1
            continue
        if tok.startswith(("-std=", "/std:")):
            std_flag = tok[5:].lower()
            switches.append(tok)
            i += 1
            continue
        # Macro definitions & undefines
        if tok in ("-D", "/D") and next_tok is not None:
            name, eq, val = next_tok.partition("=")
            defines[name] = val if eq else "1"
            switches.append(f"-D{next_tok}")
            i += 2
            continue
        if tok.startswith(("-D", "/D")) and len(tok) > 2:
            body = tok[2:]
            name, eq, val = body.partition("=")
            defines[name] = val if eq else "1"
            switches.append(f"-D{body}")
            i += 1
            continue
        if tok in ("-U", "/U") and next_tok is not None:
            undefines.append(next_tok)
            defines.pop(next_tok, None)
            switches.append(f"-U{next_tok}")
            i += 2
            continue
        if tok.startswith(("-U", "/U")) and len(tok) > 2:
            name = tok[2:]
            undefines.append(name)
            defines.pop(name, None)
            switches.append(f"-U{name}")
            i += 1
            continue
        # Skip output/source/volatile flags for switch delta comparison
        if tok in ("-c", "/c"):
            i += 1
            continue
        if tok in ("-o", "-MF", "-MT", "-MQ", "-isysroot") and next_tok is not None:
            i += 2
            continue
        if tok in ("-o", "/Fo", "/Fd", "/FS"):
            i += 1
            continue
        if tok.startswith(("/Fo", "/Fd", "/Fi", "/Fp", "-MF", "-MT", "-MQ")):
            i += 1
            continue
        if tok.startswith("-"):
            switches.append(tok)
        elif tok.startswith("/") and len(tok) > 1:
            # Distinguish MSVC `/flag` options from POSIX absolute source/artifact paths (e.g. `/tmp/.../foo.cpp`).
            if "/" not in tok[1:] and not tok.lower().endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".mm", ".m", ".o", ".obj", ".d")):
                switches.append(tok)
        i += 1
    return {
        "compiler_exe": compiler_exe,
        "include_dirs": include_dirs,
        "defines": defines,
        "undefines": undefines,
        "force_includes": force_includes,
        "std": std_flag,
        "target_triple": target_triple,
        "switches": sorted(set(switches)),
    }


def _classify_target_from_rel(rel_posix: str) -> str:
    if rel_posix.startswith("mt/src/v314/"):
        return "win64_v314_b9c5"
    if rel_posix.startswith("mt/src/macos/"):
        return "macos_arm64_v462_9281"
    if rel_posix.startswith("mt/src/"):
        return "win64_v462_9281"
    return "unknown"


def _load_compile_db(db_path: Path, root: Path, label: str) -> Dict[str, Any]:
    if not db_path.is_file():
        raise FatalInputError(f"{label}: compile_commands.json not found")
    data = _read_strict_json(db_path, label)
    if not isinstance(data, list) or not data:
        raise FatalInputError(f"{label}: compile_commands.json must be a non-empty JSON array")
    entries: List[Dict[str, Any]] = []
    prod_tus: Dict[str, Dict[str, Any]] = {}
    assembly_tus: List[str] = []
    for idx, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise FatalInputError(f"{label}[{idx}]: entry must be a JSON object")
        raw_file = entry.get("file")
        raw_dir = entry.get("directory")
        if not isinstance(raw_file, str) or not isinstance(raw_dir, str):
            raise FatalInputError(f"{label}[{idx}]: entry must contain string 'file' and 'directory'")
        directory = Path(raw_dir)
        fpath = Path(raw_file)
        if not fpath.is_absolute():
            fpath = directory / fpath
        rel = _to_repo_rel(fpath, root)
        args = _parse_compile_entry_args(entry)
        flags = _extract_flags_from_args(args, directory)
        rec = {
            "index": idx,
            "file_abs": fpath,
            "file_rel": rel,
            "directory": directory,
            "arguments": args,
            "compiler_exe": flags["compiler_exe"],
            "include_dirs": flags["include_dirs"],
            "defines": flags["defines"],
            "undefines": flags["undefines"],
            "force_includes": flags["force_includes"],
            "std": flags["std"],
            "target_triple": flags["target_triple"],
            "switches": flags["switches"],
        }
        entries.append(rec)
        if rel is None:
            continue
        if rel.lower().endswith(".asm"):
            assembly_tus.append(rel)
            continue
        if (
            rel.startswith("mt/src/")
            and rel.lower().endswith(".cpp")
            and "third_party" not in Path(rel).parts
        ):
            prod_tus[rel] = rec
    return {
        "total_entries": len(entries),
        "entries": entries,
        "prod_tus": prod_tus,
        "assembly_tus": sorted(set(assembly_tus)),
    }


def _enumerate_expected_prod_tus(root: Path, db_prod_tus: Dict[str, Any]) -> List[str]:
    src_root = root / "mt" / "src"
    if not src_root.is_dir():
        raise FatalInputError("missing mt/src directory")
    db_has_macos = any(r.startswith("mt/src/macos/") for r in db_prod_tus)
    db_has_win = any(not r.startswith("mt/src/macos/") for r in db_prod_tus)
    out: List[str] = []
    for p in sorted(src_root.rglob("*.cpp")):
        if not p.is_file() or "third_party" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        is_mac = rel.startswith("mt/src/macos/")
        # When running on a Win64 compile DB (no macOS entries), expect all non-macOS TUs.
        if is_mac and db_has_win and not db_has_macos:
            continue
        if not is_mac and db_has_macos and not db_has_win:
            continue
        out.append(rel)
    return out


def _resolve_include(
    header_name: str,
    quoted: bool,
    including_file: Path,
    include_dirs: Sequence[Path],
) -> Optional[Path]:
    raw_p = Path(header_name.replace("\\", "/"))
    if raw_p.is_absolute():
        return raw_p.resolve() if raw_p.is_file() else None
    search_dirs: List[Path] = []
    if quoted:
        search_dirs.append(including_file.parent)
    search_dirs.extend(include_dirs)
    for d in search_dirs:
        cand = d / raw_p
        try:
            if cand.is_file():
                return cand.resolve()
        except OSError:
            continue
    return None


def _classify_include_style(raw_inc: str, chain_len: int, via_macro: bool) -> str:
    norm = raw_inc.replace("\\", "/")
    if via_macro:
        return "macro"
    if chain_len > 2:
        return "forwarding"
    if norm.startswith(("../", "./")) or "/sdk/include/" in norm:
        return "relative"
    if norm.startswith("mts_sdk/"):
        return "canonical"
    return "indirect"


def _strip_comments_keep_lines(text: str) -> str:
    """Strip C/C++ comments while keeping string/char literals and exact line count."""
    return _strip_comments_and_strings(text, keep_strings=True)


def _split_logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash-newline continuations while preserving 1-based physical start line numbers."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = norm.split("\n")
    out: List[Tuple[int, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        start_line = i + 1
        cur = raw_lines[i]
        while cur.endswith("\\") and i + 1 < n:
            cur = cur[:-1] + raw_lines[i + 1]
            i += 1
        out.append((start_line, cur))
        i += 1
    return out


def _seed_predefined_macros(tu_rec: Dict[str, Any]) -> Dict[str, str]:
    macros: Dict[str, str] = {}
    exe_name = Path(str(tu_rec.get("compiler_exe", ""))).name.lower()
    triple = str(tu_rec.get("target_triple") or "").lower()
    rel = str(tu_rec.get("file_rel") or "")
    is_mac = ("apple" in triple or "darwin" in triple or rel.startswith("mt/src/macos/"))
    is_msvc = exe_name in ("cl", "cl.exe") or "msvc" in triple
    if not is_mac:
        macros["_WIN32"] = "1"
        macros["_WIN64"] = "1"
        macros["_M_X64"] = "100"
        macros["_M_AMD64"] = "100"
        macros["__x86_64__"] = "1"
        if is_msvc:
            macros["_MSC_VER"] = "1933"
            macros["_MSC_FULL_VER"] = "193331629"
    else:
        macros["__APPLE__"] = "1"
        macros["__aarch64__"] = "1"
        macros["__arm64__"] = "1"
    if "clang" in exe_name:
        macros["__clang__"] = "1"
    if exe_name in ("g++", "g++.exe", "gcc", "gcc.exe"):
        macros["__GNUC__"] = "12"
    std_val = str(tu_rec.get("std") or "").lower()
    if std_val in STD_CXX_MACROS:
        macros["__cplusplus"] = STD_CXX_MACROS[std_val]
    # Seed MSVC/CRT/EH predefined macros from real compile flags (e.g. /MT, -MT, /MD, /EHsc).
    for raw_arg in (tu_rec.get("arguments") or [])[1:]:
        low = str(raw_arg).strip().lower()
        if low in ("/mt", "-mt"):
            macros["_MT"] = "1"
        elif low in ("/mtd", "-mtd"):
            macros["_MT"] = "1"
            macros["_DEBUG"] = "1"
        elif low in ("/md", "-md"):
            macros["_MT"] = "1"
            macros["_DLL"] = "1"
        elif low in ("/mdd", "-mdd"):
            macros["_MT"] = "1"
            macros["_DLL"] = "1"
            macros["_DEBUG"] = "1"
        elif low in ("/ld", "-ld"):
            macros["_DLL"] = "1"
        elif low in ("/ldd", "-ldd"):
            macros["_DLL"] = "1"
            macros["_DEBUG"] = "1"
        elif low in ("/ehsc", "-ehsc", "/eha", "-eha", "/ehs", "-ehs"):
            macros["_CPPUNWIND"] = "1"
    for name, val in (tu_rec.get("defines") or {}).items():
        macros[name] = val
    for name in (tu_rec.get("undefines") or []):
        macros.pop(name, None)
    return macros


def _parse_pp_int_literal(tok: str) -> Optional[int]:
    s = tok.replace("'", "")
    if not s:
        return None
    while s and s[-1] in "uUlL":
        s = s[:-1]
    if not s:
        return None
    try:
        if s.startswith(("0x", "0X")):
            return int(s, 16)
        if s.startswith(("0b", "0B")):
            return int(s, 2)
        if s.startswith("0") and len(s) > 1:
            return int(s, 8)
        return int(s, 10)
    except ValueError:
        return None


def _parse_pp_char_literal(tok: str) -> Optional[int]:
    if len(tok) < 3 or tok[0] != "'" or tok[-1] != "'":
        return None
    inner = tok[1:-1]
    if inner.startswith("\\"):
        escapes = {"n": 10, "r": 13, "t": 9, "\\": 92, "'": 39, '"': 34, "0": 0}
        if len(inner) == 2 and inner[1] in escapes:
            return escapes[inner[1]]
        if inner.startswith("\\x"):
            try:
                return int(inner[2:], 16)
            except ValueError:
                return None
        return None
    if len(inner) == 1:
        return ord(inner)
    return None


def _split_macro_args(arg_str: str) -> List[str]:
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    in_str: Optional[str] = None
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(arg_str[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if args or tail:
        args.append(tail)
    return args


def _expand_pp_macros(
    text: str,
    macros: Dict[str, str],
    func_macros: Dict[str, Tuple[List[str], str]],
    *,
    max_steps: int = PP_MAX_MACRO_STEPS,
) -> Tuple[str, Optional[str]]:
    """Expand object-like and simple function-like macros with cycle protection."""
    def _expand_once(src: str, active_hide: Set[str], depth: int) -> Tuple[str, bool, Optional[str]]:
        if depth > max_steps:
            return src, False, "macro expansion depth limit exceeded"
        out: List[str] = []
        pos = 0
        changed = False
        n = len(src)
        while pos < n:
            ch = src[pos]
            if ch in ('"', "'"):
                quote = ch
                start = pos
                pos += 1
                while pos < n:
                    if src[pos] == "\\" and pos + 1 < n:
                        pos += 2
                        continue
                    if src[pos] == quote:
                        pos += 1
                        break
                    pos += 1
                out.append(src[start:pos])
                continue
            if ch.isalpha() or ch == "_":
                start = pos
                pos += 1
                while pos < n and (src[pos].isalnum() or src[pos] == "_"):
                    pos += 1
                name = src[start:pos]
                if name in active_hide:
                    out.append(name)
                    continue
                if name in func_macros:
                    j = pos
                    while j < n and src[j].isspace():
                        j += 1
                    if j < n and src[j] == "(":
                        pdepth = 1
                        k = j + 1
                        in_s: Optional[str] = None
                        while k < n and pdepth > 0:
                            c2 = src[k]
                            if in_s:
                                if c2 == "\\" and k + 1 < n:
                                    k += 2
                                    continue
                                if c2 == in_s:
                                    in_s = None
                            elif c2 in ('"', "'"):
                                in_s = c2
                            elif c2 == "(":
                                pdepth += 1
                            elif c2 == ")":
                                pdepth -= 1
                            k += 1
                        if pdepth == 0:
                            params, body = func_macros[name]
                            if "##" in body:
                                return src, False, f"unsupported token pasting '##' in macro '{name}'"
                            if "..." in params or "__VA_ARGS__" in body:
                                return src, False, f"unsupported variadic macro '{name}'"
                            raw_args = _split_macro_args(src[j + 1 : k - 1])
                            if len(params) == 0 and raw_args == []:
                                rep = body
                            elif len(params) == len(raw_args):
                                rep = body
                                param_map = dict(zip(params, raw_args))
                                def _sub_hash(hm: re.Match[str]) -> str:
                                    pname = hm.group(1)
                                    if pname in param_map:
                                        escaped = param_map[pname].replace("\\", "\\\\").replace('"', '\\"')
                                        return f'"{escaped}"'
                                    return hm.group(0)
                                rep = re.sub(r"#\s*([A-Za-z_]\w*)", _sub_hash, rep)
                                rep = re.sub(
                                    r"\b([A-Za-z_]\w*)\b",
                                    lambda mm: param_map.get(mm.group(1), mm.group(1)),
                                    rep,
                                )
                            else:
                                return src, False, f"macro '{name}' arity mismatch"
                            sub_exp, _, err = _expand_once(rep, active_hide | {name}, depth + 1)
                            if err:
                                return src, False, err
                            out.append(sub_exp)
                            pos = k
                            changed = True
                            continue
                if name in macros:
                    body = macros[name]
                    if "##" in body:
                        return src, False, f"unsupported token pasting '##' in macro '{name}'"
                    out.append(body)
                    changed = True
                    continue
                out.append(name)
                continue
            out.append(ch)
            pos += 1
        return "".join(out), changed, None

    cur = text
    for step in range(max_steps):
        nxt, changed, err = _expand_once(cur, set(), step)
        if err:
            return cur, err
        if not changed:
            return nxt, None
        cur = nxt
    return cur, "macro expansion did not converge"


PP_EXPR_TOKEN_RE = re.compile(
    r"""\s*(
        (?:\'(?:\\.|[^\'\\])*\')
        |(?:0[xX][0-9a-fA-F']+[uUlL]*)
        |(?:0[bB][01']+[uUlL]*)
        |(?:[0-9][0-9']*[uUlL]*)
        |(?:[A-Za-z_]\w*)
        |(?:<<|>>|<=|>=|==|!=|&&|\|\|)
        |(?:[+\-*/%()!~&|^<>?:])
    )""",
    re.X,
)


def _eval_pp_expr(
    raw_expr: str,
    macros: Dict[str, str],
    func_macros: Dict[str, Tuple[List[str], str]],
    cur_file: Path,
    include_dirs: Sequence[Path],
) -> Tuple[Optional[int], Optional[str]]:
    """Evaluate a C preprocessor constant expression without Python eval()."""
    defined_paren_re = re.compile(r"\bdefined\s*\(\s*([A-Za-z_]\w*)\s*\)")
    defined_bare_re = re.compile(r"\bdefined\s+([A-Za-z_]\w*)")
    has_inc_re = re.compile(r'\b__has_include\s*\(\s*(?:"([^"]+)"|<([^>]+)>)\s*\)')

    def _replace_builtins(s: str) -> str:
        s = has_inc_re.sub(
            lambda m: "1"
            if _resolve_include(
                m.group(1) if m.group(1) is not None else m.group(2),
                m.group(1) is not None,
                cur_file,
                include_dirs,
            )
            is not None
            else "0",
            s,
        )
        s = defined_paren_re.sub(
            lambda m: "1" if (m.group(1) in macros or m.group(1) in func_macros) else "0",
            s,
        )
        s = defined_bare_re.sub(
            lambda m: "1" if (m.group(1) in macros or m.group(1) in func_macros) else "0",
            s,
        )
        return s

    expr = raw_expr.strip()
    if not expr:
        return None, "empty preprocessor condition"
    if "##" in expr:
        return None, "unsupported token pasting '##' in condition"
    if re.search(r"\b__(?:has_include_next|has_attribute|has_builtin|has_feature|has_cpp_attribute)\b", expr):
        return None, "unsupported compiler builtin predicate in condition"

    for _ in range(PP_MAX_MACRO_STEPS):
        after_b = _replace_builtins(expr)
        after_m, err = _expand_pp_macros(after_b, macros, func_macros)
        if err:
            return None, err
        after_m = _replace_builtins(after_m)
        if after_m == expr:
            break
        expr = after_m

    tokens: List[Tuple[str, Any]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        if expr[pos].isspace():
            pos += 1
            continue
        m = PP_EXPR_TOKEN_RE.match(expr, pos)
        if not m:
            return None, f"unsupported token in condition near '{expr[pos:pos + 24]}'"
        tok = m.group(1)
        pos = m.end()
        if tok.startswith("'"):
            val = _parse_pp_char_literal(tok)
            if val is None:
                return None, f"unsupported char literal {tok} in condition"
            tokens.append(("INT", val))
        elif tok[0].isdigit():
            val = _parse_pp_int_literal(tok)
            if val is None:
                return None, f"unsupported integer literal {tok} in condition"
            tokens.append(("INT", val))
        elif tok[0].isalpha() or tok[0] == "_":
            if tok == "true":
                tokens.append(("INT", 1))
            elif tok == "false":
                tokens.append(("INT", 0))
            elif tok in func_macros:
                return None, f"unexpanded function-like macro '{tok}' in condition"
            else:
                # Per C++ §15.2, remaining undefined identifiers evaluate to 0.
                tokens.append(("INT", 0))
        else:
            tokens.append(("OP", tok))

    if not tokens:
        return None, "empty tokenized condition"

    idx = 0

    def _peek() -> Optional[Tuple[str, Any]]:
        return tokens[idx] if idx < len(tokens) else None

    def _consume() -> Tuple[str, Any]:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def _parse_ternary() -> int:
        cond = _parse_or()
        t = _peek()
        if t == ("OP", "?"):
            _consume()
            t_val = _parse_ternary() if cond else _parse_or()
            if _peek() != ("OP", ":"):
                raise ValueError("missing ':' in ternary expression")
            _consume()
            f_val = _parse_ternary() if not cond else _parse_or()
            return t_val if cond else f_val
        return cond

    def _parse_or() -> int:
        val = _parse_and()
        while _peek() == ("OP", "||"):
            _consume()
            rhs = _parse_and()
            val = 1 if (val != 0 or rhs != 0) else 0
        return val

    def _parse_and() -> int:
        val = _parse_bitor()
        while _peek() == ("OP", "&&"):
            _consume()
            rhs = _parse_bitor()
            val = 1 if (val != 0 and rhs != 0) else 0
        return val

    def _parse_bitor() -> int:
        val = _parse_bitxor()
        while _peek() == ("OP", "|"):
            _consume()
            val = val | _parse_bitxor()
        return val

    def _parse_bitxor() -> int:
        val = _parse_bitand()
        while _peek() == ("OP", "^"):
            _consume()
            val = val ^ _parse_bitand()
        return val

    def _parse_bitand() -> int:
        val = _parse_eq()
        while _peek() == ("OP", "&"):
            _consume()
            val = val & _parse_eq()
        return val

    def _parse_eq() -> int:
        val = _parse_rel()
        while _peek() in (("OP", "=="), ("OP", "!=")):
            op = _consume()[1]
            rhs = _parse_rel()
            val = int(val == rhs) if op == "==" else int(val != rhs)
        return val

    def _parse_rel() -> int:
        val = _parse_shift()
        while _peek() in (("OP", "<"), ("OP", "<="), ("OP", ">"), ("OP", ">=")):
            op = _consume()[1]
            rhs = _parse_shift()
            if op == "<":
                val = int(val < rhs)
            elif op == "<=":
                val = int(val <= rhs)
            elif op == ">":
                val = int(val > rhs)
            else:
                val = int(val >= rhs)
        return val

    def _parse_shift() -> int:
        val = _parse_add()
        while _peek() in (("OP", "<<"), ("OP", ">>")):
            op = _consume()[1]
            rhs = _parse_add()
            if rhs < 0 or rhs > 128:
                raise ValueError("shift count out of range")
            val = (val << rhs) if op == "<<" else (val >> rhs)
        return val

    def _parse_add() -> int:
        val = _parse_mul()
        while _peek() in (("OP", "+"), ("OP", "-")):
            op = _consume()[1]
            rhs = _parse_mul()
            val = (val + rhs) if op == "+" else (val - rhs)
        return val

    def _parse_mul() -> int:
        val = _parse_unary()
        while _peek() in (("OP", "*"), ("OP", "/"), ("OP", "%")):
            op = _consume()[1]
            rhs = _parse_unary()
            if op == "*":
                val = val * rhs
            else:
                if rhs == 0:
                    raise ZeroDivisionError("division by zero in preprocessor expression")
                q = abs(val) // abs(rhs)
                if op == "/":
                    val = -q if (val < 0) ^ (rhs < 0) else q
                else:
                    rem = abs(val) % abs(rhs)
                    val = -rem if val < 0 else rem
        return val

    def _parse_unary() -> int:
        t = _peek()
        if t in (("OP", "+"), ("OP", "-"), ("OP", "!"), ("OP", "~")):
            op = _consume()[1]
            operand = _parse_unary()
            if op == "+":
                return +operand
            if op == "-":
                return -operand
            if op == "!":
                return 1 if operand == 0 else 0
            return ~operand
        return _parse_primary()

    def _parse_primary() -> int:
        t = _peek()
        if t is None:
            raise ValueError("unexpected end of condition")
        if t[0] == "INT":
            _consume()
            return int(t[1])
        if t == ("OP", "("):
            _consume()
            val = _parse_ternary()
            if _peek() != ("OP", ")"):
                raise ValueError("missing ')' in condition")
            _consume()
            return val
        raise ValueError(f"unexpected token {t}")

    try:
        result = _parse_ternary()
        if idx != len(tokens):
            return None, f"trailing tokens in condition near '{tokens[idx][1]}'"
        return result, None
    except ZeroDivisionError:
        return None, f"division by zero in condition '{raw_expr}'"
    except ValueError as exc:
        return None, f"cannot evaluate condition '{raw_expr}': {exc}"


def _expand_include_operand(
    operand: str,
    macros: Dict[str, str],
    func_macros: Dict[str, Tuple[List[str], str]],
) -> Tuple[Optional[str], bool, bool, Optional[str]]:
    """Return (raw_inc_path, quoted, via_macro, error_msg)."""
    op = operand.strip()
    if not op:
        return None, False, False, "empty #include operand"
    qm = re.match(r'^"([^"]+)"$', op)
    if qm:
        return qm.group(1), True, False, None
    am = re.match(r"^<([^>]+)>$", op)
    if am:
        return am.group(1), False, False, None
    expanded, err = _expand_pp_macros(op, macros, func_macros)
    if err:
        return None, False, True, f"macro include '{op}': {err}"
    exp = expanded.strip()
    qm2 = re.match(r'^"([^"]+)"$', exp)
    if qm2:
        return qm2.group(1), True, True, None
    am2 = re.match(r"^<([^>]+)>$", exp)
    if am2:
        return am2.group(1), False, True, None
    return None, False, True, f"macro include '{op}' expanded to unsupported form '{exp}'"


def _resolve_compiler_exe(compiler_exe: str) -> Optional[Tuple[Path, str]]:
    if not compiler_exe:
        return None
    p = Path(compiler_exe)
    resolved: Optional[Path] = None
    if p.is_file():
        resolved = p.resolve()
    else:
        found = shutil.which(compiler_exe)
        if found:
            resolved = Path(found).resolve()
    if resolved is None:
        return None
    name = resolved.name.lower()
    if name in ("cl", "cl.exe"):
        return resolved, "msvc"
    if "clang" in name or "g++" in name or "gcc" in name or "c++" in name:
        return resolved, "gnu"
    return None


def _run_real_preprocessor(
    tu_rec: Dict[str, Any],
    root_res: Path,
) -> Dict[str, Any]:
    """
    When the TU's real compiler executable is available in the current environment,
    invoke it in preprocess-only mode (`/nologo /E` for MSVC, `-E` for Clang/GCC)
    with the TU's exact include/define flags and collect exact active repo files
    from `#line` / `#` line markers.
    """
    resolved_info = _resolve_compiler_exe(str(tu_rec.get("compiler_exe", "")))
    if resolved_info is None:
        return {
            "status": "unavailable",
            "active_repo_files": set(),
            "active_lines_by_file": {},
            "expanded_lines_by_file": {},
            "error": None,
        }
    exe_path, flavor = resolved_info
    args = list(tu_rec.get("arguments") or [])
    if not args:
        return {
            "status": "unavailable",
            "active_repo_files": set(),
            "active_lines_by_file": {},
            "expanded_lines_by_file": {},
            "error": None,
        }

    if flavor == "msvc":
        has_x = any(a.lower() == "/x" for a in args[1:])
        if not has_x and not os.environ.get("INCLUDE"):
            return {
                "status": "skipped_missing_include_env",
                "active_repo_files": set(),
                "active_lines_by_file": {},
                "expanded_lines_by_file": {},
                "error": None,
            }
        pp_cmd: List[str] = [str(exe_path), "/nologo", "/E"]
        skip_next = False
        for tok in args[1:]:
            if skip_next:
                skip_next = False
                continue
            low = tok.lower()
            if low in ("/c", "-c", "/fs", "/showincludes", "/gl", "/zi", "/z7", "/nologo", "/e", "/ep"):
                continue
            if low.startswith(("/fo", "/fd", "/fp")):
                if low in ("/fo", "/fd", "/fp"):
                    skip_next = True
                continue
            if low == "/link":
                break
            pp_cmd.append(tok)
    else:
        pp_cmd = [str(exe_path), "-E"]
        skip_next = False
        for tok in args[1:]:
            if skip_next:
                skip_next = False
                continue
            if tok in ("-c", "/c", "-E", "-MMD", "-MD", "-MP"):
                continue
            if tok in ("-o", "-MF", "-MT", "-MQ"):
                skip_next = True
                continue
            if tok.startswith(("-MF", "-MT", "-MQ")):
                continue
            pp_cmd.append(tok)

    marker_re = MSVC_LINE_MARKER_RE if flavor == "msvc" else GCC_LINE_MARKER_RE
    active_repo_files: Set[str] = set()
    active_lines_by_file: Dict[str, Set[int]] = defaultdict(set)
    expanded_lines_by_file: Dict[str, Dict[int, List[str]]] = defaultdict(lambda: defaultdict(list))
    cur_rel: Optional[str] = None
    cur_line = 1
    try:
        proc = subprocess.Popen(
            pp_cmd,
            cwd=str(tu_rec["directory"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.rstrip("\r\n")
            if line.startswith("#"):
                m = marker_re.match(line)
                if m:
                    cur_line = int(m.group(1))
                    raw_path = m.group(2).replace("\\\\", "\\")
                    # Exclude compiler synthetic pseudo-filenames (Clang/GCC `<built-in>`, `<command line>`,
                    # `<command-line>`, `<stdin>`) so an in-tree compile DB directory never turns them into
                    # bogus repository files while keeping real missing header files strictly blocked.
                    if raw_path.startswith("<") and raw_path.endswith(">"):
                        cur_rel = None
                        continue
                    try:
                        rp = Path(raw_path)
                        if not rp.is_absolute():
                            rp = tu_rec["directory"] / rp
                        rel = rp.resolve().relative_to(root_res).as_posix()
                        cur_rel = rel
                        active_repo_files.add(rel)
                    except (ValueError, OSError):
                        cur_rel = None
                    continue
                if flavor == "msvc":
                    m_num = MSVC_LINE_NUM_ONLY_RE.match(line)
                    if m_num:
                        cur_line = int(m_num.group(1))
                        continue
            if cur_rel is not None and line.strip():
                active_lines_by_file[cur_rel].add(cur_line)
                expanded_lines_by_file[cur_rel][cur_line].append(line)
            cur_line += 1
        stderr = proc.stderr.read() if proc.stderr is not None else ""
        rc = proc.wait(timeout=120)
        if rc != 0:
            return {
                "status": "error",
                "active_repo_files": active_repo_files,
                "active_lines_by_file": {k: set(v) for k, v in active_lines_by_file.items()},
                "expanded_lines_by_file": {
                    k: {ln: list(vals) for ln, vals in v.items()}
                    for k, v in expanded_lines_by_file.items()
                },
                "error": f"preprocessor exited rc={rc}: {stderr.strip()[:240]}",
            }
        return {
            "status": "ok",
            "active_repo_files": active_repo_files,
            "active_lines_by_file": {k: set(v) for k, v in active_lines_by_file.items()},
            "expanded_lines_by_file": {
                k: {ln: list(vals) for ln, vals in v.items()}
                for k, v in expanded_lines_by_file.items()
            },
            "error": None,
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": "error",
            "active_repo_files": set(),
            "active_lines_by_file": {},
            "expanded_lines_by_file": {},
            "error": f"{exc.__class__.__name__}: {exc}",
        }


def _trace_tu_dependencies(
    tu_rec: Dict[str, Any],
    root: Path,
) -> Dict[str, Any]:
    """
    Trace real header dependency chains and active preprocessed source lines using
    a depth-first, in-order, conditional-evaluating C preprocessor driven by the
    TU's exact compile DB flags (`-I`/`/I`, `-D`/`/D`, `-U`/`/U`, `/FI`/`-include`, `-std`).
    When the TU's real compiler executable is available in the environment, also
    cross-checks active included repo files via real `/E` / `-E` line markers.
    """
    root_res = root.resolve()
    tu_abs = tu_rec["file_abs"].resolve()
    tu_rel = tu_rec["file_rel"]
    include_dirs: Sequence[Path] = tu_rec["include_dirs"]

    macros: Dict[str, str] = _seed_predefined_macros(tu_rec)
    func_macros: Dict[str, Tuple[List[str], str]] = {}
    pragma_once_files: Set[Path] = set()
    active_repo_files: Set[str] = {tu_rel}
    active_lines_by_file: Dict[str, Set[int]] = defaultdict(set)
    sim_expanded_lines_by_file: Dict[str, Dict[int, List[str]]] = defaultdict(lambda: defaultdict(list))
    sdk_interface_hits: List[Dict[str, Any]] = []
    seen_hit_keys: Set[Tuple[str, str, Tuple[str, ...]]] = set()
    unresolved_diags: List[Dict[str, Any]] = []
    all_headers: Set[str] = set()

    def _record_diag(category: str, file_rel: str, line_no: int, message: str) -> None:
        unresolved_diags.append(
            {
                "category": category,
                "target_id": _classify_target_from_rel(tu_rel),
                "tu": tu_rel,
                "file": file_rel,
                "new_loc": {"line": line_no, "col": 1},
                "evidence_basis": "source",
                "blocking": True,
                "message": f"{file_rel}:{line_no}: {message}",
            }
        )

    def _process_file(
        cur_file: Path,
        chain: List[str],
        edge_meta: List[Dict[str, Any]],
        active_stack: Set[Path],
    ) -> None:
        cur_res = cur_file.resolve()
        cur_rel = _to_repo_rel(cur_res, root_res) or cur_res.name
        if cur_res in pragma_once_files:
            return
        if cur_res in active_stack:
            return
        if len(chain) > PP_MAX_INCLUDE_DEPTH:
            _record_diag("uncovered_dependency", cur_rel, 1, f"include depth limit ({PP_MAX_INCLUDE_DEPTH}) exceeded")
            return
        try:
            raw_text = cur_res.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            _record_diag("uncovered_dependency", cur_rel, 1, f"unable to read active file ({exc.__class__.__name__})")
            return

        active_repo_files.add(cur_rel)
        stripped = _strip_comments_keep_lines(raw_text)
        logical_lines = _split_logical_lines(stripped)
        cond_stack: List[Dict[str, Any]] = []
        active_stack.add(cur_res)
        try:
            for line_no, line in logical_lines:
                parent_active = all(f["active"] for f in cond_stack)
                has_unknown_guard = any(f["unknown"] for f in cond_stack)

                cm = COND_DIRECTIVE_RE.match(line)
                if cm:
                    kind = cm.group(1)
                    rest = cm.group(2).strip()
                    if kind == "ifdef":
                        name = rest.split()[0] if rest else ""
                        if not name:
                            cond_stack.append({"parent_active": parent_active, "branch_taken": False, "active": False, "unknown": parent_active})
                        else:
                            cond = (name in macros) or (name in func_macros)
                            take = parent_active and cond
                            cond_stack.append({"parent_active": parent_active, "branch_taken": take, "active": take, "unknown": has_unknown_guard and parent_active})
                    elif kind == "ifndef":
                        name = rest.split()[0] if rest else ""
                        if not name:
                            cond_stack.append({"parent_active": parent_active, "branch_taken": False, "active": False, "unknown": parent_active})
                        else:
                            cond = (name not in macros) and (name not in func_macros)
                            take = parent_active and cond
                            cond_stack.append({"parent_active": parent_active, "branch_taken": take, "active": take, "unknown": has_unknown_guard and parent_active})
                    elif kind == "if":
                        if not parent_active:
                            cond_stack.append({"parent_active": False, "branch_taken": False, "active": False, "unknown": False})
                        else:
                            val, err = _eval_pp_expr(rest, macros, func_macros, cur_res, include_dirs)
                            if val is None:
                                cond_stack.append({"parent_active": True, "branch_taken": False, "active": True, "unknown": True, "err": err, "line": line_no})
                            else:
                                take = val != 0
                                cond_stack.append({"parent_active": True, "branch_taken": take, "active": take, "unknown": False})
                    elif kind == "elif":
                        if not cond_stack:
                            _record_diag("unresolved_conditional_include", cur_rel, line_no, "unmatched #elif directive")
                            continue
                        frame = cond_stack[-1]
                        if not frame["parent_active"] or frame["branch_taken"]:
                            frame["active"] = False
                            frame["unknown"] = False
                        else:
                            val, err = _eval_pp_expr(rest, macros, func_macros, cur_res, include_dirs)
                            if val is None:
                                frame["active"] = True
                                frame["unknown"] = True
                                frame["err"] = err
                                frame["line"] = line_no
                            else:
                                take = val != 0
                                frame["active"] = take
                                frame["branch_taken"] = frame["branch_taken"] or take
                                frame["unknown"] = False
                    elif kind == "else":
                        if not cond_stack:
                            _record_diag("unresolved_conditional_include", cur_rel, line_no, "unmatched #else directive")
                            continue
                        frame = cond_stack[-1]
                        if not frame["parent_active"] or frame["branch_taken"]:
                            frame["active"] = False
                            frame["unknown"] = False
                        else:
                            frame["active"] = True
                            frame["branch_taken"] = True
                    elif kind == "endif":
                        if not cond_stack:
                            _record_diag("unresolved_conditional_include", cur_rel, line_no, "unmatched #endif directive")
                            continue
                        cond_stack.pop()
                    continue

                if not parent_active:
                    continue

                if PRAGMA_ONCE_RE.match(line):
                    if not has_unknown_guard:
                        pragma_once_files.add(cur_res)
                    continue

                um = UNDEF_DIRECTIVE_RE.match(line)
                if um:
                    if not has_unknown_guard:
                        name = um.group(1)
                        macros.pop(name, None)
                        func_macros.pop(name, None)
                    continue

                dm = DEFINE_DIRECTIVE_RE.match(line)
                if dm:
                    if not has_unknown_guard:
                        name = dm.group(1)
                        raw_params = dm.group(2)
                        body = (dm.group(3) or "").strip()
                        if raw_params is not None:
                            params = [p.strip() for p in raw_params.split(",") if p.strip()]
                            func_macros[name] = (params, body)
                            macros.pop(name, None)
                        else:
                            macros[name] = body
                            func_macros.pop(name, None)
                    continue

                im = INCLUDE_DIRECTIVE_RE.match(line)
                if im:
                    operand = im.group(1).strip()
                    raw_inc, quoted, via_macro, exp_err = _expand_include_operand(operand, macros, func_macros)
                    if exp_err or raw_inc is None:
                        _record_diag("unresolved_include", cur_rel, line_no, exp_err or f"cannot resolve #include {operand}")
                        continue
                    resolved = _resolve_include(raw_inc, quoted, cur_res, include_dirs)
                    if resolved is None:
                        if quoted or "mts_sdk" in raw_inc.replace("\\", "/") or via_macro:
                            _record_diag(
                                "unresolved_include",
                                cur_rel,
                                line_no,
                                f"active #include '{raw_inc}' could not be resolved in compile include dirs",
                            )
                        continue
                    try:
                        rel_res = resolved.relative_to(root_res).as_posix()
                    except ValueError:
                        # External system header outside repo root
                        continue
                    if has_unknown_guard and ("mts_sdk" in rel_res or INTERFACE_HEADER_REL_RE.match(rel_res)):
                        _record_diag(
                            "unresolved_conditional_include",
                            cur_rel,
                            line_no,
                            f"SDK include '{rel_res}' is guarded by an unevaluable #if condition",
                        )
                    all_headers.add(rel_res)
                    active_repo_files.add(rel_res)
                    new_chain = chain + [rel_res]
                    new_edges = edge_meta + [
                        {
                            "from": cur_rel,
                            "line": line_no,
                            "raw_include": raw_inc.replace("\\", "/"),
                            "quoted": quoted,
                            "via_macro": via_macro,
                            "resolved": rel_res,
                        }
                    ]
                    match = INTERFACE_HEADER_REL_RE.match(rel_res)
                    if match:
                        tid, mod = match.group(1), match.group(2)
                        top_style = _classify_include_style(raw_inc, len(new_chain), via_macro)
                        if len(new_chain) > 2:
                            top_style = "macro" if any(e["via_macro"] for e in new_edges) else "forwarding"
                        hit_key = (tid, mod, tuple(new_chain))
                        if hit_key not in seen_hit_keys:
                            seen_hit_keys.add(hit_key)
                            sdk_interface_hits.append(
                                {
                                    "tu": tu_rel,
                                    "target_id": tid,
                                    "module": mod,
                                    "canonical_header": rel_res,
                                    "include_style": top_style,
                                    "chain": new_chain,
                                    "edges": new_edges,
                                }
                            )
                    # Depth-first immediate inclusion so header-defined macros and active lines
                    # take effect BEFORE the next line in the parent file.
                    _process_file(resolved, new_chain, new_edges, active_stack)
                    continue

                if line.strip():
                    span_lines = line.count("\n") + 1
                    for offset in range(span_lines):
                        active_lines_by_file[cur_rel].add(line_no + offset)
                    exp_line, _exp_err = _expand_pp_macros(line, macros, func_macros)
                    sim_expanded_lines_by_file[cur_rel][line_no].append(exp_line)
        finally:
            active_stack.discard(cur_res)

    # Process any forced includes (/FI / -include) before the TU itself
    for fi in tu_rec.get("force_includes") or []:
        fi_res = _resolve_include(fi, True, tu_abs, include_dirs)
        if fi_res is None:
            _record_diag("unresolved_include", tu_rel, 1, f"forced include '{fi}' could not be resolved")
            continue
        fi_rel = _to_repo_rel(fi_res, root_res)
        if fi_rel is not None:
            all_headers.add(fi_rel)
            _process_file(
                fi_res,
                [tu_rel, fi_rel],
                [{"from": tu_rel, "line": 0, "raw_include": fi.replace("\\", "/"), "quoted": True, "via_macro": False, "resolved": fi_rel}],
                set(),
            )

    _process_file(tu_abs, [tu_rel], [], set())

    # Cross-check with real compiler preprocessor when available.
    # When the real compiler succeeds (status == "ok"), its active repo file set,
    # active line map, and expanded code lines are AUTHORITATIVE:
    # - Inactive headers/branches mistakenly included by the fallback simulator are PRUNED.
    # - Real-only active headers (e.g. via compiler-predefined macros) are ADDED.
    # - Expanded lines (e.g. object-like macro aliases for TLS calls) replace raw source text.
    real_pp = _run_real_preprocessor(tu_rec, root_res)
    real_pp_status = real_pp["status"]
    real_only_files: List[str] = []
    expanded_lines_by_file: Dict[str, Dict[int, List[str]]] = {
        k: {ln: list(vals) for ln, vals in v.items()}
        for k, v in sim_expanded_lines_by_file.items()
    }
    if real_pp_status == "error" and real_pp.get("error"):
        _record_diag("preprocessor_failed", tu_rel, 1, str(real_pp["error"]))
    elif real_pp_status == "ok":
        real_active = set(real_pp["active_repo_files"]) | {tu_rel}
        real_only_files = sorted(real_active - active_repo_files)
        # Prune any dead/inactive headers & hits not actually preprocessed by the real compiler.
        active_repo_files = set(real_active)
        all_headers = {h for h in (all_headers | real_active) if h != tu_rel and h in real_active}
        sdk_interface_hits = [
            h for h in sdk_interface_hits if h["canonical_header"] in real_active
        ]
        seen_hit_keys = {
            (h["target_id"], h["module"], tuple(h["chain"])) for h in sdk_interface_hits
        }
        # Re-add any SDK interface headers discovered only by real preprocessing.
        for rel_extra in sorted(real_active):
            match = INTERFACE_HEADER_REL_RE.match(rel_extra)
            if not match:
                continue
            tid, mod = match.group(1), match.group(2)
            if any(h["target_id"] == tid and h["module"] == mod for h in sdk_interface_hits):
                continue
            new_chain = [tu_rel, rel_extra]
            hit_key = (tid, mod, tuple(new_chain))
            if hit_key not in seen_hit_keys:
                seen_hit_keys.add(hit_key)
                sdk_interface_hits.append(
                    {
                        "tu": tu_rel,
                        "target_id": tid,
                        "module": mod,
                        "canonical_header": rel_extra,
                        "include_style": "real_pp",
                        "chain": new_chain,
                        "edges": [
                            {
                                "from": tu_rel,
                                "line": 0,
                                "raw_include": rel_extra,
                                "quoted": False,
                                "via_macro": False,
                                "resolved": rel_extra,
                            }
                        ],
                    }
                )
        active_lines_by_file = defaultdict(
            set, {k: set(v) for k, v in (real_pp.get("active_lines_by_file") or {}).items()}
        )
        expanded_lines_by_file = {
            k: {ln: list(vals) for ln, vals in v.items()}
            for k, v in (real_pp.get("expanded_lines_by_file") or {}).items()
        }
        # Real compiler resolved all active includes & conditions cleanly; drop simulator-only
        # false unresolved diagnostics from branches the real compiler proved inactive.
        unresolved_diags = [
            d
            for d in unresolved_diags
            if d.get("category") not in ("unresolved_include", "unresolved_conditional_include")
        ]

    return {
        "tu": tu_rel,
        "headers": sorted(all_headers),
        "active_repo_files": sorted(active_repo_files),
        "active_lines_by_file": {k: set(v) for k, v in active_lines_by_file.items()},
        "expanded_lines_by_file": expanded_lines_by_file,
        "sdk_interface_hits": sorted(
            sdk_interface_hits,
            key=lambda h: (h["target_id"], h["module"], h["chain"]),
        ),
        "unresolved_diags": unresolved_diags,
        "real_pp_status": real_pp_status,
        "real_pp_extra_files": real_only_files,
    }


def _scan_legacy_consumer_spellings(root: Path) -> List[Dict[str, Any]]:
    """Mirror verify_sdk_interfaces.check_consumers spelling scan for comparison only."""
    found: List[Dict[str, Any]] = []
    src_root = root / "mt" / "src"
    if not src_root.is_dir():
        return found
    for path in sorted(src_root.rglob("*")):
        if not path.is_file() or path.suffix not in LEGACY_WIN_SOURCE_SUFFIXES:
            continue
        if "third_party" in path.parts:
            continue
        try:
            lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        for idx, line in enumerate(lines, start=1):
            m = LEGACY_CONSUMER_INCLUDE_RE.match(line.replace("\\", "/"))
            if m:
                found.append({"file": rel, "line": idx, "target_module": m.group(1), "text": line.strip()})
    return found


def _run_clang_extractor(
    extractor: Path,
    repo_root: Path,
    db_path: Path,
    *,
    resource_dir: Optional[Path] = None,
    source: Optional[str] = None,
    target_filter: Optional[str] = None,
    sdk_interface: Optional[str] = None,
) -> Tuple[int, Optional[Dict[str, Any]], str]:
    with tempfile.TemporaryDirectory() as td:
        out_json = Path(td).resolve() / "extract.json"
        cmd = [
            str(extractor.resolve()),
            "--compile-commands",
            str(db_path.resolve()),
            "--repo-root",
            str(repo_root.resolve()),
            "--json-out",
            str(out_json),
        ]
        if resource_dir is not None:
            cmd.extend(["--resource-dir", str(resource_dir.resolve())])
        if source is not None:
            cmd.extend(["--source", source])
        if target_filter is not None:
            cmd.extend(["--target-filter", target_filter])
        if sdk_interface is not None:
            cmd.extend(["--sdk-interface", sdk_interface])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(repo_root.resolve()),
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 2, None, f"extractor invocation failed ({exc.__class__.__name__}: {exc})"
        stderr = (proc.stderr or "").strip()
        if not out_json.is_file():
            return proc.returncode or 2, None, stderr or "extractor produced no JSON output"
        try:
            report = _read_strict_json(out_json, "extractor_output")
        except FatalInputError as exc:
            return 2, None, str(exc)
        return proc.returncode, report, stderr


def _extract_enclosing_functions(code: str) -> List[Tuple[int, str]]:
    """Build sorted list of (start_offset, function_name) for heuristic function attribution."""
    entries: List[Tuple[int, str]] = []
    for m in FUNC_DEF_HEADER_RE.finditer(code):
        name = m.group(1)
        short = name.split("::")[-1]
        if short in CONTROL_KEYWORDS or short.startswith("if"):
            continue
        entries.append((m.start(), name))
    return entries


def _find_function_at(funcs: Sequence[Tuple[int, str]], pos: int) -> str:
    cur = "<file>"
    for fpos, fname in funcs:
        if fpos <= pos:
            cur = fname
        else:
            break
    return cur


def _norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip())


def _mask_inactive_lines(code: str, active_lines: Set[int]) -> str:
    """Replace inactive (dead conditional branch) lines with spaces while preserving line/col offsets."""
    lines = code.split("\n")
    out: List[str] = []
    for idx, line in enumerate(lines, start=1):
        if idx in active_lines:
            out.append(line)
        else:
            out.append(" " * len(line))
    return "\n".join(out)


def _build_expanded_buffer(line_map: Dict[int, List[str]]) -> str:
    """Reconstruct a line-aligned text buffer from {line_no: [expanded_text, ...]}."""
    if not line_map:
        return ""
    max_ln = max(line_map.keys())
    buf_lines: List[str] = [""] * max_ln
    for ln, fragments in line_map.items():
        if ln <= 0:
            continue
        merged = " ".join(frag.strip() for frag in fragments if frag.strip())
        if merged:
            buf_lines[ln - 1] = merged
    return "\n".join(buf_lines)


def _scan_local_vcalls_and_tls_writes(
    root: Path,
    dep_results: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Dependency-driven delta scanner over active PREPROCESSED/EXPANDED lines (comment/string-stripped)
    for unregistered local virtual calls and TLS writes / raw TEB-TLS slot accesses across ALL
    active compiled repo files regardless of file extension (.cpp, .h, .hpp, .inl, .ipp, .tcc,
    .def, extensionless, etc.). Uses authoritative compiler `/E`/`-E` expanded lines when available
    (and macro-expanded fallback lines otherwise) so object-like macro aliases (e.g. DO_STORE ->
    TlsSetValue) are caught while dead branches (#if 0 / #if !defined(_MT)) produce zero hits.
    """
    root_res = root.resolve()
    active_files: Set[str] = set()
    tu_expanded_entries: List[Tuple[str, str, Dict[int, List[str]]]] = []
    for dep in dep_results:
        tu_rel = str(dep.get("tu", ""))
        for rel in dep.get("active_repo_files") or []:
            active_files.add(rel)
        exp_map = dep.get("expanded_lines_by_file") or {}
        for rel, ln_map in exp_map.items():
            active_files.add(rel)
            if ln_map:
                tu_expanded_entries.append((tu_rel, rel, ln_map))

    vcalls_by_key: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    tls_by_key: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    coverage_diags: List[Dict[str, Any]] = []
    scanned_files: List[str] = []
    unreadable_files: Set[str] = set()

    for rel in sorted(active_files):
        if "third_party" in Path(rel).parts:
            continue
        path = root_res / rel
        if not path.is_file():
            unreadable_files.add(rel)
            coverage_diags.append(
                {
                    "category": "uncovered_dependency",
                    "target_id": _classify_target_from_rel(rel),
                    "file": rel,
                    "new_loc": {"line": 1, "col": 1},
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": f"{rel}: active dependency file missing or unreadable during TLS/vcall scan",
                }
            )
            continue
        try:
            _ = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            unreadable_files.add(rel)
            coverage_diags.append(
                {
                    "category": "uncovered_dependency",
                    "target_id": _classify_target_from_rel(rel),
                    "file": rel,
                    "new_loc": {"line": 1, "col": 1},
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": f"{rel}: unable to read active dependency ({exc.__class__.__name__})",
                }
            )
            continue
        scanned_files.append(rel)

    for tu_rel, rel, ln_map in tu_expanded_entries:
        if "third_party" in Path(rel).parts or rel in unreadable_files:
            continue
        expanded_buf = _build_expanded_buffer(ln_map)
        if not expanded_buf:
            continue
        cleaned = _strip_comments_and_strings(expanded_buf, keep_strings=False)
        funcs = _extract_enclosing_functions(cleaned)
        target_id = _classify_target_from_rel(rel)

        for m in LOCAL_VCALL_RE.finditer(cleaned):
            expr = _norm_ws(m.group(0))
            if SDK_SCOPED_RE.search(expr):
                continue
            line = cleaned.count("\n", 0, m.start()) + 1
            col = m.start() - (cleaned.rfind("\n", 0, m.start()) + 1) + 1
            fn = _find_function_at(funcs, m.start())
            vkey = (target_id, rel, fn, line, col, "local_vcall", expr)
            if vkey not in vcalls_by_key:
                vcalls_by_key[vkey] = {
                    "target_id": target_id,
                    "file": rel,
                    "tu": tu_rel,
                    "function": fn,
                    "line": line,
                    "col": col,
                    "kind": "local_vcall",
                    "expr": expr,
                }

        for kind, pattern in (
            ("tls_intrinsic_or_api_write", TLS_CALL_RE),
            ("raw_teb_tls_slot_access", TLS_RAW_GS_READ_RE),
            ("tls_pointer_symbol_access", TLS_PTR_SYMBOL_RE),
            ("pe_tls_slot_write", TLS_PE_SLOT_WRITE_RE),
        ):
            for m in pattern.finditer(cleaned):
                line = cleaned.count("\n", 0, m.start()) + 1
                col = m.start() - (cleaned.rfind("\n", 0, m.start()) + 1) + 1
                line_start = cleaned.rfind("\n", 0, m.start()) + 1
                line_end = cleaned.find("\n", m.start())
                snippet = _norm_ws(cleaned[line_start : (len(cleaned) if line_end == -1 else line_end)])[:160]
                fn = _find_function_at(funcs, m.start())
                tkey = (target_id, rel, fn, line, col, kind, snippet)
                if tkey not in tls_by_key:
                    tls_by_key[tkey] = {
                        "target_id": target_id,
                        "file": rel,
                        "tu": tu_rel,
                        "function": fn,
                        "line": line,
                        "col": col,
                        "kind": kind,
                        "expr": snippet,
                    }

    return {
        "vcalls": sorted(vcalls_by_key.values(), key=lambda r: (r["file"], r["line"], r["col"], r["expr"])),
        "tls_writes": sorted(tls_by_key.values(), key=lambda r: (r["file"], r["line"], r["col"], r["kind"], r["expr"])),
        "scanned_files": scanned_files,
        "coverage_diags": coverage_diags,
    }


def _loc_of(item: Dict[str, Any]) -> Dict[str, int]:
    return {"line": int(item.get("line", 0) or 0), "col": int(item.get("col", 0) or 0)}


def _pair_multisets(
    base_items: Sequence[Dict[str, Any]],
    cand_items: Sequence[Dict[str, Any]],
    key_fn,
) -> Dict[str, Any]:
    """
    Compare two multisets keyed by a semantic tuple (excluding line/col).
    Pure line/col shifts with equal multiplicity re-pair cleanly as non-blocking.
    Non-unique multi-occurrence shifts or changed counts with shifted positions are
    flagged with `ambiguous_pairing: true`.
    """
    b_map: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    c_map: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    for it in base_items:
        b_map[key_fn(it)].append(it)
    for it in cand_items:
        c_map[key_fn(it)].append(it)

    all_keys = sorted(set(b_map.keys()) | set(c_map.keys()), key=lambda k: repr(k))
    unchanged_count = 0
    line_shifts: List[Dict[str, Any]] = []
    ambiguous_pairings: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    added: List[Dict[str, Any]] = []

    for k in all_keys:
        bl = sorted(b_map.get(k, []), key=lambda x: (_loc_of(x)["line"], _loc_of(x)["col"]))
        cl = sorted(c_map.get(k, []), key=lambda x: (_loc_of(x)["line"], _loc_of(x)["col"]))
        if len(bl) == len(cl):
            b_locs = [_loc_of(x) for x in bl]
            c_locs = [_loc_of(x) for x in cl]
            if b_locs == c_locs:
                unchanged_count += len(bl)
            else:
                if len(bl) == 1:
                    line_shifts.append(
                        {
                            "semantic_key": list(k),
                            "old_loc": b_locs[0],
                            "new_loc": c_locs[0],
                            "multiplicity": 1,
                            "ambiguous": False,
                        }
                    )
                else:
                    # Check whether shift is a uniform constant line offset with identical cols
                    line_deltas = {c["line"] - b["line"] for b, c in zip(b_locs, c_locs)}
                    col_deltas = {c["col"] - b["col"] for b, c in zip(b_locs, c_locs)}
                    is_unique = len(line_deltas) == 1 and len(col_deltas) == 1
                    rec = {
                        "semantic_key": list(k),
                        "old_locs": b_locs,
                        "new_locs": c_locs,
                        "multiplicity": len(bl),
                        "ambiguous": not is_unique,
                    }
                    line_shifts.append(rec)
                    if not is_unique:
                        ambiguous_pairings.append(rec)
        else:
            # Multiplicity changed: report exact removed/added counts and locations.
            b_locs = [_loc_of(x) for x in bl]
            c_locs = [_loc_of(x) for x in cl]
            # Greedy exact-location match first
            b_left = list(bl)
            c_left = list(cl)
            for b_it in list(b_left):
                blc = _loc_of(b_it)
                match_idx = next((idx for idx, c_it in enumerate(c_left) if _loc_of(c_it) == blc), None)
                if match_idx is not None:
                    b_left.remove(b_it)
                    c_left.pop(match_idx)
                    unchanged_count += 1
            if b_left and c_left:
                ambiguous_pairings.append(
                    {
                        "semantic_key": list(k),
                        "reason": "multiplicity_changed_with_shifted_locations",
                        "base_count": len(bl),
                        "cand_count": len(cl),
                        "unmatched_old_locs": [_loc_of(x) for x in b_left],
                        "unmatched_new_locs": [_loc_of(x) for x in c_left],
                        "ambiguous": True,
                    }
                )
            for b_it in b_left:
                removed.append({"semantic_key": list(k), "old_loc": _loc_of(b_it), "item": b_it})
            for c_it in c_left:
                added.append({"semantic_key": list(k), "new_loc": _loc_of(c_it), "item": c_it})

    return {
        "base_total": len(base_items),
        "cand_total": len(cand_items),
        "unchanged_exact": unchanged_count,
        "line_shifts": line_shifts,
        "ambiguous_pairings": ambiguous_pairings,
        "removed": removed,
        "added": added,
    }


def _raw_offset_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        str(it.get("target_id", "")),
        str(it.get("file", "")),
        str(it.get("function", "")),
        str(it.get("access", "")),
        str(it.get("hex_value", "")),
        it.get("int_value"),
        str(it.get("base_expr", "")),
        str(it.get("offset_symbol", "")),
        str(it.get("qualified_symbol", "")),
        str(it.get("via_pointer_var", "")),
    )


def _layout_usage_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        str(it.get("target_id", "")),
        str(it.get("file", "")),
        str(it.get("function", "")),
        str(it.get("semantic_id", "")),
        str(it.get("layout_cpp_name", "")),
        str(it.get("field_name", "")),
        str(it.get("member_name", "")),
        it.get("int_value"),
        str(it.get("via", "")),
    )


def _handwritten_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        str(it.get("target_id", "")),
        str(it.get("file", "")),
        str(it.get("function", "")),
        str(it.get("name", "")),
        str(it.get("unit_type", "")),
        it.get("int_value"),
        str(it.get("form", "")),
    )


def _hook_site_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        str(it.get("target_id", "")),
        str(it.get("file", "")),
        str(it.get("module", "")),
        str(it.get("site_name", "")),
        str(it.get("kind", "")),
        it.get("rva"),
        str(it.get("expected_sig_hex", "")),
        it.get("passed_len"),
        str(it.get("status", "")),
    )


def _interface_fact_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    kind = str(it.get("kind", ""))
    base = (
        str(it.get("target_id", "")),
        str(it.get("module", "")),
        str(it.get("tu", "")),
        kind,
        str(it.get("qualified_name", "")),
        str(it.get("canonical_type", "")),
    )
    if kind == "prototype":
        return base + (
            str(it.get("calling_convention", "")),
            str(it.get("return_type", "")),
            tuple(str(p) for p in (it.get("parameter_types") or [])),
            bool(it.get("variadic", False)),
        )
    if kind in ("rva", "byte_offset", "slot"):
        return base + (it.get("int_value"),)
    if kind == "instance":
        return base + (str(it.get("instance", "")),)
    if kind == "binding":
        args_sig = tuple(
            (a.get("index"), str(a.get("expression", "")), str(a.get("canonical_type", "")), str(a.get("converted_type", "")))
            for a in (it.get("arguments") or [])
        )
        return base + (
            str(it.get("instance", "")),
            str(it.get("callee", "")),
            str(it.get("rva_name", "")),
            it.get("rva_index"),
            it.get("instance_index"),
            args_sig,
        )
    if kind == "call":
        args_sig = tuple(
            (a.get("index"), str(a.get("expression", "")), str(a.get("canonical_type", "")), str(a.get("converted_type", "")))
            for a in (it.get("arguments") or [])
        )
        return base + (
            str(it.get("instance", "")),
            str(it.get("expression", "")),
            args_sig,
        )
    if kind == "slot_call":
        args_sig = tuple(
            (a.get("index"), str(a.get("expression", "")), str(a.get("canonical_type", "")), str(a.get("converted_type", "")))
            for a in (it.get("arguments") or [])
        )
        return base + (
            str(it.get("slot_name", "")),
            str(it.get("receiver_name", "")),
            str(it.get("receiver_base", "")),
            it.get("pointer_bytes"),
            args_sig,
        )
    if kind == "use":
        return base + (str(it.get("instance", "")), str(it.get("expression", "")))
    return base


def _vcall_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    return (it["target_id"], it["file"], it["function"], it["kind"], it["expr"])


def _tls_key(it: Dict[str, Any]) -> Tuple[Any, ...]:
    return (it["target_id"], it["file"], it["function"], it["kind"], it["expr"])


def _classify_raw_offset_pairs(raw_diff: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Correlate removed/added raw_offset_accesses entries into precise blocking diagnostics:
      - object_source_changed (e.g. a+0x24 -> b+0x24)
      - raw_offset_use_changed (e.g. a+0x24 -> a+0x28)
      - raw_offset_access_changed (e.g. read -> write / address_escape_unknown)
      - raw_offset_multiplicity_changed / raw_offset_removed / raw_offset_added
    """
    diags: List[Dict[str, Any]] = []
    rem = list(raw_diff["removed"])
    add = list(raw_diff["added"])
    used_rem: Set[int] = set()
    used_add: Set[int] = set()

    # 1. Same (target, file, function, access, int_value, offset_symbol, via_pointer_var), different base_expr
    for ri, r_rec in enumerate(rem):
        if ri in used_rem:
            continue
        rit = r_rec["item"]
        for ai, a_rec in enumerate(add):
            if ai in used_add:
                continue
            ait = a_rec["item"]
            if (
                rit.get("target_id") == ait.get("target_id")
                and rit.get("file") == ait.get("file")
                and rit.get("function") == ait.get("function")
                and rit.get("access") == ait.get("access")
                and rit.get("int_value") == ait.get("int_value")
                and rit.get("offset_symbol") == ait.get("offset_symbol")
                and rit.get("via_pointer_var") == ait.get("via_pointer_var")
                and rit.get("base_expr") != ait.get("base_expr")
            ):
                used_rem.add(ri)
                used_add.add(ai)
                diags.append(
                    {
                        "category": "object_source_changed",
                        "target_id": rit.get("target_id", ""),
                        "file": rit.get("file", ""),
                        "function": rit.get("function", ""),
                        "old_loc": r_rec["old_loc"],
                        "new_loc": a_rec["new_loc"],
                        "offset": rit.get("hex_value", ""),
                        "old_base_expr": rit.get("base_expr", ""),
                        "new_base_expr": ait.get("base_expr", ""),
                        "access": rit.get("access", ""),
                        "evidence_basis": "source",
                        "blocking": True,
                        "message": (
                            f"{rit.get('file')}:{a_rec['new_loc']['line']}: object source changed at "
                            f"{rit.get('hex_value')} in {rit.get('function')}: "
                            f"'{rit.get('base_expr')}' -> '{ait.get('base_expr')}'"
                        ),
                    }
                )
                break

    # 2. Same (target, file, function, access, base_expr, offset_symbol, via_pointer_var), different int_value
    for ri, r_rec in enumerate(rem):
        if ri in used_rem:
            continue
        rit = r_rec["item"]
        for ai, a_rec in enumerate(add):
            if ai in used_add:
                continue
            ait = a_rec["item"]
            if (
                rit.get("target_id") == ait.get("target_id")
                and rit.get("file") == ait.get("file")
                and rit.get("function") == ait.get("function")
                and rit.get("access") == ait.get("access")
                and rit.get("base_expr") == ait.get("base_expr")
                and rit.get("offset_symbol") == ait.get("offset_symbol")
                and rit.get("via_pointer_var") == ait.get("via_pointer_var")
                and rit.get("int_value") != ait.get("int_value")
            ):
                used_rem.add(ri)
                used_add.add(ai)
                diags.append(
                    {
                        "category": "raw_offset_use_changed",
                        "target_id": rit.get("target_id", ""),
                        "file": rit.get("file", ""),
                        "function": rit.get("function", ""),
                        "old_loc": r_rec["old_loc"],
                        "new_loc": a_rec["new_loc"],
                        "base_expr": rit.get("base_expr", ""),
                        "old_offset": rit.get("hex_value", ""),
                        "new_offset": ait.get("hex_value", ""),
                        "access": rit.get("access", ""),
                        "evidence_basis": "source",
                        "blocking": True,
                        "message": (
                            f"{rit.get('file')}:{a_rec['new_loc']['line']}: raw offset changed on "
                            f"base '{rit.get('base_expr')}' in {rit.get('function')}: "
                            f"{rit.get('hex_value')} -> {ait.get('hex_value')}"
                        ),
                    }
                )
                break

    # 3. Same (target, file, function, base_expr, int_value, offset_symbol, via_pointer_var), different access
    for ri, r_rec in enumerate(rem):
        if ri in used_rem:
            continue
        rit = r_rec["item"]
        for ai, a_rec in enumerate(add):
            if ai in used_add:
                continue
            ait = a_rec["item"]
            if (
                rit.get("target_id") == ait.get("target_id")
                and rit.get("file") == ait.get("file")
                and rit.get("function") == ait.get("function")
                and rit.get("base_expr") == ait.get("base_expr")
                and rit.get("int_value") == ait.get("int_value")
                and rit.get("offset_symbol") == ait.get("offset_symbol")
                and rit.get("via_pointer_var") == ait.get("via_pointer_var")
                and rit.get("access") != ait.get("access")
            ):
                used_rem.add(ri)
                used_add.add(ai)
                diags.append(
                    {
                        "category": "raw_offset_access_changed",
                        "target_id": rit.get("target_id", ""),
                        "file": rit.get("file", ""),
                        "function": rit.get("function", ""),
                        "old_loc": r_rec["old_loc"],
                        "new_loc": a_rec["new_loc"],
                        "base_expr": rit.get("base_expr", ""),
                        "offset": rit.get("hex_value", ""),
                        "old_access": rit.get("access", ""),
                        "new_access": ait.get("access", ""),
                        "evidence_basis": "source",
                        "blocking": True,
                        "message": (
                            f"{rit.get('file')}:{a_rec['new_loc']['line']}: access mode changed on "
                            f"{rit.get('base_expr')}+{rit.get('hex_value')} in {rit.get('function')}: "
                            f"{rit.get('access')} -> {ait.get('access')}"
                        ),
                    }
                )
                break

    # 4. Remaining unmatched removed / added entries
    for ri, r_rec in enumerate(rem):
        if ri in used_rem:
            continue
        rit = r_rec["item"]
        diags.append(
            {
                "category": "raw_offset_removed",
                "target_id": rit.get("target_id", ""),
                "file": rit.get("file", ""),
                "function": rit.get("function", ""),
                "old_loc": r_rec["old_loc"],
                "new_loc": None,
                "base_expr": rit.get("base_expr", ""),
                "offset": rit.get("hex_value", ""),
                "access": rit.get("access", ""),
                "evidence_basis": "source",
                "blocking": True,
                "message": (
                    f"{rit.get('file')}:{r_rec['old_loc']['line']}: removed raw offset "
                    f"{rit.get('access')} {rit.get('base_expr')}+{rit.get('hex_value')} in {rit.get('function')}"
                ),
            }
        )
    for ai, a_rec in enumerate(add):
        if ai in used_add:
            continue
        ait = a_rec["item"]
        diags.append(
            {
                "category": "raw_offset_added",
                "target_id": ait.get("target_id", ""),
                "file": ait.get("file", ""),
                "function": ait.get("function", ""),
                "old_loc": None,
                "new_loc": a_rec["new_loc"],
                "base_expr": ait.get("base_expr", ""),
                "offset": ait.get("hex_value", ""),
                "access": ait.get("access", ""),
                "evidence_basis": "source",
                "blocking": True,
                "message": (
                    f"{ait.get('file')}:{a_rec['new_loc']['line']}: added raw offset "
                    f"{ait.get('access')} {ait.get('base_expr')}+{ait.get('hex_value')} in {ait.get('function')}"
                ),
            }
        )
    return diags


def _load_header_and_evidence_snapshot(root: Path, target_id: str, module: str) -> Dict[str, Any]:
    hdr = root / f"mt/sdk/include/mts_sdk/{target_id}/{module}.h"
    ev_json = root / f"mt/sdk/evidence/{target_id}/{module}.json"
    ev_md = root / f"mt/sdk/evidence/{target_id}/{module}.md"
    target_manifest = root / "mt/abi" / (
        ("win64/" + target_id.removeprefix("win64_"))
        if target_id.startswith("win64_")
        else ("macos_arm64/" + target_id.removeprefix("macos_arm64_"))
    ) / "target.json"

    snap: Dict[str, Any] = {
        "header_exists": hdr.is_file(),
        "header_sha256": None,
        "evidence_json_exists": ev_json.is_file(),
        "evidence_json": None,
        "evidence_json_sha256": None,
        "evidence_md_exists": ev_md.is_file(),
        "evidence_md_sha256": None,
        "target_manifest_sha256": None,
        "parse_error": None,
    }
    if hdr.is_file():
        snap["header_sha256"] = _sha256_text(hdr.read_text(encoding="utf-8"))
    if ev_md.is_file():
        snap["evidence_md_sha256"] = _sha256_text(ev_md.read_text(encoding="utf-8"))
    if target_manifest.is_file():
        try:
            tm = _read_strict_json(target_manifest, f"target.json({target_id})")
            snap["target_manifest_sha256"] = _sha256_text(_canonical_json(tm))
        except FatalInputError as exc:
            snap["parse_error"] = str(exc)
    if ev_json.is_file():
        try:
            ej_text = ev_json.read_text(encoding="utf-8")
            snap["evidence_json_sha256"] = _sha256_text(ej_text)
            snap["evidence_json"] = _read_strict_json(ev_json, f"evidence({target_id}/{module}.json)")
        except FatalInputError as exc:
            snap["parse_error"] = str(exc)
    return snap


def _compute_facts_sha256(facts: Sequence[Dict[str, Any]]) -> str:
    return _sha256_text(_canonical_json(sorted(_canonical_json(f) for f in facts)))


def _discover_interface_modules(
    root: Path,
    db_prod_tus: Dict[str, Any],
    target_filter: Optional[str],
    module_filter: Optional[str],
) -> List[Tuple[str, str]]:
    hdr_root = root / "mt/sdk/include/mts_sdk"
    mods: Set[Tuple[str, str]] = set()
    if hdr_root.is_dir():
        for h in sorted(hdr_root.glob("*/*.h")):
            if not h.is_file():
                continue
            tid = h.parent.name
            mod = h.stem
            if not tid.startswith(("win64_", "macos_")):
                continue
            if target_filter and tid != target_filter:
                continue
            if module_filter and mod != module_filter:
                continue
            tu = verify_sdk_interfaces.source(tid, mod)
            if tu in db_prod_tus:
                mods.add((tid, mod))
    return sorted(mods)


def _parse_evidence_digest(evidence_str: str, review_ref: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Parse supported verifiable evidence digest references into (rel_path, expected_sha256, error_category).
    Supported forms:
      - '<rel_path> sha256=<64-hex>'
      - '<rel_path>:<64-hex>'
      - 'file:<rel_path>#sha256=<64-hex>'
      - 'sha256=<64-hex>' paired with repo-relative `existing_review_ref` (optional '#fragment' stripped)
    """
    s = evidence_str.strip()
    m = EVIDENCE_PATH_SHA_RE.match(s)
    if m:
        return m.group(1).strip(), m.group(2).lower(), None
    m = EVIDENCE_FILE_URI_SHA_RE.match(s)
    if m:
        return m.group(1).strip(), m.group(2).lower(), None
    m = EVIDENCE_PATH_COLON_SHA_RE.match(s)
    if m:
        return m.group(1).strip(), m.group(2).lower(), None
    m = EVIDENCE_ONLY_SHA_RE.match(s)
    if m:
        ref = review_ref.strip().split("#", 1)[0].strip()
        if ref and ref.lower() != "none":
            return ref, m.group(1).lower(), None
        return None, m.group(1).lower(), "exception_evidence_unverifiable"
    return None, None, "exception_evidence_unverifiable"


def _verify_exception_evidence(
    rec: Dict[str, Any],
    idx: int,
    cand_root: Path,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Recompute SHA-256 of the exception's declared evidence file strictly inside `cand_root`.
    Never exits with rc=2; instead rejects the exception and returns a blocking rc=1 diagnostic.
    Returns (ok, verified_meta, rejection_diag).
    """
    raw_ev = str(rec.get("evidence_and_digest", "")).strip()
    raw_ref = str(rec.get("existing_review_ref", "")).strip()
    rel_str, expected_sha, parse_err = _parse_evidence_digest(raw_ev, raw_ref)
    if parse_err or not rel_str or not expected_sha:
        diag = {
            "category": "exception_evidence_unverifiable",
            "exception_index": idx,
            "target_id": str(rec.get("target", "")),
            "file": str(rec.get("file", "")),
            "symbol": str(rec.get("symbol", "")),
            "evidence_and_digest": raw_ev,
            "evidence_basis": "source",
            "blocking": True,
            "message": (
                f"exception[{idx}] ({rec.get('symbol')}): unsupported or unverifiable "
                f"evidence_and_digest format '{raw_ev}'"
            ),
        }
        return False, None, diag

    # Reject absolute paths, drive prefixes, and parent-directory traversal
    norm_rel = rel_str.replace("\\", "/")
    rel_path = Path(norm_rel)
    if (
        norm_rel.startswith("/")
        or rel_path.is_absolute()
        or re.match(r"^[A-Za-z]:", norm_rel)
        or ".." in rel_path.parts
    ):
        diag = {
            "category": "exception_evidence_unverifiable",
            "exception_index": idx,
            "target_id": str(rec.get("target", "")),
            "file": str(rec.get("file", "")),
            "symbol": str(rec.get("symbol", "")),
            "evidence_path": norm_rel,
            "evidence_basis": "source",
            "blocking": True,
            "message": (
                f"exception[{idx}] ({rec.get('symbol')}): evidence path '{norm_rel}' "
                "escapes candidate root (absolute path or '..' forbidden)"
            ),
        }
        return False, None, diag

    root_res = cand_root.resolve()
    try:
        ev_file = (root_res / rel_path).resolve()
        ev_file.relative_to(root_res)
    except (ValueError, OSError):
        diag = {
            "category": "exception_evidence_unverifiable",
            "exception_index": idx,
            "target_id": str(rec.get("target", "")),
            "file": str(rec.get("file", "")),
            "symbol": str(rec.get("symbol", "")),
            "evidence_path": norm_rel,
            "evidence_basis": "source",
            "blocking": True,
            "message": (
                f"exception[{idx}] ({rec.get('symbol')}): evidence path '{norm_rel}' "
                "resolves outside candidate root"
            ),
        }
        return False, None, diag

    if not ev_file.is_file():
        diag = {
            "category": "exception_evidence_missing",
            "exception_index": idx,
            "target_id": str(rec.get("target", "")),
            "file": str(rec.get("file", "")),
            "symbol": str(rec.get("symbol", "")),
            "evidence_path": norm_rel,
            "declared_sha256": expected_sha,
            "evidence_basis": "source",
            "blocking": True,
            "message": (
                f"exception[{idx}] ({rec.get('symbol')}): evidence file '{norm_rel}' "
                "does not exist in candidate root"
            ),
        }
        return False, None, diag

    try:
        actual_sha = _sha256_bytes(ev_file.read_bytes()).lower()
    except OSError as exc:
        diag = {
            "category": "exception_evidence_missing",
            "exception_index": idx,
            "target_id": str(rec.get("target", "")),
            "file": str(rec.get("file", "")),
            "symbol": str(rec.get("symbol", "")),
            "evidence_path": norm_rel,
            "declared_sha256": expected_sha,
            "evidence_basis": "source",
            "blocking": True,
            "message": (
                f"exception[{idx}] ({rec.get('symbol')}): unable to read evidence file "
                f"'{norm_rel}' ({exc.__class__.__name__})"
            ),
        }
        return False, None, diag

    if actual_sha != expected_sha:
        diag = {
            "category": "exception_evidence_digest_mismatch",
            "exception_index": idx,
            "target_id": str(rec.get("target", "")),
            "file": str(rec.get("file", "")),
            "symbol": str(rec.get("symbol", "")),
            "evidence_path": norm_rel,
            "declared_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "evidence_basis": "source",
            "blocking": True,
            "message": (
                f"exception[{idx}] ({rec.get('symbol')}): evidence file '{norm_rel}' "
                f"SHA-256 mismatch (declared={expected_sha[:12]}..., actual={actual_sha[:12]}...)"
            ),
        }
        return False, None, diag

    return True, {"evidence_path": norm_rel, "sha256": actual_sha, "verified": True}, None


def _validate_exception_record(rec: Any, idx: int) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    if not isinstance(rec, dict):
        return False, [f"exception[{idx}]: must be an object"]
    for field in REQUIRED_EXCEPTION_FIELDS:
        val = rec.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            errors.append(f"exception[{idx}]: missing required field '{field}'")
    cnt = rec.get("count")
    if not isinstance(cnt, int) or isinstance(cnt, bool) or cnt <= 0:
        errors.append(f"exception[{idx}]: 'count' must be a positive integer")
    if str(rec.get("status", "active")).strip().lower() in ("expired", "revoked", "invalid"):
        errors.append(f"exception[{idx}]: status is '{rec.get('status')}' (expired/revoked)")
    reason_blob = f"{rec.get('reason', '')} {rec.get('risk', '')} {rec.get('expiry_handling', '')}"
    for pat in SAFETY_WAIVER_PATTERNS:
        if pat.search(reason_blob):
            errors.append(f"exception[{idx}]: safety/equivalence waiver is forbidden")
            break
    return len(errors) == 0, errors


_SCOPE_NS_RE = re.compile(
    r"(?:\binline\s+)?\bnamespace\s+([A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)\s*$"
)
_SCOPE_ANON_NS_RE = re.compile(r"(?:\binline\s+)?\bnamespace\s*$")
_SCOPE_TYPE_RE = re.compile(
    r"\b(?:struct|class)\s+(?:alignas\s*\([^)]*\)\s*)*([A-Za-z_]\w*)\b[^;()=]*$"
)


def _build_file_scope_index(file_path: Path) -> Dict[int, str]:
    """
    Build a line -> enclosing C++ namespace/class/struct scope prefix map
    (e.g. 'shop', 'foreign', 'mts::ScopedTlsOpinionCache', or '' at global scope).
    Comment/string-stripped, brace-depth-tracked.
    """
    try:
        raw = file_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return {}
    cleaned = _strip_comments_and_strings(raw, keep_strings=False)
    lines = cleaned.split("\n")
    stack: List[Optional[str]] = []
    hdr_parts: List[str] = []
    line_scopes: Dict[int, str] = {}

    for line_no, line in enumerate(lines, start=1):
        # Record active scope prefix at start of line
        line_scopes[line_no] = "::".join(s for s in stack if s)
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        for ch in line:
            if ch == "{":
                hdr = re.sub(r"\s+", " ", "".join(hdr_parts)).strip()
                scope_label: Optional[str] = None
                m_ns = _SCOPE_NS_RE.search(hdr)
                if m_ns:
                    scope_label = re.sub(r"\s*::\s*", "::", m_ns.group(1))
                elif _SCOPE_ANON_NS_RE.search(hdr):
                    scope_label = "(anonymous namespace)"
                else:
                    m_ty = _SCOPE_TYPE_RE.search(hdr)
                    if m_ty:
                        scope_label = m_ty.group(1)
                stack.append(scope_label)
                hdr_parts.clear()
            elif ch == "}":
                if stack:
                    stack.pop()
                hdr_parts.clear()
            elif ch == ";":
                hdr_parts.clear()
            else:
                hdr_parts.append(ch)
        hdr_parts.append(" ")
    return line_scopes


def _qualify_function_name(
    root: Path,
    file_rel: str,
    line_no: int,
    short_func: str,
    scope_cache: Dict[str, Dict[int, str]],
) -> Tuple[str, str, bool]:
    """Return (qualified_function, short_function, is_scoped)."""
    fn = str(short_func or "").strip()
    if not fn or fn == "<file>":
        return fn, fn, False
    if file_rel not in scope_cache:
        scope_cache[file_rel] = _build_file_scope_index(root / file_rel)
    scope_map = scope_cache[file_rel]
    prefix = scope_map.get(line_no, "")
    if "::" in fn:
        norm_fn = fn.removeprefix("::")
        if prefix and not norm_fn.startswith(prefix + "::"):
            qual = f"{prefix}::{norm_fn}"
        else:
            qual = norm_fn
        short = qual.split("::")[-1]
        return qual, short, True
    if prefix:
        qual = f"{prefix}::{fn}"
        return qual, fn, True
    return fn, fn, False


def _build_unresolved_items(
    clang_report: Dict[str, Any],
    legacy_scan: Dict[str, Any],
    active_targets: Set[str],
    root: Path,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (clang_escape_items, legacy_ambiguous_items) as strictly separate lists."""
    scope_cache: Dict[str, Dict[int, str]] = {}
    clang_items: List[Dict[str, Any]] = []
    for rec in clang_report.get("raw_offset_accesses") or []:
        if rec.get("access") == "address_escape_unknown" or rec.get("status") == "needs_review":
            f_rel = str(rec.get("file", ""))
            line_no = int(rec.get("line", 0) or 0)
            qual_fn, short_fn, is_scoped = _qualify_function_name(
                root, f_rel, line_no, str(rec.get("function", "")), scope_cache
            )
            clang_items.append(
                {
                    "track": TRACK_CLANG_ESCAPE,
                    "target_id": str(rec.get("target_id", "")),
                    "file": f_rel,
                    "function": qual_fn,
                    "short_function": short_fn,
                    "is_scoped": is_scoped,
                    "line": line_no,
                    "col": int(rec.get("col", 0) or 0),
                    "symbol": str(rec.get("offset_symbol") or rec.get("qualified_symbol") or ""),
                    "object_source": str(rec.get("base_expr", "")),
                    "operation": str(rec.get("access", "")),
                    "offset": str(rec.get("hex_value", "")),
                    "expr": str(rec.get("via_pointer_var") or f"{rec.get('base_expr', '')}+{rec.get('hex_value', '')}"),
                    "legacy_disposition_label": "needs_review/resolved_expected",
                    "evidence_basis": "source",
                    "sem_key": (
                        str(rec.get("target_id", "")),
                        f_rel,
                        qual_fn,
                        str(rec.get("base_expr", "")),
                        str(rec.get("hex_value", "")),
                        str(rec.get("offset_symbol", "")),
                        str(rec.get("via_pointer_var", "")),
                    ),
                }
            )
    clang_items.sort(key=lambda x: (x["target_id"], x["file"], x["line"], x["col"], x["expr"]))

    legacy_items: List[Dict[str, Any]] = []
    for rec in legacy_scan.get("ambiguous_review") or []:
        f_rel = str(rec.get("file", ""))
        tid = audit_raw_offsets.classify_target(f_rel)
        if active_targets and tid not in active_targets:
            continue
        line_no = int(rec.get("line", 0) or 0)
        qual_fn, short_fn, is_scoped = _qualify_function_name(
            root, f_rel, line_no, str(rec.get("function", "")), scope_cache
        )
        legacy_items.append(
            {
                "track": TRACK_LEGACY_AMBIGUOUS,
                "target_id": tid,
                "file": f_rel,
                "function": qual_fn,
                "short_function": short_fn,
                "is_scoped": is_scoped,
                "line": line_no,
                "col": 0,
                "symbol": "",
                "object_source": "",
                "operation": "ambiguous_review",
                "offset": "",
                "expr": str(rec.get("expr", "")),
                "legacy_disposition_label": "ambiguous_review",
                "evidence_basis": "source",
                "sem_key": (tid, f_rel, qual_fn, str(rec.get("expr", ""))),
            }
        )
    legacy_items.sort(key=lambda x: (x["target_id"], x["file"], x["line"], x["expr"]))
    return clang_items, legacy_items


def _exception_match_status(exc: Dict[str, Any], track_name: str, it: Dict[str, Any]) -> str:
    """
    Strict scoping check on target, file, track, qualified symbol/function, and object_and_operation.
    Returns:
      - 'match'                 : exact qualified scope & operation match
      - 'unqualified_ambiguous' : target/file/track/op match, but exception gave an unqualified
                                  short name (e.g. 'apply') for a namespaced/class-scoped item
                                  (e.g. 'shop::apply'); MUST NOT exempt!
      - 'no_match'              : does not match
    """
    if exc.get("target") != it["target_id"]:
        return "no_match"
    if exc.get("file") != it["file"]:
        return "no_match"
    if exc.get("track") not in (None, "", track_name):
        return "no_match"

    it_fn = str(it.get("function", "")).strip().removeprefix("::")
    it_short = str(it.get("short_function") or it_fn.split("::")[-1]).strip()
    it_sym = str(it.get("symbol", "")).strip()
    is_scoped = bool(it.get("is_scoped") or ("::" in it_fn))

    allowed_ops: Set[str] = {it["expr"]}
    if it_fn:
        allowed_ops.add(f"{it_fn}:{it['expr']}")
    if it_short:
        allowed_ops.add(f"{it_short}:{it['expr']}")
    if it["object_source"]:
        allowed_ops.add(f"{it['object_source']}:{it['operation']}")
        if it["offset"]:
            allowed_ops.add(f"{it['object_source']}:{it['operation']}@{it['offset']}")
    if str(exc.get("object_and_operation", "")).strip() not in allowed_ops:
        return "no_match"

    exc_sym = str(exc.get("symbol", "")).strip().removeprefix("::")
    if not exc_sym:
        return "no_match"

    allowed_syms: Set[str] = set()
    if it_fn:
        allowed_syms.add(it_fn)
    if it_sym:
        if is_scoped:
            allowed_syms.add(f"{it_fn}::{it_sym}")
            if "::" in it_sym:
                allowed_syms.add(it_sym.removeprefix("::"))
        else:
            allowed_syms.add(it_sym)
            if it_fn:
                allowed_syms.add(f"{it_fn}::{it_sym}")
    if exc_sym in allowed_syms:
        return "match"
    if is_scoped and "::" not in exc_sym and exc_sym == it_short:
        return "unqualified_ambiguous"
    return "no_match"


def _exception_matches_scope(exc: Dict[str, Any], track_name: str, it: Dict[str, Any]) -> bool:
    return _exception_match_status(exc, track_name, it) == "match"


def _diff_unresolved_track(
    track_name: str,
    base_items: Sequence[Dict[str, Any]],
    cand_items: Sequence[Dict[str, Any]],
    approved_exceptions: Sequence[Dict[str, Any]],
    exc_remaining: List[int],
    exc_consumed_counts: List[int],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Compare one unresolved track between base and candidate by semantic identity (ignoring
    line numbers and `resolved_expected` labels). Consumes each approved exception's `count`
    budget monotonically across ALL matched items (shared `exc_remaining` across tracks).
    Returns (csv_rows, exception_records, blocking_diags).
    """
    b_counts = Counter(it["sem_key"] for it in base_items)
    c_groups: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    b_groups: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    for it in base_items:
        b_groups[it["sem_key"]].append(it)
    for it in cand_items:
        c_groups[it["sem_key"]].append(it)

    csv_rows: List[Dict[str, Any]] = []
    exc_records: List[Dict[str, Any]] = []
    blocking_diags: List[Dict[str, Any]] = []
    seen_c_counts: Counter = Counter()
    covered_by_sem: Dict[Tuple[Any, ...], List[Tuple[Dict[str, Any], int]]] = defaultdict(list)
    uncovered_by_sem: Dict[Tuple[Any, ...], List[Tuple[Dict[str, Any], bool, Optional[str]]]] = defaultdict(list)

    for it in cand_items:
        k = it["sem_key"]
        seen_c_counts[k] += 1
        hist_cnt = b_counts[k]
        cand_cnt = len(c_groups[k])
        is_historical = seen_c_counts[k] <= hist_cnt
        b_lines = sorted({x["line"] for x in b_groups.get(k, [])})
        if is_historical:
            delta_status = "historical_unchanged"
            blocking = False
            exc_ref = (
                "local_docs/phase4/PHASE_4_EXIT_REVIEW.zh-CN.md#L38"
                if track_name == TRACK_CLANG_ESCAPE
                else "mt/abi/census_baseline.json#ambiguous_review"
            )
        else:
            delta_status = "new_or_changed"
            matched_idx: Optional[int] = None
            budget_exhausted = False
            unqualified_sym_hint: Optional[str] = None
            for eidx, exc in enumerate(approved_exceptions):
                m_status = _exception_match_status(exc, track_name, it)
                if m_status == "match":
                    if exc_remaining[eidx] > 0:
                        matched_idx = eidx
                        break
                    budget_exhausted = True
                elif m_status == "unqualified_ambiguous" and unqualified_sym_hint is None:
                    unqualified_sym_hint = str(exc.get("symbol", "")).strip()
            if matched_idx is not None:
                exc_remaining[matched_idx] -= 1
                exc_consumed_counts[matched_idx] += 1
                blocking = False
                exc_ref = str(approved_exceptions[matched_idx].get("existing_review_ref"))
                covered_by_sem[k].append((it, matched_idx))
            else:
                blocking = True
                exc_ref = ""
                uncovered_by_sem[k].append((it, budget_exhausted, unqualified_sym_hint))

        csv_rows.append(
            {
                "track": track_name,
                "delta_status": delta_status,
                "blocking": "true" if blocking else "false",
                "target_id": it["target_id"],
                "file": it["file"],
                "function": it["function"],
                "old_lines": ";".join(str(x) for x in b_lines),
                "new_line": str(it["line"]),
                "new_col": str(it["col"]),
                "base_count": str(hist_cnt),
                "cand_count": str(cand_cnt),
                "object_source": it["object_source"],
                "operation": it["operation"],
                "offset": it["offset"],
                "symbol": it["symbol"],
                "expr": it["expr"],
                "evidence_basis": it["evidence_basis"],
                "review_ref": exc_ref,
            }
        )

    # Summarize per semantic key using the exact per-item budget allocation above.
    for k in sorted(c_groups.keys(), key=lambda x: repr(x)):
        items = c_groups[k]
        sample = items[0]
        b_cnt = b_counts[k]
        c_cnt = len(items)
        if c_cnt <= b_cnt:
            continue

        cov_list = covered_by_sem.get(k, [])
        if cov_list:
            by_exc: Dict[int, int] = Counter(eidx for _, eidx in cov_list)
            for eidx in sorted(by_exc.keys()):
                matched_exc = approved_exceptions[eidx]
                exc_records.append(
                    {
                        "track": track_name,
                        "delta_status": "new_or_changed_covered_by_exception",
                        "blocking": False,
                        "consumed_count": by_exc[eidx],
                        **{f: matched_exc[f] for f in REQUIRED_EXCEPTION_FIELDS},
                    }
                )

        unc_list = uncovered_by_sem.get(k, [])
        if unc_list:
            first_unc, _ex0, _unq0 = unc_list[0]
            any_exhausted = any(ex for _, ex, _ in unc_list)
            unq_syms = sorted({u for _, _, u in unc_list if u})
            unc_cnt = len(unc_list)
            item_digest = _sha256_text(_canonical_json([track_name, list(k), c_cnt, unc_cnt]))
            if any_exhausted:
                reason = "exception_budget_exhausted"
            elif unq_syms:
                reason = "exception_ambiguous_unqualified_symbol"
            else:
                reason = "unexplained_new_or_widened_unresolved_item"
            rec = {
                "track": track_name,
                "delta_status": "new_or_changed",
                "blocking": True,
                "target": first_unc["target_id"],
                "file": first_unc["file"],
                "symbol": first_unc["symbol"] or first_unc["function"],
                "object_and_operation": (
                    f"{first_unc['object_source']}:{first_unc['operation']}@{first_unc['offset']}"
                    if track_name == TRACK_CLANG_ESCAPE
                    else f"{first_unc['function']}:{first_unc['expr']}"
                ),
                "count": unc_cnt,
                "reason": reason,
                "evidence_and_digest": f"source_delta:{item_digest}",
                "risk": "unverified_pointer_escape_or_ambiguous_expression",
                "owner": "unassigned",
                "existing_review_ref": "none",
                "review_trigger": "immediate_before_merge",
                "expiry_handling": "blocks_until_resolved_or_reviewed_exception",
            }
            exc_records.append(rec)
            if unq_syms and not any_exhausted:
                blocking_diags.append(
                    {
                        "category": "exception_ambiguous_unqualified_symbol",
                        "track": track_name,
                        "target_id": first_unc["target_id"],
                        "file": first_unc["file"],
                        "function": first_unc["function"],
                        "unqualified_symbols": unq_syms,
                        "new_loc": {"line": first_unc["line"], "col": first_unc["col"]},
                        "evidence_basis": "source",
                        "blocking": True,
                        "message": (
                            f"{first_unc['file']}:{first_unc['line']}: exception symbol {unq_syms[0]!r} "
                            f"is unqualified for scoped function '{first_unc['function']}'; "
                            f"bind qualified symbol '{first_unc['function']}'"
                        ),
                    }
                )
            blocking_diags.append(
                {
                    "category": f"new_{track_name}",
                    "track": track_name,
                    "target_id": first_unc["target_id"],
                    "file": first_unc["file"],
                    "function": first_unc["function"],
                    "new_loc": {"line": first_unc["line"], "col": first_unc["col"]},
                    "base_count": b_cnt,
                    "cand_count": c_cnt,
                    "uncovered_count": unc_cnt,
                    "exception_budget_exhausted": any_exhausted,
                    "expr": first_unc["expr"],
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{first_unc['file']}:{first_unc['line']}: new/widened {track_name} item "
                        f"({b_cnt} -> {c_cnt}, uncovered={unc_cnt}, reason={reason}): {first_unc['expr']}"
                    ),
                }
            )

    return csv_rows, exc_records, blocking_diags


def _write_unresolved_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    fieldnames = [
        "track",
        "delta_status",
        "blocking",
        "target_id",
        "file",
        "function",
        "old_lines",
        "new_line",
        "new_col",
        "base_count",
        "cand_count",
        "object_source",
        "operation",
        "offset",
        "symbol",
        "expr",
        "evidence_basis",
        "review_ref",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for r in rows:
        writer.writerow(r)
    _write_utf8_lf(path, buf.getvalue())


def _write_outputs(
    out_dir: Path,
    uses_delta: Dict[str, Any],
    unresolved_rows: Sequence[Dict[str, Any]],
    exceptions_delta: Dict[str, Any],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_utf8_lf(out_dir / "uses_delta.json", _format_json(uses_delta))
    _write_unresolved_csv(out_dir / "unresolved.csv", unresolved_rows)
    _write_utf8_lf(out_dir / "exceptions_delta.json", _format_json(exceptions_delta))


def _make_error_reports(errors: Sequence[str]) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any]]:
    uses_delta = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "exit_code": 2,
        "status": "input_or_tool_error",
        "evidence_bases": {
            "source": "error",
            "target_binary": "not_evaluated",
            "live_runtime": "not_run",
        },
        "fatal_errors": list(errors),
        "blocking_diagnostics": [],
    }
    exceptions_delta = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "exit_code": 2,
        "status": "input_or_tool_error",
        "tracks": {
            TRACK_CLANG_ESCAPE: {"base_count": 0, "cand_count": 0, "historical_unchanged": 0, "new_or_changed": 0},
            TRACK_LEGACY_AMBIGUOUS: {"base_count": 0, "cand_count": 0, "historical_unchanged": 0, "new_or_changed": 0},
        },
        "fatal_errors": list(errors),
        "exceptions": [],
    }
    return uses_delta, [], exceptions_delta


def _classify_interface_fact_delta(
    target_id: str,
    module: str,
    fact_diff: Dict[str, Any],
    base_snap: Dict[str, Any],
    cand_snap: Dict[str, Any],
    base_facts_sha: str,
    cand_facts_sha: str,
) -> List[Dict[str, Any]]:
    diags: List[Dict[str, Any]] = []
    hdr_changed = base_snap.get("header_sha256") != cand_snap.get("header_sha256")
    ev_changed = base_snap.get("evidence_json_sha256") != cand_snap.get("evidence_json_sha256")
    facts_changed = base_facts_sha != cand_facts_sha

    if hdr_changed and ev_changed:
        diags.append(
            {
                "category": "interface_contract_and_receipt_changed",
                "target_id": target_id,
                "module": module,
                "evidence_basis": "source+target_binary",
                "blocking": True,
                "base_header_sha256": base_snap.get("header_sha256"),
                "cand_header_sha256": cand_snap.get("header_sha256"),
                "base_evidence_sha256": base_snap.get("evidence_json_sha256"),
                "cand_evidence_sha256": cand_snap.get("evidence_json_sha256"),
                "base_facts_sha256": base_facts_sha,
                "cand_facts_sha256": cand_facts_sha,
                "message": (
                    f"{target_id}/{module}: interface header and evidence receipt were both modified "
                    "relative to trusted base (re-signing cannot silence two-tree contract drift)"
                ),
            }
        )
    elif hdr_changed:
        diags.append(
            {
                "category": "interface_header_changed",
                "target_id": target_id,
                "module": module,
                "evidence_basis": "source",
                "blocking": True,
                "base_header_sha256": base_snap.get("header_sha256"),
                "cand_header_sha256": cand_snap.get("header_sha256"),
                "message": f"{target_id}/{module}: interface header changed relative to trusted base",
            }
        )
    elif ev_changed:
        diags.append(
            {
                "category": "interface_receipt_changed",
                "target_id": target_id,
                "module": module,
                "evidence_basis": "target_binary",
                "blocking": True,
                "base_evidence_sha256": base_snap.get("evidence_json_sha256"),
                "cand_evidence_sha256": cand_snap.get("evidence_json_sha256"),
                "message": f"{target_id}/{module}: evidence receipt JSON changed relative to trusted base",
            }
        )

    if base_snap.get("evidence_md_sha256") != cand_snap.get("evidence_md_sha256"):
        diags.append(
            {
                "category": "interface_review_note_changed",
                "target_id": target_id,
                "module": module,
                "evidence_basis": "target_binary",
                "blocking": True,
                "base_review_sha256": base_snap.get("evidence_md_sha256"),
                "cand_review_sha256": cand_snap.get("evidence_md_sha256"),
                "message": f"{target_id}/{module}: evidence review markdown changed relative to trusted base",
            }
        )

    # Check multiplicity drops / additions / binding or slot changes in AST facts
    rem = fact_diff["removed"]
    add = fact_diff["added"]
    if rem or add:
        rem_kinds = Counter(r["item"].get("kind", "") for r in rem)
        add_kinds = Counter(a["item"].get("kind", "") for a in add)
        for kind in sorted(set(rem_kinds) | set(add_kinds)):
            r_cnt = rem_kinds[kind]
            a_cnt = add_kinds[kind]
            if kind in ("call", "slot_call") and r_cnt != a_cnt:
                cat = "call_multiplicity_changed"
            elif kind in ("binding", "slot_call", "rva", "slot", "byte_offset"):
                cat = "interface_binding_or_slot_changed"
            elif kind == "prototype":
                cat = "interface_prototype_changed"
            else:
                cat = "interface_fact_changed"
            diags.append(
                {
                    "category": cat,
                    "target_id": target_id,
                    "module": module,
                    "fact_kind": kind,
                    "removed_count": r_cnt,
                    "added_count": a_cnt,
                    "removed_locs": [r["old_loc"] for r in rem if r["item"].get("kind") == kind],
                    "added_locs": [a["new_loc"] for a in add if a["item"].get("kind") == kind],
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{target_id}/{module}: AST fact '{kind}' delta "
                        f"(removed={r_cnt}, added={a_cnt})"
                    ),
                }
            )
    elif facts_changed and not diags:
        # Should only happen if pure line-number shift changed facts_sha256 (non-blocking)
        pass

    return diags


# Phase 5B-4. A review is trusted only after it lands separately on the base.
# It authorizes a multiset of complete AST facts, never a pattern or a path.
_REVIEW = "mt/tools/sdk_use_reviews.json"


def _review_inputs(root: Path) -> Dict[str, str]:
    result = {}
    for rel in ("mt/src", "mt/abi", "mt/sdk", "mt/verify_all.py", "mt/build.bat",
                "mt/CMakeLists.txt", "CMakeLists.txt"):
        path = root / rel
        files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
        rows = [(p.relative_to(root).as_posix(), _sha256_bytes(p.read_bytes().replace(b"\r\n", b"\n")))
                for p in files]
        result[rel] = _sha256_text(_canonical_json(rows))
    return result


def _layout_contract(root: Path, fact: Dict[str, Any]) -> bool:
    # The extractor synthesizes "clausewitz." even for stellaris.* records.
    # Resolve by unique target + cpp_name and normalized field instead.
    target = fact["target_id"]
    cpp = fact["layout_cpp_name"]
    member = fact["member_name"]
    if (not re.fullmatch(r"win64_v[0-9]+_[a-z0-9]+", target)
            or target != fact["layout_target_id"] or fact["layout_struct"] != cpp + "Layout"
            or fact["semantic_id"] != "clausewitz." + cpp
            or not re.fullmatch(r"k[A-Z]\w*Offset", member)
            or member[1:-6].lower() != fact["field_name"]
            or fact["via"] not in ("direct_ref", "sdk_view_call")):
        return False
    matches = []
    for path in (root / "mt/abi/win64" / target[6:] / "layouts").glob("*.json"):
        doc = _read_strict_json(path, "layout")
        if doc["target_id"] != target:
            return False
        matches.extend(r for r in doc["records"] if r["cpp_name"] == cpp)
    if len(matches) != 1:
        return False
    record = matches[0]
    fields = [f for f in record["fields"] if f["name"].replace("_", "").lower() == fact["field_name"]]
    if (record["status"] != "verified" or not record.get("evidence")
            or fact["module"] not in record["consumers"] or len(fields) != 1
            or fields[0]["access"] != "read" or type(fact["int_value"]) is not int
            or fields[0]["offset"] != fact["int_value"]):
        return False
    header = (root / "mt/sdk/generated" / target / "layouts.g.h").read_text(encoding="utf-8")
    structs = re.findall(r"^struct " + re.escape(cpp) + r"Layout \{(.*?)^\};", header, re.M | re.S)
    return len(structs) == 1 and (
        f"static constexpr ::mts::sdk::ByteOffset {member}{{{fact['int_value']}u}};" in structs[0]
        and re.search(r"\b" + member[:-6] + r"CanRead\s*= true;", structs[0]) is not None
    )


def _review_draft(cand: Path, facts: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
    # Blank evidence cannot authorize any class of addition.
    return {
        "inputs": _review_inputs(cand),
        "facts": facts,
        "evidence": {
            "layout": "", "hook": "",
            "buffer": {f["base_expr"]: "" for f in facts["buffer"]},
            "pe_sha256": {f["target_id"]: "" for f in facts["hook"]},
        },
    }


def _review_additions(base: Path, cand: Path, abi: Optional[Dict[str, Any]],
                      facts: Dict[str, List[Dict[str, Any]]]) -> str:
    """Fail closed without changing any diagnostics on missing or stale evidence."""
    if not abi or abi.get("exit_code") != 0 or abi.get("blocking_diagnostics_count") != 0:
        return ""
    try:
        for item in facts["layout"]:
            if not _layout_contract(cand, item):
                return ""
        for item in facts["hook"]:
            if (item["status"] != "verified" or item["kind"] != "detour"
                    or item["passed_len"] != 12 or item["expected_sig_len"] != 12
                    or not re.fullmatch("[0-9a-f]{24}", item["expected_sig_hex"])):
                return ""
        for item in facts["buffer"]:
            if item["status"] != "verified" or item["access"] not in ("read", "write"):
                return ""
        inputs = _review_inputs(cand)
        # sdk_view_call does not establish which header supplied the callee.
        # Even unchanged ABI data therefore requires a trusted source review.
        path = base / _REVIEW
        if path.read_bytes() != (cand / _REVIEW).read_bytes():
            return ""
        review = _read_strict_json(path, "trusted use review")
        evidence = review["evidence"]
        if (review["inputs"] != inputs
                or (facts["layout"] and not evidence["layout"])
                or any(not evidence["buffer"][f["base_expr"]] for f in facts["buffer"])
                or any(not evidence["hook"] or not re.fullmatch(
                    "[0-9a-f]{64}", evidence["pe_sha256"][f["target_id"]]) for f in facts["hook"])):
            return ""
        # Retain duplicates and all extractor fields (including access, CFG
        # provenance, target, signature, binding mode, line and column).
        if all(sorted(map(_canonical_json, rows)) == sorted(map(_canonical_json, review["facts"][key]))
               for key, rows in facts.items()):
            return "trusted_review_sha256:" + _sha256_bytes(path.read_bytes())
    except (FatalInputError, OSError, UnicodeError, KeyError, TypeError, ValueError, AttributeError):
        pass
    return ""


def run_analysis(args: argparse.Namespace) -> int:
    base_root: Path = args.base_root
    cand_root: Path = args.candidate_root
    base_db_path: Path = args.base_db
    cand_db_path: Path = args.candidate_db
    extractor: Path = args.clang_extractor
    out_dir: Path = args.out_dir
    resource_dir: Optional[Path] = args.resource_dir
    target_filter: Optional[str] = args.target
    module_filter: Optional[str] = args.module

    sanitize_roots: List[Tuple[Path, str]] = [
        (cand_root, "<candidate>"),
        (base_root, "<base>"),
    ]
    if base_db_path:
        sanitize_roots.append((base_db_path.parent, "<base_db_dir>"))
    if cand_db_path:
        sanitize_roots.append((cand_db_path.parent, "<cand_db_dir>"))

    try:
        _validate_out_dir(out_dir, [base_root, cand_root])
    except FatalInputError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2

    try:
        if not base_root.is_dir():
            raise FatalInputError("--base-root does not exist or is not a directory")
        if not cand_root.is_dir():
            raise FatalInputError("--candidate-root does not exist or is not a directory")
        if not extractor.is_file():
            raise FatalInputError("--clang-extractor does not exist or is not a file")
        if resource_dir is not None and not resource_dir.is_dir():
            raise FatalInputError("--resource-dir does not exist or is not a directory")

        base_db = _load_compile_db(base_db_path, base_root, "base_db")
        cand_db = _load_compile_db(cand_db_path, cand_root, "candidate_db")

        # Optional 5B-1 abi_diff.json ingestion
        abi_diff_summary: Optional[Dict[str, Any]] = None
        if args.abi_diff is not None:
            if not args.abi_diff.is_file():
                raise FatalInputError("--abi-diff file not found")
            abi_doc = _read_strict_json(args.abi_diff, "abi_diff")
            if not isinstance(abi_doc, dict) or "schema_version" not in abi_doc:
                raise FatalInputError("--abi-diff must be a valid 5B-1 abi_diff.json object")
            abi_diff_summary = {
                "ingested": True,
                "schema_version": abi_doc.get("schema_version"),
                "exit_code": abi_doc.get("exit_code"),
                "summary": abi_doc.get("summary") or {},
                "blocking_diagnostics_count": len(abi_doc.get("blocking_diagnostics") or []),
                "targets_present": sorted((abi_doc.get("targets") or {}).keys()),
            }

        # Optional read-only exceptions file
        approved_exceptions: List[Dict[str, Any]] = []
        rejected_exceptions: List[Dict[str, Any]] = []
        verified_exception_meta: List[Dict[str, Any]] = []
        exception_validation_errors: List[str] = []
        if args.exceptions_file is not None:
            if not args.exceptions_file.is_file():
                raise FatalInputError("--exceptions-file not found")
            exc_doc = _read_strict_json(args.exceptions_file, "exceptions_file")
            raw_list = exc_doc.get("exceptions") if isinstance(exc_doc, dict) else exc_doc
            if not isinstance(raw_list, list):
                raise FatalInputError("--exceptions-file must contain a JSON array or {'exceptions': [...]}")
            seen_exc_dedup_keys: Dict[Tuple[Any, ...], int] = {}
            for idx, rec in enumerate(raw_list):
                ok, errs = _validate_exception_record(rec, idx)
                if not ok:
                    exception_validation_errors.extend(errs)
                    continue
                ev_ok, ev_meta, ev_diag = _verify_exception_evidence(rec, idx, cand_root)
                if ev_ok and ev_meta is not None:
                    dedup_key = (
                        str(rec.get("target", "")).strip(),
                        str(rec.get("track", "")).strip(),
                        str(rec.get("file", "")).strip(),
                        str(rec.get("symbol", "")).strip().removeprefix("::"),
                        str(rec.get("object_and_operation", "")).strip(),
                        ev_meta["evidence_path"],
                        ev_meta["sha256"],
                    )
                    if dedup_key in seen_exc_dedup_keys:
                        first_idx = seen_exc_dedup_keys[dedup_key]
                        rejected_exceptions.append(
                            {
                                "category": "exception_duplicate_entry",
                                "exception_index": idx,
                                "duplicate_of_index": first_idx,
                                "target_id": str(rec.get("target", "")),
                                "file": str(rec.get("file", "")),
                                "symbol": str(rec.get("symbol", "")),
                                "evidence_path": ev_meta["evidence_path"],
                                "sha256": ev_meta["sha256"],
                                "evidence_basis": "source",
                                "blocking": True,
                                "message": (
                                    f"exception[{idx}] duplicates exception[{first_idx}] for "
                                    f"{rec.get('file')}::{rec.get('symbol')} with identical evidence "
                                    f"'{ev_meta['evidence_path']}' (budget stacking forbidden)"
                                ),
                            }
                        )
                        continue
                    seen_exc_dedup_keys[dedup_key] = idx
                    approved_exceptions.append(rec)
                    verified_exception_meta.append(ev_meta)
                elif ev_diag is not None:
                    rejected_exceptions.append(ev_diag)
            if exception_validation_errors:
                raise FatalInputError("; ".join(exception_validation_errors))

        # Full production TU Clang AST extraction for base and candidate
        b_rc, b_report, b_err = _run_clang_extractor(
            extractor, base_root, base_db_path, resource_dir=resource_dir
        )
        if b_report is None:
            raise FatalInputError(f"base extractor failed (rc={b_rc}): {_sanitize_text(b_err, sanitize_roots)}")
        c_rc, c_report, c_err = _run_clang_extractor(
            extractor, cand_root, cand_db_path, resource_dir=resource_dir
        )
        if c_report is None:
            raise FatalInputError(f"candidate extractor failed (rc={c_rc}): {_sanitize_text(c_err, sanitize_roots)}")

    except FatalInputError as exc:
        msg = _sanitize_text(str(exc), sanitize_roots)
        uses_err, csv_err, exc_err = _make_error_reports([msg])
        try:
            _write_outputs(out_dir, uses_err, csv_err, exc_err)
        except OSError:
            pass
        print(f"[FAIL] {msg}", file=sys.stderr)
        return 2

    blocking_diags: List[Dict[str, Any]] = []

    # 1. Production TU completeness & compile-switch deltas
    b_disk_tus = _enumerate_expected_prod_tus(base_root, base_db["prod_tus"])
    c_disk_tus = _enumerate_expected_prod_tus(cand_root, cand_db["prod_tus"])
    b_db_tus = sorted(base_db["prod_tus"].keys())
    c_db_tus = sorted(cand_db["prod_tus"].keys())

    deleted_disk_tus = sorted(set(b_disk_tus) - set(c_disk_tus))
    deleted_db_tus = sorted(set(b_db_tus) - set(c_db_tus))
    deleted_tus = sorted(set(deleted_disk_tus) | set(deleted_db_tus))
    added_tus = sorted(set(c_db_tus) - set(b_db_tus))
    missing_from_cand_db = sorted(set(c_disk_tus) - set(c_db_tus))
    missing_from_base_db = sorted(set(b_disk_tus) - set(b_db_tus))

    for tu in deleted_tus:
        reason = "removed_from_disk_and_db" if tu in deleted_disk_tus and tu in deleted_db_tus else (
            "removed_from_disk" if tu in deleted_disk_tus else "removed_from_compile_db"
        )
        blocking_diags.append(
            {
                "category": "production_tu_deleted",
                "tu": tu,
                "reason": reason,
                "evidence_basis": "source",
                "blocking": True,
                "message": f"{tu}: production translation unit deleted ({reason})",
            }
        )
    for tu in missing_from_cand_db:
        blocking_diags.append(
            {
                "category": "production_tu_missing_from_db",
                "tu": tu,
                "evidence_basis": "source",
                "blocking": True,
                "message": f"{tu}: production TU present on disk but missing from candidate compile_commands.json",
            }
        )

    b_cdb = b_report.get("compile_database") or {}
    c_cdb = c_report.get("compile_database") or {}
    if int(c_cdb.get("failed_tus", 0) or 0) > 0 or c_rc != 0:
        failed_entries = [
            {
                "file": t.get("file"),
                "status": t.get("status"),
                "diagnostics": _sanitize_text(str(t.get("diagnostics", "")), sanitize_roots)[:400],
            }
            for t in (c_cdb.get("tu_results") or [])
            if t.get("status") != "ok"
        ]
        blocking_diags.append(
            {
                "category": "candidate_tu_extraction_failed",
                "failed_tus": int(c_cdb.get("failed_tus", 0) or 0),
                "extractor_rc": c_rc,
                "details": failed_entries,
                "evidence_basis": "source",
                "blocking": True,
                "message": f"candidate extraction reported {c_cdb.get('failed_tus', 0)} failed TU(s) (rc={c_rc})",
            }
        )

    compile_switch_deltas: List[Dict[str, Any]] = []
    for tu in sorted(set(b_db_tus) & set(c_db_tus)):
        bs = base_db["prod_tus"][tu]["switches"]
        cs = cand_db["prod_tus"][tu]["switches"]
        if bs != cs:
            compile_switch_deltas.append(
                {
                    "tu": tu,
                    "removed_switches": sorted(set(bs) - set(cs)),
                    "added_switches": sorted(set(cs) - set(bs)),
                }
            )

    # 2. Real compile-dependency discovery & unregistered consumer detection
    base_dep_results: List[Dict[str, Any]] = []
    for tu in b_db_tus:
        base_dep_results.append(_trace_tu_dependencies(base_db["prod_tus"][tu], base_root))

    cand_dep_results: List[Dict[str, Any]] = []
    cand_dep_graphs: List[Dict[str, Any]] = []
    cand_sdk_hits_by_mod: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for tu in c_db_tus:
        dep = _trace_tu_dependencies(cand_db["prod_tus"][tu], cand_root)
        cand_dep_results.append(dep)
        cand_dep_graphs.append(
            {
                "tu": dep["tu"],
                "header_count": len(dep["headers"]),
                "active_repo_files_count": len(dep["active_repo_files"]),
                "real_pp_status": dep["real_pp_status"],
                "real_pp_extra_files": dep["real_pp_extra_files"],
                "sdk_interface_hits": dep["sdk_interface_hits"],
            }
        )
        for diag in dep["unresolved_diags"]:
            blocking_diags.append(diag)
        for hit in dep["sdk_interface_hits"]:
            cand_sdk_hits_by_mod[(hit["target_id"], hit["module"])].append(hit)

    legacy_cand_consumers = _scan_legacy_consumer_spellings(cand_root)
    unregistered_consumers: List[Dict[str, Any]] = []
    for (tid, mod), hits in sorted(cand_sdk_hits_by_mod.items()):
        if target_filter and tid != target_filter:
            continue
        if module_filter and mod != module_filter:
            continue
        registered_tu = verify_sdk_interfaces.source(tid, mod)
        for hit in hits:
            if hit["tu"] != registered_tu:
                # Invoke real Clang extractor on the unregistered consumer TU
                u_rc, u_rep, u_err = _run_clang_extractor(
                    extractor,
                    cand_root,
                    cand_db_path,
                    resource_dir=resource_dir,
                    source=hit["tu"],
                    target_filter=tid,
                    sdk_interface=mod,
                )
                u_facts_cnt = len((u_rep or {}).get("sdk_interface_facts") or [])
                u_errors = [
                    {
                        "file": e.get("file"),
                        "line": e.get("line"),
                        "col": e.get("col"),
                        "message": _sanitize_text(str(e.get("message", "")), sanitize_roots),
                    }
                    for e in ((u_rep or {}).get("sdk_interface_errors") or [])
                ]
                rec = {
                    "category": "unregistered_interface_consumer",
                    "target_id": tid,
                    "module": mod,
                    "tu": hit["tu"],
                    "registered_tu": registered_tu,
                    "canonical_header": hit["canonical_header"],
                    "include_style": hit["include_style"],
                    "include_chain": hit["chain"],
                    "edges": hit["edges"],
                    "clang_extractor_rc": u_rc,
                    "clang_interface_facts_count": u_facts_cnt,
                    "clang_interface_errors": u_errors,
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{hit['tu']}: unregistered consumer of {hit['canonical_header']} "
                        f"(style={hit['include_style']}, chain={' -> '.join(hit['chain'])}; "
                        f"expected only {registered_tu})"
                    ),
                }
                if u_rep is None:
                    rec["clang_extractor_error"] = _sanitize_text(u_err, sanitize_roots)
                unregistered_consumers.append(rec)
                blocking_diags.append(rec)

    # 3. SDK interface module extraction & bi-directional multiset comparison
    base_mods = _discover_interface_modules(base_root, base_db["prod_tus"], target_filter, module_filter)
    cand_mods = _discover_interface_modules(cand_root, cand_db["prod_tus"], target_filter, module_filter)
    all_mods = sorted(set(base_mods) | set(cand_mods))
    interface_reports: Dict[str, Any] = {}

    for tid, mod in all_mods:
        key_label = f"{tid}/{mod}"
        tu = verify_sdk_interfaces.source(tid, mod)
        b_snap = _load_header_and_evidence_snapshot(base_root, tid, mod)
        c_snap = _load_header_and_evidence_snapshot(cand_root, tid, mod)
        b_facts: List[Dict[str, Any]] = []
        c_facts: List[Dict[str, Any]] = []
        b_ierrs: List[Dict[str, Any]] = []
        c_ierrs: List[Dict[str, Any]] = []

        if (tid, mod) in base_mods:
            b_irc, b_irep, _ = _run_clang_extractor(
                extractor, base_root, base_db_path,
                resource_dir=resource_dir, source=tu, target_filter=tid, sdk_interface=mod,
            )
            if b_irep is not None:
                b_facts = list(b_irep.get("sdk_interface_facts") or [])
                b_ierrs = list(b_irep.get("sdk_interface_errors") or [])
            else:
                b_ierrs = [{"message": f"extractor failed for base {key_label} (rc={b_irc})"}]

        if (tid, mod) in cand_mods:
            c_irc, c_irep, _ = _run_clang_extractor(
                extractor, cand_root, cand_db_path,
                resource_dir=resource_dir, source=tu, target_filter=tid, sdk_interface=mod,
            )
            if c_irep is not None:
                c_facts = list(c_irep.get("sdk_interface_facts") or [])
                c_ierrs = list(c_irep.get("sdk_interface_errors") or [])
            else:
                c_ierrs = [{"message": f"extractor failed for candidate {key_label} (rc={c_irc})"}]

        b_facts_sha = _compute_facts_sha256(b_facts)
        c_facts_sha = _compute_facts_sha256(c_facts)
        fact_diff = _pair_multisets(b_facts, c_facts, _interface_fact_key)

        mod_diags: List[Dict[str, Any]] = []
        if c_ierrs:
            mod_diags.append(
                {
                    "category": "sdk_interface_error",
                    "target_id": tid,
                    "module": mod,
                    "tu": tu,
                    "errors": [
                        {
                            "file": e.get("file"),
                            "line": e.get("line"),
                            "col": e.get("col"),
                            "message": _sanitize_text(str(e.get("message", "")), sanitize_roots),
                        }
                        for e in c_ierrs
                    ],
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": f"{key_label}: candidate reported {len(c_ierrs)} sdk_interface_error(s)",
                }
            )
        if (tid, mod) in base_mods and (tid, mod) not in cand_mods:
            mod_diags.append(
                {
                    "category": "interface_module_removed",
                    "target_id": tid,
                    "module": mod,
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": f"{key_label}: interface header or registered TU removed in candidate",
                }
            )
        elif (tid, mod) in base_mods and (tid, mod) in cand_mods:
            mod_diags.extend(
                _classify_interface_fact_delta(tid, mod, fact_diff, b_snap, c_snap, b_facts_sha, c_facts_sha)
            )
        else:
            mod_diags.append(
                {
                    "category": "interface_module_added",
                    "target_id": tid,
                    "module": mod,
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": f"{key_label}: new interface module added in candidate (requires explicit review)",
                }
            )

        blocking_diags.extend(mod_diags)
        interface_reports[key_label] = {
            "target_id": tid,
            "module": mod,
            "registered_tu": tu,
            "base_facts_count": len(b_facts),
            "cand_facts_count": len(c_facts),
            "base_facts_sha256": b_facts_sha,
            "cand_facts_sha256": c_facts_sha,
            "base_header_sha256": b_snap.get("header_sha256"),
            "cand_header_sha256": c_snap.get("header_sha256"),
            "base_evidence_sha256": b_snap.get("evidence_json_sha256"),
            "cand_evidence_sha256": c_snap.get("evidence_json_sha256"),
            "base_interface_errors_count": len(b_ierrs),
            "cand_interface_errors_count": len(c_ierrs),
            "facts_diff": fact_diff,
            "diagnostics": mod_diags,
        }

    # 4. Raw offsets, layout usages, handwritten offsets, and hook patch sites multiset diffs
    raw_diff = _pair_multisets(
        b_report.get("raw_offset_accesses") or [],
        c_report.get("raw_offset_accesses") or [],
        _raw_offset_key,
    )
    raw_diags = _classify_raw_offset_pairs(raw_diff)
    blocking_diags.extend(raw_diags)

    layout_diff = _pair_multisets(
        b_report.get("sdk_layout_usages") or [],
        c_report.get("sdk_layout_usages") or [],
        _layout_usage_key,
    )
    if layout_diff["removed"] or layout_diff["added"]:
        for r in layout_diff["removed"]:
            it = r["item"]
            blocking_diags.append(
                {
                    "category": "sdk_layout_usage_removed",
                    "target_id": it.get("target_id", ""),
                    "file": it.get("file", ""),
                    "function": it.get("function", ""),
                    "old_loc": r["old_loc"],
                    "semantic_id": it.get("semantic_id", ""),
                    "field_name": it.get("field_name", ""),
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{it.get('file')}:{r['old_loc']['line']}: removed SDK layout usage "
                        f"{it.get('semantic_id')}.{it.get('field_name')}"
                    ),
                }
            )
        for a in layout_diff["added"]:
            it = a["item"]
            blocking_diags.append(
                {
                    "category": "sdk_layout_usage_added",
                    "target_id": it.get("target_id", ""),
                    "file": it.get("file", ""),
                    "function": it.get("function", ""),
                    "new_loc": a["new_loc"],
                    "semantic_id": it.get("semantic_id", ""),
                    "field_name": it.get("field_name", ""),
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{it.get('file')}:{a['new_loc']['line']}: added SDK layout usage "
                        f"{it.get('semantic_id')}.{it.get('field_name')}"
                    ),
                }
            )

    hw_diff = _pair_multisets(
        b_report.get("handwritten_sdk_offsets") or [],
        c_report.get("handwritten_sdk_offsets") or [],
        _handwritten_key,
    )
    if hw_diff["removed"] or hw_diff["added"]:
        blocking_diags.append(
            {
                "category": "handwritten_sdk_offset_changed",
                "removed_count": len(hw_diff["removed"]),
                "added_count": len(hw_diff["added"]),
                "evidence_basis": "source",
                "blocking": True,
                "message": (
                    f"handwritten_sdk_offsets changed (removed={len(hw_diff['removed'])}, "
                    f"added={len(hw_diff['added'])})"
                ),
            }
        )

    site_diff = _pair_multisets(
        b_report.get("hook_patch_sites") or [],
        c_report.get("hook_patch_sites") or [],
        _hook_site_key,
    )
    if site_diff["removed"] or site_diff["added"]:
        for r in site_diff["removed"]:
            it = r["item"]
            blocking_diags.append(
                {
                    "category": "hook_patch_site_removed_or_changed",
                    "target_id": it.get("target_id", ""),
                    "file": it.get("file", ""),
                    "site_name": it.get("site_name", ""),
                    "old_loc": r["old_loc"],
                    "rva": it.get("rva"),
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{it.get('file')}:{r['old_loc']['line']}: hook/patch site removed or changed: "
                        f"{it.get('site_name')} (rva={it.get('rva')})"
                    ),
                }
            )
        for a in site_diff["added"]:
            it = a["item"]
            blocking_diags.append(
                {
                    "category": "hook_patch_site_added_or_changed",
                    "target_id": it.get("target_id", ""),
                    "file": it.get("file", ""),
                    "site_name": it.get("site_name", ""),
                    "new_loc": a["new_loc"],
                    "rva": it.get("rva"),
                    "evidence_basis": "source",
                    "blocking": True,
                    "message": (
                        f"{it.get('file')}:{a['new_loc']['line']}: hook/patch site added or changed: "
                        f"{it.get('site_name')} (rva={it.get('rva')})"
                    ),
                }
            )

    # 5. Dependency-driven unregistered local virtual call & TLS write syntactic deltas
    b_sup = _scan_local_vcalls_and_tls_writes(base_root, base_dep_results)
    c_sup = _scan_local_vcalls_and_tls_writes(cand_root, cand_dep_results)
    for diag in c_sup["coverage_diags"]:
        blocking_diags.append(diag)
    vcall_diff = _pair_multisets(b_sup["vcalls"], c_sup["vcalls"], _vcall_key)
    tls_diff = _pair_multisets(b_sup["tls_writes"], c_sup["tls_writes"], _tls_key)

    for a in vcall_diff["added"]:
        it = a["item"]
        blocking_diags.append(
            {
                "category": "unregistered_local_vcall_added",
                "target_id": it["target_id"],
                "file": it["file"],
                "function": it["function"],
                "new_loc": a["new_loc"],
                "expr": it["expr"],
                "evidence_basis": "source",
                "blocking": True,
                "message": (
                    f"{it['file']}:{it['line']}: unregistered local virtual call added "
                    f"in {it['function']}: {it['expr']}"
                ),
            }
        )
    for a in tls_diff["added"]:
        it = a["item"]
        blocking_diags.append(
            {
                "category": "unregistered_tls_write_added",
                "target_id": it["target_id"],
                "file": it["file"],
                "function": it["function"],
                "new_loc": a["new_loc"],
                "kind": it["kind"],
                "expr": it["expr"],
                "evidence_basis": "source",
                "blocking": True,
                "message": (
                    f"{it['file']}:{it['line']}: unregistered TLS write/slot access added "
                    f"({it['kind']}) in {it['function']}: {it['expr']}"
                ),
            }
        )

    # 6. Unresolved ledger (strictly separate tracks: Clang address_escape_unknown vs legacy ambiguous_review)
    b_legacy_scan = audit_raw_offsets.scan_codebase(base_root)
    c_legacy_scan = audit_raw_offsets.scan_codebase(cand_root)
    db_has_macos = any(r.startswith("mt/src/macos/") for r in cand_db["prod_tus"])
    db_has_win = any(not r.startswith("mt/src/macos/") for r in cand_db["prod_tus"])
    active_targets = (
        {"macos_arm64_v462_9281"}
        if db_has_macos and not db_has_win
        else {"win64_v462_9281", "win64_v314_b9c5"}
    )

    b_esc, b_amb = _build_unresolved_items(b_report, b_legacy_scan, active_targets, base_root)
    c_esc, c_amb = _build_unresolved_items(c_report, c_legacy_scan, active_targets, cand_root)

    # Record any rejected exceptions (missing/changed/unverifiable evidence digest) as rc=1 blocking diagnostics.
    blocking_diags.extend(rejected_exceptions)

    # Shared cumulative budget across BOTH tracks so one count=1 exception can never be spent twice.
    exc_remaining = [int(exc["count"]) for exc in approved_exceptions]
    exc_consumed_counts = [0 for _ in approved_exceptions]
    esc_csv, esc_exc, esc_blk = _diff_unresolved_track(
        TRACK_CLANG_ESCAPE, b_esc, c_esc, approved_exceptions, exc_remaining, exc_consumed_counts
    )
    amb_csv, amb_exc, amb_blk = _diff_unresolved_track(
        TRACK_LEGACY_AMBIGUOUS, b_amb, c_amb, approved_exceptions, exc_remaining, exc_consumed_counts
    )

    # Deduplicate overlap where an added raw_offset_access is also a new address_escape_unknown:
    # keep both diagnostics with clear categories so nothing is hidden.
    blocking_diags.extend(esc_blk)
    blocking_diags.extend(amb_blk)

    all_unresolved_rows = sorted(
        esc_csv + amb_csv,
        key=lambda r: (r["track"], r["target_id"], r["file"], int(r["new_line"] or 0), int(r["new_col"] or 0), r["expr"]),
    )

    # Compute separate track summaries (NEVER summed into a single unresolved count)
    esc_hist = sum(1 for r in esc_csv if r["delta_status"] == "historical_unchanged")
    esc_new = sum(1 for r in esc_csv if r["delta_status"] == "new_or_changed")
    amb_hist = sum(1 for r in amb_csv if r["delta_status"] == "historical_unchanged")
    amb_new = sum(1 for r in amb_csv if r["delta_status"] == "new_or_changed")

    draft = None
    reviewed = []
    review_basis = ""
    # Only pure additions are eligible. Any other finding (including an escape,
    # changed access, removal, or multiplicity change) keeps the entire batch blocked.
    eligible = {"raw_offset_added", "sdk_layout_usage_added", "hook_patch_site_added_or_changed"}
    if (blocking_diags and not target_filter and not module_filter
            and all(d["category"] in eligible for d in blocking_diags)):
        facts = {key: [a["item"] for a in diff["added"]]
                 for key, diff in (("layout", layout_diff), ("buffer", raw_diff), ("hook", site_diff))}
        if sum(map(len, facts.values())) == len(blocking_diags):
            review_basis = _review_additions(base_root, cand_root, abi_diff_summary, facts)
            if review_basis:
                for diag in blocking_diags:
                    diag["blocking"] = False
                reviewed, blocking_diags = blocking_diags, []
            elif abi_diff_summary and abi_diff_summary.get("exit_code") == 0:
                try:
                    draft = _review_draft(cand_root, facts)
                except OSError:
                    pass  # Partial fixture trees cannot produce a complete receipt.

    exit_code = 1 if blocking_diags else 0

    uses_delta = {
        "review_draft": draft,
        "review_basis": review_basis,
        "reviewed_additions": reviewed,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "exit_code": exit_code,
        "status": "blocked" if exit_code else "pass",
        "filters": {
            "target": target_filter,
            "module": module_filter,
        },
        "evidence_bases": {
            "source": "evaluated_offline_clang_ast_and_source_delta",
            "target_binary": "receipt_sha256_comparison_only_no_binary_loaded",
            "live_runtime": "not_run",
        },
        "syntax_and_coverage_limits": [
            "local virtual calls and TLS writes outside mts::sdk:: declarations use comment/string-stripped syntactic delta checks, not full Clang CFG dataflow",
            "assembly translation units (.asm) are listed as uncovered_assembly and not parsed by Clang AST",
            "live runtime equivalence and real target binary disassembly are not evaluated by this offline tool",
            "single-tool pass does not substitute for verify_sdk_interfaces.py, audit_raw_offsets.py, reconcile_verifiers.py, or release gates",
        ],
        "abi_diff_reference": abi_diff_summary,
        "tu_completeness": {
            "base_disk_tus": len(b_disk_tus),
            "cand_disk_tus": len(c_disk_tus),
            "base_db_tus": len(b_db_tus),
            "cand_db_tus": len(c_db_tus),
            "base_analyzed_ok_tus": int(b_cdb.get("analyzed_ok_tus", 0) or 0),
            "cand_analyzed_ok_tus": int(c_cdb.get("analyzed_ok_tus", 0) or 0),
            "base_failed_tus": int(b_cdb.get("failed_tus", 0) or 0),
            "cand_failed_tus": int(c_cdb.get("failed_tus", 0) or 0),
            "deleted_tus": deleted_tus,
            "added_tus": added_tus,
            "missing_from_base_db": missing_from_base_db,
            "missing_from_cand_db": missing_from_cand_db,
            "uncovered_assembly": cand_db["assembly_tus"],
            "compile_switch_deltas": compile_switch_deltas,
        },
        "dependency_discovery": {
            "cand_tus_traced": len(cand_dep_graphs),
            "cand_active_files_scanned": len(c_sup["scanned_files"]),
            "base_active_files_scanned": len(b_sup["scanned_files"]),
            "real_pp_status_counts": dict(
                sorted(Counter(d["real_pp_status"] for d in cand_dep_graphs).items())
            ),
            "unregistered_consumers": unregistered_consumers,
            "legacy_check_consumers_spellings_count": len(legacy_cand_consumers),
            "legacy_check_consumers_spellings": legacy_cand_consumers,
        },
        "sdk_interfaces": interface_reports,
        "raw_offset_accesses_diff": {
            "base_total": raw_diff["base_total"],
            "cand_total": raw_diff["cand_total"],
            "unchanged_exact": raw_diff["unchanged_exact"],
            "line_shifts_count": len(raw_diff["line_shifts"]),
            "line_shifts": raw_diff["line_shifts"],
            "ambiguous_pairings": raw_diff["ambiguous_pairings"],
            "removed_count": len(raw_diff["removed"]),
            "added_count": len(raw_diff["added"]),
            "diagnostics": raw_diags,
        },
        "sdk_layout_usages_diff": {
            "base_total": layout_diff["base_total"],
            "cand_total": layout_diff["cand_total"],
            "unchanged_exact": layout_diff["unchanged_exact"],
            "line_shifts_count": len(layout_diff["line_shifts"]),
            "ambiguous_pairings": layout_diff["ambiguous_pairings"],
            "removed_count": len(layout_diff["removed"]),
            "added_count": len(layout_diff["added"]),
        },
        "handwritten_sdk_offsets_diff": {
            "base_total": hw_diff["base_total"],
            "cand_total": hw_diff["cand_total"],
            "unchanged_exact": hw_diff["unchanged_exact"],
            "line_shifts_count": len(hw_diff["line_shifts"]),
            "ambiguous_pairings": hw_diff["ambiguous_pairings"],
            "removed_count": len(hw_diff["removed"]),
            "added_count": len(hw_diff["added"]),
        },
        "hook_patch_sites_diff": {
            "base_total": site_diff["base_total"],
            "cand_total": site_diff["cand_total"],
            "unchanged_exact": site_diff["unchanged_exact"],
            "line_shifts_count": len(site_diff["line_shifts"]),
            "ambiguous_pairings": site_diff["ambiguous_pairings"],
            "removed_count": len(site_diff["removed"]),
            "added_count": len(site_diff["added"]),
        },
        "local_vcall_delta": {
            "evidence_basis": "source",
            "method": "dependency_driven_active_preprocessed_syntactic_delta",
            "base_files_scanned": len(b_sup["scanned_files"]),
            "cand_files_scanned": len(c_sup["scanned_files"]),
            "base_total": vcall_diff["base_total"],
            "cand_total": vcall_diff["cand_total"],
            "line_shifts_count": len(vcall_diff["line_shifts"]),
            "added_count": len(vcall_diff["added"]),
            "removed_count": len(vcall_diff["removed"]),
        },
        "tls_write_delta": {
            "evidence_basis": "source",
            "method": "dependency_driven_active_preprocessed_syntactic_delta",
            "base_files_scanned": len(b_sup["scanned_files"]),
            "cand_files_scanned": len(c_sup["scanned_files"]),
            "base_total": tls_diff["base_total"],
            "cand_total": tls_diff["cand_total"],
            "line_shifts_count": len(tls_diff["line_shifts"]),
            "added_count": len(tls_diff["added"]),
            "removed_count": len(tls_diff["removed"]),
        },
        "unresolved_track_counts_separate": {
            TRACK_CLANG_ESCAPE: {
                "base_count": len(b_esc),
                "cand_count": len(c_esc),
                "historical_unchanged": esc_hist,
                "new_or_changed": esc_new,
            },
            TRACK_LEGACY_AMBIGUOUS: {
                "base_count": len(b_amb),
                "cand_count": len(c_amb),
                "historical_unchanged": amb_hist,
                "new_or_changed": amb_new,
            },
        },
        "blocking_count": len(blocking_diags),
        "blocking_diagnostics": blocking_diags,
    }

    exceptions_delta = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "exit_code": exit_code,
        "status": "blocked" if exit_code else "pass",
        "required_exception_schema": list(REQUIRED_EXCEPTION_FIELDS),
        "policy_notes": [
            "Clang address_escape_unknown and legacy ambiguous_review are tracked separately and NEVER merged into one total",
            "historical unchanged items are decided by semantic identity, never by line number or resolved_expected labels",
            "this tool NEVER writes persistent exceptions into mt/abi/ root allowlist",
        ],
        "tracks": {
            TRACK_CLANG_ESCAPE: {
                "base_count": len(b_esc),
                "cand_count": len(c_esc),
                "historical_unchanged": esc_hist,
                "new_or_changed": esc_new,
                "existing_review_ref": "local_docs/phase4/PHASE_4_EXIT_REVIEW.zh-CN.md#L38",
                "note": "Unmigrated offset pointer escapes outside enforced_scopes; never combined with legacy_ambiguous_review.",
            },
            TRACK_LEGACY_AMBIGUOUS: {
                "base_count": len(b_amb),
                "cand_count": len(c_amb),
                "historical_unchanged": amb_hist,
                "new_or_changed": amb_new,
                "existing_review_ref": "mt/abi/census_baseline.json#ambiguous_review",
                "note": "Legacy text-scanner ambiguous expressions; never combined with clang_address_escape_unknown.",
            },
        },
        "exception_verification": {
            "verified_count": len(approved_exceptions),
            "rejected_count": len(rejected_exceptions),
            "verified_evidence": verified_exception_meta,
            "rejected_exceptions": rejected_exceptions,
        },
        "exceptions": esc_exc + amb_exc,
    }

    # Final recursive sanitization guard before JSON serialization (0 local paths, valid JSON escaping)
    uses_text = _format_json(_sanitize_obj(uses_delta, sanitize_roots))
    exc_text = _format_json(_sanitize_obj(exceptions_delta, sanitize_roots))
    for row in all_unresolved_rows:
        row["expr"] = _sanitize_text(row["expr"], sanitize_roots)
    _write_utf8_lf(out_dir / "uses_delta.json", uses_text)
    _write_unresolved_csv(out_dir / "unresolved.csv", all_unresolved_rows)
    _write_utf8_lf(out_dir / "exceptions_delta.json", exc_text)

    if exit_code == 0:
        print(
            f"[PASS] check_sdk_uses clean: "
            f"tus={c_cdb.get('analyzed_ok_tus', 0)}/{c_cdb.get('selected_production_tus', 0)}, "
            f"interfaces={len(interface_reports)}, "
            f"{TRACK_CLANG_ESCAPE}={len(c_esc)} (new={esc_new}), "
            f"{TRACK_LEGACY_AMBIGUOUS}={len(c_amb)} (new={amb_new})"
        )
    else:
        print(
            f"[FAIL] check_sdk_uses blocked with {len(blocking_diags)} diagnostic(s): "
            f"categories={dict(sorted(Counter(d['category'] for d in blocking_diags).items()))}",
            file=sys.stderr,
        )
    return exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-root", type=Path, required=True, help="Trusted base repository root.")
    ap.add_argument("--candidate-root", type=Path, required=True, help="Candidate repository root.")
    ap.add_argument("--base-db", type=Path, required=True, help="Base Release compile_commands.json.")
    ap.add_argument("--candidate-db", type=Path, required=True, help="Candidate Release compile_commands.json.")
    ap.add_argument("--clang-extractor", type=Path, required=True, help="Path to pinned mts_clang_extractor.")
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory for deterministic reports.")
    ap.add_argument("--resource-dir", type=Path, help="Optional Clang resource dir.")
    ap.add_argument("--abi-diff", type=Path, help="Optional 5B-1 abi_diff.json to ingest as cross-reference.")
    ap.add_argument("--exceptions-file", type=Path, help="Optional read-only exceptions JSON file.")
    ap.add_argument("--target", type=str, help="Optional target_id filter (e.g. win64_v462_9281).")
    ap.add_argument("--module", type=str, help="Optional SDK interface module filter (e.g. daily).")
    args = ap.parse_args(argv)
    return run_analysis(args)


if __name__ == "__main__":
    sys.exit(main())
