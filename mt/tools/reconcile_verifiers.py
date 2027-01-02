#!/usr/bin/env python3
"""
Phase 1.5c Dual-Track Verifier Runner & Reconciler (`mt/tools/reconcile_verifiers.py`).

Runs and reconciles:
  1. Legacy regex/source extractors (`mt/verify_all.py`, `mt/verify_macos.py`, `mt/tools/audit_raw_offsets.py`)
  2. Standalone Clang LibTooling + `clang::CFG` AST/dataflow extractor (`mts_clang_extractor`)
  3. Validated ABI manifests (`mt/tools/validate_abi.py` / `mt/tools/abi_verifier_common.py`)
  4. Optional independent real-binary checks (`--v462-exe`, `--v314-exe`, `--macos-bin`,
     `--win64-dll`, `--macos-dylib`), recorded separately from source-only verification.

Invariants:
  - Fail-closed on missing/invalid `--compile-commands`, missing/broken `--clang-extractor`,
    TU parse errors / `RecoveryExpr`s, missing expected production TUs, empty mandatory site sets,
    target site-count floor drops (shared Win64 floors and 75 sites on macOS arm64),
    any `failed` or `needs_review` hook/patch site or uncovered table row, any unregistered or
    mutated handwritten SDK typed offset, or any unresolved legacy-vs-Clang value conflict.
  - Read-only against `mt/abi/**` (NEVER auto-refreshes `census_baseline.json` or ABI manifests).
  - Deterministic UTF-8 LF artifacts with repo-relative POSIX paths (`0` personal/local paths).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
MT_DIR = TOOLS_DIR.parent
DEFAULT_REPO_ROOT = MT_DIR.parent

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
if str(MT_DIR) not in sys.path:
    sys.path.insert(0, str(MT_DIR))

import audit_raw_offsets  # type: ignore  # noqa: E402
import validate_abi  # type: ignore  # noqa: E402
import verify_all  # type: ignore  # noqa: E402
import verify_macos  # type: ignore  # noqa: E402

try:
    import abi_verifier_common  # type: ignore  # noqa: E402
except ImportError:
    abi_verifier_common = None  # type: ignore


SCHEMA_VERSION = 1

PLATFORM_TARGETS: Dict[str, Tuple[str, ...]] = {
    "win64": ("win64_v462_9281", "win64_v314_b9c5"),
    "macos-arm64": ("macos_arm64_v462_9281",),
}

DEFAULT_TARGET_FLOORS: Dict[str, int] = {
    "win64_v462_9281": verify_all.EXPECTED_MIN_TOTAL_OPT_SITES["4.6.2"],
    "win64_v314_b9c5": verify_all.EXPECTED_MIN_TOTAL_OPT_SITES["3.14"],
    "macos_arm64_v462_9281": 75,
}

TARGET_SHORT_NAME: Dict[str, str] = {
    "win64_v462_9281": "4.6.2",
    "win64_v314_b9c5": "3.14",
    "macos_arm64_v462_9281": "macos-arm64",
}

MACOS_CORE_INFRA_STEMS: Set[str] = {
    "mac_config",
    "mac_entry",
    "mac_hook",
    "mac_topology",
}

WIN64_CORE_INFRA_STEMS: Set[str] = {
    "config",
    "dllmain",
    "hook",
    "mem_diag",
    "probe",
    "target_detect",
    "topology",
    "v314_dispatch",
}

# Patterns that must NEVER appear in emitted JSON/Markdown artifacts
SENSITIVE_PATH_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\[Uu]sers\\[^\\\"\s]+"),
    re.compile(r"(?i)[A-Za-z]:/[Uu]sers/[^/\"\s]+"),
    re.compile(r"(?i)/Users/[^/\"\s]+"),
    re.compile(r"(?i)/home/[^/\"\s]+"),
    re.compile(r"(?i)[A-Za-z]:\\PycharmProjects\\[^\\\"\s]*"),
    re.compile(r"(?i)[A-Za-z]:/PycharmProjects/[^/\"\s]*"),
    re.compile(r"(?i)[A-Za-z]:\\SteamLibrary\\[^\\\"\s]*"),
    re.compile(r"(?i)[A-Za-z]:/SteamLibrary/[^/\"\s]*"),
)

GENERIC_ABS_WIN_PATH_RE = re.compile(r"[A-Za-z]:[\\/][^\s\"'<>|*?]+")
GENERIC_ABS_UNIX_USER_RE = re.compile(r"/(?:Users|home|private/var/folders|var/folders|tmp)/[^\s\"'<>|*?]+")
SDK_UNIT_FINGERPRINT_ERR_RE = re.compile(
    r"^([^:\n]+):(\d+):\s+(?:handwritten SDK typed offset|unregistered handwritten SDK typed offset)\b"
)
SDK_FP_COUNT_ERR_RE = re.compile(r"sdk_typed_unit_defs\b")


class ReconciliationFatalError(RuntimeError):
    """Raised on fail-closed CLI, tool, or input precondition failures."""


class UnsafeOutputDirectoryError(ReconciliationFatalError):
    """Raised when --out-dir targets the repository root, a non-directory, or a protected tree."""


def _norm_path_for_cmp(p: Path) -> Path:
    return Path(os.path.normcase(os.path.normpath(str(p))))


def _is_same_path(a: Path, b: Path) -> bool:
    return _norm_path_for_cmp(a) == _norm_path_for_cmp(b)


def _is_same_or_subpath(candidate: Path, protected: Path) -> bool:
    c_norm = _norm_path_for_cmp(candidate)
    p_norm = _norm_path_for_cmp(protected)
    return c_norm == p_norm or p_norm in c_norm.parents


def validate_safe_output_dir(out_dir_raw: Path, repo_root: Path, abi_dir: Path) -> Path:
    """
    Validate `--out-dir` BEFORE any `mkdir` or file open so protected source, ABI,
    SDK, tooling, git, and repository-root directories can NEVER be written.
    """
    raw_s = str(out_dir_raw).strip()
    if not raw_s:
        raise UnsafeOutputDirectoryError("--out-dir path cannot be empty.")

    try:
        if out_dir_raw.exists() and not out_dir_raw.is_dir():
            raise UnsafeOutputDirectoryError(
                f"Refusing to write reconciliation outputs to non-directory path: {out_dir_raw.name}"
            )
        for anc in out_dir_raw.parents:
            if anc.exists():
                if not anc.is_dir():
                    raise UnsafeOutputDirectoryError(
                        f"Refusing to write reconciliation outputs beneath non-directory path: {anc.name}"
                    )
                break

        repo_res = repo_root.resolve()
        abi_res = abi_dir.resolve()
        out_res = out_dir_raw.resolve()
    except UnsafeOutputDirectoryError:
        raise
    except OSError as exc:
        raise UnsafeOutputDirectoryError(f"Unable to resolve --out-dir path: {exc}") from exc

    if out_res.exists() and not out_res.is_dir():
        raise UnsafeOutputDirectoryError(
            f"Refusing to write reconciliation outputs to non-directory target: {out_res.name}"
        )

    roots_to_guard: List[Path] = [repo_res]
    try:
        def_repo_res = DEFAULT_REPO_ROOT.resolve()
        if not _is_same_path(def_repo_res, repo_res):
            roots_to_guard.append(def_repo_res)
    except OSError:
        pass

    for guarded_root in roots_to_guard:
        if _is_same_path(out_res, guarded_root):
            raise UnsafeOutputDirectoryError(
                "Refusing to write reconciliation outputs directly into repository root."
            )
        mt_root = (guarded_root / "mt").resolve()
        if _is_same_path(out_res, mt_root):
            raise UnsafeOutputDirectoryError(
                "Refusing to write reconciliation outputs directly into protected tree: mt"
            )

        protected_subtrees: Tuple[Tuple[str, Path], ...] = (
            ("mt/abi", guarded_root / "mt" / "abi"),
            ("mt/src", guarded_root / "mt" / "src"),
            ("mt/sdk", guarded_root / "mt" / "sdk"),
            ("mt/tools", guarded_root / "mt" / "tools"),
            ("mt/test", guarded_root / "mt" / "test"),
            ("mt/dist", guarded_root / "mt" / "dist"),
            (".git", guarded_root / ".git"),
            (".github", guarded_root / ".github"),
            ("cmake", guarded_root / "cmake"),
            ("security", guarded_root / "security"),
            ("third_party", guarded_root / "third_party"),
        )
        for label, sub_p in protected_subtrees:
            p_res = sub_p.resolve()
            if _is_same_or_subpath(out_res, p_res):
                raise UnsafeOutputDirectoryError(
                    f"Refusing to write reconciliation outputs inside protected source/ABI tree: {label}"
                )

    if _is_same_or_subpath(out_res, abi_res):
        raise UnsafeOutputDirectoryError(
            f"Refusing to write reconciliation outputs inside protected source/ABI tree: {abi_res.name}"
        )

    return out_res


def normalize_platform(raw: str) -> str:
    val = raw.strip().lower().replace("_", "-")
    if val in ("win64", "windows", "windows-x64"):
        return "win64"
    if val in ("macos-arm64", "macos"):
        return "macos-arm64"
    raise ReconciliationFatalError(f"Unsupported --platform '{raw}' (expected 'win64' or 'macos-arm64').")


def normalize_module_stem(raw_mod: str, fallback_file: str = "") -> str:
    candidate = raw_mod.strip() if raw_mod else ""
    if not candidate and fallback_file:
        candidate = os.path.basename(fallback_file.replace("\\", "/"))
    base = os.path.basename(candidate.replace("\\", "/"))
    stem, ext = os.path.splitext(base)
    if ext.lower() in (".cpp", ".cc", ".cxx", ".h", ".hpp", ".c"):
        return stem
    return base


def normalize_kind(raw_kind: str) -> str:
    k = (raw_kind or "").strip().lower()
    if "patch" in k:
        return "patch"
    return "detour"


def format_rva_hex(rva: Optional[int]) -> Optional[str]:
    if not isinstance(rva, int) or isinstance(rva, bool):
        return None
    return f"0x{rva:08x}"


def parse_rva_int(val: Any, hex_fallback: Any = None) -> Optional[int]:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    for cand in (val, hex_fallback):
        if isinstance(cand, str):
            s = cand.strip().lower()
            if s.startswith("0x"):
                try:
                    return int(s, 16)
                except ValueError:
                    pass
            elif s.isdigit():
                try:
                    return int(s, 10)
                except ValueError:
                    pass
    return None


def normalize_sig_hex(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).hex().lower()
    if isinstance(raw, str):
        cleaned = re.sub(r"[\s,]", "", raw.strip().lower())
        if cleaned.startswith("0x") and len(cleaned) > 2 and len(cleaned) % 2 == 0:
            cleaned = cleaned[2:]
        if not cleaned:
            return None
        if len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", cleaned):
            return cleaned
    return None


def to_repo_rel_posix(raw_path: str, repo_root: Path) -> str:
    if not raw_path:
        return ""
    norm_in = raw_path.strip()
    if norm_in.startswith("<"):
        return norm_in.replace("\\", "/")

    roots_to_try = [repo_root]
    try:
        real_r = repo_root.resolve()
        if real_r not in roots_to_try:
            roots_to_try.append(real_r)
    except OSError:
        pass
    if DEFAULT_REPO_ROOT not in roots_to_try:
        roots_to_try.append(DEFAULT_REPO_ROOT)

    p_obj = Path(norm_in)
    candidates = [p_obj]
    if p_obj.is_absolute():
        try:
            candidates.append(p_obj.resolve())
        except OSError:
            pass

    for cand in candidates:
        cand_posix = cand.as_posix()
        for r in roots_to_try:
            r_posix = r.as_posix().rstrip("/")
            if os.name == "nt":
                if cand_posix.lower() == r_posix.lower():
                    return "."
                prefix = r_posix.lower() + "/"
                if cand_posix.lower().startswith(prefix):
                    return cand_posix[len(prefix) :]
            else:
                if cand_posix == r_posix:
                    return "."
                prefix = r_posix + "/"
                if cand_posix.startswith(prefix):
                    return cand_posix[len(prefix) :]

    as_posix = norm_in.replace("\\", "/")
    if not os.path.isabs(norm_in) and not re.match(r"^[A-Za-z]:/", as_posix):
        while as_posix.startswith("./"):
            as_posix = as_posix[2:]
        return as_posix

    return f"<external>/{os.path.basename(as_posix.rstrip('/')) or 'path'}"


class PathSanitizer:
    """Deterministic recursive string sanitizer stripping all machine-local paths."""

    def __init__(self, repo_root: Path, extra_dirs: Sequence[Tuple[str, Path]] = ()) -> None:
        self.repo_root = repo_root
        self.replacements: List[Tuple[str, str]] = []

        def _add_dir_variants(label: Optional[str], d: Path) -> None:
            variants: Set[str] = set()
            for cand in (d,):
                variants.add(str(cand))
                variants.add(cand.as_posix())
                variants.add(str(cand).replace("/", "\\"))
                try:
                    res = cand.resolve()
                    variants.add(str(res))
                    variants.add(res.as_posix())
                    variants.add(str(res).replace("/", "\\"))
                except OSError:
                    pass
            for v in sorted(variants, key=lambda s: (-len(s), s)):
                v_clean = v.rstrip("/\\")
                if len(v_clean) < 4:
                    continue
                self.replacements.append((v_clean, "." if label is None else label))

        _add_dir_variants(None, repo_root)
        if DEFAULT_REPO_ROOT != repo_root:
            _add_dir_variants(None, DEFAULT_REPO_ROOT)
        for tag, p in extra_dirs:
            _add_dir_variants(tag, p)

        home_dir = Path(os.path.expanduser("~"))
        _add_dir_variants("<home>", home_dir)
        tmp_dir = Path(tempfile.gettempdir())
        _add_dir_variants("<temp>", tmp_dir)

        self.replacements.sort(key=lambda pair: (-len(pair[0]), pair[0]))

    def sanitize_str(self, text: str) -> str:
        if not text:
            return text
        out = text
        for src, dst in self.replacements:
            if os.name == "nt":
                pat = re.compile(re.escape(src), flags=re.IGNORECASE)
                if dst == ".":
                    out = pat.sub("", out)
                else:
                    out = pat.sub(dst, out)
            else:
                if src in out:
                    out = out.replace(src, "" if dst == "." else dst)

        out = out.replace("\\", "/")
        out = re.sub(r"(^|[\s\"'(])/+(mt/(?:src|abi|sdk|tools|test)/)", r"\1\2", out)

        def _replace_abs_win(m: re.Match[str]) -> str:
            matched = m.group(0).replace("\\", "/")
            idx = matched.find("/mt/")
            if idx >= 0:
                return matched[idx + 1 :]
            base = os.path.basename(matched.rstrip("/"))
            return f"<external>/{base}" if base else "<external>"

        out = GENERIC_ABS_WIN_PATH_RE.sub(_replace_abs_win, out)

        def _replace_abs_unix(m: re.Match[str]) -> str:
            matched = m.group(0)
            idx = matched.find("/mt/")
            if idx >= 0:
                return matched[idx + 1 :]
            base = os.path.basename(matched.rstrip("/"))
            return f"<external>/{base}" if base else "<external>"

        out = GENERIC_ABS_UNIX_USER_RE.sub(_replace_abs_unix, out)
        return out

    def sanitize(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.sanitize_str(obj)
        if isinstance(obj, list):
            return [self.sanitize(x) for x in obj]
        if isinstance(obj, tuple):
            return [self.sanitize(x) for x in obj]
        if isinstance(obj, dict):
            return {self.sanitize_str(str(k)): self.sanitize(v) for k, v in obj.items()}
        return obj


def assert_zero_sensitive_leaks(content: str, label: str) -> None:
    for pat in SENSITIVE_PATH_PATTERNS:
        m = pat.search(content)
        if m:
            raise ReconciliationFatalError(
                f"Sanitization invariant violated in {label}: leaked local path matching '{pat.pattern}'"
            )


def write_utf8_lf_text(path: Path, text: str, label: str) -> None:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    assert_zero_sensitive_leaks(normalized, label)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(normalized.encode("utf-8"))


def write_utf8_lf_json(path: Path, doc: Any, sanitizer: PathSanitizer) -> None:
    clean_doc = sanitizer.sanitize(doc)
    rendered = json.dumps(clean_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    write_utf8_lf_text(path, rendered, path.name)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_and_probe_clang_extractor(extractor_path: Path) -> Dict[str, Any]:
    if not extractor_path.is_file():
        raise ReconciliationFatalError(
            f"Required --clang-extractor binary does not exist: {extractor_path.name}"
        )
    try:
        proc = subprocess.run(
            [str(extractor_path), "--print-version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except OSError as exc:
        raise ReconciliationFatalError(
            f"Failed to execute --clang-extractor '{extractor_path.name}': {exc}"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ReconciliationFatalError(
            f"Timed out probing --clang-extractor '{extractor_path.name} --print-version'"
        ) from exc

    if proc.returncode != 0:
        raise ReconciliationFatalError(
            f"--clang-extractor '{extractor_path.name} --print-version' failed with exit code {proc.returncode}: "
            f"{(proc.stderr or proc.stdout).strip()}"
        )

    out_text = (proc.stdout or "").strip()
    if not out_text:
        raise ReconciliationFatalError(
            f"--clang-extractor '{extractor_path.name} --print-version' produced empty version output"
        )
    try:
        parsed = json.loads(out_text)
        if isinstance(parsed, dict):
            return {
                "name": str(parsed.get("tool") or parsed.get("name") or "mts_clang_extractor"),
                "clang_version": str(parsed.get("clang_version") or "unknown"),
                "llvm_version": str(parsed.get("llvm_version") or parsed.get("clang_version") or "unknown"),
                "binary_sha256": sha256_file(extractor_path),
            }
    except json.JSONDecodeError:
        pass

    ver_m = re.search(r"\b(\d+\.\d+\.\d+)\b", out_text)
    ver_s = ver_m.group(1) if ver_m else out_text.splitlines()[0].strip()
    return {
        "name": "mts_clang_extractor",
        "clang_version": ver_s,
        "llvm_version": ver_s,
        "binary_sha256": sha256_file(extractor_path),
    }


def validate_compile_commands_file(cc_path: Path) -> List[Dict[str, Any]]:
    if not cc_path.is_file():
        raise ReconciliationFatalError(
            f"Required --compile-commands file does not exist: {cc_path.as_posix()}"
        )
    try:
        raw = cc_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReconciliationFatalError(f"Unable to read --compile-commands file: {exc}") from exc

    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReconciliationFatalError(f"Malformed JSON in --compile-commands file: {exc}") from exc

    if not isinstance(doc, list) or len(doc) == 0:
        raise ReconciliationFatalError("--compile-commands must be a non-empty JSON compilation database array.")

    for idx, entry in enumerate(doc):
        if not isinstance(entry, dict) or "file" not in entry or ("command" not in entry and "arguments" not in entry):
            raise ReconciliationFatalError(
                f"--compile-commands entry [{idx}] is missing required 'file' and 'command'/'arguments' keys."
            )
    return doc


def discover_expected_production_tus(
    repo_root: Path,
    platform: str,
    active_targets: Sequence[str],
) -> List[str]:
    src_root = repo_root / "mt" / "src"
    if not src_root.is_dir():
        raise ReconciliationFatalError("Repository root is missing required 'mt/src' directory.")

    expected: List[str] = []
    if platform == "win64":
        if "win64_v462_9281" in active_targets:
            for p in sorted(src_root.glob("*.cpp")):
                expected.append(p.relative_to(repo_root).as_posix())
            for p in sorted((src_root / "render_v2").rglob("*.cpp")):
                expected.append(p.relative_to(repo_root).as_posix())
        if "win64_v314_b9c5" in active_targets:
            v314_dir = src_root / "v314"
            if v314_dir.is_dir():
                for p in sorted(v314_dir.glob("*.cpp")):
                    expected.append(p.relative_to(repo_root).as_posix())
    else:
        mac_dir = src_root / "macos"
        if mac_dir.is_dir():
            for p in sorted(mac_dir.glob("*.cpp")):
                expected.append(p.relative_to(repo_root).as_posix())
    return sorted(set(expected))


def parse_loc_file_and_line(site_loc: str, default_rel_file: str, repo_root: Path) -> Tuple[str, int]:
    default_dir = os.path.dirname(default_rel_file)
    if site_loc:
        m = re.match(r"^(.*):(\d+)$", site_loc.strip())
        if m:
            raw_f = m.group(1).strip()
            ln = int(m.group(2))
            if "/" not in raw_f and "\\" not in raw_f and default_dir:
                cand_rel = f"{default_dir}/{raw_f}"
                if (repo_root / cand_rel).is_file():
                    return cand_rel, ln
            rel_f = to_repo_rel_posix(raw_f, repo_root)
            return (rel_f or default_rel_file), ln
    return default_rel_file, 1


def extract_legacy_win64_target(
    repo_root: Path,
    target_id: str,
    floor_override: Optional[int],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    short_target = TARGET_SHORT_NAME[target_id]
    opt_files = [Path(s) for s in verify_all.win64_opt_files(short_target, str(repo_root / "mt"))]

    records: List[Dict[str, Any]] = []
    per_module_counts: Dict[str, int] = {}
    collision_errors: List[str] = []
    rva_owners: Dict[int, Tuple[str, str]] = {}
    byte_ranges: List[Tuple[int, int, str, str]] = []

    for src_path in opt_files:
        rel_cpp = src_path.relative_to(repo_root).as_posix()
        mod_stem = src_path.stem
        detailed = verify_all.extract_opt_module_hooks_detailed(str(src_path))
        per_module_counts[src_path.name] = len(detailed)

        for site_name, rva, sig_bytes, raw_kind, site_loc, detail_err in detailed:
            kind = normalize_kind(raw_kind)
            rel_file, line_no = parse_loc_file_and_line(site_loc, rel_cpp, repo_root)
            inv_ok, inv_err = verify_all.validate_site_signature_invariant(
                src_path.name,
                site_name,
                rva,
                sig_bytes,
                kind,
                detail_error=detail_err,
                site_loc=site_loc,
            )
            rva_range_ok = isinstance(rva, int) and (verify_all.MIN_VALID_PE_RVA <= rva < verify_all.MAX_VALID_PE_RVA)
            status = "verified" if (inv_ok and detail_err is None and rva_range_ok and sig_bytes is not None) else "failed"
            diag = ""
            if status != "verified":
                diag = detail_err or inv_err or f"{rel_file}:{line_no}: invalid Win64 {kind} site '{site_name}'"

            if abi_verifier_common is not None and status == "verified" and sig_bytes is not None:
                try:
                    len_res = abi_verifier_common.validate_site_length_contract(
                        target_id,
                        kind,
                        len(sig_bytes),
                        len(sig_bytes),
                        patch_buf_len=len(sig_bytes) if kind == "patch" else None,
                    )
                    if isinstance(len_res, tuple) and len(len_res) >= 2 and not bool(len_res[0]):
                        status = "failed"
                        diag = str(len_res[1])
                except Exception as exc:
                    status = "failed"
                    diag = str(exc)

            if isinstance(rva, int) and rva_range_ok:
                if rva in rva_owners and rva_owners[rva][0] != mod_stem:
                    prev_mod, prev_site = rva_owners[rva]
                    c_msg = (
                        f"{rel_file}:{line_no}: RVA collision at 0x{rva:08x} between "
                        f"{mod_stem}:{site_name} and {prev_mod}:{prev_site}"
                    )
                    collision_errors.append(c_msg)
                    status = "failed"
                    diag = diag or c_msg
                else:
                    rva_owners.setdefault(rva, (mod_stem, site_name))

                span = len(sig_bytes) if (kind == "patch" and sig_bytes is not None) else 5
                r_end = rva + span
                for p_s, p_e, p_mod, p_site in byte_ranges:
                    if p_mod != mod_stem and rva < p_e and p_s < r_end and rva != p_s:
                        o_msg = (
                            f"{rel_file}:{line_no}: byte-range overlap [0x{rva:08x}, 0x{r_end:08x}) "
                            f"for {mod_stem}:{site_name} with {p_mod}:{p_site} [0x{p_s:08x}, 0x{p_e:08x})"
                        )
                        collision_errors.append(o_msg)
                        status = "failed"
                        diag = diag or o_msg
                byte_ranges.append((rva, r_end, mod_stem, site_name))

            sig_hex = sig_bytes.hex().lower() if isinstance(sig_bytes, (bytes, bytearray)) else None
            sig_len = len(sig_bytes) if isinstance(sig_bytes, (bytes, bytearray)) else None
            records.append(
                {
                    "target_id": target_id,
                    "module": mod_stem,
                    "file": rel_file,
                    "line": line_no,
                    "site_name": site_name,
                    "kind": kind,
                    "rva": rva if isinstance(rva, int) else None,
                    "rva_hex": format_rva_hex(rva if isinstance(rva, int) else None),
                    "expected_sig_hex": sig_hex,
                    "expected_sig_len": sig_len,
                    "passed_len": sig_len if status == "verified" else None,
                    "evidence_basis": "legacy_regex",
                    "status": status,
                    "diagnostic": diag,
                }
            )

    floor = floor_override if floor_override is not None else DEFAULT_TARGET_FLOORS[target_id]
    floor_errors: List[str] = []
    verified_count = sum(1 for r in records if r["status"] == "verified")
    if len(records) < floor or verified_count < floor:
        floor_errors.append(
            f"Target {target_id} legacy verified site count {verified_count} (total {len(records)}) < floor {floor}"
        )
    if floor_override is None:
        mod_floor_errs = verify_all.validate_target_site_count_floors(
            short_target, per_module_counts, len(records), quiet=True
        )
        if mod_floor_errs > 0:
            floor_errors.append(
                f"Target {target_id} failed per-module legacy site-count floor check ({mod_floor_errs} module error(s))"
            )

    records.sort(key=lambda r: (r["target_id"], r["module"], r["site_name"], r["kind"], r["rva"] or -1, r["line"]))
    summary = {
        "target_id": target_id,
        "floor": floor,
        "total_sites": len(records),
        "verified_sites": verified_count,
        "failed_sites": len(records) - verified_count,
        "collision_errors": collision_errors,
        "floor_errors": floor_errors,
        "module_counts": {normalize_module_stem(k): v for k, v in sorted(per_module_counts.items())},
    }
    return records, summary


def _find_macos_site_line(mod_paths: Sequence[str], site_name: str, repo_root: Path) -> Tuple[str, int]:
    needle = f'"{site_name}"'
    cpp_paths = sorted(mod_paths, key=lambda p: (0 if p.endswith(".cpp") else 1, p))
    for p in cpp_paths:
        try:
            lines = Path(p).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, ln in enumerate(lines, start=1):
            if needle in ln:
                return to_repo_rel_posix(p, repo_root), idx
    fallback = to_repo_rel_posix(cpp_paths[0], repo_root) if cpp_paths else "mt/src/macos"
    return fallback, 1


def extract_legacy_macos_target(
    repo_root: Path,
    floor_override: Optional[int],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    target_id = "macos_arm64_v462_9281"
    mac_dir = repo_root / "mt" / "src" / "macos"
    src_files: List[str] = []
    if mac_dir.is_dir():
        for ext in ("*.h", "*.hpp", "*.cpp"):
            src_files.extend(str(p) for p in sorted(mac_dir.glob(ext)))
        src_files.sort()

    modules, global_rvas, global_sigs = verify_macos.collect_macos_modules_and_globals(src_files)
    records: List[Dict[str, Any]] = []
    per_mod_counts: Dict[str, int] = {}
    collision_errors: List[str] = []
    module_parse_errors: List[str] = []
    rva_owners: Dict[int, Tuple[str, str]] = {}
    hook_ranges: List[Tuple[int, int, str, str]] = []

    for mod_name in sorted(modules.keys()):
        if mod_name in MACOS_CORE_INFRA_STEMS:
            continue
        mod_paths = modules[mod_name]
        default_cpp = next((p for p in mod_paths if p.endswith(".cpp")), mod_paths[0])
        default_rel = to_repo_rel_posix(default_cpp, repo_root)

        sites, parse_errs, err_msgs = verify_macos.extract_macos_module_hooks_detailed(
            mod_name, mod_paths, global_rvas, global_sigs, quiet=True
        )
        per_mod_counts[mod_name] = len(sites)
        unmatched_errs = list(err_msgs)

        for site_name, rva, sig_bytes, raw_kind in sorted(sites, key=lambda x: (x[1], x[0])):
            kind = normalize_kind(raw_kind)
            rel_file, line_no = _find_macos_site_line(mod_paths, site_name, repo_root)

            matched_err: Optional[str] = None
            for em in list(unmatched_errs):
                if f"'{site_name}'" in em or f'"{site_name}"' in em:
                    matched_err = em
                    unmatched_errs.remove(em)
                    loc_m = re.match(r"^([^:\s]+:\d+):", em.strip())
                    if loc_m:
                        rel_file, line_no = parse_loc_file_and_line(loc_m.group(1), default_rel, repo_root)
                    break

            aligned_ok = (rva & 3) == 0
            in_text = verify_macos.EXPECTED_TEXT_RVA_START <= rva < verify_macos.EXPECTED_TEXT_RVA_END
            sig_len_ok = verify_macos.validate_macos_site_signature_len(sig_bytes, kind)
            span = len(sig_bytes) if (kind == "patch" and sig_bytes is not None) else 4
            end_in_text = (rva + span) <= verify_macos.EXPECTED_TEXT_RVA_END

            status = (
                "verified"
                if (matched_err is None and aligned_ok and in_text and end_in_text and sig_len_ok and sig_bytes is not None)
                else "failed"
            )
            diag = ""
            if status != "verified":
                diag = matched_err or (
                    f"{rel_file}:{line_no}: macOS {kind} '{site_name}' @ 0x{rva:08x} failed invariant "
                    f"(aligned={aligned_ok}, in_text={in_text and end_in_text}, "
                    f"sig_len={len(sig_bytes) if sig_bytes is not None else None})"
                )

            if rva in rva_owners and rva_owners[rva] != (mod_name, site_name):
                p_mod, p_site = rva_owners[rva]
                c_msg = (
                    f"{rel_file}:{line_no}: RVA collision at 0x{rva:08x} between "
                    f"{mod_name}:{site_name} and {p_mod}:{p_site}"
                )
                collision_errors.append(c_msg)
                status = "failed"
                diag = diag or c_msg
            else:
                rva_owners[rva] = (mod_name, site_name)

            r_end = rva + span
            for p_s, p_e, p_mod, p_site in hook_ranges:
                if rva < p_e and p_s < r_end and rva != p_s:
                    o_msg = (
                        f"{rel_file}:{line_no}: 4B range overlap [0x{rva:08x}, 0x{r_end:08x}) "
                        f"for {mod_name}:{site_name} with {p_mod}:{p_site} [0x{p_s:08x}, 0x{p_e:08x})"
                    )
                    collision_errors.append(o_msg)
                    status = "failed"
                    diag = diag or o_msg
            hook_ranges.append((rva, r_end, mod_name, site_name))

            sig_hex = sig_bytes.hex().lower() if isinstance(sig_bytes, (bytes, bytearray)) else None
            sig_len = len(sig_bytes) if isinstance(sig_bytes, (bytes, bytearray)) else None
            records.append(
                {
                    "target_id": target_id,
                    "module": mod_name,
                    "file": rel_file,
                    "line": line_no,
                    "site_name": site_name,
                    "kind": kind,
                    "rva": rva,
                    "rva_hex": format_rva_hex(rva),
                    "expected_sig_hex": sig_hex,
                    "expected_sig_len": sig_len,
                    "passed_len": sig_len if status == "verified" else None,
                    "evidence_basis": "legacy_regex",
                    "status": status,
                    "diagnostic": diag,
                }
            )

        for idx_e, leftover in enumerate(unmatched_errs):
            loc_m = re.match(r"^([^:\s]+:\d+):", leftover.strip())
            e_file, e_line = (
                parse_loc_file_and_line(loc_m.group(1), default_rel, repo_root)
                if loc_m
                else (default_rel, 1)
            )
            nm_m = re.search(r"'([^']+)'", leftover)
            syn_name = nm_m.group(1) if nm_m else f"<legacy_parse_error_{idx_e}>"
            module_parse_errors.append(f"{e_file}:{e_line}: {leftover}")
            if not any(r["module"] == mod_name and r["site_name"] == syn_name for r in records):
                records.append(
                    {
                        "target_id": target_id,
                        "module": mod_name,
                        "file": e_file,
                        "line": e_line,
                        "site_name": syn_name,
                        "kind": "detour",
                        "rva": None,
                        "rva_hex": None,
                        "expected_sig_hex": None,
                        "expected_sig_len": None,
                        "passed_len": None,
                        "evidence_basis": "legacy_regex",
                        "status": "failed",
                        "diagnostic": leftover,
                    }
                )
        if parse_errs > 0 and not err_msgs:
            module_parse_errors.append(f"{default_rel}:1: legacy macOS extractor reported {parse_errs} parse error(s)")

    floor = floor_override if floor_override is not None else DEFAULT_TARGET_FLOORS[target_id]
    floor_errors: List[str] = []
    verified_count = sum(1 for r in records if r["status"] == "verified")
    if len(records) < floor or verified_count < floor:
        floor_errors.append(
            f"Target {target_id} legacy verified site count {verified_count} (total {len(records)}) < floor {floor}"
        )
    if floor_override is None:
        mod_floor_errs = verify_macos.validate_macos_site_count_floors(per_mod_counts, len(records), quiet=True)
        if mod_floor_errs > 0:
            floor_errors.append(
                f"Target {target_id} failed per-module legacy site-count floor check ({mod_floor_errs} module error(s))"
            )

    records.sort(key=lambda r: (r["target_id"], r["module"], r["site_name"], r["kind"], r["rva"] or -1, r["line"]))
    summary = {
        "target_id": target_id,
        "floor": floor,
        "total_sites": len(records),
        "verified_sites": verified_count,
        "failed_sites": len(records) - verified_count,
        "collision_errors": collision_errors,
        "module_parse_errors": module_parse_errors,
        "floor_errors": floor_errors,
        "module_counts": dict(sorted(per_mod_counts.items())),
    }
    return records, summary


def infer_target_from_rel_file(rel_file: str) -> str:
    norm = rel_file.replace("\\", "/")
    if "/macos/" in norm or norm.startswith("mt/src/macos/"):
        return "macos_arm64_v462_9281"
    if "/v314/" in norm or norm.startswith("mt/src/v314/"):
        return "win64_v314_b9c5"
    return "win64_v462_9281"


def normalize_clang_hook_site(raw: Dict[str, Any], repo_root: Path) -> Dict[str, Any]:
    raw_file = str(raw.get("file") or raw.get("call_file") or "")
    rel_file = to_repo_rel_posix(raw_file, repo_root)
    target_id = str(raw.get("target_id") or infer_target_from_rel_file(rel_file)).strip()
    mod_stem = normalize_module_stem(str(raw.get("module") or ""), rel_file)
    site_name = str(raw.get("site_name") or raw.get("name") or "<unnamed_site>").strip()
    kind = normalize_kind(str(raw.get("kind") or "detour"))

    line_val = raw.get("diagnostic_line") or raw.get("line") or raw.get("call_line") or 1
    call_line_val = raw.get("call_line") or raw.get("line") or line_val
    try:
        line_no = int(line_val)
    except (TypeError, ValueError):
        line_no = 1
    try:
        call_line_no = int(call_line_val)
    except (TypeError, ValueError):
        call_line_no = line_no

    rva = parse_rva_int(raw.get("rva"), raw.get("rva_hex"))
    sig_hex = normalize_sig_hex(
        raw.get("expected_sig_hex")
        if raw.get("expected_sig_hex") is not None
        else (raw.get("sig_hex") if raw.get("sig_hex") is not None else raw.get("expected_bytes_hex"))
    )
    raw_exp_len = raw.get("expected_sig_len")
    if isinstance(raw_exp_len, int) and not isinstance(raw_exp_len, bool):
        exp_sig_len: Optional[int] = raw_exp_len
    elif sig_hex is not None:
        exp_sig_len = len(sig_hex) // 2
    else:
        exp_sig_len = None

    raw_passed = (
        raw.get("passed_len")
        if raw.get("passed_len") is not None
        else (raw.get("sig_len") if raw.get("sig_len") is not None else raw.get("byte_len"))
    )
    passed_len: Optional[int] = (
        int(raw_passed) if isinstance(raw_passed, int) and not isinstance(raw_passed, bool) else None
    )
    if passed_len is None and target_id == "macos_arm64_v462_9281" and kind == "detour" and exp_sig_len == 12:
        if str(raw.get("status") or "").strip().lower() == "verified":
            passed_len = 12

    raw_status = str(raw.get("status") or "needs_review").strip().lower()
    if raw_status in ("verified", "ok", "passed"):
        status = "verified"
    elif raw_status in ("failed", "error", "invalid"):
        status = "failed"
    else:
        status = "needs_review"

    diag = str(
        raw.get("diagnostic")
        or raw.get("reason")
        or raw.get("message")
        or raw.get("detail")
        or ""
    ).strip()

    return {
        "target_id": target_id,
        "module": mod_stem,
        "file": rel_file,
        "line": line_no,
        "call_line": call_line_no,
        "site_name": site_name,
        "kind": kind,
        "rva": rva,
        "rva_hex": format_rva_hex(rva),
        "expected_sig_hex": sig_hex,
        "expected_sig_len": exp_sig_len,
        "passed_len": passed_len,
        "evidence_basis": str(raw.get("evidence_basis") or "clang_ast_cfg"),
        "status": status,
        "diagnostic": diag,
    }


def _count_or_len(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, list):
        return len(val)
    return 0


def run_clang_extractor(
    extractor_path: Path,
    cc_path: Path,
    repo_root: Path,
    resource_dir: Optional[Path],
    clang_json_out: Path,
) -> Tuple[int, Dict[str, Any], str, str]:
    cmd = [
        str(extractor_path),
        "--compile-commands",
        str(cc_path),
        "--repo-root",
        str(repo_root),
        "--json-out",
        str(clang_json_out),
    ]
    if resource_dir is not None:
        cmd.extend(["--resource-dir", str(resource_dir)])

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except OSError as exc:
        raise ReconciliationFatalError(f"Failed to launch mts_clang_extractor: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ReconciliationFatalError("mts_clang_extractor timed out after 600s.") from exc

    doc: Dict[str, Any] = {}
    if clang_json_out.is_file():
        try:
            loaded = json.loads(clang_json_out.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
        except (OSError, json.JSONDecodeError) as exc:
            if proc.returncode == 0:
                raise ReconciliationFatalError(
                    f"mts_clang_extractor exited 0 but wrote unreadable JSON '{clang_json_out.name}': {exc}"
                ) from exc
    elif proc.returncode == 0:
        raise ReconciliationFatalError(
            "mts_clang_extractor exited 0 without producing the requested --json-out report."
        )

    return proc.returncode, doc, proc.stdout or "", proc.stderr or ""


_RECORD_META_CONSTS_LOWER: Set[str] = {
    "minreadable",
    "minreadablesize",
    "knownexact",
    "knownexactsize",
    "hasknownexact",
    "hasknownexactsize",
    "alignment",
}


def _module_rel_cpp_for_target(target_id: str, mod_name: str, production_tus: Sequence[str]) -> str:
    if target_id == "macos_arm64_v462_9281":
        return f"mt/src/macos/{mod_name}.cpp"
    if target_id == "win64_v314_b9c5":
        return f"mt/src/v314/{mod_name}.cpp"
    # Consumers are identified by stem. A nested TU must participate in the
    # same field and function checks as a file directly under mt/src.
    direct = f"mt/src/{mod_name}.cpp"
    matches = [rel for rel in production_tus if rel == direct or
               (rel.startswith("mt/src/render_v2/") and rel.endswith(f"/{mod_name}.cpp"))]
    if len(matches) > 1:
        raise ReconciliationFatalError(f"Ambiguous production consumer {mod_name!r}: {matches}")
    return matches[0] if matches else direct


def _extract_layout_base_cpp(item: Dict[str, Any]) -> Tuple[str, str]:
    joined = " ".join(
        str(item.get(k) or "")
        for k in (
            "qualified_name",
            "symbol",
            "decl",
            "layout_struct",
            "layout_cpp_name",
            "layout_name",
            "layout",
            "record_cpp_name",
            "cpp_name",
            "semantic_id",
            "member_name",
            "member",
            "field",
            "field_name",
            "constant_name",
            "name",
        )
    )
    layout_name = str(
        item.get("layout_cpp_name")
        or item.get("layout_struct")
        or item.get("layout_name")
        or item.get("record_cpp_name")
        or item.get("layout")
        or ""
    ).strip()
    if not layout_name:
        sem_raw = str(item.get("semantic_id") or "").strip()
        if "." in sem_raw:
            layout_name = sem_raw.rsplit(".", 1)[-1]
    if not layout_name:
        m_lay = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*Layout)\b", joined)
        if m_lay:
            layout_name = m_lay.group(1)
    if layout_name.endswith("Layout"):
        base_cpp = layout_name[: -len("Layout")]
    else:
        base_cpp = layout_name
    return base_cpp, joined


def _extract_layout_field_tag(
    item: Dict[str, Any],
    rec_spec: Optional[validate_abi.RecordSpec] = None,
) -> Tuple[str, Optional[str]]:
    """
    Identify `(layout_cpp_name, field_semantic_name)` from a `sdk_layout_usages` entry.
    Handles `CPdxArrayHeaderLayout::kDataOffset`, multi-word snake_case generated fields,
    and preserves unknown field names verbatim so consumer contract reconciliation fails closed.
    """
    base_cpp, joined = _extract_layout_base_cpp(item)

    exact_names: Set[str] = set()
    lower_to_canonical: Dict[str, str] = {}
    member_to_canonical: Dict[str, str] = {}
    if rec_spec is not None:
        for fld in rec_spec.fields:
            exact_names.add(fld.name)
            lower_to_canonical[fld.name.lower()] = fld.name
            lower_to_canonical[fld.pascal_name.lower()] = fld.name
            for suffix in ("Offset", "Size", "CanRead", "CanWrite", ""):
                member_to_canonical[f"k{fld.pascal_name}{suffix}"] = fld.name

    raw_field = str(item.get("field") or item.get("field_name") or "").strip()
    if raw_field:
        if rec_spec is not None:
            if raw_field in exact_names:
                return base_cpp, raw_field
            if raw_field.lower() in lower_to_canonical:
                return base_cpp, lower_to_canonical[raw_field.lower()]
            return base_cpp, raw_field
        if raw_field.lower() in ("data", "capacity", "size"):
            return base_cpp, raw_field.lower()
        return base_cpp, raw_field

    raw_member = str(item.get("member_name") or item.get("member") or item.get("constant_name") or "").strip()
    if rec_spec is not None and raw_member in member_to_canonical:
        return base_cpp, member_to_canonical[raw_member]

    for m_const in re.finditer(r"\bk([A-Z][A-Za-z0-9]*?)(?:Offset|Size|CanRead|CanWrite)?\b", joined):
        stem = m_const.group(1)
        stem_low = stem.lower()
        if stem_low in _RECORD_META_CONSTS_LOWER:
            continue
        if rec_spec is not None and stem_low in lower_to_canonical:
            return base_cpp, lower_to_canonical[stem_low]
        if stem_low in ("data", "capacity", "size"):
            return base_cpp, stem_low
        if stem_low:
            return base_cpp, stem_low
    return base_cpp, None


def run_independent_binary_checks(
    platform: str,
    v462_exe: Optional[str],
    v314_exe: Optional[str],
    macos_bin: Optional[str],
    win64_dll: Optional[str],
    macos_dylib: Optional[str],
    sanitizer: PathSanitizer,
) -> Dict[str, Any]:
    checks: Dict[str, Any] = {}
    any_provided = False
    any_failed = False

    def _run_bin_cmd(key: str, raw_path: Optional[str], script: Path, extra_args: List[str]) -> None:
        nonlocal any_provided, any_failed
        if not raw_path:
            checks[key] = {"provided": False, "status": "not_provided"}
            return
        any_provided = True
        p = Path(raw_path)
        if not p.is_file():
            any_failed = True
            checks[key] = {
                "provided": True,
                "file_name": p.name,
                "status": "failed",
                "exit_code": 2,
                "diagnostic": f"Binary file not found: {p.name}",
            }
            return
        proc = subprocess.run(
            [sys.executable, "-B", str(script), *extra_args],
            cwd=str(DEFAULT_REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        ok = proc.returncode == 0
        if not ok:
            any_failed = True
        combined_lines = [
            sanitizer.sanitize_str(ln.strip())
            for ln in ((proc.stdout or "") + "\n" + (proc.stderr or "")).splitlines()
            if ln.strip()
        ]
        checks[key] = {
            "provided": True,
            "file_name": p.name,
            "sha256": sha256_file(p),
            "status": "passed" if ok else "failed",
            "exit_code": proc.returncode,
            "summary_tail": combined_lines[-15:],
        }

    _run_bin_cmd(
        "win64_v462_exe",
        v462_exe,
        MT_DIR / "verify_all.py",
        ["--exe-only", "--target", "4.6.2", "--exe", v462_exe or ""],
    )
    _run_bin_cmd(
        "win64_v314_exe",
        v314_exe,
        MT_DIR / "verify_all.py",
        ["--exe-only", "--target", "3.14", "--exe", v314_exe or ""],
    )
    _run_bin_cmd(
        "win64_dll",
        win64_dll,
        MT_DIR / "verify_all.py",
        ["--dll-only", "--dll", win64_dll or ""],
    )
    _run_bin_cmd(
        "macos_arm64_v462_bin",
        macos_bin,
        MT_DIR / "verify_macos.py",
        ["--stellaris-bin", macos_bin or ""],
    )
    _run_bin_cmd(
        "macos_arm64_dylib",
        macos_dylib,
        MT_DIR / "verify_macos.py",
        ["--dylib-only", "--dylib", macos_dylib or ""],
    )

    return {
        "performed": any_provided,
        "platform": platform,
        "overall_status": ("failed" if any_failed else "passed") if any_provided else "not_provided",
        "checks": checks,
    }


def render_reconciliation_markdown(
    diff_doc: Dict[str, Any],
    bin_doc: Dict[str, Any],
) -> str:
    lines: List[str] = []
    status_badge = "PASSED" if diff_doc["overall_status"] == "passed" else "FAILED"
    lines.append(f"# Phase 1.5 Dual-Track Verifier Reconciliation Report ({diff_doc['platform']}) — {status_badge}")
    lines.append("")
    tool = diff_doc["tool_info"]
    lines.append("## 1. Tool & Mode Summary")
    lines.append("")
    lines.append(f"- **Platform**: `{diff_doc['platform']}`")
    lines.append(f"- **Mandatory Enforcement (`--enforce-mandatory`)**: `{diff_doc['enforce_mandatory']}`")
    lines.append(
        f"- **Clang AST/CFG Extractor**: `{tool.get('name', 'mts_clang_extractor')}` "
        f"(Clang `{tool.get('clang_version', 'unknown')}`, LLVM `{tool.get('llvm_version', 'unknown')}`, "
        f"exit `{tool.get('exit_code', -1)}`)"
    )
    lines.append(f"- **Overall Reconciliation Status**: `{diff_doc['overall_status']}`")
    lines.append(f"- **Blocking Issues**: `{diff_doc['blocking_issue_count']}`")
    lines.append(f"- **Documented Expected Scope Dispositions**: `{diff_doc['resolved_expected_count']}`")
    lines.append("")

    cdb = diff_doc["compile_database_audit"]
    lines.append("## 2. Compilation Database & Translation Unit Coverage")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    lines.append(f"| Total `compile_commands.json` entries | `{cdb['total_entries']}` |")
    lines.append(f"| Expected production `.cpp` TUs on disk | `{cdb['expected_production_tu_count']}` |")
    lines.append(f"| Selected production TUs | `{cdb['selected_production_tus']}` |")
    lines.append(f"| Analyzed OK TUs | `{cdb['analyzed_ok_tus']}` |")
    lines.append(f"| Failed TUs (`Error` / `RecoveryExpr`) | `{cdb['failed_tus']}` |")
    lines.append(f"| Missing expected TUs | `{len(cdb['missing_expected_tus'])}` |")
    lines.append(f"| Excluded non-plugin entries | `{len(cdb['excluded_entries'])}` |")
    lines.append("")

    if cdb["excluded_reason_counts"]:
        lines.append("### Excluded Compilation Database Entries by Reason")
        lines.append("")
        lines.append("| Exclusion Reason | Count |")
        lines.append("|---|---|")
        for rsn, cnt in sorted(cdb["excluded_reason_counts"].items()):
            lines.append(f"| `{rsn}` | `{cnt}` |")
        lines.append("")

    lines.append("## 3. Hook & Code-Patch Dual-Track Reconciliation")
    lines.append("")
    lines.append(
        "| Target ID | Floor | Legacy Verified | Clang Verified | Matched | Clang Only | Legacy Only | "
        "Value Conflicts | Clang Failed | Clang Needs Review | Uncovered Rows |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for tgt_id, ts in sorted(diff_doc["hook_patch_reconciliation"]["per_target"].items()):
        lines.append(
            f"| `{tgt_id}` | `{ts['floor']}` | `{ts['legacy_verified']}/{ts['legacy_total']}` | "
            f"`{ts['clang_verified']}/{ts['clang_total']}` | `{ts['matched_count']}` | "
            f"`{ts['clang_only_count']}` | `{ts['legacy_only_count']}` | `{ts['value_conflict_count']}` | "
            f"`{ts['clang_failed_count']}` | `{ts['clang_needs_review_count']}` | `{ts['uncovered_table_row_count']}` |"
        )
    lines.append("")

    discs = diff_doc["hook_patch_reconciliation"]["discrepancies"]
    abi_discs = diff_doc["abi_and_sdk_offset_reconciliation"]["discrepancies"]
    all_discs = discs + abi_discs
    lines.append("## 4. Itemized Discrepancies & Dispositions")
    lines.append("")
    if not all_discs:
        lines.append("Zero hook/patch, ABI layout consumer, or SDK typed-offset discrepancies detected.")
        lines.append("")
    else:
        lines.append("| Location | Category | Target / Scope | Actual | Expected | Evidence Basis | Disposition |")
        lines.append("|---|---|---|---|---|---|---|")
        for d in all_discs:
            loc = d.get("location", "<unknown>")
            cat = d.get("category", "")
            scope = f"{d.get('target_id', '')}:{d.get('module', '')}:{d.get('site_name', '')}".strip(":")
            act = str(d.get("actual_value", "")).replace("|", "\\|").replace("\n", " ")
            exp = str(d.get("expected_value", "")).replace("|", "\\|").replace("\n", " ")
            ev = d.get("evidence_basis", "")
            disp = d.get("disposition", "")
            lines.append(f"| `{loc}` | `{cat}` | `{scope}` | `{act}` | `{exp}` | `{ev}` | `{disp}` |")
        lines.append("")

    abi_sec = diff_doc["abi_and_sdk_offset_reconciliation"]
    lines.append("## 5. ABI Manifest & SDK Typed-Offset Reconciliation")
    lines.append("")
    lines.append(f"- **ABI Manifest Validation**: `{abi_sec['abi_validation_status']}`")
    lines.append(
        f"- **Generated SDK Layout Usages (`sdk_layout_usages`)**: `{abi_sec['sdk_layout_usage_count']}` "
        f"(verified consumers: `{', '.join(abi_sec['verified_layout_consumers']) or 'none'}`)"
    )
    lines.append(
        f"- **Handwritten SDK Offsets (`handwritten_sdk_offsets`)**: `{abi_sec['handwritten_sdk_offset_count']}` "
        f"(approved deferred matches: `{abi_sec['approved_handwritten_sdk_offset_count']}`)"
    )
    lines.append(
        f"- **Raw-Offset Access Inventory (`raw_offset_accesses`)**: "
        f"reads=`{abi_sec['raw_access_counts'].get('read', 0)}`, "
        f"writes=`{abi_sec['raw_access_counts'].get('write', 0)}`, "
        f"address_escape_unknown=`{abi_sec['raw_access_counts'].get('address_escape_unknown', 0)}`"
    )
    lines.append("")

    lines.append("## 6. Source Verification vs Real Binary Verification")
    lines.append("")
    lines.append(f"- **Source-Only Dual-Track Verification**: `{bin_doc['source_verification']['status']}`")
    lines.append(
        f"- **Independent Real-Binary Verification**: `{bin_doc['real_binary_verification']['overall_status']}` "
        f"(performed=`{bin_doc['real_binary_verification']['performed']}`)"
    )
    lines.append("")

    probes_sec = diff_doc.get("llvm_probes_observational")
    if isinstance(probes_sec, dict) and probes_sec.get("present") is True:
        lines.append("## 7. LLVM Observational Probe (`ExprMutationAnalyzer`, Non-Gating)")
        lines.append("")
        lines.append(
            f"- **Mode**: `{probes_sec.get('mode', '')}` (`gating={probes_sec.get('gating', False)}`)"
        )
        lines.append(
            f"- **Installer Functions Analyzed**: `{probes_sec.get('ema_analyzed_functions', 0)}` | "
            f"**Mutation Hints Recorded**: `{probes_sec.get('ema_mutation_hint_count', 0)}`"
        )
        lines.append("")
    return "\n".join(lines) + "\n"


def execute_reconciliation(args: argparse.Namespace) -> int:
    platform = normalize_platform(args.platform)
    repo_root = Path(args.repo_root).resolve()
    abi_dir = Path(args.abi_dir).resolve() if args.abi_dir else (repo_root / "mt" / "abi")
    baseline_path = Path(args.census_baseline).resolve() if args.census_baseline else (abi_dir / "census_baseline.json")
    cc_path = Path(args.compile_commands).resolve()
    extractor_path = Path(args.clang_extractor).resolve()
    resource_dir = Path(args.resource_dir).resolve() if args.resource_dir else None
    out_dir = validate_safe_output_dir(Path(args.out_dir), repo_root=repo_root, abi_dir=abi_dir)

    if resource_dir is not None and not resource_dir.is_dir():
        raise ReconciliationFatalError(f"--resource-dir directory does not exist: {resource_dir.name}")

    default_targets = PLATFORM_TARGETS[platform]
    if args.targets:
        requested_targets = tuple(t.strip() for t in args.targets.split(",") if t.strip())
        if not requested_targets:
            raise ReconciliationFatalError("--targets cannot be empty.")
        invalid_t = [t for t in requested_targets if t not in default_targets]
        if invalid_t:
            raise ReconciliationFatalError(
                f"--targets {invalid_t} invalid for platform '{platform}' (allowed: {list(default_targets)})."
            )
        active_targets: Tuple[str, ...] = requested_targets
    else:
        active_targets = default_targets

    floor_override: Optional[int] = args.min_site_floor
    if floor_override is not None and floor_override < 1:
        raise ReconciliationFatalError(
            f"--min-site-floor must be >= 1 (empty mandatory hook/patch set is strictly forbidden; got {floor_override})."
        )

    # 1. Fail-closed validation of compile_commands.json and mts_clang_extractor binary
    cc_entries = validate_compile_commands_file(cc_path)
    tool_meta = verify_and_probe_clang_extractor(extractor_path)

    sanitizer = PathSanitizer(
        repo_root,
        extra_dirs=(
            ("<out_dir>", out_dir),
            ("<compile_db_dir>", cc_path.parent),
            ("<extractor_dir>", extractor_path.parent),
        ),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    raw_clang_tmp = out_dir / ".clang_ast_raw.tmp.json"
    try:
        extractor_rc, clang_raw_doc, clang_stdout, clang_stderr = run_clang_extractor(
            extractor_path=extractor_path,
            cc_path=cc_path,
            repo_root=repo_root,
            resource_dir=resource_dir,
            clang_json_out=raw_clang_tmp,
        )
    finally:
        if raw_clang_tmp.is_file():
            try:
                raw_clang_tmp.unlink()
            except OSError:
                pass

    # 2. Load and validate ABI manifests (read-only)
    abi_errors: List[str] = []
    abi_db: Optional[validate_abi.AbiDatabase] = None
    abi_manifest_summary: Dict[str, Any] = {}
    try:
        abi_db = validate_abi.load_and_validate_abi(abi_dir, src_dir=repo_root / "mt" / "src")
        for tid, tspec in sorted(abi_db.targets.items()):
            rec_vals = list(tspec.records.values()) if isinstance(tspec.records, dict) else list(tspec.records)
            verified_layouts = [r.semantic_id for r in rec_vals if r.status == "verified"]
            consumers_map = {r.semantic_id: list(r.consumers) for r in rec_vals}
            cand_consumers_map = {r.semantic_id: list(r.candidate_consumers) for r in rec_vals}
            contracts_map = {
                r.semantic_id: {m: cs.to_dict() for m, cs in sorted(r.consumer_contracts.items())}
                for r in rec_vals
                if r.consumer_contracts
            }
            abi_manifest_summary[tid] = {
                "target_id": tid,
                "platform": tspec.platform,
                "arch": tspec.arch,
                "display_version": tspec.display_version,
                "build_tag": tspec.build_tag,
                "verified_layout_records": verified_layouts,
                "consumers_by_record": consumers_map,
                "consumer_contracts_by_record": contracts_map,
                "candidate_consumers_by_record": cand_consumers_map,
            }
    except validate_abi.AbiValidationError as exc:
        abi_errors.extend(sanitizer.sanitize_str(e) for e in exc.errors)
    except Exception as exc:
        abi_errors.append(sanitizer.sanitize_str(str(exc)))

    if abi_verifier_common is not None and not abi_errors:
        for tid in active_targets:
            # In hermetic minimal fixtures lacking opt_s6_render.cpp, only require CPdxArrayHeader when opt_s6_render exists
            if tid == "win64_v462_9281" and not (repo_root / "mt" / "src" / "opt_s6_render.cpp").is_file():
                continue
            try:
                abi_verifier_common.load_required_target_spec(
                    tid, abi_dir=abi_dir, src_dir=repo_root / "mt" / "src"
                )
            except Exception as exc:
                abi_errors.append(sanitizer.sanitize_str(str(exc)))

    # 3. Run Legacy Extractors (`verify_all.py` / `verify_macos.py` + `audit_raw_offsets.py`)
    legacy_sites: List[Dict[str, Any]] = []
    legacy_per_target: Dict[str, Any] = {}
    for tid in active_targets:
        if tid in ("win64_v462_9281", "win64_v314_b9c5"):
            t_sites, t_sum = extract_legacy_win64_target(repo_root, tid, floor_override)
        else:
            t_sites, t_sum = extract_legacy_macos_target(repo_root, floor_override)
        legacy_sites.extend(t_sites)
        legacy_per_target[tid] = t_sum

    census_scan = audit_raw_offsets.scan_codebase(repo_root)
    baseline_doc: Dict[str, Any] = {}
    legacy_baseline_errors: List[str] = []
    if baseline_path.is_file():
        try:
            loaded_base = json.loads(baseline_path.read_text(encoding="utf-8"))
            if isinstance(loaded_base, dict):
                baseline_doc = loaded_base
                legacy_baseline_errors = [
                    sanitizer.sanitize_str(e)
                    for e in audit_raw_offsets.check_against_baseline(census_scan, baseline_doc)
                ]
            else:
                legacy_baseline_errors.append("census_baseline.json root is not a JSON object")
        except (OSError, json.JSONDecodeError) as exc:
            legacy_baseline_errors.append(f"Failed to load census_baseline.json: {exc}")
    else:
        legacy_baseline_errors.append(f"Missing required census baseline file: {to_repo_rel_posix(str(baseline_path), repo_root)}")

    legacy_sdk_defs: List[Dict[str, Any]] = []
    for rel_f, frep in sorted(census_scan["file_reports"].items()):
        for s_item in frep.get("sdk_typed_unit_defs", []):
            legacy_sdk_defs.append(
                {
                    "file": rel_f,
                    "line": s_item["line"],
                    "function": s_item.get("scope") or (s_item.get("function") or "<file>"),
                    "name": s_item["name"],
                    "unit_type": s_item.get("unit_type") or s_item.get("unit"),
                    "int_value": s_item.get("int_value"),
                    "hex_value": s_item.get("hex_value"),
                    "fingerprint": s_item.get("fingerprint"),
                }
            )

    legacy_report_doc = {
        "schema_version": SCHEMA_VERSION,
        "platform": platform,
        "active_targets": list(active_targets),
        "abi_validation_errors": abi_errors,
        "abi_manifest_summary": abi_manifest_summary,
        "per_target_summary": legacy_per_target,
        "hook_patch_sites": legacy_sites,
        "offset_census_summary": {
            "grand_totals": census_scan["grand_totals"],
            "by_target": census_scan["target_totals"],
            "sdk_typed_unit_defs": legacy_sdk_defs,
            "deferred_typed_offsets": baseline_doc.get("deferred_typed_offsets", []),
            "enforced_scopes": baseline_doc.get("enforced_scopes", []),
            "legacy_baseline_errors": legacy_baseline_errors,
        },
    }

    # 4. Normalize Clang AST/CFG report & audit compile_commands TU completeness
    clang_tool_field = clang_raw_doc.get("tool")
    if isinstance(clang_tool_field, dict):
        merged_tool_info = {
            "name": str(clang_tool_field.get("name") or tool_meta["name"]),
            "clang_version": str(clang_tool_field.get("clang_version") or tool_meta["clang_version"]),
            "llvm_version": str(clang_tool_field.get("llvm_version") or tool_meta["llvm_version"]),
            "binary_sha256": tool_meta["binary_sha256"],
            "exit_code": extractor_rc,
        }
    else:
        merged_tool_info = {
            **tool_meta,
            "exit_code": extractor_rc,
        }

    raw_cdb = clang_raw_doc.get("compile_database") if isinstance(clang_raw_doc.get("compile_database"), dict) else {}
    tu_results_raw = raw_cdb.get("tu_results") if isinstance(raw_cdb.get("tu_results"), list) else []
    excluded_raw = raw_cdb.get("excluded_entries") if isinstance(raw_cdb.get("excluded_entries"), list) else []

    analyzed_tu_by_rel: Dict[str, Dict[str, Any]] = {}
    failed_tu_records: List[Dict[str, Any]] = []
    for tu in tu_results_raw:
        if not isinstance(tu, dict):
            continue
        rel_tu = to_repo_rel_posix(str(tu.get("file") or ""), repo_root)
        tu_status = str(tu.get("status") or "ok").strip().lower()
        rec_cnt = int(tu.get("recovery_expr_count") or 0)
        norm_tu = {
            **tu,
            "file": rel_tu,
            "status": tu_status,
            "recovery_expr_count": rec_cnt,
        }
        analyzed_tu_by_rel[rel_tu] = norm_tu
        if tu_status not in ("ok", "passed", "verified") or rec_cnt > 0:
            failed_tu_records.append(norm_tu)

    expected_tus = discover_expected_production_tus(repo_root, platform, active_targets)
    missing_expected_tus = [t for t in expected_tus if t not in analyzed_tu_by_rel]

    excluded_reason_counts: Counter[str] = Counter()
    normalized_excluded: List[Dict[str, Any]] = []
    for ex in excluded_raw:
        if isinstance(ex, dict):
            rsn = str(ex.get("reason") or "unspecified")
            excluded_reason_counts[rsn] += 1
            normalized_excluded.append(
                {
                    "file": to_repo_rel_posix(str(ex.get("file") or ""), repo_root),
                    "reason": rsn,
                }
            )

    failed_tus_count = max(_count_or_len(raw_cdb.get("failed_tus")), len(failed_tu_records))
    if extractor_rc != 0 and failed_tus_count == 0:
        failed_tus_count = 1

    cdb_blocking_failures: List[str] = []
    if extractor_rc != 0:
        err_snip = sanitizer.sanitize_str((clang_stderr or clang_stdout).strip())
        cdb_blocking_failures.append(
            f"mts_clang_extractor exited with non-zero code {extractor_rc}"
            + (f": {err_snip[:400]}" if err_snip else "")
        )
    for ftu in failed_tu_records:
        diags = ftu.get("diagnostics") or ftu.get("errors") or []
        first_d = sanitizer.sanitize_str(str(diags[0])) if isinstance(diags, list) and diags else "TU parse/RecoveryExpr failure"
        cdb_blocking_failures.append(
            f"{ftu['file']}:1: production TU failed Clang AST parse (status={ftu['status']}, "
            f"recovery_expr={ftu['recovery_expr_count']}): {first_d}"
        )
    for mtu in missing_expected_tus:
        cdb_blocking_failures.append(
            f"{mtu}:1: expected production TU on disk is missing from compile_commands.json analysis"
        )

    compile_db_audit = {
        "total_entries": int(raw_cdb.get("total_entries") or len(cc_entries)),
        "expected_production_tu_count": len(expected_tus),
        "selected_production_tus": _count_or_len(raw_cdb.get("selected_production_tus")) or len(analyzed_tu_by_rel),
        "analyzed_ok_tus": _count_or_len(raw_cdb.get("analyzed_ok_tus"))
        or sum(1 for t in analyzed_tu_by_rel.values() if t["status"] in ("ok", "passed", "verified") and t["recovery_expr_count"] == 0),
        "failed_tus": failed_tus_count,
        "missing_expected_tus": missing_expected_tus,
        "excluded_entries": normalized_excluded,
        "excluded_reason_counts": dict(sorted(excluded_reason_counts.items())),
        "blocking_failures": cdb_blocking_failures,
    }

    def _is_nonneg_int(v: Any) -> bool:
        return isinstance(v, int) and not isinstance(v, bool) and v >= 0

    raw_llvm_probes_val = clang_raw_doc.get("llvm_probes")
    llvm_probes_summary: Optional[Dict[str, Any]] = None
    clang_llvm_probes_out: Optional[Dict[str, Any]] = None
    if (
        isinstance(raw_llvm_probes_val, dict)
        and isinstance(raw_llvm_probes_val.get("ema_mutation_hints"), list)
        and _is_nonneg_int(raw_llvm_probes_val.get("ema_analyzed_functions"))
        and isinstance(raw_llvm_probes_val.get("mode"), str)
        and isinstance(raw_llvm_probes_val.get("gating"), bool)
        and (
            "ema_mutation_hint_count" not in raw_llvm_probes_val
            or (
                _is_nonneg_int(raw_llvm_probes_val.get("ema_mutation_hint_count"))
                and raw_llvm_probes_val["ema_mutation_hint_count"] == len(raw_llvm_probes_val["ema_mutation_hints"])
            )
        )
    ):
        raw_ema_hints = [h for h in raw_llvm_probes_val["ema_mutation_hints"] if isinstance(h, dict)]
        if len(raw_ema_hints) == len(raw_llvm_probes_val["ema_mutation_hints"]):
            llvm_probes_summary = {
                "present": True,
                "mode": raw_llvm_probes_val["mode"],
                "gating": raw_llvm_probes_val["gating"],
                "ema_analyzed_functions": raw_llvm_probes_val["ema_analyzed_functions"],
                "ema_mutation_hint_count": len(raw_ema_hints),
            }
            clang_llvm_probes_out = {
                **llvm_probes_summary,
                "ema_mutation_hints": raw_ema_hints,
            }

    clang_report_out_doc = {
        "schema_version": int(clang_raw_doc.get("schema_version") or SCHEMA_VERSION),
        "tool": merged_tool_info,
        "compile_database": raw_cdb,
        "hook_patch_sites": clang_raw_doc.get("hook_patch_sites", []),
        "table_declarations": clang_raw_doc.get("table_declarations", []),
        "sdk_layout_usages": clang_raw_doc.get("sdk_layout_usages", []),
        "handwritten_sdk_offsets": clang_raw_doc.get("handwritten_sdk_offsets", []),
        "raw_offset_accesses": clang_raw_doc.get("raw_offset_accesses", []),
        "llvm_probes": clang_llvm_probes_out,
    }

    # 5. Reconcile Hook & Code-Patch Sites + Table Declarations per `(target_id, module, site_name, kind)`
    raw_clang_sites = clang_raw_doc.get("hook_patch_sites")
    clang_sites_all = [
        normalize_clang_hook_site(s, repo_root)
        for s in (raw_clang_sites if isinstance(raw_clang_sites, list) else [])
        if isinstance(s, dict)
    ]
    clang_sites = [s for s in clang_sites_all if s["target_id"] in active_targets]
    clang_sites.sort(key=lambda r: (r["target_id"], r["module"], r["site_name"], r["kind"], r["rva"] or -1, r["line"]))

    SiteKey = Tuple[str, str, str, str]
    leg_by_key: Dict[SiteKey, List[Dict[str, Any]]] = defaultdict(list)
    clg_by_key: Dict[SiteKey, List[Dict[str, Any]]] = defaultdict(list)
    for s in legacy_sites:
        leg_by_key[(s["target_id"], s["module"], s["site_name"], s["kind"])].append(s)
    for s in clang_sites:
        clg_by_key[(s["target_id"], s["module"], s["site_name"], s["kind"])].append(s)

    matched_records: List[Dict[str, Any]] = []
    clang_only_records: List[Dict[str, Any]] = []
    legacy_only_records: List[Dict[str, Any]] = []
    value_conflict_records: List[Dict[str, Any]] = []
    clang_needs_review_records: List[Dict[str, Any]] = []
    hook_discrepancies: List[Dict[str, Any]] = []

    def _collapse_same_key_records(items: List[Dict[str, Any]], track_label: str) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        if len(items) == 1:
            return items[0], None
        first = items[0]
        distinct_tuples = {
            (it["rva"], it["expected_sig_hex"], it["passed_len"], it["status"])
            for it in items
        }
        if len(distinct_tuples) > 1:
            conflict = {
                "category": "value_conflict",
                "target_id": first["target_id"],
                "module": first["module"],
                "site_name": first["site_name"],
                "kind": first["kind"],
                "location": f"{items[-1]['file']}:{items[-1]['line']}",
                "actual_value": [
                    {
                        "line": it["line"],
                        "rva_hex": it["rva_hex"],
                        "expected_sig_hex": it["expected_sig_hex"],
                        "passed_len": it["passed_len"],
                        "status": it["status"],
                    }
                    for it in items
                ],
                "expected_value": "unique single definition per (target_id, module, site_name, kind)",
                "evidence_basis": f"{track_label}_duplicate_site_conflict",
                "disposition": "blocking_conflict",
                "explanation": f"Multiple conflicting records emitted within {track_label} track for the same site key.",
            }
            # Prefer non-verified record if present so status failure is never masked
            non_ver = next((it for it in items if it["status"] != "verified"), first)
            return non_ver, conflict
        return first, None

    all_keys = sorted(set(leg_by_key.keys()) | set(clg_by_key.keys()))
    for key in all_keys:
        tid, mod, sname, knd = key
        l_list = leg_by_key.get(key, [])
        c_list = clg_by_key.get(key, [])

        leg: Optional[Dict[str, Any]] = None
        clg: Optional[Dict[str, Any]] = None
        if l_list:
            leg, l_dup_err = _collapse_same_key_records(l_list, "legacy")
            if l_dup_err is not None:
                value_conflict_records.append(l_dup_err)
                hook_discrepancies.append(l_dup_err)
        if c_list:
            clg, c_dup_err = _collapse_same_key_records(c_list, "clang_ast")
            if c_dup_err is not None:
                value_conflict_records.append(c_dup_err)
                hook_discrepancies.append(c_dup_err)

        if clg is not None and clg["status"] == "failed":
            c_loc = f"{clg['file']}:{clg['line']}"
            fail_rec = {
                "category": "clang_failed",
                "target_id": tid,
                "module": mod,
                "site_name": sname,
                "kind": knd,
                "location": c_loc,
                "actual_value": {
                    "clang_status": "failed",
                    "legacy_status": leg["status"] if leg is not None else "missing",
                    "rva_hex": clg["rva_hex"],
                    "expected_sig_len": clg["expected_sig_len"],
                    "passed_len": clg["passed_len"],
                    "diagnostic": clg["diagnostic"],
                },
                "expected_value": "verified hook/patch site meeting platform signature & length contract",
                "evidence_basis": clg["evidence_basis"],
                "disposition": "blocking_failure",
                "explanation": clg["diagnostic"] or "Clang AST/CFG semantic verification failed for this site.",
            }
            if leg is None:
                clang_only_records.append(fail_rec)
            hook_discrepancies.append(fail_rec)
            continue

        if clg is not None and clg["status"] == "needs_review":
            c_loc = f"{clg['file']}:{clg['line']}"
            nr_rec = {
                "category": "clang_needs_review",
                "target_id": tid,
                "module": mod,
                "site_name": sname,
                "kind": knd,
                "location": c_loc,
                "actual_value": {
                    "clang_status": "needs_review",
                    "legacy_status": leg["status"] if leg is not None else "missing",
                    "diagnostic": clg["diagnostic"],
                },
                "expected_value": "provably constant unmutated call-site arguments",
                "evidence_basis": clg["evidence_basis"],
                "disposition": "blocking_needs_review",
                "explanation": clg["diagnostic"] or "Clang CFG could not prove call-site argument invariance; mandatory check blocked.",
            }
            if leg is None:
                clang_only_records.append(nr_rec)
            clang_needs_review_records.append(nr_rec)
            hook_discrepancies.append(nr_rec)
            continue

        if clg is not None and leg is None:
            c_loc = f"{clg['file']}:{clg['line']}"
            rec = {
                "category": "clang_only",
                "target_id": tid,
                "module": mod,
                "site_name": sname,
                "kind": knd,
                "location": c_loc,
                "actual_value": {
                    "status": clg["status"],
                    "rva_hex": clg["rva_hex"],
                    "expected_sig_len": clg["expected_sig_len"],
                    "passed_len": clg["passed_len"],
                    "diagnostic": clg["diagnostic"],
                },
                "expected_value": "matching legacy record",
                "evidence_basis": clg["evidence_basis"],
                "disposition": "blocking_conflict",
                "explanation": clg["diagnostic"] or "Site discovered by Clang AST/CFG extractor but missing from legacy extractor.",
            }
            clang_only_records.append(rec)
            hook_discrepancies.append(rec)
            continue

        if leg is not None and clg is None:
            l_loc = f"{leg['file']}:{leg['line']}"
            rec = {
                "category": "legacy_only",
                "target_id": tid,
                "module": mod,
                "site_name": sname,
                "kind": knd,
                "location": l_loc,
                "actual_value": "missing in Clang AST report",
                "expected_value": {
                    "status": leg["status"],
                    "rva_hex": leg["rva_hex"],
                    "expected_sig_len": leg["expected_sig_len"],
                    "diagnostic": leg["diagnostic"],
                },
                "evidence_basis": "legacy_regex_vs_clang_ast",
                "disposition": "blocking_failure" if leg["status"] == "failed" else "blocking_conflict",
                "explanation": leg["diagnostic"] or "Site discovered by legacy extractor but omitted by Clang AST/CFG extractor.",
            }
            legacy_only_records.append(rec)
            hook_discrepancies.append(rec)
            continue

        assert leg is not None and clg is not None
        c_loc = f"{clg['file']}:{clg['line']}"
        l_loc = f"{leg['file']}:{leg['line']}"

        if leg["status"] != "verified":
            hook_discrepancies.append(
                {
                    "category": "legacy_failed",
                    "target_id": tid,
                    "module": mod,
                    "site_name": sname,
                    "kind": knd,
                    "location": l_loc,
                    "actual_value": {"legacy_status": leg["status"], "diagnostic": leg["diagnostic"]},
                    "expected_value": {"clang_status": clg["status"], "rva_hex": clg["rva_hex"]},
                    "evidence_basis": "legacy_regex_vs_clang_ast",
                    "disposition": "blocking_failure",
                    "explanation": leg["diagnostic"] or "Legacy extractor failed site invariant check.",
                }
            )
            continue

        # Both verified: compare RVA, expected signature bytes, and passed length!
        mismatched_fields: List[str] = []
        if leg["rva"] != clg["rva"]:
            mismatched_fields.append(f"rva(legacy={leg['rva_hex']} vs clang={clg['rva_hex']})")
        if leg["expected_sig_hex"] != clg["expected_sig_hex"]:
            mismatched_fields.append(
                f"expected_sig_hex(legacy={leg['expected_sig_hex']} vs clang={clg['expected_sig_hex']})"
            )
        if clg["passed_len"] is not None and clg["expected_sig_len"] is not None and clg["passed_len"] != clg["expected_sig_len"]:
            mismatched_fields.append(
                f"clang_passed_len({clg['passed_len']} != expected_sig_len {clg['expected_sig_len']})"
            )
        if leg["passed_len"] is not None and clg["passed_len"] is not None and leg["passed_len"] != clg["passed_len"]:
            mismatched_fields.append(
                f"passed_len(legacy={leg['passed_len']} vs clang={clg['passed_len']})"
            )

        if mismatched_fields:
            vc_rec = {
                "category": "value_conflict",
                "target_id": tid,
                "module": mod,
                "site_name": sname,
                "kind": knd,
                "location": c_loc,
                "actual_value": {
                    "clang_rva": clg["rva_hex"],
                    "clang_expected_sig_hex": clg["expected_sig_hex"],
                    "clang_passed_len": clg["passed_len"],
                },
                "expected_value": {
                    "legacy_rva": leg["rva_hex"],
                    "legacy_expected_sig_hex": leg["expected_sig_hex"],
                    "legacy_passed_len": leg["passed_len"],
                    "legacy_location": l_loc,
                },
                "evidence_basis": "clang_ast_cfg_vs_legacy_regex",
                "disposition": "blocking_conflict",
                "explanation": "Value conflict between legacy and Clang AST extractors: " + "; ".join(mismatched_fields),
            }
            value_conflict_records.append(vc_rec)
            hook_discrepancies.append(vc_rec)
            continue

        matched_records.append(
            {
                "target_id": tid,
                "module": mod,
                "site_name": sname,
                "kind": knd,
                "rva": clg["rva"],
                "rva_hex": clg["rva_hex"],
                "expected_sig_hex": clg["expected_sig_hex"],
                "expected_sig_len": clg["expected_sig_len"],
                "passed_len": clg["passed_len"],
                "clang_location": c_loc,
                "legacy_location": l_loc,
            }
        )

    # Check table_declarations coverage (`covered_rows`, `uncovered_rows`, `status`)
    uncovered_by_target: Counter[str] = Counter()
    raw_tables = clang_raw_doc.get("table_declarations")
    for tbl in (raw_tables if isinstance(raw_tables, list) else []):
        if not isinstance(tbl, dict):
            continue
        t_file = to_repo_rel_posix(str(tbl.get("file") or ""), repo_root)
        tid = str(tbl.get("target_id") or infer_target_from_rel_file(t_file)).strip()
        if tid not in active_targets:
            continue
        mod = normalize_module_stem(str(tbl.get("module") or ""), t_file)
        t_name = str(tbl.get("table_name") or tbl.get("name") or "<table_decl>")
        t_line = int(tbl.get("line") or 1)
        t_status = str(tbl.get("status") or "verified").strip().lower()
        t_diag = str(tbl.get("diagnostic") or "").strip()
        uncovered = tbl.get("uncovered_rows") if isinstance(tbl.get("uncovered_rows"), list) else []
        covered = tbl.get("covered_rows") if isinstance(tbl.get("covered_rows"), list) else []
        rows_meta = tbl.get("rows") if isinstance(tbl.get("rows"), list) else []
        row_line_map: Dict[int, Tuple[int, str]] = {}
        for idx_r, r_meta in enumerate(rows_meta):
            if isinstance(r_meta, dict):
                r_i = int(r_meta.get("row_index", r_meta.get("index", idx_r)))
                r_ln = int(r_meta.get("line") or t_line)
                r_nm = str(r_meta.get("site_name") or r_meta.get("name") or f"{t_name}[{r_i}]")
                row_line_map[r_i] = (r_ln, r_nm)

        if t_status == "needs_review":
            nr_tbl = {
                "category": "clang_needs_review",
                "target_id": tid,
                "module": mod,
                "site_name": t_name,
                "kind": "table",
                "location": f"{t_file}:{t_line}",
                "actual_value": {"status": "needs_review", "covered_rows": covered, "uncovered_rows": uncovered},
                "expected_value": "100% provably constant table loop/call row coverage",
                "evidence_basis": "clang_cfg_loop_coverage",
                "disposition": "blocking_needs_review",
                "explanation": t_diag or f"Hook/patch table '{t_name}' has unprovable/dynamic loop coverage.",
            }
            clang_needs_review_records.append(nr_tbl)
            hook_discrepancies.append(nr_tbl)

        for u_entry in uncovered:
            uncovered_by_target[tid] += 1
            if isinstance(u_entry, dict):
                r_idx = int(u_entry.get("row_index", u_entry.get("index", -1)))
                r_ln = int(u_entry.get("line") or row_line_map.get(r_idx, (t_line, ""))[0])
                r_nm = str(u_entry.get("site_name") or u_entry.get("name") or row_line_map.get(r_idx, (t_line, f"{t_name}[{r_idx}]"))[1])
            else:
                r_idx = int(u_entry)
                r_ln, r_nm = row_line_map.get(r_idx, (t_line, f"{t_name}[{r_idx}]"))

            # Avoid duplicating if already recorded as clang_failed on the exact same site_name + line
            hook_discrepancies.append(
                {
                    "category": "uncovered_table_row",
                    "target_id": tid,
                    "module": mod,
                    "site_name": f"{t_name}[{r_idx}]:{r_nm}",
                    "kind": "table",
                    "location": f"{t_file}:{r_ln}",
                    "actual_value": {"row_index": r_idx, "covered": False, "covered_rows": covered},
                    "expected_value": f"row {r_idx} ('{r_nm}') covered by verified install call",
                    "evidence_basis": "clang_cfg_loop_coverage",
                    "disposition": "blocking_failure",
                    "explanation": t_diag or f"Table '{t_name}' row {r_idx} ('{r_nm}') is uncovered by install loop/calls.",
                }
            )

    # Per-target reconciliation summary & floor checks
    per_target_reconcile: Dict[str, Any] = {}
    for tid in active_targets:
        floor = floor_override if floor_override is not None else DEFAULT_TARGET_FLOORS[tid]
        l_t = [s for s in legacy_sites if s["target_id"] == tid]
        c_t = [s for s in clang_sites if s["target_id"] == tid]
        l_ver = sum(1 for s in l_t if s["status"] == "verified")
        c_ver = sum(1 for s in c_t if s["status"] == "verified")
        c_fail = sum(1 for s in c_t if s["status"] == "failed")
        c_nr = sum(1 for s in c_t if s["status"] == "needs_review")
        m_cnt = sum(1 for m in matched_records if m["target_id"] == tid)
        co_cnt = sum(1 for r in clang_only_records if r["target_id"] == tid)
        lo_cnt = sum(1 for r in legacy_only_records if r["target_id"] == tid)
        vc_cnt = sum(1 for r in value_conflict_records if r["target_id"] == tid)

        # Check target floor & per-module floors on Clang AST track as well
        if c_ver < floor or l_ver < floor or m_cnt < floor:
            hook_discrepancies.append(
                {
                    "category": "floor_underflow",
                    "target_id": tid,
                    "module": "<target_floor>",
                    "site_name": tid,
                    "kind": "floor",
                    "location": "mt/src:1",
                    "actual_value": {
                        "legacy_verified": l_ver,
                        "clang_verified": c_ver,
                        "matched": m_cnt,
                    },
                    "expected_value": f">= {floor} verified & matched mandatory hook/patch sites",
                    "evidence_basis": "target_site_floor_gate",
                    "disposition": "blocking_failure",
                    "explanation": (
                        f"Target {tid} verified/matched site count (legacy={l_ver}, clang={c_ver}, matched={m_cnt}) "
                        f"is below mandatory floor {floor}."
                    ),
                }
            )

        if floor_override is None:
            clang_mod_counts: Counter[str] = Counter(s["module"] for s in c_t if s["status"] == "verified")
            if tid == "win64_v462_9281":
                exp_mod_map = {normalize_module_stem(k): v for k, v in verify_all.EXPECTED_MIN_MODULE_SITES_V462.items()}
            elif tid == "win64_v314_b9c5":
                exp_mod_map = {normalize_module_stem(k): v for k, v in verify_all.EXPECTED_MIN_MODULE_SITES_V314.items()}
            else:
                exp_mod_map = dict(verify_macos.EXPECTED_MIN_MACOS_MODULE_SITES)
            for mod_nm, min_req in sorted(exp_mod_map.items()):
                got_cnt = clang_mod_counts.get(mod_nm, 0)
                if got_cnt < min_req:
                    hook_discrepancies.append(
                        {
                            "category": "module_floor_underflow",
                            "target_id": tid,
                            "module": mod_nm,
                            "site_name": mod_nm,
                            "kind": "floor",
                            "location": f"mt/src/{mod_nm}.cpp:1",
                            "actual_value": got_cnt,
                            "expected_value": f">= {min_req} verified sites",
                            "evidence_basis": "module_site_floor_gate",
                            "disposition": "blocking_failure",
                            "explanation": f"Clang AST verified count {got_cnt} < baseline floor {min_req} for module {mod_nm}.",
                        }
                    )

        for col_err in legacy_per_target[tid].get("collision_errors", []):
            hook_discrepancies.append(
                {
                    "category": "rva_or_range_collision",
                    "target_id": tid,
                    "module": "<collision>",
                    "site_name": "<collision>",
                    "kind": "collision",
                    "location": col_err.split(":", 2)[0] + ":" + col_err.split(":", 2)[1] if col_err.count(":") >= 2 else "mt/src:1",
                    "actual_value": col_err,
                    "expected_value": "0 RVA or stolen-byte range overlaps across modules",
                    "evidence_basis": "cross_module_rva_audit",
                    "disposition": "blocking_failure",
                    "explanation": col_err,
                }
            )

        per_target_reconcile[tid] = {
            "target_id": tid,
            "floor": floor,
            "legacy_total": len(l_t),
            "legacy_verified": l_ver,
            "clang_total": len(c_t),
            "clang_verified": c_ver,
            "matched_count": m_cnt,
            "clang_only_count": co_cnt,
            "legacy_only_count": lo_cnt,
            "value_conflict_count": vc_cnt,
            "clang_failed_count": c_fail,
            "clang_needs_review_count": c_nr,
            "uncovered_table_row_count": uncovered_by_target[tid],
        }

    # 6. Reconcile ABI Manifest (`clausewitz.CPdxArrayHeader`), `sdk_layout_usages`,
    #    `handwritten_sdk_offsets` vs `deferred_typed_offsets`, and `enforced_scopes`!
    abi_discrepancies: List[Dict[str, Any]] = []
    for a_err in abi_errors:
        abi_discrepancies.append(
            {
                "category": "abi_manifest_error",
                "target_id": active_targets[0],
                "module": "mt/abi",
                "site_name": "load_and_validate_abi",
                "kind": "abi",
                "location": "mt/abi:1",
                "actual_value": a_err,
                "expected_value": "valid ABI manifest database",
                "evidence_basis": "validate_abi",
                "disposition": "blocking_failure",
                "explanation": a_err,
            }
        )

    known_records_by_tid_cpp: Dict[Tuple[str, str], validate_abi.RecordSpec] = {}
    if abi_db is not None:
        for k_tid, k_tspec in abi_db.targets.items():
            k_recs = list(k_tspec.records.values()) if isinstance(k_tspec.records, dict) else list(k_tspec.records)
            for k_rec in k_recs:
                known_records_by_tid_cpp[(k_tid, k_rec.cpp_name)] = k_rec

    raw_layout_usages = clang_raw_doc.get("sdk_layout_usages")
    layout_usages = [u for u in (raw_layout_usages if isinstance(raw_layout_usages, list) else []) if isinstance(u, dict)]
    usages_by_layout_mod_fields: Dict[Tuple[str, str], Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
    usages_by_layout_mod_fn_fields: Dict[Tuple[str, str, str], Dict[str, Set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    first_mod_usage_loc: Dict[Tuple[str, str, str], str] = {}
    first_fn_usage_loc: Dict[Tuple[str, str, str, str], str] = {}
    verified_layout_consumers_seen: Set[str] = set()

    for u in layout_usages:
        u_file = to_repo_rel_posix(str(u.get("file") or ""), repo_root)
        u_line = int(u.get("line") or 1) if isinstance(u.get("line"), int) and not isinstance(u.get("line"), bool) else 1
        u_tid = str(u.get("layout_target_id") or u.get("target_id") or infer_target_from_rel_file(u_file)).strip()
        u_mod = normalize_module_stem(str(u.get("module") or ""), u_file)
        u_fn = str(u.get("function") or "<file>").strip() or "<file>"
        prelim_cpp, _ = _extract_layout_base_cpp(u)
        known_rec = known_records_by_tid_cpp.get((u_tid, prelim_cpp))
        base_cpp, fld_tag = _extract_layout_field_tag(u, known_rec)
        if base_cpp:
            verified_layout_consumers_seen.add(f"{u_tid}:{u_mod}:{base_cpp}")
            first_mod_usage_loc.setdefault((u_tid, base_cpp, u_mod), f"{u_file}:{u_line}")
            first_fn_usage_loc.setdefault((u_tid, base_cpp, u_mod, u_fn), f"{u_file}:{u_line}")
            usages_by_layout_mod_fields[(u_tid, base_cpp)].setdefault(u_mod, set())
            usages_by_layout_mod_fn_fields[(u_tid, base_cpp, u_mod)].setdefault(u_fn, set())
            if fld_tag:
                usages_by_layout_mod_fields[(u_tid, base_cpp)][u_mod].add(fld_tag)
                usages_by_layout_mod_fn_fields[(u_tid, base_cpp, u_mod)][u_fn].add(fld_tag)

    if abi_db is not None:
        if "win64_v462_9281" in active_targets:
            v462_spec = abi_db.targets.get("win64_v462_9281")
            has_v462_tu = any(
                rel.startswith("mt/src/") and not rel.startswith(("mt/src/v314/", "mt/src/macos/"))
                for rel in analyzed_tu_by_rel
            )
            if v462_spec is None:
                abi_discrepancies.append(
                    {
                        "category": "abi_missing_target",
                        "target_id": "win64_v462_9281",
                        "module": "mt/abi",
                        "site_name": "win64_v462_9281",
                        "kind": "abi",
                        "location": "mt/abi/win64/v462_9281/target.json:1",
                        "actual_value": "missing",
                        "expected_value": "win64_v462_9281 TargetSpec",
                        "evidence_basis": "validate_abi",
                        "disposition": "blocking_failure",
                        "explanation": "ABI manifest database is missing required target win64_v462_9281.",
                    }
                )
            else:
                v462_recs = (
                    list(v462_spec.records.values())
                    if isinstance(v462_spec.records, dict)
                    else list(v462_spec.records)
                )
                pdx_rec = next((r for r in v462_recs if r.semantic_id == "clausewitz.CPdxArrayHeader"), None)
                if (pdx_rec is None or pdx_rec.status != "verified") and has_v462_tu:
                    abi_discrepancies.append(
                        {
                            "category": "abi_missing_record",
                            "target_id": "win64_v462_9281",
                            "module": "opt_s6_render",
                            "site_name": "clausewitz.CPdxArrayHeader",
                            "kind": "abi_layout",
                            "location": "mt/abi/win64/v462_9281/layouts/containers.json:1",
                            "actual_value": "missing or unverified",
                            "expected_value": "verified clausewitz.CPdxArrayHeader record",
                            "evidence_basis": "validate_abi",
                            "disposition": "blocking_failure",
                            "explanation": "win64_v462_9281 must declare verified clausewitz.CPdxArrayHeader.",
                        }
                    )

        for tid in active_targets:
            tspec = abi_db.targets.get(tid)
            if tspec is None:
                continue
            t_recs = (
                [tspec.records[k] for k in sorted(tspec.records.keys())]
                if isinstance(tspec.records, dict)
                else sorted(tspec.records, key=lambda r: r.semantic_id)
            )
            for rec in t_recs:
                mod_fields_map = usages_by_layout_mod_fields.get((tid, rec.cpp_name), {})
                declared_consumers = set(rec.consumers) if rec.status == "verified" else set()
                candidate_consumers = set(rec.candidate_consumers)
                expected_fields = {f.name for f in rec.fields}
                contracts_by_consumer = getattr(rec, "consumer_contracts", None) or {}

                if rec.status == "verified":
                    analyzed_consumers = [
                        c
                        for c in sorted(declared_consumers)
                        if _module_rel_cpp_for_target(tid, c, expected_tus) in analyzed_tu_by_rel
                    ]
                    for req_consumer in analyzed_consumers:
                        mod_rel_cpp = _module_rel_cpp_for_target(tid, req_consumer, expected_tus)
                        mod_loc = first_mod_usage_loc.get((tid, rec.cpp_name, req_consumer), f"{mod_rel_cpp}:1")
                        c_contract = contracts_by_consumer.get(req_consumer)
                        req_fields = (
                            set(c_contract.required_fields) if c_contract is not None else set(expected_fields)
                        )
                        used_fields = mod_fields_map.get(req_consumer, set())
                        missing_fields = sorted(req_fields - used_fields)
                        unknown_fields = sorted(used_fields - expected_fields)

                        if req_consumer not in mod_fields_map or not used_fields or missing_fields or unknown_fields:
                            abi_discrepancies.append(
                                {
                                    "category": "abi_consumer_field_mismatch",
                                    "target_id": tid,
                                    "module": req_consumer,
                                    "site_name": rec.semantic_id,
                                    "kind": "abi_layout",
                                    "location": mod_loc,
                                    "missing_fields": missing_fields,
                                    "actual_value": {
                                        "used_fields": sorted(used_fields),
                                        "missing_fields": missing_fields,
                                        "unknown_fields": unknown_fields,
                                    },
                                    "expected_value": {
                                        "required_fields": sorted(req_fields),
                                    },
                                    "evidence_basis": "clang_ast_sdk_layout_usages",
                                    "disposition": "blocking_failure",
                                    "explanation": (
                                        f"Declared consumer '{req_consumer}' failed field contract for "
                                        f"{rec.cpp_name}Layout ({rec.semantic_id}): "
                                        f"used={sorted(used_fields)}, required={sorted(req_fields)}, "
                                        f"missing={missing_fields}, unknown={unknown_fields}."
                                    ),
                                }
                            )

                        if c_contract is not None and c_contract.functions:
                            mod_fn_map = usages_by_layout_mod_fn_fields.get((tid, rec.cpp_name, req_consumer), {})
                            for req_fn, fn_req_tuple in c_contract.functions.items():
                                fn_req_set = set(fn_req_tuple)
                                fn_used_fields = mod_fn_map.get(req_fn, set())
                                fn_missing = sorted(fn_req_set - fn_used_fields)
                                fn_unknown = sorted(fn_used_fields - expected_fields)
                                if req_fn not in mod_fn_map or fn_missing or fn_unknown:
                                    fn_loc = first_fn_usage_loc.get(
                                        (tid, rec.cpp_name, req_consumer, req_fn), f"{mod_rel_cpp}:1"
                                    )
                                    abi_discrepancies.append(
                                        {
                                            "category": "abi_consumer_field_mismatch",
                                            "target_id": tid,
                                            "module": req_consumer,
                                            "function": req_fn,
                                            "site_name": f"{rec.semantic_id}:{req_fn}",
                                            "kind": "abi_layout_function",
                                            "location": fn_loc,
                                            "missing_fields": fn_missing,
                                            "actual_value": {
                                                "function": req_fn,
                                                "used_fields": sorted(fn_used_fields),
                                                "missing_fields": fn_missing,
                                                "unknown_fields": fn_unknown,
                                            },
                                            "expected_value": {
                                                "function": req_fn,
                                                "required_fields": sorted(fn_req_set),
                                            },
                                            "evidence_basis": "clang_ast_sdk_layout_usages",
                                            "disposition": "blocking_failure",
                                            "explanation": (
                                                f"Declared consumer '{req_consumer}' function '{req_fn}' failed "
                                                f"field contract for {rec.cpp_name}Layout ({rec.semantic_id}): "
                                                f"used={sorted(fn_used_fields)}, required={sorted(fn_req_set)}, "
                                                f"missing={fn_missing}, unknown={fn_unknown}."
                                            ),
                                        }
                                    )

                # Candidate consumers (e.g. opt_s7m_colony) must NOT yet consume generated layout headers
                for cand_mod in sorted(candidate_consumers):
                    if cand_mod in mod_fields_map:
                        cand_rel_cpp = _module_rel_cpp_for_target(tid, cand_mod, expected_tus)
                        cand_loc = first_mod_usage_loc.get((tid, rec.cpp_name, cand_mod), f"{cand_rel_cpp}:1")
                        abi_discrepancies.append(
                            {
                                "category": "abi_candidate_premature_consumption",
                                "target_id": tid,
                                "module": cand_mod,
                                "site_name": rec.semantic_id,
                                "kind": "abi_layout",
                                "location": cand_loc,
                                "actual_value": {"used_fields": sorted(mod_fields_map[cand_mod])},
                                "expected_value": "0 generated header usages while listed in candidate_consumers",
                                "evidence_basis": "clang_ast_sdk_layout_usages",
                                "disposition": "blocking_conflict",
                                "explanation": (
                                    f"Candidate consumer '{cand_mod}' consumes generated {rec.cpp_name}Layout "
                                    "without migrating from candidate_consumers to consumers."
                                ),
                            }
                        )

                # Reverse check: any module consuming generated layout must be in `consumers`
                for actual_mod in sorted(mod_fields_map.keys()):
                    if actual_mod not in declared_consumers and actual_mod not in candidate_consumers:
                        act_rel_cpp = _module_rel_cpp_for_target(tid, actual_mod, expected_tus)
                        act_loc = first_mod_usage_loc.get((tid, rec.cpp_name, actual_mod), f"{act_rel_cpp}:1")
                        abi_discrepancies.append(
                            {
                                "category": "abi_undeclared_consumer",
                                "target_id": tid,
                                "module": actual_mod,
                                "site_name": rec.semantic_id,
                                "kind": "abi_layout",
                                "location": act_loc,
                                "actual_value": {"undeclared_consumer": actual_mod},
                                "expected_value": {"declared_consumers": sorted(declared_consumers)},
                                "evidence_basis": "clang_ast_sdk_layout_usages",
                                "disposition": "blocking_failure",
                                "explanation": (
                                    f"Module '{actual_mod}' references generated {rec.cpp_name}Layout "
                                    f"({rec.semantic_id}) but is missing from ABI manifest consumers."
                                ),
                            }
                        )

        # Fail closed if sdk_layout_usages references a generated layout absent from abi_db
        for (u_tid, u_base_cpp), mod_map in sorted(usages_by_layout_mod_fields.items()):
            if u_tid in active_targets and (u_tid, u_base_cpp) not in known_records_by_tid_cpp:
                for u_mod in sorted(mod_map.keys()):
                    u_rel_cpp = _module_rel_cpp_for_target(u_tid, u_mod, expected_tus)
                    u_loc = first_mod_usage_loc.get((u_tid, u_base_cpp, u_mod), f"{u_rel_cpp}:1")
                    abi_discrepancies.append(
                        {
                            "category": "abi_missing_record",
                            "target_id": u_tid,
                            "module": u_mod,
                            "site_name": f"{u_base_cpp}Layout",
                            "kind": "abi_layout",
                            "location": u_loc,
                            "actual_value": {"used_fields": sorted(mod_map[u_mod])},
                            "expected_value": "verified ABI layout record in mt/abi",
                            "evidence_basis": "clang_ast_sdk_layout_usages",
                            "disposition": "blocking_failure",
                            "explanation": (
                                f"Module '{u_mod}' consumes generated '{u_base_cpp}Layout' on target '{u_tid}', "
                                "which does not exist in mt/abi."
                            ),
                        }
                    )

    # Reconcile handwritten_sdk_offsets against deferred_typed_offsets semantically by (file, function, unit_type, int_value)
    approved_deferred_by_semantic: Counter[Tuple[str, str, str, int]] = Counter()
    approved_deferred_by_scope: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for d_item in baseline_doc.get("deferred_typed_offsets", []):
        if not isinstance(d_item, dict):
            continue
        d_file = to_repo_rel_posix(str(d_item.get("file") or ""), repo_root)
        d_fn = str(d_item.get("function") or "<file>").strip()
        d_unit = str(d_item.get("unit_type") or d_item.get("unit") or "").strip()
        d_val = d_item.get("int_value")
        if d_file and d_unit and isinstance(d_val, int) and not isinstance(d_val, bool):
            approved_deferred_by_semantic[(d_file, d_fn, d_unit, d_val)] += 1
            approved_deferred_by_scope[(d_file, d_fn)].append(d_item)

    raw_hw_offsets = clang_raw_doc.get("handwritten_sdk_offsets")
    hw_offsets_all = [h for h in (raw_hw_offsets if isinstance(raw_hw_offsets, list) else []) if isinstance(h, dict)]
    hw_offsets: List[Dict[str, Any]] = []
    for h in hw_offsets_all:
        h_file = to_repo_rel_posix(str(h.get("file") or ""), repo_root)
        h_tid = str(h.get("target_id") or infer_target_from_rel_file(h_file)).strip()
        if h_tid in active_targets:
            hw_offsets.append({**h, "file": h_file, "target_id": h_tid})

    seen_hw_semantic: Counter[Tuple[str, str, str, int]] = Counter()
    approved_hw_matches = 0
    matched_semantic_scopes: Set[Tuple[str, str, str, int]] = set()

    for h in hw_offsets:
        h_file = h["file"]
        h_line = int(h.get("line") or 1)
        h_fn = str(h.get("function") or "<file>").strip()
        h_unit = str(h.get("unit_type") or h.get("unit") or "").strip()
        h_name = str(h.get("name") or "<temporary>").strip()
        h_form = str(h.get("form") or "unknown").strip()
        h_val = h.get("int_value")
        h_hex = str(h.get("hex_value") or (f"0x{h_val:x}" if isinstance(h_val, int) else "<unresolved>"))
        h_status = str(h.get("status") or "ok").strip().lower()

        if h_file.startswith("mt/sdk/"):
            abi_discrepancies.append(
                {
                    "category": "sdk_header_misclassified_as_handwritten",
                    "target_id": h["target_id"],
                    "module": normalize_module_stem("", h_file),
                    "site_name": h_name,
                    "kind": "sdk_offset",
                    "location": f"{h_file}:{h_line}",
                    "actual_value": h_hex,
                    "expected_value": "mt/sdk headers excluded from handwritten_sdk_offsets",
                    "evidence_basis": "clang_ast_typed_offset",
                    "disposition": "blocking_failure",
                    "explanation": "Generated/SDK header constant was misclassified as handwritten SDK offset.",
                }
            )
            continue

        if not isinstance(h_val, int) or isinstance(h_val, bool) or h_status in ("failed", "needs_review"):
            abi_discrepancies.append(
                {
                    "category": "unresolvable_handwritten_sdk_offset",
                    "target_id": h["target_id"],
                    "module": normalize_module_stem("", h_file),
                    "site_name": h_name,
                    "kind": "sdk_offset",
                    "location": f"{h_file}:{h_line}",
                    "actual_value": {"name": h_name, "form": h_form, "unit_type": h_unit, "value": h_val},
                    "expected_value": "compile-time constant registered in deferred_typed_offsets",
                    "evidence_basis": "clang_ast_typed_offset",
                    "disposition": "blocking_failure",
                    "explanation": str(h.get("diagnostic") or "Handwritten SDK typed offset is non-constant or failed evaluation."),
                }
            )
            continue

        sem_key = (h_file, h_fn, h_unit, h_val)
        seen_hw_semantic[sem_key] += 1
        allowed_cnt = approved_deferred_by_semantic.get(sem_key, 0)
        if seen_hw_semantic[sem_key] <= allowed_cnt:
            approved_hw_matches += 1
            matched_semantic_scopes.add(sem_key)
        else:
            prior = approved_deferred_by_scope.get((h_file, h_fn), [])
            exp_desc = (
                [
                    {
                        "name": p.get("name"),
                        "unit_type": p.get("unit_type"),
                        "int_value": p.get("int_value"),
                        "hex_value": p.get("hex_value"),
                    }
                    for p in prior
                ]
                if prior
                else "0 handwritten SDK typed offsets (migrate to mt/sdk/generated/)"
            )
            abi_discrepancies.append(
                {
                    "category": "unapproved_handwritten_sdk_offset",
                    "target_id": h["target_id"],
                    "module": normalize_module_stem("", h_file),
                    "site_name": f"{h_fn}:{h_name}",
                    "kind": "sdk_offset",
                    "location": f"{h_file}:{h_line}",
                    "actual_value": {
                        "name": h_name,
                        "form": h_form,
                        "unit_type": h_unit,
                        "int_value": h_val,
                        "hex_value": h_hex,
                    },
                    "expected_value": exp_desc,
                    "evidence_basis": "clang_ast_typed_offset_vs_deferred_baseline",
                    "disposition": "blocking_failure",
                    "explanation": (
                        f"Handwritten SDK typed offset {h_unit} '{h_name}' ({h_form}) = {h_hex} ({h_val}) "
                        f"in {h_fn} does not match approved deferred_typed_offsets baseline."
                    ),
                }
            )

    # Reconcile legacy `audit_raw_offsets.check_against_baseline` errors:
    # Any raw-offset baseline regression or `enforced_scopes` violation is strictly blocking.
    # If legacy regex complained ONLY about a lexical identifier rename on an equivalent C++ form
    # (e.g. `kOff` or `<temporary>` vs `kV462GuiElementsArrayOff`) while Clang AST proved the exact
    # same `(file, function, unit_type, int_value)` with 0 unapproved offsets in that file, record
    # it as `"resolved_expected"`.
    files_with_blocking_hw = {
        d["location"].split(":", 1)[0]
        for d in abi_discrepancies
        if d["category"] in ("unapproved_handwritten_sdk_offset", "unresolvable_handwritten_sdk_offset")
    }
    files_with_semantic_hw_match = {k[0] for k in matched_semantic_scopes}

    for b_err in legacy_baseline_errors:
        m_sdk = SDK_UNIT_FINGERPRINT_ERR_RE.match(b_err)
        err_file = b_err.split(":", 1)[0].strip() if ":" in b_err else "mt/abi/census_baseline.json"
        err_loc = ":".join(b_err.split(":", 2)[:2]).strip() if b_err.count(":") >= 2 else f"{err_file}:1"
        is_equivalent_surface_form = (
            (m_sdk is not None or SDK_FP_COUNT_ERR_RE.search(b_err) is not None)
            and err_file in files_with_semantic_hw_match
            and err_file not in files_with_blocking_hw
            and len([h for h in hw_offsets if h["file"] == err_file])
            <= sum(cnt for (f_k, _, _, _), cnt in approved_deferred_by_semantic.items() if f_k == err_file)
        )
        if is_equivalent_surface_form:
            abi_discrepancies.append(
                {
                    "category": "sdk_offset_surface_syntax_equivalence",
                    "target_id": infer_target_from_rel_file(err_file),
                    "module": normalize_module_stem("", err_file),
                    "site_name": "deferred_typed_offsets",
                    "kind": "sdk_offset",
                    "location": err_loc,
                    "actual_value": b_err,
                    "expected_value": "canonical (file, function, unit_type, int_value) match in Clang AST",
                    "evidence_basis": "clang_ast_canonical_type_normalization",
                    "disposition": "resolved_expected",
                    "explanation": (
                        "Legacy lexical fingerprint differed in surface syntax/alias name, while Clang AST "
                        "proved identical canonical unit type and byte offset value matching deferred_typed_offsets."
                    ),
                }
            )
        else:
            # Avoid duplicate blocking diagnostic on the exact same line if Clang AST already reported it
            if any(
                d["location"] == err_loc and d["disposition"].startswith("blocking_")
                for d in abi_discrepancies
            ):
                continue
            abi_discrepancies.append(
                {
                    "category": "offset_census_baseline_violation",
                    "target_id": infer_target_from_rel_file(err_file),
                    "module": normalize_module_stem("", err_file),
                    "site_name": "census_baseline",
                    "kind": "raw_offset",
                    "location": err_loc,
                    "actual_value": b_err,
                    "expected_value": "0 new raw offsets or enforced_scopes violations against census_baseline.json",
                    "evidence_basis": "audit_raw_offsets_baseline",
                    "disposition": "blocking_failure",
                    "explanation": b_err,
                }
            )

    # Audit `raw_offset_accesses` (`read`, `write`, `address_escape_unknown`) against `enforced_scopes`
    raw_access_list_in = clang_raw_doc.get("raw_offset_accesses")
    raw_accesses = [
        a for a in (raw_access_list_in if isinstance(raw_access_list_in, list) else []) if isinstance(a, dict)
    ]
    enforced_rules: List[Dict[str, Any]] = [
        r for r in baseline_doc.get("enforced_scopes", []) if isinstance(r, dict)
    ]

    raw_access_counts: Counter[str] = Counter()
    raw_offset_review_items: List[Dict[str, Any]] = []

    for acc in raw_accesses:
        a_file = to_repo_rel_posix(str(acc.get("file") or ""), repo_root)
        a_tid = str(acc.get("target_id") or infer_target_from_rel_file(a_file)).strip()
        if a_tid not in active_targets:
            continue
        a_line = int(acc.get("use_line") or acc.get("line") or 1)
        a_fn = str(acc.get("function") or "<file>").strip()
        a_kind = str(acc.get("access") or "unknown").strip().lower()
        a_status = str(acc.get("status") or "ok").strip().lower()
        a_val = acc.get("int_value") if acc.get("int_value") is not None else acc.get("offset")
        a_expr = str(
            acc.get("offset_symbol")
            or acc.get("qualified_symbol")
            or acc.get("offset_name")
            or acc.get("symbol")
            or acc.get("expr")
            or acc.get("base_expr")
            or ""
        )
        raw_access_counts[a_kind] += 1

        # Check whether `(a_file, a_fn)` falls inside any migrated `enforced_scopes` rule
        matching_rules = [
            r
            for r in enforced_rules
            if to_repo_rel_posix(str(r.get("file") or ""), repo_root) == a_file
            and (r.get("function") in (None, "", "*") or str(r.get("function")).strip() == a_fn)
        ]

        blocked_by_enforced_rule = False
        if matching_rules:
            for rule in matching_rules:
                raw_flist: List[Any] = []
                for fk in ("forbid_raw_offsets", "forbid_hex", "forbid_displacements"):
                    if rule.get(fk) is not None:
                        raw_flist.extend(rule[fk])
                forbid_set = audit_raw_offsets._parse_forbid_offset_list(raw_flist)
                forbid_pats = [re.compile(str(p)) for p in (rule.get("forbid_patterns") or [])]
                forbid_all = bool(rule.get("forbid_all_raw_offsets", False)) or (
                    not forbid_set and not forbid_pats
                )
                offset_in_rule_scope = (
                    forbid_all
                    or not isinstance(a_val, int)
                    or isinstance(a_val, bool)
                    or (a_val in forbid_set)
                    or any(p.search(a_expr) for p in forbid_pats)
                )
                if not offset_in_rule_scope:
                    continue

                if a_kind == "address_escape_unknown" or a_status in ("needs_review", "failed"):
                    blocked_by_enforced_rule = True
                    abi_discrepancies.append(
                        {
                            "category": "enforced_scope_unknown_escape",
                            "target_id": a_tid,
                            "module": normalize_module_stem("", a_file),
                            "site_name": f"{a_fn}:{a_expr or 'escape'}",
                            "kind": "raw_offset_escape",
                            "location": f"{a_file}:{a_line}",
                            "actual_value": {"access": a_kind, "status": a_status, "offset": a_val, "expr": a_expr},
                            "expected_value": "no unknown pointer escape on migrated offsets in enforced_scopes",
                            "evidence_basis": "clang_cfg_pointer_provenance",
                            "disposition": "blocking_needs_review",
                            "explanation": (
                                f"Offset pointer escaped with unknown read/write effect inside enforced scope "
                                f"{a_file}:{a_fn}."
                            ),
                        }
                    )
                    break

                r_mode = str(rule.get("access") or "any").strip().lower()
                mode_hit = (
                    r_mode == "any"
                    or (r_mode == "read" and a_kind == "read")
                    or (r_mode == "write" and a_kind == "write")
                )
                if mode_hit and isinstance(a_val, int):
                    blocked_by_enforced_rule = True
                    abi_discrepancies.append(
                        {
                            "category": "enforced_scope_forbidden_raw_offset",
                            "target_id": a_tid,
                            "module": normalize_module_stem("", a_file),
                            "site_name": f"{a_fn}:0x{a_val:x}",
                            "kind": "raw_offset",
                            "location": f"{a_file}:{a_line}",
                            "actual_value": {"access": a_kind, "int_value": a_val, "expr": a_expr},
                            "expected_value": f"migrated SDK layout access (forbidden raw offsets: {sorted(forbid_set)})",
                            "evidence_basis": "clang_cfg_pointer_provenance",
                            "disposition": "blocking_failure",
                            "explanation": (
                                f"Clang CFG detected forbidden raw {a_kind} at offset {a_val} (0x{a_val:x}) "
                                f"inside migrated enforced scope {a_file}:{a_fn}."
                            ),
                        }
                    )
                    break

        if not blocked_by_enforced_rule and (a_kind == "address_escape_unknown" or a_status == "needs_review"):
            raw_offset_review_items.append(
                {
                    "file": a_file,
                    "line": a_line,
                    "function": a_fn,
                    "access": a_kind,
                    "status": "needs_review",
                    "int_value": a_val,
                    "expr": a_expr,
                    "disposition": "resolved_expected",
                    "explanation": "Unmigrated offset outside Phase 1 enforced_scopes; queued for Phase 2-3 SDK migration review.",
                }
            )

    # 7. Tally blocking vs resolved_expected dispositions & run optional independent binary checks
    all_discrepancies = hook_discrepancies + abi_discrepancies
    blocking_discrepancies = [d for d in all_discrepancies if str(d.get("disposition", "")).startswith("blocking_")]
    resolved_expected_items = [d for d in all_discrepancies if d.get("disposition") == "resolved_expected"]

    blocking_count = len(cdb_blocking_failures) + len(blocking_discrepancies)
    resolved_expected_count = len(resolved_expected_items) + len(raw_offset_review_items)
    source_passed = blocking_count == 0

    real_bin_report = run_independent_binary_checks(
        platform=platform,
        v462_exe=args.v462_exe,
        v314_exe=args.v314_exe,
        macos_bin=args.macos_bin,
        win64_dll=args.win64_dll,
        macos_dylib=args.macos_dylib,
        sanitizer=sanitizer,
    )
    bin_failed = real_bin_report["overall_status"] == "failed"

    overall_passed = source_passed and not bin_failed
    diff_doc = {
        "schema_version": SCHEMA_VERSION,
        "platform": platform,
        "active_targets": list(active_targets),
        "enforce_mandatory": bool(args.enforce_mandatory),
        "overall_status": "passed" if overall_passed else "failed",
        "blocking_issue_count": blocking_count + (1 if bin_failed else 0),
        "resolved_expected_count": resolved_expected_count,
        "tool_info": merged_tool_info,
        "compile_database_audit": compile_db_audit,
        "hook_patch_reconciliation": {
            "per_target": per_target_reconcile,
            "matched": matched_records,
            "clang_only": clang_only_records,
            "legacy_only": legacy_only_records,
            "value_conflict": value_conflict_records,
            "clang_needs_review": clang_needs_review_records,
            "discrepancies": hook_discrepancies,
        },
        "abi_and_sdk_offset_reconciliation": {
            "abi_validation_status": "passed" if not abi_errors else "failed",
            "sdk_layout_usage_count": len(layout_usages),
            "verified_layout_consumers": sorted(verified_layout_consumers_seen),
            "handwritten_sdk_offset_count": len(hw_offsets),
            "approved_handwritten_sdk_offset_count": approved_hw_matches,
            "raw_access_counts": dict(sorted(raw_access_counts.items())),
            "raw_offset_review_items": raw_offset_review_items,
            "discrepancies": abi_discrepancies,
        },
        "llvm_probes_observational": llvm_probes_summary,
    }

    binary_verification_doc = {
        "schema_version": SCHEMA_VERSION,
        "platform": platform,
        "source_verification": {
            "status": "passed" if source_passed else "failed",
            "compile_database_failed_tus": compile_db_audit["failed_tus"],
            "missing_expected_tus": compile_db_audit["missing_expected_tus"],
            "per_target_sites": per_target_reconcile,
            "abi_validation_status": "passed" if not abi_errors else "failed",
            "blocking_issue_count": blocking_count,
        },
        "real_binary_verification": real_bin_report,
    }

    # Write all 5 deterministic UTF-8 LF artifacts
    write_utf8_lf_json(out_dir / "legacy_report.json", legacy_report_doc, sanitizer)
    write_utf8_lf_json(out_dir / "clang_ast_report.json", clang_report_out_doc, sanitizer)
    write_utf8_lf_json(out_dir / "reconciliation_diff.json", diff_doc, sanitizer)
    write_utf8_lf_json(out_dir / "binary_verification.json", binary_verification_doc, sanitizer)

    clean_diff_for_md = json.loads((out_dir / "reconciliation_diff.json").read_text(encoding="utf-8"))
    clean_bin_for_md = json.loads((out_dir / "binary_verification.json").read_text(encoding="utf-8"))
    summary_md = render_reconciliation_markdown(clean_diff_for_md, clean_bin_for_md)
    write_utf8_lf_text(out_dir / "reconciliation_summary.md", sanitizer.sanitize_str(summary_md), "reconciliation_summary.md")

    print(
        f"[Phase 1.5 Reconcile] platform={platform} status={diff_doc['overall_status']} "
        f"blocking={diff_doc['blocking_issue_count']} resolved_expected={resolved_expected_count}"
    )
    for tid in active_targets:
        ts = per_target_reconcile[tid]
        print(
            f"  target={tid}: legacy={ts['legacy_verified']}/{ts['legacy_total']} "
            f"clang={ts['clang_verified']}/{ts['clang_total']} matched={ts['matched_count']} "
            f"(floor>={ts['floor']}, conflicts={ts['value_conflict_count']}, "
            f"failed={ts['clang_failed_count']}, needs_review={ts['clang_needs_review_count']}, "
            f"uncovered_rows={ts['uncovered_table_row_count']})"
        )

    if cdb_blocking_failures:
        for msg in cdb_blocking_failures:
            print(f"  [BLOCKING] {sanitizer.sanitize_str(msg)}", file=sys.stderr)
    for d in blocking_discrepancies:
        print(
            f"  [BLOCKING] {sanitizer.sanitize_str(str(d.get('location')))}: "
            f"[{d.get('category')}] {sanitizer.sanitize_str(str(d.get('explanation')))}",
            file=sys.stderr,
        )

    if bin_failed:
        return 1
    if args.enforce_mandatory and not source_passed:
        return 1
    if extractor_rc != 0:
        return 2
    return 0


def _snapshot_tree_state(root_dir: Path) -> Tuple[Set[str], Dict[str, str]]:
    dirs: Set[str] = set()
    files_sha: Dict[str, str] = {}
    for p in sorted(root_dir.rglob("*")):
        rel = p.relative_to(root_dir).as_posix()
        if p.is_dir():
            dirs.add(rel)
        elif p.is_file():
            files_sha[rel] = sha256_file(p)
    return dirs, files_sha


def run_selftest() -> int:
    print("=== Running reconcile_verifiers.py internal self-tests ===")
    with tempfile.TemporaryDirectory(prefix="mts_reconcile_selftest_") as tmp:
        tmp_p = Path(tmp)
        san = PathSanitizer(DEFAULT_REPO_ROOT, extra_dirs=(("<temp_test>", tmp_p),))
        sample = {
            "repo_file": str(DEFAULT_REPO_ROOT / "mt" / "src" / "opt_s6_render.cpp"),
            "win_user": "\\".join(("C:", "Us" + "ers", "Alice", "secret", "file.cpp")),
            "mac_user": "/".join(("", "Us" + "ers", "alice", "workspace", "test.cpp")),
        }
        cleaned = san.sanitize(sample)
        assert cleaned["repo_file"] == "mt/src/opt_s6_render.cpp", f"Unexpected repo_file: {cleaned['repo_file']}"
        assert "Alice" not in json.dumps(cleaned) and "alice" not in json.dumps(cleaned)
        assert_zero_sensitive_leaks(json.dumps(cleaned), "selftest_json")

        nested = "mt/src/render_v2/bridge/rv2_fx_bridge.cpp"
        target = "win64_v462_9281"
        assert _module_rel_cpp_for_target(target, "rv2_fx_bridge", [nested]) == nested
        assert _module_rel_cpp_for_target("win64_v314_b9c5", "rv2_fx_bridge", [nested]) == "mt/src/v314/rv2_fx_bridge.cpp"
        try:
            _module_rel_cpp_for_target(target, "rv2_fx_bridge", [nested, "mt/src/rv2_fx_bridge.cpp"])
        except ReconciliationFatalError:
            pass
        else:
            raise AssertionError("Duplicate module stems must not bypass ABI consumer checks.")

        # Verify _extract_layout_field_tag canonicalizes known fields & preserves unknown fields verbatim
        live_db = validate_abi.load_and_validate_abi(DEFAULT_REPO_ROOT / "mt" / "abi", DEFAULT_REPO_ROOT / "mt" / "src")
        live_pdx = live_db.targets["win64_v462_9281"].records["clausewitz.CPdxArrayHeader"]
        assert _extract_layout_field_tag(
            {"layout_cpp_name": "CPdxArrayHeader", "field_name": "size", "member_name": "kSizeOffset"},
            live_pdx,
        ) == ("CPdxArrayHeader", "size")
        assert _extract_layout_field_tag(
            {"layout_cpp_name": "CPdxArrayHeader", "field_name": "bogus_unknown", "member_name": "kDataOffset"},
            live_pdx,
        ) == ("CPdxArrayHeader", "bogus_unknown")
        assert _extract_layout_field_tag(
            {"layout_struct": "CPdxArrayHeaderLayout", "member_name": "kCapacityOffset"},
            live_pdx,
        ) == ("CPdxArrayHeader", "capacity")

        # Missing --compile-commands and missing --clang-extractor must fail closed
        try:
            validate_compile_commands_file(tmp_p / "nonexistent_cc.json")
            raise AssertionError("Expected missing compile_commands.json to fail closed")
        except ReconciliationFatalError:
            pass

        try:
            verify_and_probe_clang_extractor(tmp_p / "nonexistent_extractor.exe")
            raise AssertionError("Expected missing clang_extractor binary to fail closed")
        except ReconciliationFatalError:
            pass

        # Protected output directory rejection: mt/src, mt/sdk, mt/abi, repo_root (plus subtrees & non-dir file)
        # MUST return rc == 2 and NEVER create directories or overwrite pre-existing sentinel files!
        mock_repo = tmp_p / "mock_repo"
        sentinel_targets: List[Tuple[str, Path]] = [
            ("repo_root", mock_repo),
            ("mt/src", mock_repo / "mt" / "src"),
            ("mt/sdk", mock_repo / "mt" / "sdk"),
            ("mt/abi", mock_repo / "mt" / "abi"),
        ]
        for label, d_path in sentinel_targets:
            d_path.mkdir(parents=True, exist_ok=True)
            (d_path / "reconciliation_diff.json").write_bytes(
                f'{{"sentinel": "{label}", "must_not_change": true}}\n'.encode("utf-8")
            )
            (d_path / "reconciliation_summary.md").write_bytes(
                f"# Sentinel summary for {label} — DO NOT OVERWRITE\n".encode("utf-8")
            )
        (mock_repo / "CMakeLists.txt").write_bytes(b"# mock CMakeLists\n")
        (mock_repo / "mt" / "src" / "opt_mock.cpp").write_bytes(b"int mock_fn() { return 0; }\n")
        (mock_repo / "mt" / "sdk" / "units.h").write_bytes(b"#pragma once\n")
        (mock_repo / "mt" / "abi" / "census_baseline.json").write_bytes(b"{}\n")
        for extra_protected in ("mt/tools", "mt/test", "mt/dist", ".git", ".github", "cmake", "security", "third_party"):
            (mock_repo / extra_protected).mkdir(parents=True, exist_ok=True)

        # Confirm allowed build report path passes validate_safe_output_dir
        allowed_build_out = validate_safe_output_dir(
            mock_repo / "mt" / "build" / "phase15_reports",
            repo_root=mock_repo,
            abi_dir=mock_repo / "mt" / "abi",
        )
        assert allowed_build_out.name == "phase15_reports"

        dirs_before, sha_before = _snapshot_tree_state(mock_repo)
        missing_cc = tmp_p / "missing_cc.json"
        missing_ext = tmp_p / "missing_extractor.exe"

        rejected_out_dirs: List[Path] = [
            mock_repo,
            mock_repo / "mt",
            mock_repo / "mt" / "src",
            mock_repo / "mt" / "src" / "sub_must_not_mkdir",
            mock_repo / "mt" / "sdk",
            mock_repo / "mt" / "sdk" / "generated",
            mock_repo / "mt" / "abi",
            mock_repo / "mt" / "tools",
            mock_repo / "mt" / "test",
            mock_repo / "mt" / "dist",
            mock_repo / ".git",
            mock_repo / ".github",
            mock_repo / "cmake",
            mock_repo / "security",
            mock_repo / "third_party",
            mock_repo / "CMakeLists.txt",
        ]
        for bad_out in rejected_out_dirs:
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_direct = main(
                    [
                        "--repo-root",
                        str(mock_repo),
                        "--platform",
                        "win64",
                        "--compile-commands",
                        str(missing_cc),
                        "--clang-extractor",
                        str(missing_ext),
                        "--out-dir",
                        str(bad_out),
                    ]
                )
            assert rc_direct == 2, f"Expected rc==2 for protected --out-dir '{bad_out}', got {rc_direct}"
            assert "[FAIL]" in err_buf.getvalue(), f"Expected [FAIL] on stderr for '{bad_out}'"
            dirs_after, sha_after = _snapshot_tree_state(mock_repo)
            assert dirs_after == dirs_before, (
                f"Protected --out-dir '{bad_out}' created/altered directories: {dirs_after ^ dirs_before}"
            )
            assert sha_after == sha_before, (
                f"Protected --out-dir '{bad_out}' mutated files or sentinel SHA-256!"
            )

        # Also exercise full CLI subprocess path against sentinel-populated mt/src, mt/sdk, mt/abi, and repo_root
        script_self = Path(__file__).resolve()
        for label, bad_sub in sentinel_targets:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_self),
                    "--repo-root",
                    str(mock_repo),
                    "--platform",
                    "win64",
                    "--compile-commands",
                    str(missing_cc),
                    "--clang-extractor",
                    str(missing_ext),
                    "--out-dir",
                    str(bad_sub),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 2, (
                f"Expected subprocess rc==2 for protected '{label}', got {proc.returncode}: {proc.stderr}"
            )
            assert "[FAIL]" in proc.stderr, f"Expected [FAIL] on subprocess stderr for '{label}'"
            dirs_after_sub, sha_after_sub = _snapshot_tree_state(mock_repo)
            assert dirs_after_sub == dirs_before, f"Subprocess mutated directory set for '{label}'"
            assert sha_after_sub == sha_before, f"Subprocess mutated sentinel SHA-256 for '{label}'"

        # Paired positive diagnostic persistence check on a SAFE --out-dir (P2-01)
        safe_diag_out = tmp_p / "safe_fatal_out"
        safe_err_buf = io.StringIO()
        with contextlib.redirect_stderr(safe_err_buf):
            rc_safe_fatal = main(
                [
                    "--repo-root",
                    str(mock_repo),
                    "--platform",
                    "win64",
                    "--compile-commands",
                    str(missing_cc),
                    "--clang-extractor",
                    str(missing_ext),
                    "--out-dir",
                    str(safe_diag_out),
                ]
            )
        assert rc_safe_fatal == 2, f"Expected rc==2 on missing compile_commands.json, got {rc_safe_fatal}"
        assert "[FAIL]" in safe_err_buf.getvalue()
        assert (safe_diag_out / "reconciliation_diff.json").is_file(), "Safe --out-dir must persist fatal diff JSON"
        assert (safe_diag_out / "reconciliation_summary.md").is_file(), "Safe --out-dir must persist fatal summary MD"

    print("  [PASS] PathSanitizer, protected --out-dir non-destructive guard & fail-closed precondition gates verified.")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Phase 1.5c Dual-Track Verifier Reconciler (Legacy Regex vs Clang LibTooling AST/CFG + ABI Manifests)"
    )
    ap.add_argument(
        "--repo-root",
        default=str(DEFAULT_REPO_ROOT),
        help="Repository root directory containing mt/src and mt/abi",
    )
    ap.add_argument(
        "--platform",
        choices=["win64", "macos-arm64", "macos_arm64"],
        default=None,
        help="Target platform to reconcile ('win64' or 'macos-arm64')",
    )
    ap.add_argument(
        "--compile-commands",
        default=None,
        help="Path to CMake-exported compile_commands.json (required; fails closed if missing/invalid)",
    )
    ap.add_argument(
        "--clang-extractor",
        default=None,
        help="Path to mts_clang_extractor executable (required; fails closed if missing/broken)",
    )
    ap.add_argument(
        "--resource-dir",
        default=None,
        help="Optional Clang builtin resource-dir passed through to mts_clang_extractor",
    )
    ap.add_argument(
        "--abi-dir",
        default=None,
        help="Optional override for mt/abi directory (default: <repo-root>/mt/abi)",
    )
    ap.add_argument(
        "--census-baseline",
        default=None,
        help="Optional override for census_baseline.json (default: <abi-dir>/census_baseline.json)",
    )
    ap.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for deterministic UTF-8 LF JSON/Markdown reconciliation artifacts",
    )
    ap.add_argument(
        "--enforce-mandatory",
        dest="enforce_mandatory",
        action="store_true",
        default=True,
        help="Fail closed non-zero on any mandatory discrepancy, needs_review site, or floor underflow (default: ON)",
    )
    ap.add_argument(
        "--no-enforce-mandatory",
        dest="enforce_mandatory",
        action="store_false",
        help="Observation-only mode (still fails on missing/broken tool or compile_commands.json)",
    )
    ap.add_argument(
        "--targets",
        default=None,
        help="Optional comma-separated target_id subset for hermetic single-target regression fixtures",
    )
    ap.add_argument(
        "--min-site-floor",
        type=int,
        default=None,
        help="Optional site-count floor (>= 1) for hermetic synthetic regression fixtures",
    )
    ap.add_argument("--v462-exe", default=None, help="Optional Stellaris v4.6.2 (9281) PE64 executable for binary check")
    ap.add_argument("--v314-exe", default=None, help="Optional Stellaris v3.14 (b9c5) PE64 executable for binary check")
    ap.add_argument("--macos-bin", default=None, help="Optional Stellaris v4.6.2 arm64 Mach-O binary for binary check")
    ap.add_argument("--win64-dll", default=None, help="Optional built version.dll / stellaris_mt.dll for PE64 check")
    ap.add_argument("--macos-dylib", default=None, help="Optional built libstellaris_mt.dylib for Mach-O check")
    ap.add_argument("--selftest", action="store_true", help="Run internal reconciler unit self-tests")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    if args.selftest:
        return run_selftest()

    missing_flags: List[str] = []
    if not args.platform:
        missing_flags.append("--platform")
    if not args.compile_commands:
        missing_flags.append("--compile-commands")
    if not args.clang_extractor:
        missing_flags.append("--clang-extractor")
    if not args.out_dir:
        missing_flags.append("--out-dir")
    if missing_flags:
        print(
            f"[FAIL] reconcile_verifiers.py missing required flag(s): {', '.join(missing_flags)}",
            file=sys.stderr,
        )
        return 2

    safe_out_dir: Optional[Path] = None
    repo_p = Path(args.repo_root).resolve() if args.repo_root else DEFAULT_REPO_ROOT
    abi_p = Path(args.abi_dir).resolve() if args.abi_dir else (repo_p / "mt" / "abi")

    try:
        safe_out_dir = validate_safe_output_dir(Path(args.out_dir), repo_root=repo_p, abi_dir=abi_p)
        return execute_reconciliation(args)
    except ReconciliationFatalError as exc:
        san = PathSanitizer(repo_p)
        clean_msg = san.sanitize_str(str(exc))
        if safe_out_dir is not None and not isinstance(exc, UnsafeOutputDirectoryError):
            try:
                safe_out_dir.mkdir(parents=True, exist_ok=True)
                plat = str(args.platform or "unknown")
                write_utf8_lf_json(
                    safe_out_dir / "reconciliation_diff.json",
                    {
                        "schema_version": SCHEMA_VERSION,
                        "platform": plat,
                        "overall_status": "failed",
                        "blocking_issue_count": 1,
                        "fatal_error": clean_msg,
                    },
                    san,
                )
                write_utf8_lf_text(
                    safe_out_dir / "reconciliation_summary.md",
                    f"# Phase 1.5 Dual-Track Verifier Reconciliation Report ({plat}) — FAILED (Fatal Error)\n\n"
                    f"- **Fatal Error**: `{clean_msg}`\n",
                    "reconciliation_summary.md",
                )
            except OSError:
                pass
        print(f"[FAIL] {clean_msg}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
