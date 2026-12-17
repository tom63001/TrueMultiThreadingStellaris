#!/usr/bin/env python3
"""
Bootstrap pinned official LLVM/Clang 22.1.8 SDK and build standalone mts_clang_extractor.

Security & Supply-Chain Invariants:
- Pinned strictly to official llvmorg-22.1.8 release archives and SHA-256 digests.
- Verifies archive SHA-256 BEFORE decompressing any bytes.
- Validates every tar member against '..' traversal, absolute paths, drive letters,
  special device/FIFO nodes, and escaping symlinks/hardlinks before extraction.
- Zero hardcoded machine/personal paths; discovers MSVC/CMake/Ninja dynamically via
  environment variables, PATH, and official Visual Studio Installer vswhere.exe.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Dict, Optional, Tuple

EXPECTED_LLVM_VERSION = "22.1.8"

PINNED_LLVM_SDKS: Dict[str, Dict[str, str]] = {
    "win64": {
        "version": EXPECTED_LLVM_VERSION,
        "url": (
            "https://github.com/llvm/llvm-project/releases/download/"
            "llvmorg-22.1.8/clang%2Bllvm-22.1.8-x86_64-pc-windows-msvc.tar.xz"
        ),
        "archive_name": "clang+llvm-22.1.8-x86_64-pc-windows-msvc.tar.xz",
        "extracted_subdir": "clang+llvm-22.1.8-x86_64-pc-windows-msvc",
        "sha256": "d96c2cc1736f4eb7fa43cb9bbdf56d93551a9ae0a9aadb9c99c3c3b2b712a234",
    },
    "macos-arm64": {
        "version": EXPECTED_LLVM_VERSION,
        "url": (
            "https://github.com/llvm/llvm-project/releases/download/"
            "llvmorg-22.1.8/LLVM-22.1.8-macOS-ARM64.tar.xz"
        ),
        "archive_name": "LLVM-22.1.8-macOS-ARM64.tar.xz",
        "extracted_subdir": "LLVM-22.1.8-macOS-ARM64",
        "sha256": "f260f4f7c0d430828a81ae8a3826a1d63fc0963ec2459489308cc23b1f7eab4f",
    },
}


class BootstrapError(RuntimeError):
    """Raised on any supply-chain, extraction, toolchain, or build verification failure."""


def detect_host_platform_key() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "windows" and machine in ("amd64", "x86_64"):
        return "win64"
    if sys_name == "darwin" and machine in ("arm64", "aarch64"):
        return "macos-arm64"
    raise BootstrapError(f"Unsupported host platform for pinned LLVM 22.1.8 SDK: {sys_name}/{machine}")


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def verify_sha256(file_path: Path, expected_sha256: str) -> str:
    if not file_path.is_file():
        raise BootstrapError(f"Archive does not exist: {file_path}")
    actual = compute_sha256(file_path)
    expected = expected_sha256.strip().lower()
    if actual != expected:
        raise BootstrapError(
            f"SHA-256 mismatch for {file_path.name}: expected {expected}, got {actual}"
        )
    return actual


def _validate_tar_member_path(dest_root: Path, member: tarfile.TarInfo) -> Path:
    raw_name = member.name
    if not raw_name or raw_name.strip() == "":
        raise BootstrapError("Tar archive contains member with empty path")
    if "\x00" in raw_name:
        raise BootstrapError(f"Tar member contains NUL byte: {raw_name!r}")

    norm_slashes = raw_name.replace("\\", "/")
    if norm_slashes.startswith("/") or (len(norm_slashes) >= 2 and norm_slashes[1] == ":"):
        raise BootstrapError(f"Tar member uses forbidden absolute/drive path: {raw_name!r}")

    parts = [p for p in norm_slashes.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise BootstrapError(f"Tar member attempts '..' path traversal: {raw_name!r}")

    if member.ischr() or member.isblk() or member.isfifo():
        raise BootstrapError(f"Tar member uses forbidden special file type: {raw_name!r}")

    resolved_root = dest_root.resolve()
    target_path = (resolved_root / Path(*parts)).resolve() if parts else resolved_root
    if target_path != resolved_root and resolved_root not in target_path.parents:
        raise BootstrapError(f"Tar member escapes destination root: {raw_name!r}")

    if member.issym() or member.islnk():
        link_raw = (member.linkname or "").replace("\\", "/")
        if not link_raw or "\x00" in link_raw:
            raise BootstrapError(f"Tar link member has invalid link target: {raw_name!r}")
        if link_raw.startswith("/") or (len(link_raw) >= 2 and link_raw[1] == ":"):
            raise BootstrapError(
                f"Tar link member points to absolute path: {raw_name!r} -> {member.linkname!r}"
            )
        base_dir = target_path.parent if member.issym() else resolved_root
        link_target = (base_dir / Path(*link_raw.split("/"))).resolve()
        if link_target != resolved_root and resolved_root not in link_target.parents:
            raise BootstrapError(
                f"Tar link member escapes destination root: {raw_name!r} -> {member.linkname!r}"
            )

    return target_path


def safe_extract_tar_xz(archive_path: Path, expected_sha256: str, dest_dir: Path) -> None:
    """Verify SHA-256 BEFORE opening the XZ stream, then validate and extract every tar entry."""
    verify_sha256(archive_path, expected_sha256)
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = dest_dir.resolve()

    deferred_links: list[Tuple[tarfile.TarInfo, Path]] = []

    with lzma.open(archive_path, "rb") as xz_stream:
        with tarfile.open(fileobj=xz_stream, mode="r|") as tf:
            for member in tf:
                target_path = _validate_tar_member_path(resolved_root, member)
                if target_path == resolved_root:
                    continue

                if member.isdir():
                    target_path.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    src = tf.extractfile(member)
                    if src is None:
                        raise BootstrapError(f"Failed to read regular tar member: {member.name}")
                    with src, target_path.open("wb") as out_f:
                        shutil.copyfileobj(src, out_f, length=256 * 1024)
                    if os.name != "nt" and (member.mode & 0o111):
                        os.chmod(target_path, 0o755)
                elif member.issym() or member.islnk():
                    deferred_links.append((member, target_path))
                else:
                    raise BootstrapError(f"Unsupported tar member type for {member.name!r}")

    for member, target_path in deferred_links:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        if target_path.exists() or target_path.is_symlink():
            target_path.unlink()
        if member.issym():
            link_rel = member.linkname.replace("\\", "/")
            try:
                os.symlink(link_rel, target_path)
            except OSError:
                resolved_src = (target_path.parent / Path(*link_rel.split("/"))).resolve()
                if resolved_src.is_dir():
                    shutil.copytree(resolved_src, target_path)
                elif resolved_src.is_file():
                    shutil.copy2(resolved_src, target_path)
                else:
                    raise
        elif member.islnk():
            link_src = (resolved_root / Path(*member.linkname.replace("\\", "/").split("/"))).resolve()
            try:
                os.link(link_src, target_path)
            except OSError:
                shutil.copy2(link_src, target_path)


def download_pinned_archive(url: str, dest_archive: Path, expected_sha256: str) -> Path:
    dest_archive.parent.mkdir(parents=True, exist_ok=True)
    if dest_archive.is_file():
        if compute_sha256(dest_archive) == expected_sha256.lower():
            return dest_archive
        dest_archive.unlink()

    part_path = dest_archive.with_suffix(dest_archive.suffix + ".part")
    if part_path.exists():
        part_path.unlink()

    curl_exe = shutil.which("curl")
    if curl_exe:
        proc = subprocess.run(
            [
                curl_exe,
                "-fL",
                "--retry",
                "3",
                "--retry-delay",
                "2",
                "-o",
                str(part_path),
                url,
            ],
            check=False,
        )
        if proc.returncode != 0 and part_path.exists():
            part_path.unlink()

    if not part_path.is_file():
        req = urllib.request.Request(url, headers={"User-Agent": "mts-bootstrap-llvm-sdk/1.0"})
        with urllib.request.urlopen(req, timeout=300) as resp, part_path.open("wb") as out_f:
            shutil.copyfileobj(resp, out_f, length=1024 * 1024)

    try:
        verify_sha256(part_path, expected_sha256)
    except Exception:
        if part_path.exists():
            part_path.unlink()
        raise

    part_path.replace(dest_archive)
    return dest_archive


def validate_llvm_sdk_root(llvm_root: Path) -> Tuple[Path, Path, Path]:
    llvm_cmake_dir = llvm_root / "lib" / "cmake" / "llvm"
    clang_cmake_dir = llvm_root / "lib" / "cmake" / "clang"
    llvm_cfg = llvm_cmake_dir / "LLVMConfig.cmake"
    clang_cfg = clang_cmake_dir / "ClangConfig.cmake"
    res_dir = llvm_root / "lib" / "clang" / "22"

    if not llvm_cfg.is_file() or not clang_cfg.is_file():
        raise BootstrapError(
            f"Invalid LLVM SDK directory '{llvm_root}': missing LLVMConfig.cmake or ClangConfig.cmake"
        )

    cfg_text = llvm_cfg.read_text(encoding="utf-8", errors="replace")
    ver_marker = f'set(LLVM_PACKAGE_VERSION "{EXPECTED_LLVM_VERSION}")'
    if ver_marker not in cfg_text and EXPECTED_LLVM_VERSION not in cfg_text:
        raise BootstrapError(
            f"LLVM SDK at '{llvm_root}' does not match pinned version {EXPECTED_LLVM_VERSION}"
        )
    if not (res_dir / "include" / "stddef.h").is_file():
        raise BootstrapError(f"LLVM SDK at '{llvm_root}' is missing Clang 22 builtin headers at {res_dir}")

    return llvm_cmake_dir, clang_cmake_dir, res_dir


def _discover_windows_vs_root() -> Optional[Path]:
    vs_env = os.environ.get("VSINSTALLDIR")
    if vs_env and Path(vs_env).is_dir():
        return Path(vs_env)

    pf86 = os.environ.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles")
    if pf86:
        vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
        if vswhere.is_file():
            proc = subprocess.run(
                [
                    str(vswhere),
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                cand = Path(proc.stdout.strip().splitlines()[-1].strip())
                if cand.is_dir():
                    return cand
    return None


def discover_cmake_and_build_env() -> Tuple[str, Optional[str], Dict[str, str]]:
    env = dict(os.environ)
    cmake_exe = shutil.which("cmake", path=env.get("PATH"))
    ninja_exe = shutil.which("ninja", path=env.get("PATH"))

    if os.name == "nt":
        vs_root = _discover_windows_vs_root()
        if vs_root is not None:
            vs_cmake = (
                vs_root
                / "Common7"
                / "IDE"
                / "CommonExtensions"
                / "Microsoft"
                / "CMake"
                / "CMake"
                / "bin"
                / "cmake.exe"
            )
            vs_ninja = (
                vs_root
                / "Common7"
                / "IDE"
                / "CommonExtensions"
                / "Microsoft"
                / "CMake"
                / "Ninja"
                / "ninja.exe"
            )
            if not cmake_exe and vs_cmake.is_file():
                cmake_exe = str(vs_cmake)
            if not ninja_exe and vs_ninja.is_file():
                ninja_exe = str(vs_ninja)

            cl_in_path = shutil.which("cl", path=env.get("PATH"))
            if not cl_in_path or not env.get("INCLUDE"):
                vcvars64 = vs_root / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if not vcvars64.is_file():
                    raise BootstrapError(f"Visual Studio found at '{vs_root}', but vcvars64.bat is missing")
                with tempfile.TemporaryDirectory(prefix="mts_vcvars_") as vc_tmp:
                    helper_cmd = Path(vc_tmp) / "capture_vcvars.cmd"
                    helper_cmd.write_text(
                        f'@call "{vcvars64}" >nul\r\n@if errorlevel 1 exit /b %errorlevel%\r\n@set\r\n',
                        encoding="utf-8",
                    )
                    proc = subprocess.run(
                        ["cmd.exe", "/d", "/c", str(helper_cmd)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                if proc.returncode != 0:
                    raise BootstrapError(
                        f"Failed to initialize MSVC x64 environment via vcvars64.bat (rc={proc.returncode}): {proc.stderr.strip()}"
                    )
                new_env: Dict[str, str] = {}
                for line in proc.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        if k:
                            new_env[k] = v
                if new_env:
                    env = new_env
                if not cmake_exe:
                    cmake_exe = shutil.which("cmake", path=env.get("PATH"))
                if not ninja_exe:
                    ninja_exe = shutil.which("ninja", path=env.get("PATH"))

    if not cmake_exe:
        raise BootstrapError("Could not locate 'cmake' on PATH or inside Visual Studio installation")

    return cmake_exe, ninja_exe, env


def locate_built_extractor_binary(build_dir: Path) -> Path:
    exe_name = "mts_clang_extractor.exe" if os.name == "nt" else "mts_clang_extractor"
    candidates = [
        build_dir / exe_name,
        build_dir / "Release" / exe_name,
        build_dir / "bin" / exe_name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise BootstrapError(f"Built extractor binary '{exe_name}' not found under {build_dir}")


def verify_extractor_binary(exe_path: Path) -> Dict[str, object]:
    proc = subprocess.run(
        [str(exe_path), "--print-version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise BootstrapError(
            f"mts_clang_extractor --print-version failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    try:
        info = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise BootstrapError(
            f"mts_clang_extractor --print-version emitted invalid JSON: {proc.stdout!r}"
        ) from exc

    if info.get("clang_version") != EXPECTED_LLVM_VERSION or info.get("llvm_version") != EXPECTED_LLVM_VERSION:
        raise BootstrapError(
            f"Extractor version mismatch: expected {EXPECTED_LLVM_VERSION}, got {info!r}"
        )
    return info


def build_clang_extractor(source_dir: Path, build_dir: Path, llvm_root: Path) -> Tuple[Path, Path]:
    llvm_cmake_dir, clang_cmake_dir, res_dir = validate_llvm_sdk_root(llvm_root)
    cmake_exe, ninja_exe, build_env = discover_cmake_and_build_env()
    build_dir.mkdir(parents=True, exist_ok=True)

    cfg_cmd = [
        cmake_exe,
        "-S",
        str(source_dir),
        "-B",
        str(build_dir),
        "-DCMAKE_BUILD_TYPE=Release",
        f"-DLLVM_DIR={llvm_cmake_dir.as_posix()}",
        f"-DClang_DIR={clang_cmake_dir.as_posix()}",
    ]
    if ninja_exe:
        cfg_cmd.extend(["-G", "Ninja", f"-DCMAKE_MAKE_PROGRAM={Path(ninja_exe).as_posix()}"])

    cfg_proc = subprocess.run(cfg_cmd, env=build_env, check=False)
    if cfg_proc.returncode != 0:
        raise BootstrapError(f"CMake configure failed for mts_clang_extractor (rc={cfg_proc.returncode})")

    bld_cmd = [
        cmake_exe,
        "--build",
        str(build_dir),
        "--config",
        "Release",
        "--parallel",
    ]
    bld_proc = subprocess.run(bld_cmd, env=build_env, check=False)
    if bld_proc.returncode != 0:
        raise BootstrapError(f"CMake build failed for mts_clang_extractor (rc={bld_proc.returncode})")

    exe_path = locate_built_extractor_binary(build_dir)
    verify_extractor_binary(exe_path)
    staged_res = exe_path.parent / "clang-resource"
    return exe_path, (staged_res if (staged_res / "include" / "stddef.h").is_file() else res_dir)


def resolve_or_bootstrap_llvm_root(
    platform_key: str,
    llvm_dir_arg: Optional[str],
    cache_dir: Path,
) -> Path:
    explicit = llvm_dir_arg or os.environ.get("MTS_LLVM_DIR")
    if explicit:
        cand = Path(explicit).resolve()
        validate_llvm_sdk_root(cand)
        return cand

    spec = PINNED_LLVM_SDKS[platform_key]
    extracted_root = cache_dir / "extracted" / spec["extracted_subdir"]
    marker = extracted_root / ".mts_verified_sha256"

    if extracted_root.is_dir() and marker.is_file():
        if marker.read_text(encoding="utf-8").strip().lower() == spec["sha256"].lower():
            validate_llvm_sdk_root(extracted_root)
            return extracted_root

    archive_path = cache_dir / "archives" / spec["archive_name"]
    download_pinned_archive(spec["url"], archive_path, spec["sha256"])

    staging_parent = cache_dir / "extracted_staging"
    if staging_parent.exists():
        shutil.rmtree(staging_parent)
    staging_parent.mkdir(parents=True, exist_ok=True)

    safe_extract_tar_xz(archive_path, spec["sha256"], staging_parent)
    staged_sdk = staging_parent / spec["extracted_subdir"]
    if not staged_sdk.is_dir():
        subdirs = [p for p in staging_parent.iterdir() if p.is_dir()]
        if len(subdirs) == 1:
            staged_sdk = subdirs[0]
    validate_llvm_sdk_root(staged_sdk)

    extracted_root.parent.mkdir(parents=True, exist_ok=True)
    if extracted_root.exists():
        shutil.rmtree(extracted_root)
    last_replace_err: Optional[OSError] = None
    for attempt in range(10):
        try:
            staged_sdk.replace(extracted_root)
            last_replace_err = None
            break
        except PermissionError as exc:
            last_replace_err = exc
            time.sleep(0.5 * (attempt + 1))
    if last_replace_err is not None:
        shutil.move(str(staged_sdk), str(extracted_root))
    if staging_parent.exists():
        shutil.rmtree(staging_parent, ignore_errors=True)

    marker.write_text(spec["sha256"].lower() + "\n", encoding="utf-8", newline="\n")
    return extracted_root


def run_selftest() -> int:
    assert PINNED_LLVM_SDKS["win64"]["version"] == "22.1.8"
    assert len(PINNED_LLVM_SDKS["win64"]["sha256"]) == 64
    assert PINNED_LLVM_SDKS["macos-arm64"]["version"] == "22.1.8"
    assert len(PINNED_LLVM_SDKS["macos-arm64"]["sha256"]) == 64

    with tempfile.TemporaryDirectory(prefix="mts_llvm_bootstrap_test_") as tmp:
        tmp_root = Path(tmp)

        # 1. Valid miniature .tar.xz extraction round-trip
        good_xz = tmp_root / "good.tar.xz"
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            payload = b"hello llvm 22.1.8\n"
            ti = tarfile.TarInfo(name="pkg/include/header.h")
            ti.size = len(payload)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(payload))
        good_xz.write_bytes(lzma.compress(tar_buf.getvalue()))
        good_sha = compute_sha256(good_xz)

        out_good = tmp_root / "out_good"
        safe_extract_tar_xz(good_xz, good_sha, out_good)
        assert (out_good / "pkg" / "include" / "header.h").read_bytes() == b"hello llvm 22.1.8\n"

        # 2. Wrong SHA-256 MUST fail closed BEFORE extracting any files
        out_bad_sha = tmp_root / "out_bad_sha"
        caught_sha = False
        try:
            safe_extract_tar_xz(good_xz, "0" * 64, out_bad_sha)
        except BootstrapError:
            caught_sha = True
        assert caught_sha and not out_bad_sha.exists(), "SHA-256 mismatch did not fail before extraction"

        # 3. Tar '..' path-traversal MUST fail closed
        for bad_member_name in ("../escape.txt", "pkg/../../escape.txt", "/abs/path.txt", "C:/win.txt"):
            bad_buf = io.BytesIO()
            with tarfile.open(fileobj=bad_buf, mode="w") as tf:
                ti = tarfile.TarInfo(name=bad_member_name)
                ti.size = 4
                tf.addfile(ti, io.BytesIO(b"evil"))
            bad_xz = tmp_root / "bad.tar.xz"
            bad_xz.write_bytes(lzma.compress(bad_buf.getvalue()))
            bad_sha = compute_sha256(bad_xz)
            caught_trav = False
            try:
                safe_extract_tar_xz(bad_xz, bad_sha, tmp_root / "out_trav")
            except BootstrapError:
                caught_trav = True
            assert caught_trav, f"Failed to reject unsafe tar member {bad_member_name!r}"

        # 4. Escaping symlink MUST fail closed
        sym_buf = io.BytesIO()
        with tarfile.open(fileobj=sym_buf, mode="w") as tf:
            ti = tarfile.TarInfo(name="pkg/escape_link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "../../outside"
            tf.addfile(ti)
        sym_xz = tmp_root / "sym.tar.xz"
        sym_xz.write_bytes(lzma.compress(sym_buf.getvalue()))
        sym_sha = compute_sha256(sym_xz)
        caught_sym = False
        try:
            safe_extract_tar_xz(sym_xz, sym_sha, tmp_root / "out_sym")
        except BootstrapError:
            caught_sym = True
        assert caught_sym, "Failed to reject escaping tar symlink"

    print("bootstrap_llvm_sdk.py --selftest: ALL 4 supply-chain & tar-safety checks PASSED")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bootstrap pinned LLVM 22.1.8 SDK and build standalone mts_clang_extractor."
    )
    parser.add_argument(
        "--llvm-dir",
        default=None,
        help="Path to pre-extracted LLVM 22.1.8 SDK root (or set MTS_LLVM_DIR).",
    )
    parser.add_argument(
        "--cache-dir",
        default=None,
        help="Directory to cache downloaded LLVM 22.1.8 archive and extracted SDK.",
    )
    parser.add_argument(
        "--build-dir",
        default=None,
        help="Scratch build directory for mts_clang_extractor (outside tracked git files).",
    )
    parser.add_argument(
        "--json-summary",
        default=None,
        help="Optional output path to write JSON build summary.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify LLVM 22.1.8 SDK (and existing built binary if present) without compiling.",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run hermetic SHA-256 and tar-traversal safety self-tests.",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    try:
        platform_key = detect_host_platform_key()
        temp_base = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
        cache_dir = Path(
            args.cache_dir
            or os.environ.get("MTS_LLVM_CACHE_DIR")
            or (temp_base / "mts-llvm-22.1.8-cache")
        ).resolve()
        build_dir = Path(
            args.build_dir
            or os.environ.get("MTS_CLANG_EXTRACTOR_BUILD_DIR")
            or (temp_base / "mts-clang-extractor-build")
        ).resolve()

        llvm_root = resolve_or_bootstrap_llvm_root(platform_key, args.llvm_dir, cache_dir)
        _, _, sdk_res_dir = validate_llvm_sdk_root(llvm_root)

        script_dir = Path(__file__).resolve().parent
        extractor_src_dir = script_dir / "clang_extractor"
        if not (extractor_src_dir / "CMakeLists.txt").is_file():
            raise BootstrapError(f"Missing clang_extractor CMake project at {extractor_src_dir}")

        if args.verify_only:
            summary: Dict[str, object] = {
                "schema_version": 1,
                "mode": "verify_only",
                "platform": platform_key,
                "llvm_version": EXPECTED_LLVM_VERSION,
                "resource_dir": sdk_res_dir.as_posix(),
            }
            try:
                existing_exe = locate_built_extractor_binary(build_dir)
                verify_extractor_binary(existing_exe)
                summary["extractor_path"] = existing_exe.as_posix()
                summary["extractor_sha256"] = compute_sha256(existing_exe)
            except BootstrapError:
                pass
        else:
            exe_path, active_res_dir = build_clang_extractor(extractor_src_dir, build_dir, llvm_root)
            summary = {
                "schema_version": 1,
                "mode": "build",
                "platform": platform_key,
                "llvm_version": EXPECTED_LLVM_VERSION,
                "clang_version": EXPECTED_LLVM_VERSION,
                "extractor_path": exe_path.as_posix(),
                "extractor_sha256": compute_sha256(exe_path),
                "resource_dir": active_res_dir.as_posix(),
            }

        rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if args.json_summary:
            out_p = Path(args.json_summary)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered, encoding="utf-8", newline="\n")
        sys.stdout.write(rendered)
        return 0
    except BootstrapError as exc:
        sys.stderr.write(f"[bootstrap_llvm_sdk] ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
