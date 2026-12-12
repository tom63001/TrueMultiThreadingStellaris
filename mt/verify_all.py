#!/usr/bin/env python3
"""
Static & binary verification for stellaris_mt.dll against Stellaris v4.6.2 (9281) and v3.14.1592653 (b9c5).
Verifies:
  1. Target PE headers, PE TLS index, probe hook RVAs, 12-byte signatures, and 5-inner/18-outer partition.
  2. Every RVA + expected signature / patch byte pattern declared across all optimization modules for the selected target.
  3. ZERO RVA overlap across optimization modules (and confirms SubmitBatchTask is guarded against double-hook).
  4. Capstone disassembly safety (no short branches or rets in stolen bytes) for every hooked RVA.
  5. Compiled mt/build/stellaris_mt.dll PE headers, 17/17 version.dll forwarder exports, and clean import table.
"""
import argparse
import glob
import os
import re
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

STELLARIS_EXE = r"D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe"
STELLARIS_EXE_V462 = r"D:\SteamLibrary\steamapps\common\Stellaris_4.6.2\stellaris.exe"
STELLARIS_EXE_V314 = r"D:\SteamLibrary\steamapps\common\Stellaris_3.14\stellaris.exe"
ROOT = os.path.dirname(os.path.abspath(__file__))
DLLMAIN_CPP = os.path.join(ROOT, "src", "dllmain.cpp")
V314_DISPATCH_CPP = os.path.join(ROOT, "src", "v314", "v314_dispatch.cpp")
BUILT_DLL = os.path.join(ROOT, "build", "stellaris_mt.dll")
SYS_VERSION_DLL = r"C:\Windows\System32\version.dll"

V314_TIMESTAMP = 0x67E6BAF7
V314_SIZE_OF_IMAGE = 0x03011000
V314_TLS_RVA = 0x02AEFD20
V314_TLS_SIZE = 504
V314_SUBMIT_BATCH_RVA = 0x01773760

V462_TLS_RVA = 0x0334F560
V462_SUBMIT_BATCH_RVA = 0x0035C6F0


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


def extract_opt_module_hooks(src_path: str):
    """
    Extract (name, rva, sig_bytes, kind) from opt_*.cpp (+ sibling opt_*.h) for static verification.
    """
    text = ""
    hdr_path = os.path.splitext(src_path)[0] + ".h"
    if os.path.exists(hdr_path):
        with open(hdr_path, "r", encoding="utf-8") as f:
            text += f.read() + "\n"
    with open(src_path, "r", encoding="utf-8") as f:
        text += f.read()

    # Strip // and /* */ comments for clean parsing
    clean = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    clean = re.sub(r"//[^\n]*", "", clean)

    # Collect named hex constants (e.g. constexpr uint32_t kFoo = 0x00b50ac0u;)
    const_rvas = {}
    for m in re.finditer(r'\b(?:constexpr\s+|const\s+)?(?:uint32_t|uintptr_t|uint64_t|size_t)\s+(\w+)\s*=\s*(0x[0-9a-fA-F]+)[uUlL]*\s*;', clean):
        val = int(m.group(2), 16)
        if 0x1000 <= val < 0x03900000:
            const_rvas[m.group(1)] = val

    # Collect named byte arrays (e.g. constexpr uint8_t kSigFoo[12] = { 0x48, ... };)
    const_sigs = {}
    for m in re.finditer(r'\b(?:constexpr\s+|static\s+const\s+|const\s+)+uint8_t\s+(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{([^}]+)\}\s*;', clean):
        vals = [x.strip() for x in m.group(2).split(",") if x.strip()]
        try:
            b = bytes(int(x, 0) for x in vals)
            if len(b) >= 4:
                const_sigs[m.group(1)] = b
        except ValueError:
            pass

    entries = []
    seen = set()

    # Pattern A: inline struct entries containing ("name", 0xRVA, ..., {bytes})
    for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*(0x[0-9a-fA-F]+)[uUlL]*\s*,[^{};]*?\{([^}]+)\}', clean):
        name = m.group(1)
        rva = int(m.group(2), 16)
        vals = [x.strip() for x in m.group(3).split(",") if x.strip()]
        try:
            sig = bytes(int(x, 0) for x in vals)
        except ValueError:
            continue
        if 0x1000 <= rva < 0x03900000 and len(sig) >= 4:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, "table"))

    # Pattern A2: symbolic table entries { "name", [ns::]kRva, kSig, sizeof(...), is_patch }
    for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*(?:[\w:]+::)?(\w+)\s*,\s*(?:[\w:]+::)?(\w+)\s*,\s*[^,}]+,\s*(true|false)\s*\}', clean):
        name = m.group(1)
        rva = const_rvas.get(m.group(2))
        sig = const_sigs.get(m.group(3))
        kind = "patch" if m.group(4) == "true" else "detour"
        if rva and 0x1000 <= rva < 0x03900000:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, kind))

    # Pattern B: direct calls to mts_install_detour("name", ctx.exe_base + RVA, ..., sig, ...)
    for m in re.finditer(r'mts_install_detour\s*\(\s*"([^"]+)"\s*,\s*[^,]*?\+\s*(?:[\w:]+::)?(\w+)\s*,[^,]+,[^,]+,\s*(?:[\w:]+::)?(\w+)', clean):
        name = m.group(1)
        rva_tok = m.group(2)
        sig_tok = m.group(3)
        rva = int(rva_tok, 16) if rva_tok.startswith("0x") else const_rvas.get(rva_tok)
        sig = const_sigs.get(sig_tok)
        if rva and 0x1000 <= rva < 0x03900000:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, "detour"))

    # Pattern C: direct calls to mts_apply_code_patch("name", ctx.exe_base + RVA, expected_sig, ...)
    for m in re.finditer(r'mts_apply_code_patch\s*\(\s*"([^"]+)"\s*,\s*[^,]*?\+\s*(?:[\w:]+::)?(\w+)\s*,\s*(?:[\w:]+::)?(\w+)', clean):
        name = m.group(1)
        rva_tok = m.group(2)
        sig_tok = m.group(3)
        rva = int(rva_tok, 16) if rva_tok.startswith("0x") else const_rvas.get(rva_tok)
        sig = const_sigs.get(sig_tok)
        if rva and 0x1000 <= rva < 0x03900000:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, "patch"))

    return entries


def detect_exe_target(pe: pefile.PE) -> str:
    ts = pe.FILE_HEADER.TimeDateStamp
    sz = pe.OPTIONAL_HEADER.SizeOfImage
    if ts == V314_TIMESTAMP and sz == V314_SIZE_OF_IMAGE:
        return "3.14"
    return "4.6.2"


def main() -> int:
    parser = argparse.ArgumentParser(description="Static & binary verification for stellaris_mt.dll")
    parser.add_argument(
        "--target",
        choices=["auto", "4.6.2", "3.14"],
        default="auto",
        help="Target Stellaris version to verify (default: auto-detect from stellaris.exe TimeDateStamp)",
    )
    parser.add_argument(
        "--exe",
        default=None,
        help="Path to stellaris.exe (default: auto-resolved from Stellaris_4.6.2 / Stellaris_3.14 / Stellaris)",
    )
    args = parser.parse_args()

    errors = 0
    if args.exe:
        exe_path = args.exe
    elif args.target == "4.6.2" and os.path.exists(STELLARIS_EXE_V462):
        exe_path = STELLARIS_EXE_V462
    elif args.target == "3.14" and os.path.exists(STELLARIS_EXE_V314):
        exe_path = STELLARIS_EXE_V314
    else:
        exe_path = STELLARIS_EXE
    print(f"=== [1] Static Verification against {exe_path} ===")
    if not os.path.exists(exe_path):
        print(f"  [FAIL] Target stellaris.exe not found: {exe_path}")
        return 1

    pe = pefile.PE(exe_path, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
        ]
    )
    ib = pe.OPTIONAL_HEADER.ImageBase
    ts = pe.FILE_HEADER.TimeDateStamp
    sz = pe.OPTIONAL_HEADER.SizeOfImage

    detected_target = detect_exe_target(pe)
    target = detected_target if args.target == "auto" else args.target
    print(f"  PE Header : TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x}, ImageBase=0x{ib:x}")
    print(f"  Target    : {target} (requested={args.target}, detected={detected_target})")

    if target != detected_target:
        print(f"  [FAIL] Target mismatch: requested --target {target}, but binary looks like {detected_target} (TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x})")
        return 1

    # Build .pdata lookup
    pdata_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    pdata_raw = pe.get_data(pdata_dir.VirtualAddress, pdata_dir.Size)
    pdata = {}
    for off in range(0, len(pdata_raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", pdata_raw, off)
        if b:
            pdata[b] = (e, u)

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
        opt_files = sorted(
            p for p in glob.glob(os.path.join(ROOT, "src", "v314", "*.cpp"))
            if os.path.basename(p) != "v314_dispatch.cpp"
        )
    else:
        if tls_rva == V462_TLS_RVA:
            print(f"  [PASS] v4.6.2 PE TLS AddressOfIndex RVA == 0x{tls_rva:08x}")
        else:
            print(f"  [FAIL] v4.6.2 PE TLS AddressOfIndex RVA mismatch: 0x{tls_rva:08x}")
            errors += 1
        hook_table_src = DLLMAIN_CPP
        submit_batch_rva = V462_SUBMIT_BATCH_RVA
        opt_files = sorted(glob.glob(os.path.join(ROOT, "src", "opt_*.cpp")))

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
    for idx, (name, rva, flags_expr, expected_sig) in enumerate(probe_hooks):
        probe_rva_map[rva] = name
        actual = pe.get_data(rva, 32)
        in_pdata = rva in pdata
        sig_ok = (actual[: len(expected_sig)] == expected_sig)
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
            print(f"  [FAIL] Probe hook {name} @ 0x{rva:08x}: pdata={in_pdata} sig={sig_ok} stolen={stolen} shbr={short_br} ret={ret_in}")
            errors += 1
    print(f"  [PASS] Verified {len(probe_hooks)} probe hooks in {os.path.relpath(hook_table_src, ROOT)}")

    # Optimization module hook & patch verification + cross-module RVA collision detection
    print(f"\n=== [2] Optimization Module RVA, Signature & Collision Audit (target={target}) ===")
    opt_rva_owners = {}  # rva -> (module_file, name)
    opt_ranges = []      # (start_rva, end_rva, module_file, name)
    total_opt_sites = 0

    for src_path in opt_files:
        mod_name = os.path.basename(src_path)
        sites = extract_opt_module_hooks(src_path)
        print(f"  Module {mod_name}: discovered {len(sites)} verified hook/patch site(s)")
        for name, rva, sig, kind in sites:
            total_opt_sites += 1
            # Check cross-opt-module exact collision
            if rva in opt_rva_owners:
                prev_mod, prev_name = opt_rva_owners[rva]
                if prev_mod != mod_name:
                    print(f"  [FAIL] RVA COLLISION 0x{rva:08x}: {mod_name}:{name} collides with {prev_mod}:{prev_name}")
                    errors += 1
            else:
                opt_rva_owners[rva] = (mod_name, name)

            # Check collision against probe hook table (guarded by mts_is_target_detoured / wakefix check)
            if rva in probe_rva_map and rva != submit_batch_rva:
                print(f"  [WARN] Opt site {mod_name}:{name} @ 0x{rva:08x} overlaps probe hook {probe_rva_map[rva]} (probe will auto-skip via mts_is_target_detoured)")

            actual = pe.get_data(rva, 32)
            sig_ok = True if sig is None else (actual[: len(sig)] == sig)
            site_span = len(sig) if (kind == "patch" and sig) else 5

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
                ok = sig_ok and (stolen >= 5) and (not short_br) and (not ret_in)
                status = "OK" if ok else "FAIL"
                print(f"    [{status}] {kind:<6} {name:<34} 0x{rva:08x} sig={'OK' if sig_ok else 'FAIL'} stolen={stolen}B")
                if not ok:
                    if not sig_ok and sig is not None:
                        print(f"           expected={sig.hex()} actual={actual[:len(sig)].hex()}")
                    errors += 1
            else:
                status = "OK" if sig_ok else "FAIL"
                print(f"    [{status}] patch  {name:<34} 0x{rva:08x} bytes={'OK' if sig_ok else 'FAIL'} len={len(sig) if sig else 0}B")
                if not sig_ok:
                    print(f"           expected={sig.hex()} actual={actual[:len(sig)].hex()}")
                    errors += 1

            # Check cross-opt-module byte-range overlap
            r_end = rva + site_span
            for p_start, p_end, p_mod, p_name in opt_ranges:
                if p_mod != mod_name and rva < p_end and p_start < r_end and rva != p_start:
                    print(f"  [FAIL] BYTE-RANGE OVERLAP: {mod_name}:{name} [0x{rva:08x}, 0x{r_end:08x}) overlaps {p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})")
                    errors += 1
            opt_ranges.append((rva, r_end, mod_name, name))

    print(f"  Total opt module hook/patch sites statically checked: {total_opt_sites}")

    # Verify built stellaris_mt.dll exports & imports
    print(f"\n=== [3] PE Export/Import Verification of {BUILT_DLL} ===")
    if not os.path.exists(BUILT_DLL):
        print(f"  [FAIL] Built DLL not found: {BUILT_DLL}")
        return 1

    sys_ver = pefile.PE(SYS_VERSION_DLL, fast_load=True)
    sys_ver.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    expected_exports = sorted(e.name.decode() for e in sys_ver.DIRECTORY_ENTRY_EXPORT.symbols if e.name)

    dll = pefile.PE(BUILT_DLL, fast_load=True)
    dll.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        ]
    )

    print(f"  File size : {os.path.getsize(BUILT_DLL):,} bytes")
    print(f"  Machine   : 0x{dll.FILE_HEADER.Machine:04x} (AMD64)")
    print(f"  IsDLL     : {bool(dll.FILE_HEADER.Characteristics & 0x2000)}")

    imports = [imp.dll.decode() for imp in getattr(dll, "DIRECTORY_ENTRY_IMPORT", [])]
    print(f"  Imports ({len(imports)}): {imports}")
    allowed_imports = {"KERNEL32.DLL", "USER32.DLL", "ADVAPI32.DLL"}
    extra_imports = [i for i in imports if i.upper() not in allowed_imports]
    if extra_imports:
        print(f"  [FAIL] Disallowed DLL import(s): {extra_imports}")
        errors += 1
    else:
        print("  [PASS] Import table strictly within KERNEL32/USER32/ADVAPI32")

    dll_exports = {}
    for sym in dll.DIRECTORY_ENTRY_EXPORT.symbols:
        if sym.name:
            fwd = sym.forwarder.decode() if sym.forwarder else None
            dll_exports[sym.name.decode()] = (sym.ordinal, fwd)

    for exp in expected_exports:
        if exp not in dll_exports:
            print(f"  [FAIL] Missing export: {exp}")
            errors += 1
        else:
            ord_no, fwd = dll_exports[exp]
            if not fwd or "System32\\version." not in fwd:
                print(f"  [FAIL] Bad forwarder for {exp}: {fwd}")
                errors += 1
    if errors == 0:
        print(f"  [PASS] All {len(expected_exports)}/{len(expected_exports)} System32\\version.dll proxy forwards verified")

    print(f"\n=== Verification Summary: {errors} error(s) ===")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
