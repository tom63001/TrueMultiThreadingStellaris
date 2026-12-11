#!/usr/bin/env python3
"""
Static verifier for stellaris_probe.dll and all 23 Stellaris v4.6.2 (9281) hook targets.
Read-only against D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe.
Does NOT launch stellaris.exe.
"""

import os
import re
import struct
import sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EXE_PATH = r"D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe"
PROBE_ROOT = os.path.dirname(os.path.abspath(__file__))
DLLMAIN_PATH = os.path.join(PROBE_ROOT, "src", "dllmain.cpp")
DLL_PATH = os.path.join(PROBE_ROOT, "build", "stellaris_probe.dll")
SYS_VERSION_DLL = r"C:\Windows\System32\version.dll"


def parse_hook_table(path: str):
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


def verify_stellaris_targets(hooks):
    print(f"=== [1] Static Prologue & Trampoline Verification against {EXE_PATH} ===")
    pe = pefile.PE(EXE_PATH, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
    ])
    ib = pe.OPTIONAL_HEADER.ImageBase

    # Load .pdata map
    pdata = {}
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".pdata":
            data = s.get_data()
            for off in range(0, len(data), 12):
                if off + 12 > len(data):
                    break
                b, e, u = struct.unpack_from("<III", data, off)
                if b == 0 and e == 0:
                    break
                pdata[b] = (e, u)

    # Verify hardcoded Stellaris v4.6.2 (9281) metadata RVAs
    errors = 0
    tls_idx_rva = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfIndex - ib
    if tls_idx_rva != 0x0334f560:
        print(f"  [FAIL] TLS AddressOfIndex RVA mismatch: 0x{tls_idx_rva:08x} != 0x0334f560")
        errors += 1
    else:
        print(f"  [PASS] PE TLS AddressOfIndex RVA == 0x{tls_idx_rva:08x}")

    # Verify CGameState+0x95c perf-run check & clear inside AdvanceTick
    check_bytes = pe.get_data(0x002eec4b, 7)
    clear_bytes = pe.get_data(0x002eed18, 7)
    if check_bytes == bytes.fromhex("80be5c09000000") and clear_bytes == bytes.fromhex("c6865c09000000"):
        print("  [PASS] AdvanceTick CGameState+0x95c perf-run check/clear opcodes verified (0x002eec4b / 0x002eed18)")
    else:
        print(f"  [FAIL] AdvanceTick CGameState+0x95c bytes mismatch: {check_bytes.hex()} / {clear_bytes.hex()}")
        errors += 1

    # Verify CPdxTaskPool global RVA 0x0384a800 in SetTaskPool (0x01d02c94)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins_pool = list(md.disasm(pe.get_data(0x01d02c94, 7), ib + 0x01d02c94))[0]
    disp_pool = struct.unpack_from("<i", pe.get_data(0x01d02c94, 7), 3)[0]
    pool_rva = (0x01d02c94 + ins_pool.size + disp_pool)
    if pool_rva == 0x0384a800:
        print(f"  [PASS] CPdxTaskPool* global RVA == 0x{pool_rva:08x}")
    else:
        print(f"  [FAIL] CPdxTaskPool* global RVA mismatch: 0x{pool_rva:08x}")
        errors += 1

    # Verify Stage 2B CGameState entity count offsets & StartPerfRun / GetYear constants
    gs_checks = [
        ("StartPerfRun sets CGameState+0x95c=1",  0x002f999d, bytes.fromhex("c6815c09000001")),
        ("GetYear epoch 0x029c55c0",              0x00a68547, bytes.fromhex("81eac0559c02")),
        ("CGameState+0x2fc fleets (MicroUpdate)", 0x002ef7a0, bytes.fromhex("4d63bd fc020000".replace(" ", ""))),
        ("CGameState+0x344 ships (MicroUpdate)",  0x002eff8d, bytes.fromhex("4d63a5 44030000".replace(" ", ""))),
        ("CGameState+0x35c countries (UpdateAI)", 0x003015cb, bytes.fromhex("486381 5c030000".replace(" ", ""))),
        ("CGameState+0x38c systems (DailyUpd)",   0x002fbd1e, bytes.fromhex("418b9e 8c030000".replace(" ", ""))),
        ("CGameState+0x398 CPlanetMgr (Monthly)", 0x002feeee, None), # verified below via lea rcx, [r14+0x398]
        ("CGameState+0x43c pop_groups (Daily)",   0x002fbfa8, bytes.fromhex("418bb6 3c040000".replace(" ", ""))),
        ("CGameState+0x514 combats (DailyUpd)",   0x002fcd99, bytes.fromhex("4963b6 14050000".replace(" ", ""))),
    ]
    for desc, rva, expected in gs_checks:
        if expected is None:
            # Verify lea rcx, [r14+0x398] at 0x002fbe47 and movsxd rax, [rsi+0x14] at 0x00f6fa22
            b1 = pe.get_data(0x002fbe47, 7)
            b2 = pe.get_data(0x00f6fa22, 4)
            ok = (b1 == bytes.fromhex("498d8e98030000") and b2 == bytes.fromhex("48634614"))
            print(f"  [{'PASS' if ok else 'FAIL'}] {desc} (+0x398+0x14 = +0x3ac colonies)")
            if not ok:
                errors += 1
        else:
            got = pe.get_data(rva, len(expected))
            ok = (got == expected)
            print(f"  [{'PASS' if ok else 'FAIL'}] {desc} @ 0x{rva:08x}")
            if not ok:
                print(f"         got={got.hex()} expected={expected.hex()}")
                errors += 1

    # Verify exact 5 inner hooks marked kHookFlagInner vs 18 outer hooks
    inner_names = [name for name, _, flags_expr, _ in hooks if "kHookFlagInner" in flags_expr]
    expected_inner = [
        "CModifierNodeManager::Update",
        "CCombatSerial",
        "ShipMicroSerial",
        "CMissile::MicroUpdateSerial",
        "ShipDailyRegen",
    ]
    if inner_names == expected_inner and len(hooks) - len(inner_names) == 18:
        print(f"  [PASS] MTS_SKIP_INNER_HOOKS partition verified: 5 inner ({inner_names}) / 18 outer")
    else:
        print(f"  [FAIL] Unexpected inner hook partition: {inner_names}")
        errors += 1

    # Verify all hooks
    print(f"\n  Verifying {len(hooks)} hooks from dllmain.cpp:")
    hdr = f"  {'#':>2}  {'Name':<30} {'RVA':<10} {'Tier':<5} {'PDATA':<5} {'Sig12':<5} {'Stolen':<6} {'Prolog':<6} {'RIPRel':<6} {'ShBr':<4}  Stolen Instructions"
    print(hdr)
    print("  " + "-" * (len(hdr) - 2))

    for idx, (name, rva, flags_expr, expected_sig) in enumerate(hooks):
        tier = "INNER" if "kHookFlagInner" in flags_expr else "outer"
        in_pdata = rva in pdata
        prolog_sz = 0
        if in_pdata:
            _, u = pdata[rva]
            prolog_sz = pe.get_data(u, 4)[1]

        actual = pe.get_data(rva, 32)
        sig_ok = (actual[: len(expected_sig)] == expected_sig)

        stolen = 0
        rip_rel_in_stolen = False
        short_br_in_stolen = False
        ret_in_stolen = False
        stolen_insns = []

        for ins in md.disasm(actual, ib + rva):
            if stolen >= 5:
                break
            if "rip" in ins.op_str:
                rip_rel_in_stolen = True
            b0 = ins.bytes[0]
            if (0x70 <= b0 <= 0x7F) or (0xE0 <= b0 <= 0xE3) or b0 == 0xEB:
                short_br_in_stolen = True
            if b0 in (0xC2, 0xC3, 0xCA, 0xCB):
                ret_in_stolen = True
            stolen_insns.append(f"{ins.mnemonic} {ins.op_str}".strip())
            stolen += ins.size

        ok = in_pdata and sig_ok and (stolen >= 5) and (stolen <= prolog_sz) and (not short_br_in_stolen) and (not ret_in_stolen)
        if not ok:
            errors += 1

        print(
            f"  {idx:2d}  {name:<30} 0x{rva:08x} "
            f"{tier:<5} "
            f"{'OK' if in_pdata else 'FAIL':<5} "
            f"{'OK' if sig_ok else 'FAIL':<5} "
            f"{stolen:2d}B    "
            f"{prolog_sz:3d}B   "
            f"{'YES' if rip_rel_in_stolen else 'no':<6} "
            f"{'YES' if short_br_in_stolen else 'no':<4}  "
            f"{'; '.join(stolen_insns)}"
        )

    return errors


def verify_probe_dll():
    print(f"\n=== [2] PE Export/Import Verification of {DLL_PATH} ===")
    errors = 0
    if not os.path.exists(DLL_PATH):
        print(f"  [FAIL] DLL not found: {DLL_PATH}")
        return 1

    pe = pefile.PE(DLL_PATH, fast_load=False)
    machine = pe.FILE_HEADER.Machine
    chars = pe.FILE_HEADER.Characteristics
    dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
    is_x64 = (machine == 0x8664)
    is_dll = bool(chars & 0x2000)

    print(f"  File size       : {os.path.getsize(DLL_PATH):,} bytes")
    print(f"  Machine         : 0x{machine:04x} ({'AMD64' if is_x64 else 'OTHER'})")
    print(f"  IsDLL           : {is_dll}")
    print(f"  DllCharacteristics: 0x{dll_chars:04x} (ASLR={bool(dll_chars & 0x40)}, NX={bool(dll_chars & 0x100)}, HighEntropyVA={bool(dll_chars & 0x20)})")

    if not (is_x64 and is_dll):
        print("  [FAIL] Not an x64 DLL!")
        errors += 1

    # Check imports (ensure zero external VCRUNTIME/MSVCP dependencies due to /MT)
    imports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="ignore")
            imports[dll] = [imp.name.decode("ascii", errors="ignore") if imp.name else f"ord_{imp.ordinal}" for imp in entry.imports]
    print(f"  Import DLLs ({len(imports)}): {list(imports.keys())}")
    for dll in imports:
        if dll.lower() not in ("kernel32.dll", "user32.dll"):
            print(f"  [WARN] Unexpected DLL dependency: {dll}")

    # Compare exports against System32\version.dll
    sys_pe = pefile.PE(SYS_VERSION_DLL, fast_load=True)
    sys_pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    sys_exports = {
        exp.name.decode("ascii"): exp.ordinal
        for exp in sys_pe.DIRECTORY_ENTRY_EXPORT.symbols
        if exp.name
    }

    dll_exports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                fwd = exp.forwarder.decode("ascii", errors="ignore") if exp.forwarder else None
                dll_exports[exp.name.decode("ascii")] = (exp.ordinal, fwd)

    print(f"  Exports ({len(dll_exports)} / {len(sys_exports)} expected from System32\\version.dll):")
    for name, expected_ord in sorted(sys_exports.items(), key=lambda kv: kv[1]):
        if name not in dll_exports:
            print(f"    [FAIL] Missing export: {name} (@{expected_ord})")
            errors += 1
        else:
            got_ord, fwd = dll_exports[name]
            ord_ok = (got_ord == expected_ord)
            fwd_ok = (fwd is not None and "system32\\version." in fwd.lower())
            if not (ord_ok and fwd_ok):
                errors += 1
            print(f"    @{got_ord:2d} {name:<28} -> {fwd} {'[OK]' if (ord_ok and fwd_ok) else '[FAIL]'}")

    return errors


def main():
    hooks = parse_hook_table(DLLMAIN_PATH)
    e1 = verify_stellaris_targets(hooks)
    e2 = verify_probe_dll()
    total = e1 + e2
    print(f"\n=== Verification Summary: {total} error(s) ===")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
