#!/usr/bin/env python3
"""
Read-only PE64 RVA, .pdata bounds, x86-64 prologue disassembler, stolen-byte safety
checker, XMM float/double ABI hint detector, and C++ 12-byte signature generator
for Stellaris v4.6.2 (9281) and v3.14.1592653 (b9c5).

Zero mandatory pip dependencies (parses PE64 headers, sections, and .pdata with
Python's built-in `struct` module and includes a built-in port of `hook.cpp`'s
`decode_x64_insn`, automatically upgrading to full Capstone disassembly whenever
`capstone` is installed in the active Python environment).

Examples:
    py -3.11 .github/Scripts/inspect_rva.py --target 4.6.2 --rva 0x002ee290 0x00a44970
    py -3    .github/Scripts/inspect_rva.py --target 3.14  --rva 0x00165e10 --bytes 48
"""
import argparse
import bisect
import os
import struct
import sys
from typing import List, Optional, Tuple

try:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # type: ignore
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

V314_TIMESTAMP = 0x67E6BAF7
V314_SIZE_OF_IMAGE = 0x03011000
V462_TIMESTAMP = 0x6B12A621


class MiniPE64:
    """Zero-dependency read-only PE64 reader for headers, sections, and .pdata."""

    def __init__(self, path: str, headers_only: bool = False):
        self.path = path
        with open(path, "rb") as f:
            if headers_only:
                self.raw = f.read(65536)
            else:
                self.raw = f.read()

        if len(self.raw) < 0x100 or self.raw[:2] != b"MZ":
            raise ValueError(f"Not a valid MZ image: {path}")
        e_lfanew = struct.unpack_from("<I", self.raw, 0x3C)[0]
        if e_lfanew + 0x108 > len(self.raw) or self.raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Invalid PE signature in {path}")

        coff_off = e_lfanew + 4
        machine, num_sections, ts, _, _, opt_size, _ = struct.unpack_from(
            "<HHIIIHH", self.raw, coff_off
        )
        opt_off = coff_off + 20
        magic = struct.unpack_from("<H", self.raw, opt_off)[0]
        if machine != 0x8664 or magic != 0x20B:
            raise ValueError(f"Not a PE32+ AMD64 binary: {path}")

        self.time_date_stamp = ts
        self.image_base = struct.unpack_from("<Q", self.raw, opt_off + 24)[0]
        self.size_of_image = struct.unpack_from("<I", self.raw, opt_off + 56)[0]
        num_rva_sizes = struct.unpack_from("<I", self.raw, opt_off + 108)[0]

        self.data_dirs: List[Tuple[int, int]] = []
        dd_off = opt_off + 112
        for i in range(min(num_rva_sizes, 16)):
            vaddr, sz = struct.unpack_from("<II", self.raw, dd_off + i * 8)
            self.data_dirs.append((vaddr, sz))

        self.sections = []
        sec_off = opt_off + opt_size
        for i in range(num_sections):
            s_off = sec_off + i * 40
            name_raw, vsize, vaddr, raw_sz, raw_ptr = struct.unpack_from(
                "<8sIIII", self.raw, s_off
            )
            name = name_raw.rstrip(b"\x00").decode("ascii", errors="replace")
            self.sections.append((name, vaddr, vsize, raw_ptr, raw_sz))

    def rva_to_offset(self, rva: int) -> Optional[Tuple[int, str, int]]:
        for name, vaddr, vsize, raw_ptr, raw_sz in self.sections:
            span = max(vsize, raw_sz)
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta < raw_sz:
                    return raw_ptr + delta, name, raw_sz - delta
                return None
        return None

    def get_data(self, rva: int, length: int) -> bytes:
        res = self.rva_to_offset(rva)
        if res is None:
            raise ValueError(f"RVA 0x{rva:08x} is not backed by raw section data")
        file_off, _, avail = res
        return self.raw[file_off : file_off + min(length, avail)]

    def find_section_name(self, rva: int) -> str:
        for name, vaddr, vsize, _, raw_sz in self.sections:
            if vaddr <= rva < vaddr + max(vsize, raw_sz):
                return name
        return "<unmapped>"

    def load_pdata_sorted(self):
        if len(self.data_dirs) <= 3:
            return [], []
        p_rva, p_sz = self.data_dirs[3]  # IMAGE_DIRECTORY_ENTRY_EXCEPTION
        if not p_rva or not p_sz:
            return [], []
        raw_pdata = self.get_data(p_rva, p_sz)
        entries = []
        for off in range(0, len(raw_pdata) - 11, 12):
            b, e, u = struct.unpack_from("<III", raw_pdata, off)
            if b:
                entries.append((b, e, u))
        entries.sort(key=lambda x: x[0])
        starts = [x[0] for x in entries]
        return starts, entries


def classify_pe(pe: MiniPE64) -> str:
    if pe.time_date_stamp == V314_TIMESTAMP and pe.size_of_image == V314_SIZE_OF_IMAGE:
        return "3.14"
    if pe.time_date_stamp == V462_TIMESTAMP or pe.size_of_image > 0x03500000:
        return "4.6.2"
    return "unknown"


def discover_stellaris_exe(target: str) -> str:
    if target == "4.6.2":
        env_candidates = ["STELLARIS_V462_EXE", "STELLARIS_EXE"]
        folders = ["Stellaris_4.6.2", "Stellaris"]
    elif target == "3.14":
        env_candidates = ["STELLARIS_V314_EXE", "STELLARIS_EXE"]
        folders = ["Stellaris_3.14", "Stellaris"]
    else:
        env_candidates = ["STELLARIS_EXE", "STELLARIS_V462_EXE", "STELLARIS_V314_EXE"]
        folders = ["Stellaris", "Stellaris_4.6.2", "Stellaris_3.14"]

    for ev in env_candidates:
        val = os.environ.get(ev, "").strip()
        if val and os.path.isfile(val):
            return val

    drives = ["C", "D", "E", "F", "G", "H"]
    roots = [
        r"SteamLibrary\steamapps\common",
        r"Program Files (x86)\Steam\steamapps\common",
        r"Program Files\Steam\steamapps\common",
        r"Games\Steam\steamapps\common",
    ]
    matches = []
    for d in drives:
        for r in roots:
            for fn in folders:
                cand = f"{d}:\\{r}\\{fn}\\stellaris.exe"
                if os.path.isfile(cand) and cand not in matches:
                    matches.append(cand)

    if target in ("4.6.2", "3.14"):
        for cand in matches:
            try:
                pe = MiniPE64(cand, headers_only=True)
                if classify_pe(pe) == target:
                    return cand
            except Exception:
                continue
    return matches[0] if matches else ""


def _parse_modrm(code: bytes, pos: int) -> Tuple[Optional[int], bool]:
    if pos >= len(code):
        return None, False
    modrm = code[pos]
    pos += 1
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    if mod == 3:
        return pos, False
    is_rip = False
    if rm == 4:
        if pos >= len(code):
            return None, False
        sib = code[pos]
        pos += 1
        if mod == 0 and (sib & 7) == 5:
            return (pos + 4, False) if pos + 4 <= len(code) else (None, False)
    elif mod == 0 and rm == 5:
        if pos + 4 > len(code):
            return None, False
        return pos + 4, True
    if mod == 1:
        return (pos + 1, is_rip) if pos + 1 <= len(code) else (None, False)
    if mod == 2:
        return (pos + 4, is_rip) if pos + 4 <= len(code) else (None, False)
    return pos, is_rip


def decode_x64_fallback(code: bytes) -> Tuple[int, bool, bool, bool, str]:
    """Pure-Python mirror of `mts::decode_x64_insn` (`mt/src/hook.cpp`).
    Returns (length, is_short_br, is_ret, is_rip_rel, xmm_hint).
    """
    if not code:
        return 0, False, False, False, ""
    pos = 0
    op66 = False
    op_f2 = False
    op_f3 = False
    rex_w = False
    while pos < len(code):
        b = code[pos]
        if b == 0x66:
            op66 = True
            pos += 1
        elif b == 0xF2:
            op_f2 = True
            pos += 1
        elif b == 0xF3:
            op_f3 = True
            pos += 1
        elif b in (0x67, 0xF0, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
            pos += 1
        else:
            break
    if pos < len(code) and (code[pos] & 0xF0) == 0x40:
        rex_w = (code[pos] & 0x08) != 0
        pos += 1
    if pos >= len(code):
        return 0, False, False, False, ""
    op = code[pos]
    pos += 1

    if op == 0x0F:
        if pos >= len(code):
            return 0, False, False, False, ""
        op2 = code[pos]
        pos += 1
        xmm_hint = ""
        if op2 in (0x10, 0x11, 0x58, 0x59, 0x5C, 0x5E, 0x2F):
            if op_f2 or (op66 and op2 == 0x2F):
                xmm_hint = "64-bit double (F2/66 SSE2)"
            elif op_f3 or (not op66 and op2 == 0x2F):
                xmm_hint = "32-bit float (F3/NP SSE)"
        if 0x80 <= op2 <= 0x8F:
            return (pos + 4 if pos + 4 <= len(code) else 0), False, False, False, ""
        if op2 in (0x05, 0x07, 0x31, 0xA2, 0x0B) or (0xC8 <= op2 <= 0xCF):
            return pos, False, False, False, ""
        has_imm8 = op2 in (0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6)
        end_p, is_rip = _parse_modrm(code, pos)
        if end_p is None:
            return 0, False, False, False, ""
        if has_imm8:
            end_p += 1
        return (end_p if end_p <= len(code) else 0), False, False, is_rip, xmm_hint

    if (0x50 <= op <= 0x5F) or (0x90 <= op <= 0x99) or op in (0x9C, 0x9D, 0xCC, 0xFC, 0xFD, 0xC9):
        return pos, False, False, False, ""
    if op in (0xC3, 0xCB):
        return pos, False, True, False, ""
    if op in (0xC2, 0xCA):
        return (pos + 2 if pos + 2 <= len(code) else 0), False, True, False, ""
    if (0x70 <= op <= 0x7F) or (0xE0 <= op <= 0xE3) or op == 0xEB:
        return (pos + 1 if pos + 1 <= len(code) else 0), True, False, False, ""
    if op in (0xE8, 0xE9):
        return (pos + 4 if pos + 4 <= len(code) else 0), False, False, False, ""
    if 0xB0 <= op <= 0xB7:
        return (pos + 1 if pos + 1 <= len(code) else 0), False, False, False, ""
    if 0xB8 <= op <= 0xBF:
        imm = 8 if rex_w else (2 if op66 else 4)
        return (pos + imm if pos + imm <= len(code) else 0), False, False, False, ""
    if (op <= 0x3B and (op & 0x04) == 0) or (0x84 <= op <= 0x8B) or op in (0x8D, 0x8F, 0x63, 0xFE, 0xFF) or (0xD0 <= op <= 0xD3):
        end_p, is_rip = _parse_modrm(code, pos)
        return (end_p or 0), False, False, is_rip, ""
    if op in (0x80, 0x82, 0x83, 0x6B, 0xC0, 0xC1, 0xC6):
        end_p, is_rip = _parse_modrm(code, pos)
        return ((end_p + 1) if end_p and end_p + 1 <= len(code) else 0), False, False, is_rip, ""
    if op in (0x81, 0x69, 0xC7):
        end_p, is_rip = _parse_modrm(code, pos)
        imm = 2 if op66 else 4
        return ((end_p + imm) if end_p and end_p + imm <= len(code) else 0), False, False, is_rip, ""
    return 0, False, False, False, ""


def inspect_single_rva(pe: MiniPE64, starts, pdata_entries, rva: int, dump_bytes: int) -> int:
    ib = pe.image_base
    sec_name = pe.find_section_name(rva)
    try:
        raw = pe.get_data(rva, max(dump_bytes, 32))
    except Exception as exc:
        print(f"\n[FAIL] RVA 0x{rva:08x}: unable to read bytes from PE ({exc})")
        return 1

    idx = bisect.bisect_right(starts, rva) - 1
    pdata_desc = "NONE (not covered by .pdata!)"
    if idx >= 0:
        b, e, u = pdata_entries[idx]
        if b == rva:
            pdata_desc = f"ENTRY  [0x{b:08x} .. 0x{e:08x}) size=0x{e - b:x} unwind=0x{u:08x}"
        elif b < rva < e:
            pdata_desc = f"INSIDE [0x{b:08x} .. 0x{e:08x}) +0x{rva - b:x} (size=0x{e - b:x})"

    sig12 = ", ".join(f"0x{b:02x}" for b in raw[:12])
    print(f"\n=== RVA 0x{rva:08x} (VA 0x{ib + rva:016x}) | Section: {sec_name} ===")
    print(f"  .pdata  : {pdata_desc}")
    print(f"  C++ 12B : constexpr uint8_t kSig_0x{rva:08x}[12] = {{ {sig12} }};")

    stolen5 = 0
    stolen14 = 0
    short_br_5 = False
    ret_5 = False
    rip_rel_5 = False
    xmm_hints = []

    if HAS_CAPSTONE:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        print("  Disasm  (Capstone x64):")
        for ins in md.disasm(raw[:dump_bytes], ib + rva):
            rel_off = ins.address - (ib + rva)
            b0 = ins.bytes[0]
            is_short = (0x70 <= b0 <= 0x7F) or (0xE0 <= b0 <= 0xE3) or (b0 == 0xEB)
            is_ret = b0 in (0xC2, 0xC3, 0xCA, 0xCB)
            is_rip = "[rip" in ins.op_str.lower()

            if stolen5 < 5:
                stolen5 += ins.size
                short_br_5 = short_br_5 or is_short
                ret_5 = ret_5 or is_ret
                rip_rel_5 = rip_rel_5 or is_rip
            if stolen14 < 14:
                stolen14 += ins.size

            mnem = ins.mnemonic.lower()
            if mnem.endswith("sd") and "xmm" in ins.op_str.lower():
                xmm_hints.append(f"+0x{rel_off:02x} {ins.mnemonic} {ins.op_str} -> 64-bit double")
            elif mnem.endswith("ss") and "xmm" in ins.op_str.lower():
                xmm_hints.append(f"+0x{rel_off:02x} {ins.mnemonic} {ins.op_str} -> 32-bit float")

            tags = []
            if rel_off < stolen5:
                tags.append("STOLEN-5B")
            if is_short:
                tags.append("SHORT-BR!")
            if is_ret:
                tags.append("RET!")
            if is_rip:
                tags.append("RIP-REL")
            tag_str = f"  ; [{' '.join(tags)}]" if tags else ""
            hex_str = " ".join(f"{x:02x}" for x in ins.bytes)
            print(f"    +0x{rel_off:02x} (0x{ins.address - ib:08x}): {hex_str:<26} {ins.mnemonic:<8} {ins.op_str}{tag_str}")
    else:
        print("  Disasm  (Built-in hook.cpp x64 decoder; install `capstone` for full mnemonics):")
        pos = 0
        limit = min(dump_bytes, len(raw))
        while pos < limit:
            ilen, is_short, is_ret, is_rip, xhint = decode_x64_fallback(raw[pos:limit])
            if ilen == 0:
                print(f"    +0x{pos:02x} (0x{rva + pos:08x}): {raw[pos]:02x}                         <unhandled opcode in fallback>")
                break
            rel_off = pos
            if stolen5 < 5:
                stolen5 += ilen
                short_br_5 = short_br_5 or is_short
                ret_5 = ret_5 or is_ret
                rip_rel_5 = rip_rel_5 or is_rip
            if stolen14 < 14:
                stolen14 += ilen
            if xhint:
                xmm_hints.append(f"+0x{rel_off:02x} -> {xhint}")
            tags = []
            if rel_off < stolen5:
                tags.append("STOLEN-5B")
            if is_short:
                tags.append("SHORT-BR!")
            if is_ret:
                tags.append("RET!")
            if is_rip:
                tags.append("RIP-REL")
            tag_str = f"  ; [{' '.join(tags)}]" if tags else ""
            hex_str = " ".join(f"{x:02x}" for x in raw[pos : pos + ilen])
            print(f"    +0x{rel_off:02x} (0x{rva + rel_off:08x}): {hex_str:<26} ({ilen}B){tag_str}")
            pos += ilen

    ok5 = (stolen5 >= 5) and (not short_br_5) and (not ret_5)
    verdict = "SAFE (5B near-detour OK)" if ok5 else "UNSAFE for 5B prologue detour!"
    print(
        f"  Detour  : {verdict} | stolen_5B={stolen5}B "
        f"(rip_rel={rip_rel_5}, short_br={short_br_5}, ret={ret_5}) | stolen_14B={stolen14}B"
    )
    if xmm_hints:
        print("  XMM ABI : " + " | ".join(xmm_hints[:4]))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only Stellaris PE64 RVA & prologue inspector")
    ap.add_argument("--target", choices=["auto", "4.6.2", "3.14"], default="auto")
    ap.add_argument("--exe", default="", help="Optional path to stellaris.exe")
    ap.add_argument("--rva", nargs="+", required=True, help="One or more RVAs in hex (e.g. 0x002ee290)")
    ap.add_argument("--bytes", type=int, default=32, help="Number of bytes to disassemble (default: 32)")
    args = ap.parse_args()

    exe_path = args.exe.strip() if args.exe else discover_stellaris_exe(args.target)
    if not exe_path or not os.path.isfile(exe_path):
        print(
            f"[ERROR] Local stellaris.exe for target='{args.target}' not found. "
            "Pass --exe <path> or set STELLARIS_V462_EXE / STELLARIS_V314_EXE.",
            file=sys.stderr,
        )
        return 1

    pe = MiniPE64(exe_path)
    detected = classify_pe(pe)
    print(
        f"Binary : {exe_path}\n"
        f"Header : TimeDateStamp=0x{pe.time_date_stamp:08x} "
        f"SizeOfImage=0x{pe.size_of_image:08x} "
        f"ImageBase=0x{pe.image_base:x} (detected={detected})"
    )
    if args.target != "auto" and detected != args.target:
        print(
            f"[ERROR] Requested --target {args.target}, but {exe_path} detected as {detected}",
            file=sys.stderr,
        )
        return 1

    starts, pdata_entries = pe.load_pdata_sorted()
    rc = 0
    for tok in args.rva:
        rva = int(tok, 16)
        rc |= inspect_single_rva(pe, starts, pdata_entries, rva, args.bytes)
    return rc


if __name__ == "__main__":
    sys.exit(main())
