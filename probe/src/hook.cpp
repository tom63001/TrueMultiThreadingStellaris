#include "hook.h"

#include <algorithm>
#include <cstring>
#include <limits>

namespace mts {

const char* hook_status_str(HookStatus s) {
    switch (s) {
        case HookStatus::Ok:                    return "ok";
        case HookStatus::SignatureMismatch:     return "signature_mismatch";
        case HookStatus::DecodeFailed:          return "decode_failed";
        case HookStatus::ShortBranchInPrologue: return "short_branch_in_prologue";
        case HookStatus::RetInPrologue:         return "ret_in_prologue";
        case HookStatus::NearAllocFailed:       return "near_alloc_failed";
        case HookStatus::RelocationOutOfRange:  return "relocation_out_of_range";
        case HookStatus::ProtectFailed:         return "protect_failed";
        case HookStatus::InvalidArg:            return "invalid_arg";
        case HookStatus::PoolExhausted:         return "pool_exhausted";
        case HookStatus::SkippedInner:          return "skipped_inner_hook";
        default:                                return "unknown";
    }
}

namespace {

constexpr size_t kSlabSize   = 64 * 1024; // 64 KiB per executable trampoline slab
constexpr size_t kSlotSize   = 128;       // 32B entry stub + 96B trampoline per hook
constexpr size_t kMaxSlabs   = 16;

struct TrampolineSlab {
    uint8_t* base      = nullptr;
    size_t   used      = 0;
    size_t   capacity  = 0;
};

TrampolineSlab g_slabs[kMaxSlabs] = {};
size_t         g_slab_count       = 0;
SRWLOCK        g_hook_lock        = SRWLOCK_INIT;

static bool is_within_rel32(uintptr_t from_next_ip, uintptr_t to_addr) {
    int64_t diff = static_cast<int64_t>(to_addr) - static_cast<int64_t>(from_next_ip);
    return diff >= static_cast<int64_t>(std::numeric_limits<int32_t>::min()) &&
           diff <= static_cast<int64_t>(std::numeric_limits<int32_t>::max());
}

static uint8_t* alloc_near_slab(uintptr_t target_addr) {
    SYSTEM_INFO si = {};
    GetSystemInfo(&si);
    const uintptr_t gran     = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    const uintptr_t min_addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t max_addr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    // Stay comfortably within +-1.5 GiB of target_addr so both E9 rel32 and relocated RIP-rel disp32 fit.
    constexpr uintptr_t kMaxDist = 0x60000000ULL; // 1.5 GiB
    const uintptr_t lo_bound = (target_addr > min_addr + kMaxDist) ? (target_addr - kMaxDist) : min_addr;
    const uintptr_t hi_bound = (target_addr + kMaxDist < max_addr && target_addr + kMaxDist > target_addr)
                                   ? (target_addr + kMaxDist)
                                   : max_addr;

    // 1. Scan downward from target_addr
    uintptr_t probe = (target_addr >= gran) ? ((target_addr - gran) & ~(gran - 1)) : 0;
    while (probe >= lo_bound && probe >= gran) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (!VirtualQuery(reinterpret_cast<void*>(probe), &mbi, sizeof(mbi))) {
            break;
        }
        uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (mbi.State == MEM_FREE && mbi.RegionSize >= kSlabSize) {
            uintptr_t region_end = region_base + mbi.RegionSize;
            uintptr_t cand = std::min(probe, region_end - kSlabSize) & ~(gran - 1);
            if (cand >= region_base && cand >= lo_bound && cand + kSlabSize <= region_end) {
                void* p = VirtualAlloc(reinterpret_cast<void*>(cand), kSlabSize,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (p) {
                    std::memset(p, 0xCC, kSlabSize);
                    return static_cast<uint8_t*>(p);
                }
            }
        }
        if (region_base <= gran || region_base <= lo_bound) {
            break;
        }
        probe = (region_base - gran) & ~(gran - 1);
    }

    // 2. Scan upward from target_addr
    probe = (target_addr + gran) & ~(gran - 1);
    while (probe < hi_bound) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (!VirtualQuery(reinterpret_cast<void*>(probe), &mbi, sizeof(mbi))) {
            break;
        }
        uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        uintptr_t region_end  = region_base + mbi.RegionSize;
        if (mbi.State == MEM_FREE && mbi.RegionSize >= kSlabSize) {
            uintptr_t cand = (std::max(probe, region_base) + gran - 1) & ~(gran - 1);
            if (cand + kSlabSize <= region_end && cand < hi_bound) {
                void* p = VirtualAlloc(reinterpret_cast<void*>(cand), kSlabSize,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (p) {
                    std::memset(p, 0xCC, kSlabSize);
                    return static_cast<uint8_t*>(p);
                }
            }
        }
        if (region_end <= probe || region_end >= hi_bound) {
            break;
        }
        probe = region_end;
    }

    return nullptr;
}

static uint8_t* alloc_slot_near(uintptr_t target_addr) {
    // Check existing slabs for one within +-1.5 GiB of target_addr
    for (size_t i = 0; i < g_slab_count; ++i) {
        TrampolineSlab& s = g_slabs[i];
        if (s.used + kSlotSize <= s.capacity) {
            uintptr_t slot_addr = reinterpret_cast<uintptr_t>(s.base + s.used);
            int64_t diff = static_cast<int64_t>(slot_addr) - static_cast<int64_t>(target_addr);
            if (diff > -0x70000000LL && diff < 0x70000000LL) {
                uint8_t* ptr = s.base + s.used;
                s.used += kSlotSize;
                return ptr;
            }
        }
    }

    if (g_slab_count >= kMaxSlabs) {
        return nullptr;
    }

    uint8_t* new_base = alloc_near_slab(target_addr);
    if (!new_base) {
        return nullptr;
    }

    TrampolineSlab& s = g_slabs[g_slab_count++];
    s.base     = new_base;
    s.used     = kSlotSize;
    s.capacity = kSlabSize;
    return new_base;
}

static uint8_t* alloc_slot_any() {
    for (size_t i = 0; i < g_slab_count; ++i) {
        TrampolineSlab& s = g_slabs[i];
        if (s.used + kSlotSize <= s.capacity) {
            uint8_t* ptr = s.base + s.used;
            s.used += kSlotSize;
            return ptr;
        }
    }
    if (g_slab_count >= kMaxSlabs) {
        return nullptr;
    }
    void* p = VirtualAlloc(nullptr, kSlabSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) {
        return nullptr;
    }
    std::memset(p, 0xCC, kSlabSize);
    TrampolineSlab& s = g_slabs[g_slab_count++];
    s.base     = static_cast<uint8_t*>(p);
    s.used     = kSlotSize;
    s.capacity = kSlabSize;
    return s.base;
}

// Parse ModRM + optional SIB + displacement starting at code[pos].
// Returns false if out of bounds. Sets disp_offset/is_rip_rel on out.
static bool parse_modrm(const uint8_t* code, size_t max_len, size_t& pos, DecodedInsn& out) {
    if (pos >= max_len) return false;
    uint8_t modrm = code[pos++];
    uint8_t mod   = (modrm >> 6) & 3;
    uint8_t rm    = modrm & 7;

    if (mod == 3) {
        return true;
    }

    if (rm == 4) {
        if (pos >= max_len) return false;
        uint8_t sib = code[pos++];
        uint8_t base = sib & 7;
        if (mod == 0 && base == 5) {
            if (pos + 4 > max_len) return false;
            pos += 4;
            return true;
        }
    } else if (mod == 0 && rm == 5) {
        if (pos + 4 > max_len) return false;
        out.is_rip_rel  = true;
        out.disp_offset = static_cast<uint32_t>(pos);
        pos += 4;
        return true;
    }

    if (mod == 1) {
        if (pos + 1 > max_len) return false;
        pos += 1;
    } else if (mod == 2) {
        if (pos + 4 > max_len) return false;
        pos += 4;
    }
    return true;
}

static HookStatus hook_install_impl(
    uintptr_t      target_addr,
    bool           is_timing,
    uint32_t       hook_id,
    uintptr_t      dest_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    if (!target_addr || !dest_addr || !out_record) {
        return HookStatus::InvalidArg;
    }

    *out_record = HookRecord{};
    out_record->target_addr = target_addr;
    out_record->hook_id     = hook_id;

    const uint8_t* target = reinterpret_cast<const uint8_t*>(target_addr);

    // 1. Verify expected prologue signature BEFORE touching anything
    if (expected_sig && expected_sig_len > 0) {
        if (std::memcmp(target, expected_sig, expected_sig_len) != 0) {
            out_record->status = HookStatus::SignatureMismatch;
            return HookStatus::SignatureMismatch;
        }
    }

    AcquireSRWLockExclusive(&g_hook_lock);

    // 2. Try allocating a near (+-1.5 GiB) trampoline slot for a compact 5-byte E9 jump
    uint8_t* slot = alloc_slot_near(target_addr);
    bool use_14byte = false;
    if (!slot) {
        // Fallback: 14-byte absolute jump (only safe if 14+ bytes have no short branches / rets)
        slot = alloc_slot_any();
        if (!slot) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::NearAllocFailed;
            return HookStatus::NearAllocFailed;
        }
        use_14byte = true;
    }

    const uint32_t min_patch_len = use_14byte ? 14u : 5u;

    // 3. Decode whole instructions covering at least min_patch_len bytes
    DecodedInsn insns[16] = {};
    uint32_t    offsets[16] = {};
    size_t      insn_count = 0;
    uint32_t    stolen = 0;

    while (stolen < min_patch_len) {
        if (insn_count >= 16 || stolen >= 28) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::DecodeFailed;
            return HookStatus::DecodeFailed;
        }
        DecodedInsn d = decode_x64_insn(target + stolen, 32 - stolen);
        if (!d.valid || d.len == 0) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::DecodeFailed;
            return HookStatus::DecodeFailed;
        }
        if (d.is_short_br) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::ShortBranchInPrologue;
            return HookStatus::ShortBranchInPrologue;
        }
        if (d.is_ret) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::RetInPrologue;
            return HookStatus::RetInPrologue;
        }
        insns[insn_count]   = d;
        offsets[insn_count] = stolen;
        ++insn_count;
        stolen += d.len;
    }

    if (stolen > sizeof(out_record->orig_bytes)) {
        ReleaseSRWLockExclusive(&g_hook_lock);
        out_record->status = HookStatus::DecodeFailed;
        return HookStatus::DecodeFailed;
    }

    // Save original bytes
    std::memcpy(out_record->orig_bytes, target, stolen);
    out_record->stolen_len      = stolen;
    out_record->used_14byte_jmp = use_14byte;

    // 4. Build per-hook entry stub at slot + 0x00 (32 bytes reserved)
    uint8_t* entry_stub = slot;
    if (is_timing) {
        // 68 <imm32 hook_id>          ; push hook_id (8B on stack, preserves all regs & flags)
        // FF 25 00 00 00 00           ; jmp qword ptr [rip + 0]
        // <abs64 probe_enter_thunk>
        entry_stub[0] = 0x68;
        std::memcpy(entry_stub + 1, &hook_id, 4);
        entry_stub[5] = 0xFF;
        entry_stub[6] = 0x25;
        uint32_t zero = 0;
        std::memcpy(entry_stub + 7, &zero, 4);
        std::memcpy(entry_stub + 11, &dest_addr, 8);
    } else {
        // FF 25 00 00 00 00 <abs64 detour_addr>
        entry_stub[0] = 0xFF;
        entry_stub[1] = 0x25;
        uint32_t zero = 0;
        std::memcpy(entry_stub + 2, &zero, 4);
        std::memcpy(entry_stub + 6, &dest_addr, 8);
    }

    // 5. Build relocated original trampoline at slot + 0x20 (96 bytes reserved)
    uint8_t* tramp = slot + 0x20;
    size_t   tpos  = 0;

    for (size_t i = 0; i < insn_count; ++i) {
        const DecodedInsn& d   = insns[i];
        const uint32_t     off = offsets[i];
        std::memcpy(tramp + tpos, target + off, d.len);

        if (d.is_rip_rel || d.is_rel32_br) {
            int32_t orig_disp = 0;
            std::memcpy(&orig_disp, target + off + d.disp_offset, 4);

            const uintptr_t src_next_ip = target_addr + off + d.len;
            const uintptr_t dst_next_ip = reinterpret_cast<uintptr_t>(tramp + tpos + d.len);
            const int64_t   abs_target  = static_cast<int64_t>(src_next_ip) + static_cast<int64_t>(orig_disp);
            const int64_t   new_disp    = abs_target - static_cast<int64_t>(dst_next_ip);

            if (new_disp < static_cast<int64_t>(std::numeric_limits<int32_t>::min()) ||
                new_disp > static_cast<int64_t>(std::numeric_limits<int32_t>::max())) {
                ReleaseSRWLockExclusive(&g_hook_lock);
                out_record->status = HookStatus::RelocationOutOfRange;
                return HookStatus::RelocationOutOfRange;
            }
            int32_t patched_disp = static_cast<int32_t>(new_disp);
            std::memcpy(tramp + tpos + d.disp_offset, &patched_disp, 4);
        }
        tpos += d.len;
    }

    // Append jump back to (target_addr + stolen)
    const uintptr_t resume_addr = target_addr + stolen;
    const uintptr_t jmp_back_ip = reinterpret_cast<uintptr_t>(tramp + tpos);
    if (is_within_rel32(jmp_back_ip + 5, resume_addr)) {
        tramp[tpos] = 0xE9;
        int32_t rel = static_cast<int32_t>(static_cast<int64_t>(resume_addr) - static_cast<int64_t>(jmp_back_ip + 5));
        std::memcpy(tramp + tpos + 1, &rel, 4);
        tpos += 5;
    } else {
        tramp[tpos]     = 0xFF;
        tramp[tpos + 1] = 0x25;
        uint32_t zero   = 0;
        std::memcpy(tramp + tpos + 2, &zero, 4);
        std::memcpy(tramp + tpos + 6, &resume_addr, 8);
        tpos += 14;
    }

    FlushInstructionCache(GetCurrentProcess(), slot, kSlotSize);

    // 6. Patch target prologue
    uint8_t patch[32];
    std::memset(patch, 0x90, sizeof(patch)); // NOP padding for leftover bytes

    const uintptr_t entry_stub_addr = reinterpret_cast<uintptr_t>(entry_stub);
    if (!use_14byte) {
        if (!is_within_rel32(target_addr + 5, entry_stub_addr)) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::RelocationOutOfRange;
            return HookStatus::RelocationOutOfRange;
        }
        patch[0] = 0xE9;
        int32_t rel = static_cast<int32_t>(static_cast<int64_t>(entry_stub_addr) - static_cast<int64_t>(target_addr + 5));
        std::memcpy(patch + 1, &rel, 4);
    } else {
        patch[0] = 0xFF;
        patch[1] = 0x25;
        uint32_t zero = 0;
        std::memcpy(patch + 2, &zero, 4);
        std::memcpy(patch + 6, &entry_stub_addr, 8);
    }

    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(target_addr), stolen, PAGE_EXECUTE_READWRITE, &old_prot)) {
        ReleaseSRWLockExclusive(&g_hook_lock);
        out_record->status = HookStatus::ProtectFailed;
        return HookStatus::ProtectFailed;
    }

    // Use a single 64-bit write when stolen <= 8 bytes so even live patching is atomic wrt instruction fetch
    if (stolen <= 8) {
        uint64_t qword = 0;
        std::memcpy(&qword, target, 8);
        std::memcpy(&qword, patch, stolen);
        *reinterpret_cast<volatile uint64_t*>(target_addr) = qword;
    } else {
        std::memcpy(reinterpret_cast<void*>(target_addr), patch, stolen);
    }

    DWORD dummy_prot = 0;
    VirtualProtect(reinterpret_cast<void*>(target_addr), stolen, old_prot, &dummy_prot);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(target_addr), stolen);

    out_record->entry_stub_addr = entry_stub_addr;
    out_record->trampoline_addr = reinterpret_cast<uintptr_t>(tramp);
    out_record->installed       = true;
    out_record->status          = HookStatus::Ok;

    ReleaseSRWLockExclusive(&g_hook_lock);
    return HookStatus::Ok;
}

} // namespace

DecodedInsn decode_x64_insn(const uint8_t* code, size_t max_len) {
    DecodedInsn out{};
    if (!code || max_len == 0) {
        return out;
    }

    size_t pos    = 0;
    bool   op66   = false;
    bool   rex_w  = false;

    // 1. Legacy prefixes
    while (pos < max_len) {
        uint8_t b = code[pos];
        if (b == 0x66) {
            op66 = true;
            ++pos;
        } else if (b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                   b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
                   b == 0x64 || b == 0x65) {
            ++pos;
        } else {
            break;
        }
    }

    // 2. REX prefix (0x40..0x4F)
    if (pos < max_len && (code[pos] & 0xF0) == 0x40) {
        rex_w = (code[pos] & 0x08) != 0;
        ++pos;
    }

    if (pos >= max_len) {
        return out;
    }

    uint8_t op = code[pos++];

    // VEX prefixes (2-byte C5 / 3-byte C4)
    if (op == 0xC5) {
        if (pos + 2 > max_len) return out;
        ++pos; // VEX byte 2
        uint8_t vop = code[pos++];
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (vop == 0x70 || vop == 0xC2 || vop == 0xC4 || vop == 0xC5 || vop == 0xC6) {
            if (pos + 1 > max_len) return out;
            pos += 1;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }
    if (op == 0xC4) {
        if (pos + 3 > max_len) return out;
        uint8_t b1 = code[pos++];
        ++pos; // b2
        uint8_t vop = code[pos++];
        uint8_t map = b1 & 0x1F;
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (map == 3 || (map == 1 && (vop == 0x70 || vop == 0xC2 || vop == 0xC4 || vop == 0xC5 || vop == 0xC6))) {
            if (pos + 1 > max_len) return out;
            pos += 1;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // 3. Two-byte opcodes (0F xx)
    if (op == 0x0F) {
        if (pos >= max_len) return out;
        uint8_t op2 = code[pos++];

        // 3-byte opcodes: 0F 38 xx (ModRM) / 0F 3A xx (ModRM + imm8)
        if (op2 == 0x38 || op2 == 0x3A) {
            if (pos >= max_len) return out;
            ++pos; // op3
            if (!parse_modrm(code, max_len, pos, out)) return out;
            if (op2 == 0x3A) {
                if (pos + 1 > max_len) return out;
                pos += 1;
            }
            out.len   = static_cast<uint32_t>(pos);
            out.valid = true;
            return out;
        }

        // Jcc rel32 (0F 80..8F)
        if (op2 >= 0x80 && op2 <= 0x8F) {
            if (pos + 4 > max_len) return out;
            out.is_rel32_br = true;
            out.disp_offset = static_cast<uint32_t>(pos);
            pos += 4;
            out.len   = static_cast<uint32_t>(pos);
            out.valid = true;
            return out;
        }

        // No-ModRM 0F instructions (syscall, rdtsc, cpuid, endbr64 handled via 0F 1E ModRM, etc.)
        if (op2 == 0x05 || op2 == 0x07 || op2 == 0x31 || op2 == 0xA2 || op2 == 0x0B ||
            (op2 >= 0xC8 && op2 <= 0xCF)) {
            out.len   = static_cast<uint32_t>(pos);
            out.valid = true;
            return out;
        }

        // ModRM + imm8 (0F 70, 0F 71..73, 0F A4, 0F AC, 0F BA, 0F C2, 0F C4..C6)
        bool has_imm8 = (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
                         op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 ||
                         op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6);

        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (has_imm8) {
            if (pos + 1 > max_len) return out;
            pos += 1;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // 4. Single-byte opcodes
    // push/pop reg (50..5F), nop/xchg rax,reg (90..97), cbw/cwde/cdqe/cwd/cdq/cqo (98, 99), pushf/popf (9C, 9D), cld/std (FC, FD), int3 (CC)
    if ((op >= 0x50 && op <= 0x5F) || (op >= 0x90 && op <= 0x99) ||
        op == 0x9C || op == 0x9D || op == 0xCC || op == 0xFC || op == 0xFD || op == 0xC9) {
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // ret / ret imm16
    if (op == 0xC3 || op == 0xCB) {
        out.is_ret = true;
        out.len    = static_cast<uint32_t>(pos);
        out.valid  = true;
        return out;
    }
    if (op == 0xC2 || op == 0xCA) {
        if (pos + 2 > max_len) return out;
        pos += 2;
        out.is_ret = true;
        out.len    = static_cast<uint32_t>(pos);
        out.valid  = true;
        return out;
    }

    // Short relative branches: Jcc rel8 (70..7F), LOOP*/JRCXZ (E0..E3), JMP rel8 (EB)
    if ((op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3) || op == 0xEB) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.is_short_br = true;
        out.len         = static_cast<uint32_t>(pos);
        out.valid       = true;
        return out;
    }

    // CALL rel32 (E8) / JMP rel32 (E9)
    if (op == 0xE8 || op == 0xE9) {
        if (pos + 4 > max_len) return out;
        out.is_rel32_br = true;
        out.disp_offset = static_cast<uint32_t>(pos);
        pos += 4;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // MOV r8, imm8 (B0..B7)
    if (op >= 0xB0 && op <= 0xB7) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // MOV r16/32/64, imm (B8..BF)
    if (op >= 0xB8 && op <= 0xBF) {
        size_t imm = rex_w ? 8 : (op66 ? 2 : 4);
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // PUSH imm8 (6A) / PUSH imm32 (68)
    if (op == 0x6A) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }
    if (op == 0x68) {
        size_t imm = op66 ? 2 : 4;
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // AL/AX/EAX/RAX immediate ops
    if (op == 0x04 || op == 0x0C || op == 0x14 || op == 0x1C ||
        op == 0x24 || op == 0x2C || op == 0x34 || op == 0x3C || op == 0xA8) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }
    if (op == 0x05 || op == 0x0D || op == 0x15 || op == 0x1D ||
        op == 0x25 || op == 0x2D || op == 0x35 || op == 0x3D || op == 0xA9) {
        size_t imm = op66 ? 2 : 4;
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // Standard ALU / MOV / LEA / TEST / XCHG / MOVSXD with ModRM (no immediate)
    if ((op <= 0x3B && (op & 0x04) == 0) ||
        (op >= 0x84 && op <= 0x8B) || op == 0x8D || op == 0x8F || op == 0x63 ||
        (op >= 0xD0 && op <= 0xD3) || op == 0xFE || op == 0xFF) {
        if (!parse_modrm(code, max_len, pos, out)) return out;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // ModRM + imm8: 80, 82, 83, 6B, C0, C1, C6
    if (op == 0x80 || op == 0x82 || op == 0x83 || op == 0x6B ||
        op == 0xC0 || op == 0xC1 || op == 0xC6) {
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // ModRM + imm16/32: 81, 69, C7
    if (op == 0x81 || op == 0x69 || op == 0xC7) {
        if (!parse_modrm(code, max_len, pos, out)) return out;
        size_t imm = op66 ? 2 : 4;
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // F6 / F7 (unary group 3: reg 0/1 = TEST with imm8 / imm32)
    if (op == 0xF6 || op == 0xF7) {
        if (pos >= max_len) return out;
        uint8_t reg = (code[pos] >> 3) & 7;
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (reg == 0 || reg == 1) {
            size_t imm = (op == 0xF6) ? 1 : (op66 ? 2 : 4);
            if (pos + imm > max_len) return out;
            pos += imm;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    // Unrecognized opcode -> safely report invalid rather than mis-decoding
    return out;
}

bool hook_engine_init(uintptr_t near_base) {
    AcquireSRWLockExclusive(&g_hook_lock);
    bool ok = true;
    if (g_slab_count == 0 && near_base != 0) {
        uint8_t* p = alloc_near_slab(near_base);
        if (p) {
            g_slabs[g_slab_count].base     = p;
            g_slabs[g_slab_count].used     = 0;
            g_slabs[g_slab_count].capacity = kSlabSize;
            ++g_slab_count;
        } else {
            ok = false;
        }
    }
    ReleaseSRWLockExclusive(&g_hook_lock);
    return ok;
}

HookStatus hook_install_timing(
    uintptr_t      target_addr,
    uint32_t       hook_id,
    uintptr_t      enter_thunk_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    return hook_install_impl(target_addr, true, hook_id, enter_thunk_addr,
                             expected_sig, expected_sig_len, out_record);
}

HookStatus hook_install_raw(
    uintptr_t      target_addr,
    uintptr_t      detour_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    return hook_install_impl(target_addr, false, 0, detour_addr,
                             expected_sig, expected_sig_len, out_record);
}

bool hook_uninstall(HookRecord* record) {
    if (!record || !record->installed || !record->target_addr || record->stolen_len == 0) {
        return false;
    }
    AcquireSRWLockExclusive(&g_hook_lock);
    DWORD old_prot = 0;
    bool ok = false;
    if (VirtualProtect(reinterpret_cast<void*>(record->target_addr), record->stolen_len,
                       PAGE_EXECUTE_READWRITE, &old_prot)) {
        if (record->stolen_len <= 8) {
            uint64_t qword = 0;
            std::memcpy(&qword, reinterpret_cast<void*>(record->target_addr), 8);
            std::memcpy(&qword, record->orig_bytes, record->stolen_len);
            *reinterpret_cast<volatile uint64_t*>(record->target_addr) = qword;
        } else {
            std::memcpy(reinterpret_cast<void*>(record->target_addr), record->orig_bytes, record->stolen_len);
        }
        DWORD dummy = 0;
        VirtualProtect(reinterpret_cast<void*>(record->target_addr), record->stolen_len, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(record->target_addr), record->stolen_len);
        record->installed = false;
        ok = true;
    }
    ReleaseSRWLockExclusive(&g_hook_lock);
    return ok;
}

bool iat_patch(
    HMODULE     module_base,
    const char* dll_name,
    const char* func_name,
    void*       new_fn,
    void**      out_orig_fn)
{
    if (!module_base || !dll_name || !func_name || !new_fn) {
        return false;
    }

    auto* base = reinterpret_cast<uint8_t*>(module_base);
    auto* dos  = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) return false;

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + imp_dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* cur_dll = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(cur_dll, dll_name) != 0) {
            continue;
        }

        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) {
            continue;
        }

        auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);
        auto* iat_thunk  = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if (IMAGE_SNAP_BY_ORDINAL64(orig_thunk->u1.Ordinal)) {
                continue;
            }
            auto* by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + orig_thunk->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(by_name->Name), func_name) != 0) {
                continue;
            }

            DWORD old_prot = 0;
            if (!VirtualProtect(&iat_thunk->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &old_prot)) {
                return false;
            }
            if (out_orig_fn) {
                *out_orig_fn = reinterpret_cast<void*>(iat_thunk->u1.Function);
            }
            iat_thunk->u1.Function = reinterpret_cast<ULONGLONG>(new_fn);
            DWORD dummy = 0;
            VirtualProtect(&iat_thunk->u1.Function, sizeof(ULONGLONG), old_prot, &dummy);
            return true;
        }
    }

    return false;
}

} // namespace mts
