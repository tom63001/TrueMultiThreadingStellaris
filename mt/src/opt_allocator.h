#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.1 (25d2) Static UCRT Allocator RVAs
// ============================================================================
// Complete static audit of D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// (ImageBase 0x140000000, statically linked /MT UCRT, __acrt_heap at RVA 0x03343110):
//
// ALL C/C++/Clausewitz heap allocation paths funnel into exactly 5 UCRT base
// functions + 2 aligned functions (zero _expand / _aligned_realloc / _aligned_msize
// exist in the binary; the 3 non-UCRT HeapAlloc sites at 0x01e6a1c0, 0x01e6a4a0,
// and 0x022278a0 are self-contained Win32 GDI/WinMain buffers that never cross CRT):
//
//   - malloc (0x021f6f34), operator new (0x021e2a60), operator new[] (0x021e2aa4),
//     operator new(nothrow) (0x021e3098), CPdxDefaultAllocator::Alloc (0x01cfb470)
//       --> _malloc_base  (RVA 0x02216abc)
//   - calloc (0x021f1870)
//       --> _calloc_base  (RVA 0x022169dc)
//   - realloc (0x021f6f3c), _recalloc_base (0x02216284)
//       --> _realloc_base (RVA 0x02219450)
//   - free (0x021f17c4), CString/delete thunk (0x01d23cd0), operator delete (0x021e2a9c),
//     operator delete[] (0x021e3910), CPdxDefaultAllocator::Free (0x01cfb460)
//       --> _free_base    (RVA 0x0221699c; non-null entry +5 at RVA 0x022169a1)
//         NOTE: 0x0221699c begins with `test rcx, rcx; je +0x37` (short branch at +3).
//         Hooking +5 (0x022169a1: `push rbx; sub rsp, 0x20; ...`) preserves the fast
//         inline null-return, guarantees non-null RCX at exact x64 entry ABI, and has
//         zero short branches in the first 17 bytes.
//   - _recalloc_base (0x02216284)
//       --> _msize_base   (RVA 0x0220d1f0)
//   - operator new(size, align_val_t) (0x021e3120), aligned alloc thunk (0x01ee4930)
//       --> _aligned_malloc (RVA 0x021ffc84)
//   - operator delete(ptr, align_val_t) (0x021e3cd8), aligned free thunk (0x01ee4920)
//       --> _aligned_free   (RVA 0x021ffc68)
namespace allocator_rva {

inline constexpr uint32_t kAcrtHeapGlobal   = 0x03350250u;
inline constexpr uint32_t kFreeBaseEntry    = 0x02220cdcu; // 5B prefix: 48 85 c9 74 37
inline constexpr uint32_t kFreeBaseNonNull  = 0x02220ce1u; // Hook target (+5 past null check)
inline constexpr uint32_t kMallocBase       = 0x02220dfcu;
inline constexpr uint32_t kCallocBase       = 0x02220d1cu;
inline constexpr uint32_t kReallocBase      = 0x02223790u;
inline constexpr uint32_t kMsizeBase        = 0x02217530u;
inline constexpr uint32_t kAlignedMalloc    = 0x02209fc4u;
inline constexpr uint32_t kAlignedFree      = 0x02209fa8u;

} // namespace allocator_rva

struct AllocatorHookSpec {
    const char* name;
    uint32_t    rva;
    uint8_t     expected_sig[12];
    size_t      sig_len;
};

struct AllocatorStatsSnapshot {
    bool     enabled                = false;
    bool     installed              = false;
    uint32_t hooks_installed        = 0;
    uint32_t hooks_failed           = 0;
    int      mimalloc_version       = 0;
    long     purge_delay_ms         = 0;
    uint64_t mi_allocs              = 0;
    uint64_t mi_callocs             = 0;
    uint64_t mi_reallocs            = 0;
    uint64_t fallback_reallocs      = 0;
    uint64_t mi_frees               = 0;
    uint64_t fallback_frees         = 0;
    uint64_t mi_msizes              = 0;
    uint64_t mi_aligned_allocs      = 0;
    uint64_t mi_aligned_frees       = 0;
    uint64_t fallback_aligned_frees = 0;
};

// Target addresses for standalone unit/stress testing of the exact detour handlers.
struct AllocatorCustomTargets {
    uintptr_t free_base_nonnull = 0;
    uintptr_t realloc_base      = 0;
    uintptr_t msize_base        = 0;
    uintptr_t malloc_base       = 0;
    uintptr_t calloc_base       = 0;
    uintptr_t aligned_free      = 0;
    uintptr_t aligned_malloc    = 0;
};

// Inspect audited Stellaris hook table (7 entries).
const AllocatorHookSpec* get_stellaris_allocator_hook_specs(size_t* out_count);

// Aggregate zero-contention per-thread allocator telemetry counters.
AllocatorStatsSnapshot get_opt_allocator_stats();

// Test helpers used by mt/test/test_allocator.cpp to exercise the real detours
// against live Win32-Heap target functions without launching stellaris.exe.
OptModuleResult init_opt_allocator_for_test(const AllocatorCustomTargets& targets,
                                            int purge_delay_ms = 2000,
                                            MtLogFn log_fn = nullptr);
void reset_opt_allocator_for_test();

} // namespace mts
