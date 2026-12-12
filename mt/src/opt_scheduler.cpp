#include "opt_scheduler.h"
#include "version_info.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <intrin.h>

namespace mts {

// ============================================================================
// Verified Byte Signatures & In-Place TTAS Patches (Stellaris v4.6.2 / 9281)
// ============================================================================
namespace {

// 12-byte verified function prologues
constexpr uint8_t kSigSubmitBatchTask[12]      = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigSubmitSingleTask[12]     = {0x48,0x89,0x5c,0x24,0x18,0x55,0x56,0x57,0x48,0x83,0xec,0x40};
constexpr uint8_t kSigWorkerRingDrain[12]      = {0x40,0x57,0x41,0x56,0x48,0x83,0xec,0x28,0x8b,0x41,0x40,0x41};
constexpr uint8_t kSigWakeWorkers[12]          = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigWaitGroupMove[12]        = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigWaitGroupAppend[12]      = {0x48,0x89,0x74,0x24,0x18,0x57,0x48,0x83,0xec,0x20,0x8b,0x41};
constexpr uint8_t kSigTaskSlabAlloc[12]        = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigTaskSlabFree[12]         = {0x48,0x85,0xd2,0x0f,0x84,0xc4,0x00,0x00,0x00,0x48,0x89,0x5c};
constexpr uint8_t kSigGetCpuCount[12]          = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x81,0xec,0xf0,0x00,0x00};
constexpr uint8_t kSigPdxTaskSpawn[12]         = {0x48,0x89,0x5c,0x24,0x08,0x55,0x56,0x57,0x48,0x8d,0x6c,0x24};
constexpr uint8_t kSigAddWorkers[12]           = {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55};
constexpr uint8_t kSigWorkerTrampoline[12]     = {0x40,0x53,0x48,0x83,0xec,0x20,0x48,0x8b,0xd9,0x8b,0x51,0x48};
constexpr uint8_t kSigSetThreadPriorityPdx[12] = {0x48,0x83,0xec,0x28,0x85,0xc9,0x74,0x39,0x83,0xe9,0x01,0x74};
constexpr uint8_t kSigSpinWaitTask[12]         = {0x40,0x53,0x48,0x83,0xec,0x20,0x48,0x8b,0x59,0x10,0x48,0x85};
constexpr uint8_t kSigShouldRenderMidTick[12]  = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48};
constexpr uint8_t kSigMidTickRender[12]        = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x48,0x89};

// Verified in-place TTAS patches replacing naive `pause; lock bts [reg], 0; jb` loops.
// 1) CModifierNode::MarkDirty @ 0x002d2dec (20 bytes, lock ptr in rcx):
//    4x pause; test byte ptr [rcx], 1; jne -13; lock bts dword ptr [rcx], 0; jb -20
constexpr uint8_t kExpTtasMarkDirty[20] = {
    0x0f,0x1f,0x40,0x00, 0xf3,0x90, 0xf0,0x0f,0xba,0x29,0x00, 0x72,0xf7,
    0x0f,0x1f,0x80,0x00,0x00,0x00,0x00
};
constexpr uint8_t kPatTtasMarkDirty[20] = {
    0xf3,0x90, 0xf3,0x90, 0xf3,0x90, 0xf3,0x90,
    0xf6,0x01,0x01, 0x75,0xf3,
    0xf0,0x0f,0xba,0x29,0x00, 0x72,0xec
};

// 2) CModifierNode companion RW-spinlock @ 0x002ca29c (20 bytes, lock ptr in rax):
constexpr uint8_t kExpTtasModNodeComp[20] = {
    0x0f,0x1f,0x40,0x00, 0xf3,0x90, 0xf0,0x0f,0xba,0x28,0x00, 0x72,0xf7,
    0x0f,0x1f,0x80,0x00,0x00,0x00,0x00
};
constexpr uint8_t kPatTtasModNodeComp[20] = {
    0xf3,0x90, 0xf3,0x90, 0xf3,0x90, 0xf3,0x90,
    0xf6,0x00,0x01, 0x75,0xf3,
    0xf0,0x0f,0xba,0x28,0x00, 0x72,0xec
};

// 3) RWSpinLock @ 0x0082393e (18 bytes, lock ptr in rax, 3x pause TTAS):
constexpr uint8_t kExpTtasRw81feae[18] = {
    0x66,0x90, 0xf3,0x90, 0xf0,0x0f,0xba,0x28,0x00, 0x72,0xf7,
    0x0f,0x1f,0x80,0x00,0x00,0x00,0x00
};
constexpr uint8_t kPatTtasRw81feae[18] = {
    0xf3,0x90, 0xf3,0x90, 0xf3,0x90,
    0xf6,0x00,0x01, 0x75,0xf5,
    0xf0,0x0f,0xba,0x28,0x00, 0x72,0xee
};

// 4) RWSpinLock @ 0x01ea4ff9 (23 bytes, lock ptr in rax, 4x pause TTAS + 3B nop):
constexpr uint8_t kExpTtasRw1e9b469[23] = {
    0x0f,0x1f,0x80,0x00,0x00,0x00,0x00, 0xf3,0x90, 0xf0,0x0f,0xba,0x28,0x00, 0x72,0xf7,
    0x0f,0x1f,0x80,0x00,0x00,0x00,0x00
};
constexpr uint8_t kPatTtasRw1e9b469[23] = {
    0xf3,0x90, 0xf3,0x90, 0xf3,0x90, 0xf3,0x90,
    0xf6,0x00,0x01, 0x75,0xf3,
    0xf0,0x0f,0xba,0x28,0x00, 0x72,0xec,
    0x0f,0x1f,0x00
};

// 5) RWSpinLock @ 0x01ea52ed (19 bytes, lock ptr in rdi, 3x pause TTAS + 1B nop):
constexpr uint8_t kExpTtasRw1e9b75d[19] = {
    0x0f,0x1f,0x00, 0xf3,0x90, 0xf0,0x0f,0xba,0x2f,0x00, 0x72,0xf7,
    0x0f,0x1f,0x80,0x00,0x00,0x00,0x00
};
constexpr uint8_t kPatTtasRw1e9b75d[19] = {
    0xf3,0x90, 0xf3,0x90, 0xf3,0x90,
    0xf6,0x07,0x01, 0x75,0xf5,
    0xf0,0x0f,0xba,0x2f,0x00, 0x72,0xee,
    0x90
};

constexpr SchedHookVerifyEntry kVerifyTable[] = {
    { "SubmitBatchTask",      sched_rva::kSubmitBatchTask,      kSigSubmitBatchTask,      sizeof(kSigSubmitBatchTask),      false },
    { "SubmitSingleTask",     sched_rva::kSubmitSingleTask,     kSigSubmitSingleTask,     sizeof(kSigSubmitSingleTask),     false },
    { "WorkerRingDrain",      sched_rva::kWorkerRingDrain,      kSigWorkerRingDrain,      sizeof(kSigWorkerRingDrain),      false },
    { "WakeWorkers",          sched_rva::kWakeWorkers,          kSigWakeWorkers,          sizeof(kSigWakeWorkers),          false },
    { "WaitGroupMove",        sched_rva::kWaitGroupMove,        kSigWaitGroupMove,        sizeof(kSigWaitGroupMove),        false },
    { "WaitGroupAppend",      sched_rva::kWaitGroupAppend,      kSigWaitGroupAppend,      sizeof(kSigWaitGroupAppend),      false },
    { "TaskSlabAlloc",        sched_rva::kTaskSlabAlloc,        kSigTaskSlabAlloc,        sizeof(kSigTaskSlabAlloc),        false },
    { "TaskSlabFree",         sched_rva::kTaskSlabFree,         kSigTaskSlabFree,         sizeof(kSigTaskSlabFree),         false },
    { "GetCpuCount",          sched_rva::kGetCpuCount,          kSigGetCpuCount,          sizeof(kSigGetCpuCount),          false },
    { "PdxTaskSpawn",         sched_rva::kPdxTaskSpawn,         kSigPdxTaskSpawn,         sizeof(kSigPdxTaskSpawn),         false },
    { "AddWorkers",           sched_rva::kAddWorkers,           kSigAddWorkers,           sizeof(kSigAddWorkers),           false },
    { "WorkerTrampoline",     sched_rva::kWorkerTrampoline,     kSigWorkerTrampoline,     sizeof(kSigWorkerTrampoline),     false },
    { "SetThreadPriorityPdx", sched_rva::kSetThreadPriorityPdx, kSigSetThreadPriorityPdx, sizeof(kSigSetThreadPriorityPdx), false },
    { "SpinWaitTask",         sched_rva::kSpinWaitTask,         kSigSpinWaitTask,         sizeof(kSigSpinWaitTask),         false },
    { "ShouldRenderMidTick",  sched_rva::kShouldRenderMidTick,  kSigShouldRenderMidTick,  sizeof(kSigShouldRenderMidTick),  false },
    { "MidTickRender",        sched_rva::kMidTickRender,        kSigMidTickRender,        sizeof(kSigMidTickRender),        false },
    { "TTAS_MarkDirty",       sched_rva::kTtasMarkDirty,        kExpTtasMarkDirty,        sizeof(kExpTtasMarkDirty),        true  },
    { "TTAS_ModNodeComp",     sched_rva::kTtasModNodeCompanion, kExpTtasModNodeComp,      sizeof(kExpTtasModNodeComp),      true  },
    { "TTAS_Rw81feae",        sched_rva::kTtasRwLock81feae,     kExpTtasRw81feae,         sizeof(kExpTtasRw81feae),         true  },
    { "TTAS_Rw1e9b469",       sched_rva::kTtasRwLock1e9b469,    kExpTtasRw1e9b469,        sizeof(kExpTtasRw1e9b469),        true  },
    { "TTAS_Rw1e9b75d",       sched_rva::kTtasRwLock1e9b75d,    kExpTtasRw1e9b75d,        sizeof(kExpTtasRw1e9b75d),        true  },
};

// Fast TEB TLS verification helper (identical to probe.cpp, zero GetLastError clobber)
constexpr size_t kTebTlsSlotsOffset = 0x1480u;

static bool probe_fast_teb_tls(DWORD idx) {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x5A5A98761234A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

static inline int64_t read_qpc_i64() {
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

static inline uint32_t popcnt64_u32(uint64_t v) {
    uint32_t n = 0;
    while (v != 0) {
        v &= (v - 1ULL);
        ++n;
    }
    return n;
}

} // namespace

// ============================================================================
// LockFreeTaskSlab Implementation
// ============================================================================

bool LockFreeTaskSlab::init() {
    if (initialized_) {
        return true;
    }

    void* arena = VirtualAlloc(nullptr, kArenaTotalBytes, MEM_RESERVE, PAGE_NOACCESS);
    if (!arena) {
        return false;
    }

    void* thread_mem = VirtualAlloc(nullptr, sizeof(ThreadCache) * kMaxThreads,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!thread_mem) {
        VirtualFree(arena, 0, MEM_RELEASE);
        return false;
    }

    DWORD idx = TlsAlloc();
    if (idx == TLS_OUT_OF_INDEXES) {
        VirtualFree(thread_mem, 0, MEM_RELEASE);
        VirtualFree(arena, 0, MEM_RELEASE);
        return false;
    }

    arena_base_      = reinterpret_cast<uintptr_t>(arena);
    threads_         = static_cast<ThreadCache*>(thread_mem);
    tls_idx_         = idx;
    fast_teb_tls_    = probe_fast_teb_tls(idx);
    thread_count_    = 0;
    fallback_allocs_ = 0;
    fallback_frees_  = 0;

    for (size_t c = 0; c < kClassCount; ++c) {
        InitializeSListHead(&classes_[c].global_batches);
        classes_[c].base_addr       = arena_base_ + kClassOffsets[c];
        classes_[c].capacity_bytes  = kClassBytes[c];
        classes_[c].slot_size       = kSlotSizes[c];
        classes_[c].bump_bytes      = 0;
        classes_[c].committed_bytes = 0;
        InitializeSRWLock(&classes_[c].commit_lock);
    }

    initialized_ = true;
    return true;
}

void LockFreeTaskSlab::shutdown(bool process_terminating) {
    if (!initialized_) {
        return;
    }
    initialized_ = false;
    if (!process_terminating) {
        if (tls_idx_ != TLS_OUT_OF_INDEXES) {
            TlsFree(tls_idx_);
            tls_idx_ = TLS_OUT_OF_INDEXES;
        }
        if (threads_) {
            VirtualFree(threads_, 0, MEM_RELEASE);
            threads_ = nullptr;
        }
        if (arena_base_) {
            VirtualFree(reinterpret_cast<void*>(arena_base_), 0, MEM_RELEASE);
            arena_base_ = 0;
        }
    }
}

LockFreeTaskSlab::ThreadCache* LockFreeTaskSlab::get_thread_cache() {
    if (fast_teb_tls_) {
        auto* tc = reinterpret_cast<ThreadCache*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + tls_idx_ * 8u)));
        if (tc) {
            return tc;
        }
    } else if (tls_idx_ != TLS_OUT_OF_INDEXES) {
        DWORD gle = GetLastError();
        auto* tc = static_cast<ThreadCache*>(TlsGetValue(tls_idx_));
        SetLastError(gle);
        if (tc) {
            return tc;
        }
    } else {
        return nullptr;
    }

    DWORD gle = GetLastError();
    LONG slot = InterlockedIncrement(&thread_count_) - 1;
    if (slot < 0 || static_cast<uint32_t>(slot) >= kMaxThreads) {
        SetLastError(gle);
        return nullptr;
    }
    ThreadCache* tc = &threads_[slot];
    TlsSetValue(tls_idx_, tc);
    SetLastError(gle);
    return tc;
}

LockFreeTaskSlab::FreeNode* LockFreeTaskSlab::carve_batch(uint32_t cls_idx) {
    SizeClass& sc = classes_[cls_idx];
    const LONG64 batch_bytes = static_cast<LONG64>(kBatchSize) * static_cast<LONG64>(sc.slot_size);
    const LONG64 start_off   = InterlockedExchangeAdd64(&sc.bump_bytes, batch_bytes);
    const LONG64 end_off     = start_off + batch_bytes;

    if (start_off < 0 || static_cast<size_t>(end_off) > sc.capacity_bytes) {
        return nullptr;
    }

    // Fast atomic read check before taking rare 2 MiB commit lock
    LONG64 cur_committed = InterlockedCompareExchange64(&sc.committed_bytes, 0, 0);
    if (end_off > cur_committed) {
        AcquireSRWLockExclusive(&sc.commit_lock);
        cur_committed = sc.committed_bytes;
        if (end_off > cur_committed) {
            size_t need = static_cast<size_t>(end_off - cur_committed);
            size_t grow = (need + kCommitChunk - 1u) & ~(kCommitChunk - 1u);
            if (static_cast<size_t>(cur_committed) + grow > sc.capacity_bytes) {
                grow = sc.capacity_bytes - static_cast<size_t>(cur_committed);
            }
            void* p = VirtualAlloc(reinterpret_cast<void*>(sc.base_addr + static_cast<size_t>(cur_committed)),
                                   grow, MEM_COMMIT, PAGE_READWRITE);
            if (!p) {
                ReleaseSRWLockExclusive(&sc.commit_lock);
                return nullptr;
            }
            InterlockedExchange64(&sc.committed_bytes, cur_committed + static_cast<LONG64>(grow));
        }
        ReleaseSRWLockExclusive(&sc.commit_lock);
    }

    uint8_t* ptr = reinterpret_cast<uint8_t*>(sc.base_addr + static_cast<size_t>(start_off));
    FreeNode* head = reinterpret_cast<FreeNode*>(ptr);
    for (uint32_t i = 0; i + 1u < kBatchSize; ++i) {
        auto* cur  = reinterpret_cast<FreeNode*>(ptr + static_cast<size_t>(i) * sc.slot_size);
        auto* next = reinterpret_cast<FreeNode*>(ptr + static_cast<size_t>(i + 1u) * sc.slot_size);
        cur->next  = next;
    }
    auto* tail = reinterpret_cast<FreeNode*>(ptr + static_cast<size_t>(kBatchSize - 1u) * sc.slot_size);
    tail->next = nullptr;
    head->batch_count = kBatchSize;
    return head;
}

void* LockFreeTaskSlab::try_alloc(size_t size, uint32_t align) {
    if (!initialized_ || size == 0 || size > 256u || align > 64u) {
        return nullptr;
    }

    const uint32_t cls_idx = (size <= 64u) ? 0u : ((size <= 128u) ? 1u : 2u);
    ThreadCache* tc = get_thread_cache();
    if (!tc) {
        return nullptr;
    }

    LocalClassCache& lc = tc->cls[cls_idx];
    if (lc.cur_head) {
        FreeNode* node = lc.cur_head;
        lc.cur_head    = node->next;
        --lc.cur_count;
        ++tc->fast_allocs;
        return node;
    }

    if (lc.spare_head) {
        FreeNode* node = lc.spare_head;
        lc.spare_head  = nullptr;
        lc.cur_head    = node->next;
        lc.cur_count   = kBatchSize - 1u;
        ++tc->fast_allocs;
        return node;
    }

    // Slow path (once per 64 allocs): pop lock-free batch from global SLIST
    PSLIST_ENTRY entry = InterlockedPopEntrySList(&classes_[cls_idx].global_batches);
    if (entry) {
        auto* batch  = reinterpret_cast<FreeNode*>(entry);
        lc.cur_head  = batch->next;
        lc.cur_count = (batch->batch_count > 0u) ? (batch->batch_count - 1u) : 0u;
        ++tc->batch_pops;
        ++tc->fast_allocs;
        return batch;
    }

    // Warmup path: carve a new 64-slot batch from virtual arena
    FreeNode* batch = carve_batch(cls_idx);
    if (!batch) {
        return nullptr;
    }
    lc.cur_head  = batch->next;
    lc.cur_count = kBatchSize - 1u;
    ++tc->arena_carves;
    ++tc->fast_allocs;
    return batch;
}

bool LockFreeTaskSlab::owns_ptr(const void* ptr) const {
    if (!initialized_ || !ptr) {
        return false;
    }
    uintptr_t off = reinterpret_cast<uintptr_t>(ptr) - arena_base_;
    return off < kArenaTotalBytes;
}

bool LockFreeTaskSlab::try_free(void* ptr) {
    if (!initialized_ || !ptr) {
        return false;
    }

    const uintptr_t off = reinterpret_cast<uintptr_t>(ptr) - arena_base_;
    if (off >= kArenaTotalBytes) {
        return false;
    }

    const uint32_t cls_idx = (off < kClassOffsets[1]) ? 0u : ((off < kClassOffsets[2]) ? 1u : 2u);
    auto* node = reinterpret_cast<FreeNode*>(ptr);

    ThreadCache* tc = get_thread_cache();
    if (!tc) {
        // Fallback when thread table is full: return single-slot batch directly to global SLIST
        node->next        = nullptr;
        node->batch_count = 1u;
        InterlockedPushEntrySList(&classes_[cls_idx].global_batches, &node->slist_entry);
        return true;
    }

    LocalClassCache& lc = tc->cls[cls_idx];
    node->next  = lc.cur_head;
    lc.cur_head = node;
    ++lc.cur_count;
    ++tc->fast_frees;

    if (lc.cur_count == kBatchSize) {
        if (!lc.spare_head) {
            lc.spare_head = lc.cur_head;
            lc.cur_head   = nullptr;
            lc.cur_count  = 0u;
        } else {
            FreeNode* flush_head = lc.cur_head;
            lc.cur_head          = nullptr;
            lc.cur_count         = 0u;
            flush_head->batch_count = kBatchSize;
            InterlockedPushEntrySList(&classes_[cls_idx].global_batches, &flush_head->slist_entry);
            ++tc->batch_pushes;
        }
    }

    return true;
}

void LockFreeTaskSlab::record_fallback_alloc() {
    InterlockedIncrement64(&fallback_allocs_);
}

void LockFreeTaskSlab::record_fallback_free() {
    InterlockedIncrement64(&fallback_frees_);
}

LockFreeTaskSlab::Stats LockFreeTaskSlab::get_stats() const {
    Stats st{};
    if (!initialized_ || !threads_) {
        return st;
    }
    const uint32_t nthreads = (std::min<uint32_t>)(
        static_cast<uint32_t>(InterlockedCompareExchange(const_cast<volatile LONG*>(&thread_count_), 0, 0)),
        kMaxThreads);
    for (uint32_t i = 0; i < nthreads; ++i) {
        st.fast_allocs  += threads_[i].fast_allocs;
        st.fast_frees   += threads_[i].fast_frees;
        st.batch_pops   += threads_[i].batch_pops;
        st.batch_pushes += threads_[i].batch_pushes;
        st.arena_carves += threads_[i].arena_carves;
    }
    st.fallback_allocs = static_cast<uint64_t>(InterlockedCompareExchange64(const_cast<volatile LONG64*>(&fallback_allocs_), 0, 0));
    st.fallback_frees  = static_cast<uint64_t>(InterlockedCompareExchange64(const_cast<volatile LONG64*>(&fallback_frees_), 0, 0));
    for (size_t c = 0; c < kClassCount; ++c) {
        st.committed_bytes += static_cast<uint64_t>(
            InterlockedCompareExchange64(const_cast<volatile LONG64*>(&classes_[c].committed_bytes), 0, 0));
    }
    return st;
}

// ============================================================================
// Zen-Calibrated SpinWaitTask Core
// ============================================================================

uint64_t zen_spin_wait_state(volatile uint8_t* state_ptr, uint32_t max_outer_iters, uint32_t pause_cap) {
    if (!state_ptr) {
        return 0;
    }
    // Exact Stellaris completion predicate (0x00171e64): state == 2 (done) || state == 3 (destroying)
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        return 0;
    }

    uint32_t pause_count = 1u;
    for (uint32_t iter = 0; iter < max_outer_iters; ++iter) {
        if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
            return 0;
        }
        if (pause_count < pause_cap) {
            uint32_t shifted = (iter < 15u) ? (1u << (iter + 1u)) : pause_cap;
            pause_count = (shifted < pause_cap) ? shifted : pause_cap;
        }
        for (uint32_t p = 0; p < pause_count; ++p) {
            _mm_pause();
            if ((p & 63u) == 63u) {
                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                    return 0;
                }
            }
        }
    }

    // Kernel fallback loop: throttle SwitchToThread() with 32 x _mm_pause() so Zen never slams NtYieldExecution
    uint64_t yields = 0;
    for (;;) {
        if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
            return yields;
        }
        SwitchToThread();
        ++yields;
        for (uint32_t p = 0; p < 32u; ++p) {
            _mm_pause();
            if ((p & 7u) == 7u) {
                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                    return yields;
                }
            }
        }
    }
}

// ============================================================================
// MidTickRenderGate Core
// ============================================================================

void MidTickRenderGate::configure(int32_t hz, int64_t freq) {
    target_hz        = hz;
    qpc_freq         = (freq > 0) ? freq : 1;
    min_interval_qpc = (hz > 0) ? (qpc_freq / static_cast<int64_t>(hz)) : 0;
    last_allowed_qpc = 0;
    allowed_count    = 0;
    throttled_count  = 0;
    render_qpc_total = 0;
}

bool MidTickRenderGate::should_allow_peek(int64_t now_qpc) const {
    if (target_hz < 0) {
        return true;
    }
    if (target_hz == 0) {
        return false;
    }
    if (last_allowed_qpc == 0) {
        return true;
    }
    return (now_qpc - last_allowed_qpc) >= min_interval_qpc;
}

bool MidTickRenderGate::try_acquire(int64_t now_qpc) {
    if (target_hz < 0) {
        ++allowed_count;
        return true;
    }
    if (target_hz == 0) {
        ++throttled_count;
        return false;
    }
    if (last_allowed_qpc != 0 && (now_qpc - last_allowed_qpc) < min_interval_qpc) {
        ++throttled_count;
        return false;
    }
    last_allowed_qpc = now_qpc;
    ++allowed_count;
    return true;
}

// ============================================================================
// Smart SubQueue Wakeup Engine (CPdxTaskSubQueue Layout Verified from 0x01d062a0)
// ============================================================================

void wake_subqueue_smart_impl(
    uint8_t*                 subqueue,
    int32_t                  mode,
    bool                     from_nested,
    int32_t                  self_worker_idx,
    const WakeSyncCallbacks& cb,
    WakeSmartStats*          stats)
{
    if (!subqueue || !cb.mtx_lock || !cb.mtx_unlock || !cb.cnd_signal) {
        return;
    }

    if (stats) {
        ++stats->calls_total;
        if (from_nested) {
            ++stats->nested_calls;
        }
    }

    const int32_t count = *reinterpret_cast<const volatile int32_t*>(subqueue + 0x18);
    uint8_t* const slots = *reinterpret_cast<uint8_t* const volatile*>(subqueue + 0x00);
    if (count <= 0 || !slots) {
        return;
    }
    const int32_t clamped_count = (count > 64) ? 64 : count;

    auto wake_slot = [&cb](uint8_t* slot) -> bool {
        cb.mtx_lock(slot);
        const uint8_t prev = *reinterpret_cast<volatile uint8_t*>(slot + 0x98);
        *reinterpret_cast<volatile uint8_t*>(slot + 0x98) = 2u;
        cb.mtx_unlock(slot);
        if (prev == 1u) {
            cb.cnd_signal(slot + 0x50);
            return true;
        }
        return false;
    };

    // mode == 1: broadcast wake (shutdown / full-subqueue wake), skipping slots already at state == 2
    if (mode == 1) {
        for (int32_t i = 0; i < clamped_count; ++i) {
            uint8_t* slot = slots + static_cast<size_t>(i) * 0xa0u;
            if (*reinterpret_cast<const volatile uint8_t*>(slot + 0x98) == 2u) {
                if (stats) ++stats->skipped_redundant;
                continue;
            }
            if (wake_slot(slot)) {
                if (stats) ++stats->sleeping_woken;
            } else {
                if (stats) ++stats->running_armed;
            }
        }
        return;
    }

    if (mode != 0) {
        return;
    }

    // Read live shared-ring backlog: pending = write_idx (+0x80) - read_idx (+0xc0)
    int32_t pending = 0;
    uint8_t* container = *reinterpret_cast<uint8_t* const volatile*>(subqueue + 0x2d8);
    if (container) {
        const uint32_t w    = *reinterpret_cast<const volatile uint32_t*>(container + 0x80);
        const uint32_t r    = *reinterpret_cast<const volatile uint32_t*>(container + 0xc0);
        const int32_t  diff = static_cast<int32_t>(w - r);
        if (diff > 0) {
            pending = diff;
        }
    }

    if (from_nested && pending <= 0) {
        if (stats) ++stats->skipped_redundant;
        return;
    }

    // Fix half-wakeup: wake min(pending, clamped_count) instead of max(1, N/2).
    // For non-nested calls with pending==0 (e.g. private ring wakeup), keep want=1.
    int32_t want = from_nested ? pending : ((pending > 1) ? pending : 1);
    const int32_t max_peers = (from_nested && self_worker_idx >= 0 && self_worker_idx < clamped_count)
                                  ? (clamped_count - 1)
                                  : clamped_count;
    if (max_peers <= 0) {
        return;
    }
    if (want > max_peers) {
        want = max_peers;
    }

    // Pass 1: Lock-free state scan (~5 ns in L1D).
    // On x86-64 TSO, observing state == 2 after ring push mathematically guarantees
    // that worker cannot sleep before re-checking the ring (0x01d05ae6 -> 0x01d052a0).
    // Also inspect worker[0x14] (busy flag from WorkerLoop 0x01d058c6) so Pass 3 prefers
    // idle/transitioning workers over long-running busy workers.
    int32_t ready = 0;
    int32_t sleep_idx[64];
    int32_t trans_idx[64];
    int32_t busy_idx[64];
    int32_t n_sleep = 0;
    int32_t n_trans = 0;
    int32_t n_busy  = 0;

    for (int32_t i = 0; i < clamped_count; ++i) {
        if (from_nested && i == self_worker_idx) {
            continue;
        }
        const uint8_t st = *reinterpret_cast<const volatile uint8_t*>(slots + static_cast<size_t>(i) * 0xa0u + 0x98u);
        if (st == 2u) {
            ++ready;
        } else if (st == 1u) {
            sleep_idx[n_sleep++] = i;
        } else {
            uint8_t* wptr = *reinterpret_cast<uint8_t* const volatile*>(
                subqueue + 0xc8u + static_cast<size_t>(i) * 8u);
            const bool is_busy = (wptr != nullptr) &&
                                 (*reinterpret_cast<const volatile uint8_t*>(wptr + 0x14u) != 0u);
            if (is_busy) {
                busy_idx[n_busy++] = i;
            } else {
                trans_idx[n_trans++] = i;
            }
        }
    }

    if (ready >= want) {
        // Eliminates the catastrophic SubmitBatchTask N*(N/2+1) mutex lock storm!
        if (stats) ++stats->skipped_redundant;
        return;
    }

    // Pass 2: Wake sleeping workers first (state == 1 -> 2 + _Cnd_signal)
    for (int32_t k = 0; k < n_sleep && ready < want; ++k) {
        uint8_t* slot = slots + static_cast<size_t>(sleep_idx[k]) * 0xa0u;
        const bool signaled = wake_slot(slot);
        ++ready;
        if (stats) {
            if (signaled) {
                ++stats->sleeping_woken;
                if (from_nested) ++stats->nested_woken;
            } else {
                ++stats->running_armed;
            }
        }
    }

    // Pass 3: Lost-wakeup prevention for state == 0 workers (only if still below `want`).
    // Arm idle/transitioning workers (worker[0x14] == 0) FIRST so we never waste a wake
    // signal on a busy worker while an idle peer is about to sleep in WaitSlot::Sleep.
    for (int32_t k = 0; k < n_trans && ready < want; ++k) {
        uint8_t* slot = slots + static_cast<size_t>(trans_idx[k]) * 0xa0u;
        const bool signaled = wake_slot(slot);
        ++ready;
        if (stats) {
            if (signaled) {
                ++stats->sleeping_woken;
                if (from_nested) ++stats->nested_woken;
            } else {
                ++stats->running_armed;
            }
        }
    }

    if (!from_nested && ready < want && n_busy > 0) {
        for (int32_t k = 0; k < n_busy && ready < want; ++k) {
            uint8_t* slot = slots + static_cast<size_t>(busy_idx[k]) * 0xa0u;
            const bool signaled = wake_slot(slot);
            ++ready;
            if (stats) {
                if (signaled) {
                    ++stats->sleeping_woken;
                } else {
                    ++stats->running_armed;
                }
            }
        }
    }
}

size_t get_scheduler_verify_table(const SchedHookVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kVerifyTable;
    }
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

bool get_ttas_markdirty_patch(
    const uint8_t** out_expected,
    const uint8_t** out_patch,
    size_t*         out_len)
{
    if (out_expected) *out_expected = kExpTtasMarkDirty;
    if (out_patch)    *out_patch    = kPatTtasMarkDirty;
    if (out_len)      *out_len      = sizeof(kPatTtasMarkDirty);
    return true;
}

// ============================================================================
// Module Runtime State & Detour Implementations
// ============================================================================
namespace {

constexpr uint32_t kMaxSchedThreads = 256u;

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) SchedThreadState {
    uint8_t*       pending_nested_subqueue = nullptr;
    int32_t        pending_worker_idx      = -1;
    uint32_t       pad0                    = 0;
    WakeSmartStats wake_stats              = {};
    uint64_t       spin_calls              = 0;
    uint64_t       spin_yields             = 0;
};
#pragma warning(pop)

using SubmitBatchTaskFn      = void(__fastcall*)(void*, void*, void*, int32_t, void*, int32_t);
using SubmitSingleTaskFn     = void(__fastcall*)(void*, void*, void*, void*, void*);
using WorkerRingDrainFn      = uint8_t(__fastcall*)(void*);
using WakeWorkersFn          = void(__fastcall*)(void*, int32_t);
using WaitGroupMoveFn        = uintptr_t(__fastcall*)(void*, void*);
using WaitGroupAppendFn      = uintptr_t(__fastcall*)(void*, int32_t);
using TaskSlabAllocFn        = void*(__fastcall*)(void*, size_t, uint32_t);
using TaskSlabFreeFn         = void(__fastcall*)(void*, void*);
using GetCpuCountFn          = uint32_t(__fastcall*)();
using PdxTaskSpawnFn         = uint8_t(__fastcall*)(int32_t);
using AddWorkersFn           = int32_t(__fastcall*)(void*, int32_t, int32_t);
using WorkerTrampolineFn     = uint32_t(__fastcall*)(void*);
using SetThreadPriorityPdxFn = void(__fastcall*)(int32_t);
using SpinWaitTaskFn         = void(__fastcall*)(void*);
using ShouldRenderMidTickFn  = uint8_t(__fastcall*)(void*, uint8_t);
using MidTickRenderFn        = void(__fastcall*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t);

using GetSystemCpuSetInformationFn = BOOL(WINAPI*)(PSYSTEM_CPU_SET_INFORMATION, ULONG, PULONG, HANDLE, ULONG);
using SetThreadSelectedCpuSetsFn   = BOOL(WINAPI*)(HANDLE, const ULONG*, ULONG);

#pragma warning(push)
#pragma warning(disable: 4324)
struct SchedulerState {
    bool      any_enabled        = false;
    bool      wakefix_on         = false;
    bool      taskslab_on        = false;
    bool      affinity_on        = false;
    bool      strict_affinity    = false;
    bool      symmetric_dual_ccd     = false;
    bool      symmetric_pin_override = false;
    bool      pin_vcache_ccd         = false;
    bool      bn_lowest_prio         = false;
    bool      zen_spin_on        = false;
    bool      ttas_on            = false;
    int32_t   smt_threads        = 0;
    int32_t   bn_total_cap       = 0;
    int32_t   midtick_hz         = -1;

    uintptr_t exe_base           = 0;
    MtLogFn   log_fn             = nullptr;
    bool      is_amd_cpu         = false;
    bool      is_asymmetric_vcache = false;
    uint32_t  l3_group_count     = 0;
    uint64_t  vcache_ccd_mask    = 0;
    uint64_t  other_ccd_mask     = 0;
    uint32_t  physical_cores     = 0;
    uint32_t  logical_processors = 0;

    uint32_t  hooks_ok           = 0;
    uint32_t  hooks_failed       = 0;
    uint32_t  ttas_patches_ok    = 0;

    // CPU Set tables (for SetThreadSelectedCpuSets)
    SetThreadSelectedCpuSetsFn set_cpu_sets_fn = nullptr;
    ULONG     vcache_cpusets[64] = {};
    ULONG     vcache_cpuset_cnt  = 0;
    ULONG     other_cpusets[64]  = {};
    ULONG     other_cpuset_cnt   = 0;

    // Affinity runtime counters
    volatile LONG pinned_main_calls      = 0;
    volatile LONG pinned_normal_workers  = 0;
    volatile LONG pinned_bn_workers      = 0;
    volatile LONG bn_workers_capped      = 0;
    volatile LONG bn_priority_lowered    = 0;

    // Per-thread scheduler state (no C++ thread_local!)
    DWORD             tls_idx            = TLS_OUT_OF_INDEXES;
    bool              fast_teb_tls       = false;
    volatile LONG     thread_count       = 0;
    SchedThreadState* threads            = nullptr;

    // Subsystems
    WakeSyncCallbacks wake_cb            = {};
    LockFreeTaskSlab  task_slab          = {};
    MidTickRenderGate midtick_gate       = {};

    // Original trampolines
    SubmitBatchTaskFn      orig_submit_batch       = nullptr;
    SubmitSingleTaskFn     orig_submit_single      = nullptr;
    WorkerRingDrainFn      orig_worker_ring_drain  = nullptr;
    WakeWorkersFn          orig_wake_workers       = nullptr;
    WaitGroupMoveFn        orig_waitgroup_move     = nullptr;
    WaitGroupAppendFn      orig_waitgroup_append   = nullptr;
    TaskSlabAllocFn        orig_taskslab_alloc     = nullptr;
    TaskSlabFreeFn         orig_taskslab_free      = nullptr;
    GetCpuCountFn          orig_get_cpu_count      = nullptr;
    PdxTaskSpawnFn         orig_pdx_task_spawn     = nullptr;
    AddWorkersFn           orig_add_workers        = nullptr;
    WorkerTrampolineFn     orig_worker_trampoline  = nullptr;
    SetThreadPriorityPdxFn orig_set_prio_pdx       = nullptr;
    SpinWaitTaskFn         orig_spin_wait_task     = nullptr;
    ShouldRenderMidTickFn  orig_should_render_mid  = nullptr;
    MidTickRenderFn        orig_midtick_render     = nullptr;
};
#pragma warning(pop)

SchedulerState g_sched{};

static inline SchedThreadState* get_sched_tls_fast() {
    if (g_sched.fast_teb_tls) {
        return reinterpret_cast<SchedThreadState*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_sched.tls_idx * 8u)));
    }
    if (g_sched.tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    DWORD gle = GetLastError();
    auto* ts = static_cast<SchedThreadState*>(TlsGetValue(g_sched.tls_idx));
    SetLastError(gle);
    return ts;
}

static SchedThreadState* get_or_alloc_sched_tls() {
    SchedThreadState* ts = get_sched_tls_fast();
    if (ts) {
        return ts;
    }
    if (g_sched.tls_idx == TLS_OUT_OF_INDEXES || !g_sched.threads) {
        return nullptr;
    }
    DWORD gle = GetLastError();
    LONG idx = InterlockedIncrement(&g_sched.thread_count) - 1;
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxSchedThreads) {
        SetLastError(gle);
        return nullptr;
    }
    ts = &g_sched.threads[idx];
    TlsSetValue(g_sched.tls_idx, ts);
    SetLastError(gle);
    return ts;
}

static inline bool read_stellaris_worker_subqueue(uint8_t** out_subqueue, int32_t* out_worker_idx) {
    if (!g_sched.exe_base) {
        return false;
    }
    const uint32_t exe_tls_idx = *reinterpret_cast<const uint32_t*>(g_sched.exe_base + sched_rva::kExeTlsIndex);
    const auto* tls_array = reinterpret_cast<const uintptr_t*>(__readgsqword(0x58));
    if (!tls_array) {
        return false;
    }
    const uintptr_t tls_block = tls_array[exe_tls_idx];
    if (!tls_block) {
        return false;
    }
    const uint32_t init_flags = *reinterpret_cast<const uint32_t*>(tls_block + sched_rva::kTlsWorkerInit);
    if ((init_flags & 1u) == 0u) {
        return false;
    }
    const uint8_t is_worker = *reinterpret_cast<const uint8_t*>(tls_block + sched_rva::kTlsWorkerFlag);
    if (!is_worker) {
        return false;
    }
    const int32_t worker_idx = *reinterpret_cast<const int32_t*>(tls_block + sched_rva::kTlsWorkerFlag + 4u);
    uint8_t* worker = *reinterpret_cast<uint8_t* const*>(tls_block + sched_rva::kTlsWorkerFlag + 8u);
    if (!worker) {
        return false;
    }
    uint8_t* pool = *reinterpret_cast<uint8_t* const*>(worker + 0x00u);
    if (!pool) {
        return false;
    }
    const int32_t prio = *reinterpret_cast<const int32_t*>(worker + 0x4cu);
    const uintptr_t sq_off = (prio == 2) ? 0x100ULL : ((prio == 0) ? 0x700ULL : 0x400ULL);
    *out_subqueue   = pool + sq_off;
    *out_worker_idx = worker_idx;
    return true;
}

static inline void flush_pending_nested_wake() {
    SchedThreadState* ts = get_sched_tls_fast();
    if (!ts || !ts->pending_nested_subqueue) {
        return;
    }
    uint8_t* sq    = ts->pending_nested_subqueue;
    int32_t  widx  = ts->pending_worker_idx;
    ts->pending_nested_subqueue = nullptr;
    ts->pending_worker_idx      = -1;
    wake_subqueue_smart_impl(sq, 0, true, widx, g_sched.wake_cb, &ts->wake_stats);
}

// ============================================================================
// 1. MTS_OPT_WAKEFIX Detours
// ============================================================================

static void __fastcall hk_WakeWorkers(void* subqueue, int32_t mode) {
    SchedThreadState* ts = get_or_alloc_sched_tls();
    WakeSmartStats* st = ts ? &ts->wake_stats : nullptr;
    wake_subqueue_smart_impl(static_cast<uint8_t*>(subqueue), mode, false, -1, g_sched.wake_cb, st);
}

static uint8_t __fastcall hk_WorkerRingDrain(void* shared_ring) {
    uint8_t ret = g_sched.orig_worker_ring_drain(shared_ring);
    uint8_t* sq = nullptr;
    int32_t  widx = -1;
    if (read_stellaris_worker_subqueue(&sq, &widx)) {
        SchedThreadState* ts = get_or_alloc_sched_tls();
        if (ts) {
            ts->pending_nested_subqueue = sq;
            ts->pending_worker_idx      = widx;
        }
    }
    return ret;
}

static uintptr_t __fastcall hk_WaitGroupMove(void* dst_vec, void* src_vec) {
    flush_pending_nested_wake();
    return g_sched.orig_waitgroup_move(dst_vec, src_vec);
}

static uintptr_t __fastcall hk_WaitGroupAppend(void* vec, int32_t new_size) {
    flush_pending_nested_wake();
    return g_sched.orig_waitgroup_append(vec, new_size);
}

static void __fastcall hk_SubmitBatchTask(
    void* pool, void* functor, void* a3, int32_t num_tasks, void* out_handles, int32_t prio)
{
    g_sched.orig_submit_batch(pool, functor, a3, num_tasks, out_handles, prio);
    flush_pending_nested_wake();
}

static void __fastcall hk_SubmitSingleTask(
    void* pool, void* functor, void* a3, void* a4, void* out_handles)
{
    g_sched.orig_submit_single(pool, functor, a3, a4, out_handles);
    flush_pending_nested_wake();
}

// ============================================================================
// 2. MTS_OPT_TASKSLAB Detours
// ============================================================================

static void* __fastcall hk_TaskSlabAlloc(void* this_slab, size_t size, uint32_t align) {
    void* p = g_sched.task_slab.try_alloc(size, align);
    if (p) {
        return p;
    }
    g_sched.task_slab.record_fallback_alloc();
    return g_sched.orig_taskslab_alloc(this_slab, size, align);
}

static void __fastcall hk_TaskSlabFree(void* this_slab, void* ptr) {
    if (!ptr) {
        return;
    }
    if (g_sched.task_slab.try_free(ptr)) {
        return;
    }
    g_sched.task_slab.record_fallback_free();
    g_sched.orig_taskslab_free(this_slab, ptr);
}

// ============================================================================
// 3. MTS_OPT_AFFINITY & MTS_SMT_THREADS Helpers & Detours
// ============================================================================

static void init_cpu_set_tables() {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) {
        return;
    }
    auto get_sets = reinterpret_cast<GetSystemCpuSetInformationFn>(
        GetProcAddress(k32, "GetSystemCpuSetInformation"));
    g_sched.set_cpu_sets_fn = reinterpret_cast<SetThreadSelectedCpuSetsFn>(
        GetProcAddress(k32, "SetThreadSelectedCpuSets"));

    if (!get_sets || !g_sched.set_cpu_sets_fn) {
        return;
    }

    ULONG needed = 0;
    get_sets(nullptr, 0, &needed, GetCurrentProcess(), 0);
    if (needed == 0 || needed > 256u * 1024u) {
        return;
    }

    uint8_t stack_buf[8192];
    uint8_t* buf = stack_buf;
    void* heap_buf = nullptr;
    if (needed > sizeof(stack_buf)) {
        heap_buf = VirtualAlloc(nullptr, needed, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!heap_buf) {
            return;
        }
        buf = static_cast<uint8_t*>(heap_buf);
    }

    ULONG returned = 0;
    if (get_sets(reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf), needed, &returned, GetCurrentProcess(), 0)) {
        ULONG off = 0;
        while (off + sizeof(ULONG) <= returned) {
            auto* info = reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf + off);
            if (info->Size == 0 || off + info->Size > returned) {
                break;
            }
            if (info->Type == CpuSetInformation && info->CpuSet.Group == 0) {
                const uint32_t lp = static_cast<uint32_t>(info->CpuSet.LogicalProcessorIndex);
                if (lp < 64u) {
                    const uint64_t bit = 1ULL << lp;
                    if ((g_sched.vcache_ccd_mask & bit) != 0 && g_sched.vcache_cpuset_cnt < 64u) {
                        g_sched.vcache_cpusets[g_sched.vcache_cpuset_cnt++] = info->CpuSet.Id;
                    }
                    if ((g_sched.other_ccd_mask & bit) != 0 && g_sched.other_cpuset_cnt < 64u) {
                        g_sched.other_cpusets[g_sched.other_cpuset_cnt++] = info->CpuSet.Id;
                    }
                }
            }
            off += info->Size;
        }
    }

    if (heap_buf) {
        VirtualFree(heap_buf, 0, MEM_RELEASE);
    }
}

static bool apply_thread_pin(HANDLE thread_handle, bool to_vcache_ccd) {
    const uint64_t mask = to_vcache_ccd ? g_sched.vcache_ccd_mask : g_sched.other_ccd_mask;
    if (mask == 0) {
        return false;
    }
    const ULONG* ids = to_vcache_ccd ? g_sched.vcache_cpusets : g_sched.other_cpusets;
    const ULONG  cnt = to_vcache_ccd ? g_sched.vcache_cpuset_cnt : g_sched.other_cpuset_cnt;

    if (!g_sched.strict_affinity && g_sched.set_cpu_sets_fn && cnt > 0) {
        if (g_sched.set_cpu_sets_fn(thread_handle, ids, cnt)) {
            return true;
        }
    }
    return SetThreadAffinityMask(thread_handle, static_cast<DWORD_PTR>(mask)) != 0;
}

static uint32_t __fastcall hk_GetCpuCount() {
    if (g_sched.smt_threads > 0) {
        return static_cast<uint32_t>(g_sched.smt_threads);
    }
    return g_sched.orig_get_cpu_count();
}

static uint8_t __fastcall hk_PdxTaskSpawn(int32_t threads_arg) {
    if (g_sched.affinity_on && g_sched.pin_vcache_ccd && g_sched.vcache_ccd_mask != 0) {
        if (apply_thread_pin(GetCurrentThread(), true)) {
            InterlockedIncrement(&g_sched.pinned_main_calls);
        }
    }
    return g_sched.orig_pdx_task_spawn(threads_arg);
}

static int32_t __fastcall hk_AddWorkers(void* pool_ptr, int32_t count, int32_t prio) {
    if (prio == 0 && g_sched.bn_total_cap > 0 && pool_ptr) {
        const int32_t cur_bn = *reinterpret_cast<const volatile int32_t*>(
            static_cast<const uint8_t*>(pool_ptr) + 0x9c8u);
        int32_t allow = g_sched.bn_total_cap - cur_bn;
        if (allow < 0) allow = 0;
        if (count > allow) {
            InterlockedAdd(&g_sched.bn_workers_capped, count - allow);
            count = allow;
        }
        if (count <= 0) {
            return 0;
        }
    }
    return g_sched.orig_add_workers(pool_ptr, count, prio);
}

static uint32_t __fastcall hk_WorkerTrampoline(void* worker_ptr) {
    if (g_sched.affinity_on && worker_ptr) {
        const int32_t prio = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(worker_ptr) + 0x4cu);
        if (prio == 0 && g_sched.other_ccd_mask != 0) {
            if (apply_thread_pin(GetCurrentThread(), false)) {
                InterlockedIncrement(&g_sched.pinned_bn_workers);
            }
        } else if (g_sched.pin_vcache_ccd && g_sched.vcache_ccd_mask != 0) {
            if (apply_thread_pin(GetCurrentThread(), true)) {
                if (prio == 0) {
                    InterlockedIncrement(&g_sched.pinned_bn_workers);
                } else {
                    InterlockedIncrement(&g_sched.pinned_normal_workers);
                }
            }
        }
    }
    return g_sched.orig_worker_trampoline(worker_ptr);
}

static void __fastcall hk_SetThreadPriorityPdx(int32_t prio) {
    // Do NOT demote BelowNormal (prio == 0) workers to THREAD_PRIORITY_LOWEST (-2) by default:
    // THREAD_PRIORITY_LOWEST starves [idler+0x1048] async border/galaxy mesh tasks on single-CCD
    // CPUs, causing 35-64 ms main-thread waits in CInGameIdler when starbase borders shift.
    // Gate -2 behind explicit MTS_BELOWNORMAL_LOWEST=1 (default false).
    if (prio == 0 && g_sched.affinity_on && g_sched.other_ccd_mask == 0 && g_sched.bn_lowest_prio) {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
        InterlockedIncrement(&g_sched.bn_priority_lowered);
        return;
    }
    g_sched.orig_set_prio_pdx(prio);
}

// ============================================================================
// 4. MTS_OPT_ZEN_SPIN Detour
// ============================================================================

static void __fastcall hk_SpinWaitTask(void* task_handle) {
    if (g_sched.wakefix_on) {
        flush_pending_nested_wake();
    }
    if (!task_handle) {
        return;
    }
    uint8_t* task = *reinterpret_cast<uint8_t* const*>(
        static_cast<const uint8_t*>(task_handle) + 0x10u);
    if (!task) {
        return;
    }
    volatile uint8_t* state_ptr = task + 0x4cu;
    const uint64_t yields = zen_spin_wait_state(state_ptr, 45u, 1024u);

    SchedThreadState* ts = get_or_alloc_sched_tls();
    if (ts) {
        ++ts->spin_calls;
        ts->spin_yields += yields;
    }
}

// ============================================================================
// 6. MTS_MIDTICK_RENDER_HZ Detours
// ============================================================================

static uint8_t __fastcall hk_ShouldRenderMidTick(void* game_state, uint8_t force_flag) {
    if (g_sched.midtick_gate.target_hz == 0) {
        return 0u;
    }
    if (!mts_check_midtick_pregate()) {
        return 0u;
    }
    const int64_t now = read_qpc_i64();
    if (!g_sched.midtick_gate.should_allow_peek(now)) {
        return 0u;
    }
    return g_sched.orig_should_render_mid(game_state, force_flag);
}

static void __fastcall hk_MidTickRender(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) {
    const int64_t now = read_qpc_i64();
    if (!g_sched.midtick_gate.try_acquire(now)) {
        return;
    }
    g_sched.orig_midtick_render(a1, a2, a3, a4);
    const int64_t end = read_qpc_i64();
    if (end > now) {
        g_sched.midtick_gate.render_qpc_total += static_cast<uint64_t>(end - now);
    }
}

// ============================================================================
// Hook / Patch Installation Helpers
// ============================================================================

template <typename FnPtr>
static bool install_sched_detour(
    const char*    name,
    uint32_t       rva,
    FnPtr          detour_fn,
    FnPtr*         out_orig,
    const uint8_t* sig,
    size_t         sig_len)
{
    void* orig_tramp = nullptr;
    const bool ok = mts_install_detour(
        name,
        g_sched.exe_base + rva,
        reinterpret_cast<void*>(detour_fn),
        &orig_tramp,
        sig,
        sig_len);
    if (ok) {
        *out_orig = reinterpret_cast<FnPtr>(orig_tramp);
        ++g_sched.hooks_ok;
    } else {
        ++g_sched.hooks_failed;
    }
    return ok;
}

static bool install_sched_patch(
    const char*    name,
    uint32_t       rva,
    const uint8_t* expected,
    const uint8_t* patch,
    size_t         len)
{
    const bool ok = mts_apply_code_patch(name, g_sched.exe_base + rva, expected, patch, len);
    if (ok) {
        ++g_sched.hooks_ok;
        ++g_sched.ttas_patches_ok;
    } else {
        ++g_sched.hooks_failed;
    }
    return ok;
}

} // namespace

// ============================================================================
// Public Module Interface (declared in mt_module.h)
// ============================================================================

OptModuleResult init_opt_scheduler(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "scheduler";

    g_sched = SchedulerState{};
    g_sched.exe_base             = ctx.exe_base;
    g_sched.log_fn               = ctx.log_fn;
    g_sched.is_amd_cpu           = ctx.is_amd_cpu;
    g_sched.is_asymmetric_vcache = ctx.is_asymmetric_vcache;
    g_sched.l3_group_count       = ctx.l3_group_count;
    g_sched.vcache_ccd_mask      = ctx.vcache_ccd_mask;
    g_sched.other_ccd_mask       = ctx.other_ccd_mask;
    g_sched.physical_cores       = ctx.physical_cores;
    g_sched.logical_processors   = ctx.logical_processors;

    g_sched.wakefix_on             = mts_env_bool(L"MTS_OPT_WAKEFIX", false);
    g_sched.taskslab_on            = mts_env_bool(L"MTS_OPT_TASKSLAB", false);
    g_sched.affinity_on            = mts_env_bool(L"MTS_OPT_AFFINITY", false);
    g_sched.strict_affinity        = mts_env_bool(L"MTS_STRICT_AFFINITY", false);
    g_sched.symmetric_dual_ccd     = (!ctx.is_asymmetric_vcache && ctx.l3_group_count > 1u);
    g_sched.symmetric_pin_override = mts_env_bool(L"MTS_SYMMETRIC_CCD_PIN", false);
    g_sched.pin_vcache_ccd         = !(g_sched.symmetric_dual_ccd && !g_sched.symmetric_pin_override);
    g_sched.bn_lowest_prio         = mts_env_bool(L"MTS_BELOWNORMAL_LOWEST", false);
    g_sched.zen_spin_on            = mts_env_bool(L"MTS_OPT_ZEN_SPIN", false);
    g_sched.ttas_on         = mts_env_bool(L"MTS_OPT_TTAS", false);
    g_sched.smt_threads     = mts_env_int(L"MTS_SMT_THREADS", 0);
    g_sched.midtick_hz      = mts_env_int(L"MTS_MIDTICK_RENDER_HZ", -1);

    if (g_sched.smt_threads > 0) {
        if (g_sched.smt_threads < 4)  g_sched.smt_threads = 4;
        if (g_sched.smt_threads > 60) g_sched.smt_threads = 60; // CPdxTaskSubQueue has 64 slots
    }

    const bool s6_pregate_need =
        mts_env_bool(L"MTS_OPT_S6_RENDER", false) ||
        (mts_env_int(L"MTS_RENDER_FAST_HZ", -1) >= 0);

    const bool any = g_sched.wakefix_on ||
                     g_sched.taskslab_on ||
                     g_sched.affinity_on ||
                     g_sched.zen_spin_on ||
                     g_sched.ttas_on ||
                     (g_sched.smt_threads > 0) ||
                     (g_sched.midtick_hz >= 0) ||
                     s6_pregate_need;

    g_sched.any_enabled = any;
    res.enabled = any;
    if (!any) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled");
        return res;
    }

    if (!ctx.exe_base) {
        std::snprintf(res.summary, sizeof(res.summary), "missing exe_base");
        return res;
    }

    // Allocate per-thread scheduler state table if WAKEFIX or ZEN_SPIN is active
    if (g_sched.wakefix_on || g_sched.zen_spin_on) {
        g_sched.threads = static_cast<SchedThreadState*>(
            VirtualAlloc(nullptr, sizeof(SchedThreadState) * kMaxSchedThreads,
                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        g_sched.tls_idx = TlsAlloc();
        if (g_sched.tls_idx != TLS_OUT_OF_INDEXES) {
            g_sched.fast_teb_tls = probe_fast_teb_tls(g_sched.tls_idx);
        }
    }

    // ------------------------------------------------------------------------
    // 1. MTS_OPT_WAKEFIX
    // ------------------------------------------------------------------------
    if (g_sched.wakefix_on) {
        g_sched.wake_cb.mtx_lock   = reinterpret_cast<int(__cdecl*)(void*)>(ctx.exe_base + sched_rva::kCrtMtxLock);
        g_sched.wake_cb.mtx_unlock = reinterpret_cast<int(__cdecl*)(void*)>(ctx.exe_base + sched_rva::kCrtMtxUnlock);
        g_sched.wake_cb.cnd_signal = reinterpret_cast<int(__cdecl*)(void*)>(ctx.exe_base + sched_rva::kCrtCndSignal);

        install_sched_detour("Sched_WakeWorkers",      sched_rva::kWakeWorkers,      &hk_WakeWorkers,      &g_sched.orig_wake_workers,      kSigWakeWorkers,      sizeof(kSigWakeWorkers));
        install_sched_detour("Sched_WorkerRingDrain",  sched_rva::kWorkerRingDrain,  &hk_WorkerRingDrain,  &g_sched.orig_worker_ring_drain, kSigWorkerRingDrain,  sizeof(kSigWorkerRingDrain));
        install_sched_detour("Sched_WaitGroupMove",    sched_rva::kWaitGroupMove,    &hk_WaitGroupMove,    &g_sched.orig_waitgroup_move,    kSigWaitGroupMove,    sizeof(kSigWaitGroupMove));
        install_sched_detour("Sched_WaitGroupAppend",  sched_rva::kWaitGroupAppend,  &hk_WaitGroupAppend,  &g_sched.orig_waitgroup_append,  kSigWaitGroupAppend,  sizeof(kSigWaitGroupAppend));
        install_sched_detour("Sched_SubmitBatchTask",  sched_rva::kSubmitBatchTask,  &hk_SubmitBatchTask,  &g_sched.orig_submit_batch,      kSigSubmitBatchTask,  sizeof(kSigSubmitBatchTask));
        install_sched_detour("Sched_SubmitSingleTask", sched_rva::kSubmitSingleTask, &hk_SubmitSingleTask, &g_sched.orig_submit_single,     kSigSubmitSingleTask, sizeof(kSigSubmitSingleTask));
    }

    // ------------------------------------------------------------------------
    // 2. MTS_OPT_TASKSLAB
    // ------------------------------------------------------------------------
    if (g_sched.taskslab_on) {
        if (g_sched.task_slab.init()) {
            bool ok_a = install_sched_detour("Sched_TaskSlabAlloc", sched_rva::kTaskSlabAlloc, &hk_TaskSlabAlloc, &g_sched.orig_taskslab_alloc, kSigTaskSlabAlloc, sizeof(kSigTaskSlabAlloc));
            bool ok_f = install_sched_detour("Sched_TaskSlabFree",  sched_rva::kTaskSlabFree,  &hk_TaskSlabFree,  &g_sched.orig_taskslab_free,  kSigTaskSlabFree,  sizeof(kSigTaskSlabFree));
            if (!ok_a || !ok_f) {
                g_sched.taskslab_on = false;
            }
        } else {
            ++g_sched.hooks_failed;
            g_sched.taskslab_on = false;
        }
    }

    // ------------------------------------------------------------------------
    // 3. MTS_OPT_AFFINITY & MTS_SMT_THREADS
    // ------------------------------------------------------------------------
    if (g_sched.smt_threads > 0 || g_sched.affinity_on) {
        const int32_t bn_env = mts_env_int(L"MTS_BELOWNORMAL_MAX", 0);
        if (bn_env > 0) {
            g_sched.bn_total_cap = (std::max<int32_t>)(2, bn_env);
        } else if (g_sched.affinity_on && g_sched.other_ccd_mask != 0) {
            // Dual-CCD (both asymmetric X3D 7950X3D/9950X3D and symmetric 9900X/7900X/5900X/9950X):
            // offload BelowNormal background workers onto CCD1 physical core count.
            uint32_t ccd1_lp = popcnt64_u32(g_sched.other_ccd_mask);
            g_sched.bn_total_cap = (std::max<int32_t>)(2, static_cast<int32_t>(ccd1_lp / 2u));
        } else {
            // Single-CCD X3D: cap BelowNormal to <= 4 so background jobs never oversubscribe Normal ParallelFor workers
            g_sched.bn_total_cap = 4;
        }

        if (g_sched.smt_threads > 0) {
            install_sched_detour("Sched_GetCpuCount", sched_rva::kGetCpuCount, &hk_GetCpuCount, &g_sched.orig_get_cpu_count, kSigGetCpuCount, sizeof(kSigGetCpuCount));
        }
        install_sched_detour("Sched_AddWorkers", sched_rva::kAddWorkers, &hk_AddWorkers, &g_sched.orig_add_workers, kSigAddWorkers, sizeof(kSigAddWorkers));
    }

    if (g_sched.affinity_on) {
        init_cpu_set_tables();

        // Pin current (main) thread immediately on attach ONLY when CCD0 pinning is active
        // (asymmetric X3D, single-CCD, or explicit MTS_SYMMETRIC_CCD_PIN=1).
        // On symmetric Dual-CCD Ryzen 9 (5900X/7900X/9900X/9950X), leave Main + Normal/AboveNormal
        // workers unpinned so Windows schedules them across all physical cores of both CCDs.
        if (g_sched.pin_vcache_ccd && g_sched.vcache_ccd_mask != 0 && apply_thread_pin(GetCurrentThread(), true)) {
            InterlockedIncrement(&g_sched.pinned_main_calls);
        }

        if (g_sched.pin_vcache_ccd) {
            install_sched_detour("Sched_PdxTaskSpawn", sched_rva::kPdxTaskSpawn, &hk_PdxTaskSpawn, &g_sched.orig_pdx_task_spawn, kSigPdxTaskSpawn, sizeof(kSigPdxTaskSpawn));
        }
        install_sched_detour("Sched_WorkerTrampoline",  sched_rva::kWorkerTrampoline,  &hk_WorkerTrampoline,  &g_sched.orig_worker_trampoline, kSigWorkerTrampoline,  sizeof(kSigWorkerTrampoline));
        if (g_sched.other_ccd_mask == 0 && g_sched.bn_lowest_prio) {
            install_sched_detour("Sched_SetThreadPrio", sched_rva::kSetThreadPriorityPdx, &hk_SetThreadPriorityPdx, &g_sched.orig_set_prio_pdx, kSigSetThreadPriorityPdx, sizeof(kSigSetThreadPriorityPdx));
        }
    }

    // ------------------------------------------------------------------------
    // 4. MTS_OPT_ZEN_SPIN
    // ------------------------------------------------------------------------
    if (g_sched.zen_spin_on) {
        install_sched_detour("Sched_SpinWaitTask", sched_rva::kSpinWaitTask, &hk_SpinWaitTask, &g_sched.orig_spin_wait_task, kSigSpinWaitTask, sizeof(kSigSpinWaitTask));
    }

    // ------------------------------------------------------------------------
    // 5. MTS_OPT_TTAS
    // ------------------------------------------------------------------------
    if (g_sched.ttas_on) {
        install_sched_patch("Sched_TTAS_MarkDirty",   sched_rva::kTtasMarkDirty,        kExpTtasMarkDirty,   kPatTtasMarkDirty,   sizeof(kPatTtasMarkDirty));
        install_sched_patch("Sched_TTAS_ModNodeComp", sched_rva::kTtasModNodeCompanion, kExpTtasModNodeComp, kPatTtasModNodeComp, sizeof(kPatTtasModNodeComp));
        install_sched_patch("Sched_TTAS_Rw81feae",    sched_rva::kTtasRwLock81feae,     kExpTtasRw81feae,    kPatTtasRw81feae,    sizeof(kPatTtasRw81feae));
        install_sched_patch("Sched_TTAS_Rw1e9b469",   sched_rva::kTtasRwLock1e9b469,    kExpTtasRw1e9b469,   kPatTtasRw1e9b469,   sizeof(kPatTtasRw1e9b469));
        install_sched_patch("Sched_TTAS_Rw1e9b75d",   sched_rva::kTtasRwLock1e9b75d,    kExpTtasRw1e9b75d,   kPatTtasRw1e9b75d,   sizeof(kPatTtasRw1e9b75d));
    }

    // ------------------------------------------------------------------------
    // 6. MTS_MIDTICK_RENDER_HZ (+ S6R5c pre-gate on ShouldRenderMidTick 0x002e8390)
    // ------------------------------------------------------------------------
    if (g_sched.midtick_hz >= 0) {
        LARGE_INTEGER freq{};
        QueryPerformanceFrequency(&freq);
        g_sched.midtick_gate.configure(g_sched.midtick_hz, freq.QuadPart);

        install_sched_detour("Sched_ShouldRenderMidTick", sched_rva::kShouldRenderMidTick, &hk_ShouldRenderMidTick, &g_sched.orig_should_render_mid, kSigShouldRenderMidTick, sizeof(kSigShouldRenderMidTick));
        install_sched_detour("Sched_MidTickRender",       sched_rva::kMidTickRender,       &hk_MidTickRender,       &g_sched.orig_midtick_render,    kSigMidTickRender,       sizeof(kSigMidTickRender));
    } else if (s6_pregate_need) {
        g_sched.midtick_gate.target_hz = -1;
        install_sched_detour("Sched_ShouldRenderMidTick", sched_rva::kShouldRenderMidTick, &hk_ShouldRenderMidTick, &g_sched.orig_should_render_mid, kSigShouldRenderMidTick, sizeof(kSigShouldRenderMidTick));
    }

    res.hooks_ok     = g_sched.hooks_ok;
    res.hooks_failed = g_sched.hooks_failed;
    res.installed    = (g_sched.hooks_ok > 0);

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "wakefix=%d taskslab=%d affinity=%d(strict=%d,asym=%d,pin_ccd0=%d,bn_low=%d) smt=%d(bn_cap=%d) zenspin=%d ttas=%d(%u/5) midtick_hz=%d",
        g_sched.wakefix_on ? 1 : 0,
        g_sched.taskslab_on ? 1 : 0,
        g_sched.affinity_on ? 1 : 0,
        g_sched.strict_affinity ? 1 : 0,
        g_sched.is_asymmetric_vcache ? 1 : 0,
        g_sched.pin_vcache_ccd ? 1 : 0,
        g_sched.bn_lowest_prio ? 1 : 0,
        g_sched.smt_threads,
        g_sched.bn_total_cap,
        g_sched.zen_spin_on ? 1 : 0,
        g_sched.ttas_on ? 1 : 0,
        g_sched.ttas_patches_ok,
        g_sched.midtick_hz);

    if (ctx.log_fn) {
        ctx.log_fn("opt_scheduler [ver=%s]: %s (cpusets vcache=%lu other=%lu)",
                   kMtsPluginVersion,
                   res.summary,
                   static_cast<unsigned long>(g_sched.vcache_cpuset_cnt),
                   static_cast<unsigned long>(g_sched.other_cpuset_cnt));
    }

    return res;
}

void shutdown_opt_scheduler(bool process_terminating) {
    if (!g_sched.any_enabled) {
        return;
    }
    if (g_sched.taskslab_on) {
        g_sched.task_slab.shutdown(process_terminating);
    }
    if (!process_terminating) {
        if (g_sched.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_sched.tls_idx);
            g_sched.tls_idx = TLS_OUT_OF_INDEXES;
        }
        if (g_sched.threads) {
            VirtualFree(g_sched.threads, 0, MEM_RELEASE);
            g_sched.threads = nullptr;
        }
    }
}

void append_opt_scheduler_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_sched.any_enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    WakeSmartStats w_agg{};
    uint64_t spin_calls  = 0;
    uint64_t spin_yields = 0;

    if (g_sched.threads) {
        const uint32_t nt = (std::min<uint32_t>)(
            static_cast<uint32_t>(InterlockedCompareExchange(&g_sched.thread_count, 0, 0)),
            kMaxSchedThreads);
        for (uint32_t i = 0; i < nt; ++i) {
            const auto& t = g_sched.threads[i];
            w_agg.calls_total       += t.wake_stats.calls_total;
            w_agg.sleeping_woken    += t.wake_stats.sleeping_woken;
            w_agg.running_armed     += t.wake_stats.running_armed;
            w_agg.skipped_redundant += t.wake_stats.skipped_redundant;
            w_agg.nested_calls      += t.wake_stats.nested_calls;
            w_agg.nested_woken      += t.wake_stats.nested_woken;
            spin_calls              += t.spin_calls;
            spin_yields             += t.spin_yields;
        }
    }

    const LockFreeTaskSlab::Stats slab_st = g_sched.taskslab_on ? g_sched.task_slab.get_stats() : LockFreeTaskSlab::Stats{};
    const double midtick_ms = (g_sched.midtick_gate.qpc_freq > 0)
                                  ? (static_cast<double>(g_sched.midtick_gate.render_qpc_total) * 1000.0 /
                                     static_cast<double>(g_sched.midtick_gate.qpc_freq))
                                  : 0.0;

    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"wakefix\": {\"on\": %s, \"calls\": %llu, \"woken\": %llu, \"nested_calls\": %llu, \"nested_woken\": %llu, \"skipped_redundant\": %llu}, "
        "\"taskslab\": {\"on\": %s, \"allocs\": %llu, \"frees\": %llu, \"batch_pops\": %llu, \"batch_pushes\": %llu, \"fb_allocs\": %llu, \"fb_frees\": %llu, \"commit_kb\": %llu}, "
        "\"affinity\": {\"on\": %s, \"smt\": %d, \"bn_cap\": %d, \"pin_main\": %ld, \"pin_n\": %ld, \"pin_bn\": %ld, \"bn_capped\": %ld, \"bn_low\": %ld}, "
        "\"zenspin\": {\"on\": %s, \"calls\": %llu, \"yields\": %llu}, "
        "\"ttas\": {\"on\": %s, \"patches\": %u}, "
        "\"midtick\": {\"hz\": %d, \"allowed\": %llu, \"throttled\": %llu, \"render_ms\": %.2f}}",
        g_sched.hooks_ok,
        g_sched.hooks_failed,
        g_sched.wakefix_on ? "true" : "false",
        static_cast<unsigned long long>(w_agg.calls_total),
        static_cast<unsigned long long>(w_agg.sleeping_woken),
        static_cast<unsigned long long>(w_agg.nested_calls),
        static_cast<unsigned long long>(w_agg.nested_woken),
        static_cast<unsigned long long>(w_agg.skipped_redundant),
        g_sched.taskslab_on ? "true" : "false",
        static_cast<unsigned long long>(slab_st.fast_allocs),
        static_cast<unsigned long long>(slab_st.fast_frees),
        static_cast<unsigned long long>(slab_st.batch_pops),
        static_cast<unsigned long long>(slab_st.batch_pushes),
        static_cast<unsigned long long>(slab_st.fallback_allocs),
        static_cast<unsigned long long>(slab_st.fallback_frees),
        static_cast<unsigned long long>(slab_st.committed_bytes / 1024ULL),
        g_sched.affinity_on ? "true" : "false",
        g_sched.smt_threads,
        g_sched.bn_total_cap,
        static_cast<long>(g_sched.pinned_main_calls),
        static_cast<long>(g_sched.pinned_normal_workers),
        static_cast<long>(g_sched.pinned_bn_workers),
        static_cast<long>(g_sched.bn_workers_capped),
        static_cast<long>(g_sched.bn_priority_lowered),
        g_sched.zen_spin_on ? "true" : "false",
        static_cast<unsigned long long>(spin_calls),
        static_cast<unsigned long long>(spin_yields),
        g_sched.ttas_on ? "true" : "false",
        g_sched.ttas_patches_ok,
        g_sched.midtick_hz,
        static_cast<unsigned long long>(g_sched.midtick_gate.allowed_count),
        static_cast<unsigned long long>(g_sched.midtick_gate.throttled_count),
        midtick_ms);
}

bool run_scheduler_topology_policy_selftest() {
    static int32_t s_orig_spawn_calls = 0;
    static int32_t s_orig_tramp_calls = 0;
    static int32_t s_last_added_cnt   = 0;
    static int32_t s_orig_prio_calls  = 0;
    static int32_t s_last_orig_prio   = -99;

    auto mock_spawn = [](int32_t) -> uint8_t {
        ++s_orig_spawn_calls;
        return 1u;
    };
    auto mock_tramp = [](void*) -> uint32_t {
        ++s_orig_tramp_calls;
        return 0u;
    };
    auto mock_add_workers = [](void*, int32_t count, int32_t) -> int32_t {
        s_last_added_cnt = count;
        return count;
    };
    auto mock_set_prio = [](int32_t prio) {
        ++s_orig_prio_calls;
        s_last_orig_prio = prio;
    };

    auto eval_policy = [&](bool is_asym, uint32_t l3_groups, uint64_t vcache_m, uint64_t other_m,
                           bool sym_pin_env, bool bn_low_env) {
        g_sched = SchedulerState{};
        g_sched.affinity_on            = true;
        g_sched.is_asymmetric_vcache   = is_asym;
        g_sched.l3_group_count         = l3_groups;
        g_sched.vcache_ccd_mask        = vcache_m;
        g_sched.other_ccd_mask         = other_m;
        g_sched.symmetric_dual_ccd     = (!is_asym && l3_groups > 1u);
        g_sched.symmetric_pin_override = sym_pin_env;
        g_sched.pin_vcache_ccd         = !(g_sched.symmetric_dual_ccd && !g_sched.symmetric_pin_override);
        g_sched.bn_lowest_prio         = bn_low_env;
        if (g_sched.other_ccd_mask != 0) {
            uint32_t ccd1_lp = popcnt64_u32(g_sched.other_ccd_mask);
            g_sched.bn_total_cap = (std::max<int32_t>)(2, static_cast<int32_t>(ccd1_lp / 2u));
        } else {
            g_sched.bn_total_cap = 4;
        }
        g_sched.orig_pdx_task_spawn    = +mock_spawn;
        g_sched.orig_worker_trampoline = +mock_tramp;
        g_sched.orig_add_workers       = +mock_add_workers;
        g_sched.orig_set_prio_pdx      = +mock_set_prio;
    };

    bool ok = true;

    // 1. Symmetric Dual-CCD Ryzen 9 (9900X 2x6C: !is_asymmetric_vcache && l3_group_count == 2), default env:
    //    Main + Normal/AboveNormal MUST NOT be pinned to CCD0, while Sched_AddWorkers (bn_total_cap=6) stays active!
    eval_policy(false, 2u, 0xFFFull, (0xFFFull << 12), false, false);
    if (!g_sched.symmetric_dual_ccd || g_sched.pin_vcache_ccd || g_sched.bn_total_cap != 6) {
        ok = false;
    }
    s_orig_spawn_calls = 0;
    s_orig_tramp_calls = 0;
    hk_PdxTaskSpawn(12);
    alignas(16) uint8_t fake_worker[0x80] = {};
    *reinterpret_cast<int32_t*>(fake_worker + 0x4cu) = 1; // Normal worker
    hk_WorkerTrampoline(fake_worker);
    *reinterpret_cast<int32_t*>(fake_worker + 0x4cu) = 2; // AboveNormal worker
    hk_WorkerTrampoline(fake_worker);
    if (s_orig_spawn_calls != 1 || s_orig_tramp_calls != 2 ||
        g_sched.pinned_main_calls != 0 || g_sched.pinned_normal_workers != 0) {
        ok = false;
    }
    alignas(16) uint8_t fake_pool[0xa00] = {};
    *reinterpret_cast<int32_t*>(fake_pool + 0x9c8u) = 0;
    s_last_added_cnt = 0;
    int32_t added = hk_AddWorkers(fake_pool, 12, 0); // BelowNormal request of 12 -> capped to 6
    if (added != 6 || s_last_added_cnt != 6 || g_sched.bn_workers_capped != 6) {
        ok = false;
    }

    // 2. Symmetric Dual-CCD with explicit MTS_SYMMETRIC_CCD_PIN=1 override -> pin_vcache_ccd == true
    eval_policy(false, 2u, 0xFFFull, (0xFFFull << 12), true, false);
    if (!g_sched.symmetric_dual_ccd || !g_sched.pin_vcache_ccd) {
        ok = false;
    }

    // 3. Asymmetric Dual-CCD X3D (7950X3D/9950X3D: is_asymmetric_vcache == true, l3_group_count == 2) -> pin_vcache_ccd == true
    eval_policy(true, 2u, 0xFFFFull, (0xFFFFull << 16), false, false);
    if (g_sched.symmetric_dual_ccd || !g_sched.pin_vcache_ccd || g_sched.bn_total_cap != 8) {
        ok = false;
    }

    // 4. Single-CCD X3D (5800X3D/9800X3D: l3_group_count == 1, other_ccd_mask == 0):
    //    pin_vcache_ccd == true, bn_total_cap == 4, and BelowNormal NOT demoted to THREAD_PRIORITY_LOWEST by default!
    const int saved_prio = GetThreadPriority(GetCurrentThread());
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);

    eval_policy(false, 1u, 0xFFFFull, 0ull, false, false);
    s_orig_prio_calls = 0;
    s_last_orig_prio  = -99;
    hk_SetThreadPriorityPdx(0);
    if (g_sched.symmetric_dual_ccd || !g_sched.pin_vcache_ccd || g_sched.bn_total_cap != 4 ||
        s_orig_prio_calls != 1 || s_last_orig_prio != 0 || g_sched.bn_priority_lowered != 0 ||
        GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_LOWEST) {
        ok = false;
    }

    // Explicit MTS_BELOWNORMAL_LOWEST=1 -> demotes to THREAD_PRIORITY_LOWEST (-2)
    eval_policy(false, 1u, 0xFFFFull, 0ull, false, true);
    s_orig_prio_calls = 0;
    hk_SetThreadPriorityPdx(0);
    if (s_orig_prio_calls != 0 || g_sched.bn_priority_lowered != 1 ||
        GetThreadPriority(GetCurrentThread()) != THREAD_PRIORITY_LOWEST) {
        ok = false;
    }

    SetThreadPriority(GetCurrentThread(), saved_prio);
    g_sched = SchedulerState{};
    return ok;
}

} // namespace mts
