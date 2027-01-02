#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "config.h"
#include "hook.h"
#include "opt_e11_dynflag_shortstr.h"
#include "v314/opt_v314_e11_dynflag_shortstr.h"

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <windows.h>

namespace {

std::atomic<int> g_pass{0};
std::atomic<int> g_fail{0};

void check(bool cond, const char* msg) {
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        std::printf("[FAIL] %s\n", msg);
    }
}

void checkf(bool cond, const char* fmt, ...) {
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_fail.fetch_add(1, std::memory_order_relaxed);
    char buf[512]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    std::printf("[FAIL] %s\n", buf);
}

// ============================================================================
// Exact Engine String & Entity Mock Layouts Matching ABI Schemas
//   - v4.6.2: 48-byte CPdxString, CEventScope, CEventTargetExtractor, CScopeTypeRegistry
//   - v3.14 : 32-byte MsvcStdString, CEventScope, CEventTargetExtractor, CScopeTypeRegistry
// ============================================================================
struct MockPdxStringV462 {
    uint32_t           alloc_mode = 0;       // +0x00
    uint32_t           pad0       = 0;       // +0x04
    void*              pool_ptr   = nullptr; // +0x08
    alignas(8) uint8_t bx[16]{};             // +0x10: sso[16] if cap < 16 else char* at +0x10
    uint64_t           size       = 0;       // +0x20
    uint64_t           cap        = 15;      // +0x28

    void set_sso(const std::string& s, uint32_t mode = 0u) {
        alloc_mode = mode;
        pool_ptr   = nullptr;
        std::memset(bx, 0, sizeof(bx));
        size = s.size();
        cap  = 15u;
        if (!s.empty()) {
            std::memcpy(bx, s.data(), s.size() <= 15u ? s.size() : 15u);
        }
    }

    void set_from_backing(const std::string& s, std::vector<char>& backing, uint32_t mode = 0u) {
        if (s.size() <= 15u) {
            backing.clear();
            set_sso(s, mode);
            return;
        }
        alloc_mode = mode;
        pool_ptr   = nullptr;
        std::memset(bx, 0, sizeof(bx));
        size = s.size();
        cap  = (s.size() | 15ULL);
        backing.assign(s.begin(), s.end());
        backing.push_back('\0');
        const char* p = backing.data();
        std::memcpy(bx, &p, sizeof(p));
    }
};
static_assert(sizeof(MockPdxStringV462) == 48, "Exact 48-byte CPdxString");
static_assert(offsetof(MockPdxStringV462, bx)   == 0x10, "v4.6.2 _Bx at +0x10");
static_assert(offsetof(MockPdxStringV462, size) == 0x20, "v4.6.2 _Mysize at +0x20");
static_assert(offsetof(MockPdxStringV462, cap)  == 0x28, "v4.6.2 _Myres at +0x28");

struct OwnedPdxStringV462 {
    MockPdxStringV462 raw{};
    std::vector<char> backing;
    void set(const std::string& s, uint32_t mode = 0u) {
        raw.set_from_backing(s, backing, mode);
    }
};

struct MockStdStringV314 {
    alignas(8) uint8_t bx[16]{}; // +0x00
    uint64_t           size = 0; // +0x10
    uint64_t           cap  = 15;// +0x18

    void set_sso(const std::string& s) {
        std::memset(bx, 0, sizeof(bx));
        size = s.size();
        cap  = 15u;
        if (!s.empty()) {
            std::memcpy(bx, s.data(), s.size() <= 15u ? s.size() : 15u);
        }
    }

    void set_from_backing(const std::string& s, std::vector<char>& backing) {
        if (s.size() <= 15u) {
            backing.clear();
            set_sso(s);
            return;
        }
        std::memset(bx, 0, sizeof(bx));
        size = s.size();
        cap  = (s.size() | 15ULL);
        backing.assign(s.begin(), s.end());
        backing.push_back('\0');
        const char* p = backing.data();
        std::memcpy(bx, &p, sizeof(p));
    }
};
static_assert(sizeof(MockStdStringV314) == 32, "Exact 32-byte MSVC std::string");
static_assert(offsetof(MockStdStringV314, bx)   == 0x00, "v3.14 _Bx at +0x00");
static_assert(offsetof(MockStdStringV314, size) == 0x10, "v3.14 _Mysize at +0x10");
static_assert(offsetof(MockStdStringV314, cap)  == 0x18, "v3.14 _Myres at +0x18");

struct OwnedStdStringV314 {
    MockStdStringV314 raw{};
    std::vector<char> backing;
    void set(const std::string& s) {
        raw.set_from_backing(s, backing);
    }
};

struct MockInputScope {
    uint64_t vptr      = 0x11110000ULL; // +0x00
    uint64_t type_mask = 0x10ULL;       // +0x08 (country = 0x10, species = 0x80, etc.)
    uint32_t entity_id = 0u;            // +0x10
    uint32_t pad       = 0u;            // +0x14
};
static_assert(offsetof(MockInputScope, type_mask) == 8,  "type_mask at +0x08");
static_assert(offsetof(MockInputScope, entity_id) == 16, "target_id at +0x10");

// v4.6.2 CEventTargetExtractor: embedded 48B CPdxString at +0x30 (_Bx at +0x40, _Myres at +0x58)
struct MockTargetExtractorV462 {
    uint8_t           hdr[0x30]{};
    MockPdxStringV462 target_name{}; // +0x30..+0x5F
    int               reentrant_depth = 0;
    uint32_t          id_addend       = 0u;
    std::vector<char> backing;

    void set_name(const std::string& s) {
        target_name.set_from_backing(s, backing);
    }
};
static_assert(offsetof(MockTargetExtractorV462, target_name) + offsetof(MockPdxStringV462, bx)  == 64, "v4.6.2 target_name_bx at +0x40");
static_assert(offsetof(MockTargetExtractorV462, target_name) + offsetof(MockPdxStringV462, cap) == 88, "v4.6.2 target_name_cap at +0x58");

// v3.14 CEventTargetExtractor: embedded 32B std::string at +0x20 (_Bx at +0x20, _Myres at +0x38)
struct MockTargetExtractorV314 {
    uint8_t           hdr[0x20]{};
    MockStdStringV314 target_name{}; // +0x20..+0x3F
    int               reentrant_depth = 0;
    uint32_t          id_addend       = 0u;
    std::vector<char> backing;

    void set_name(const std::string& s) {
        target_name.set_from_backing(s, backing);
    }
};
static_assert(offsetof(MockTargetExtractorV314, target_name) + offsetof(MockStdStringV314, bx)  == 32, "v3.14 target_name_bx at +0x20");
static_assert(offsetof(MockTargetExtractorV314, target_name) + offsetof(MockStdStringV314, cap) == 56, "v3.14 target_name_cap at +0x38");

// v4.6.2 CScopeTypeRegistry (+0x70 entries_ptr, +0x7c count, +0x80 capacity)
struct MockScopeRegistryV462 {
    uint8_t     pad0[0x70]{};
    const void* entries_ptr = nullptr; // +0x70
    uint32_t    pad1        = 0;       // +0x78
    int32_t     count       = 0;       // +0x7c
    int32_t     capacity    = 0;       // +0x80
    uint32_t    pad2        = 0;       // +0x84
};
static_assert(sizeof(MockScopeRegistryV462) == 136, "v4.6.2 registry min_readable_size == 136");
static_assert(offsetof(MockScopeRegistryV462, entries_ptr) == 112, "v4.6.2 entries_ptr at +0x70");
static_assert(offsetof(MockScopeRegistryV462, count)       == 124, "v4.6.2 count at +0x7c");
static_assert(offsetof(MockScopeRegistryV462, capacity)    == 128, "v4.6.2 capacity at +0x80");

// v3.14 CScopeTypeRegistry (+0x68 entries_ptr, +0x74 init_count, +0x78 total_count)
struct MockScopeRegistryV314 {
    uint8_t     pad0[0x68]{};
    const void* entries_ptr = nullptr; // +0x68
    uint32_t    pad1        = 0;       // +0x70
    int32_t     init_count  = 0;       // +0x74
    int32_t     total_count = 0;       // +0x78
    uint32_t    pad2        = 0;       // +0x7c
};
static_assert(sizeof(MockScopeRegistryV314) == 128, "v3.14 registry min_readable_size == 128");
static_assert(offsetof(MockScopeRegistryV314, entries_ptr) == 104, "v3.14 entries_ptr at +0x68");
static_assert(offsetof(MockScopeRegistryV314, init_count)  == 116, "v3.14 init_count at +0x74");
static_assert(offsetof(MockScopeRegistryV314, total_count) == 120, "v3.14 total_count at +0x78");

// ============================================================================
// Stateful Evaluation World (Tracks every side effect & changes 2nd resolve!)
// ============================================================================
constexpr uint64_t kConstructedScopeMagic = 0xC0DEC0DE5C09E001ULL;
constexpr uint64_t kDestroyedScopeMagic   = 0xDEADDEAD5C09E000ULL;

struct CapturedErrorLog {
    std::string file;
    uint32_t    line           = 0;
    uint32_t    category_flags = 0;
    std::string fmt;
    std::string flag_prefix;
    std::string target_name;
    std::string scope_type;
    std::string err_file_loc;
    std::string formatted_msg;

    bool operator==(const CapturedErrorLog& o) const {
        return file == o.file &&
               line == o.line &&
               category_flags == o.category_flags &&
               fmt == o.fmt &&
               flag_prefix == o.flag_prefix &&
               target_name == o.target_name &&
               scope_type == o.scope_type &&
               err_file_loc == o.err_file_loc &&
               formatted_msg == o.formatted_msg;
    }
};

struct EvalStepOutcome {
    bool     valid     = true;
    uint32_t target_id = 0u;
    bool     do_throw  = false;
};

struct SideEffectSnapshot {
    uint16_t                      out_id             = 0;
    bool                          ret_matches_out_ptr= false;
    uint64_t                      resolve_calls      = 0;
    uint64_t                      scope_ctors        = 0;
    uint64_t                      scope_dtors        = 0;
    int64_t                       live_scopes        = 0;
    uint64_t                      rng_draws          = 0;
    uint64_t                      rng_state          = 0;
    uint64_t                      reg_init_calls     = 0;
    std::vector<CapturedErrorLog> error_logs;
    bool                          threw_exception    = false;
};

struct StatefulWorld {
    std::unordered_map<std::string, uint16_t> flag_db;

    // Stateful mode: 1st call to ResolveEventTarget uses `eval_first`,
    // ANY 2nd+ call in the same external invocation uses `eval_second` (intentionally different!)
    bool            stateful_mode = true;
    EvalStepOutcome eval_first{};
    EvalStepOutcome eval_second{};

    // Counters reset per external invocation in single-thread parity tests
    std::atomic<uint64_t> resolve_calls{0};
    std::atomic<uint64_t> scope_ctors{0};
    std::atomic<uint64_t> scope_dtors{0};
    std::atomic<int64_t>  live_scopes{0};
    std::atomic<uint64_t> vanilla_heap_allocs{0};
    std::atomic<uint64_t> lookup_ro_calls{0};
    std::atomic<uint64_t> rng_draws{0};
    uint64_t              rng_state = 0x9E3779B97F4A7C15ULL;
    std::atomic<uint64_t> reg_init_calls{0};
    std::atomic<uint64_t> verify_mismatch_logs{0};

    bool                          capture_logs = true;
    std::vector<CapturedErrorLog> error_logs;

    // Mock scope-type registries for v4.6.2 (48B stride) & v3.14 (32B stride)
    MockPdxStringV462         reg_entries_v462[4]{};
    std::vector<char>         reg_backing_v462[4];
    MockScopeRegistryV462     reg_v462{};

    MockStdStringV314         reg_entries_v314[4]{};
    std::vector<char>         reg_backing_v314[4];
    MockScopeRegistryV314     reg_v314{};

    void init_registries(bool start_uninitialized = false) {
        const char* names[4] = { "none", "country", "galactic_object_very_long_heap_scope_type_name", "species" };
        for (int i = 0; i < 4; ++i) {
            reg_entries_v462[i].set_from_backing(names[i], reg_backing_v462[i]);
            reg_entries_v314[i].set_from_backing(names[i], reg_backing_v314[i]);
        }
        reg_v462.entries_ptr = reg_entries_v462;
        reg_v462.count       = start_uninitialized ? 0 : 4;
        reg_v462.capacity    = 4;

        reg_v314.entries_ptr = reg_entries_v314;
        reg_v314.init_count  = start_uninitialized ? 0 : 4;
        reg_v314.total_count = 4;
    }

    void reset_invocation(bool start_reg_uninit = false) {
        resolve_calls.store(0, std::memory_order_relaxed);
        scope_ctors.store(0, std::memory_order_relaxed);
        scope_dtors.store(0, std::memory_order_relaxed);
        live_scopes.store(0, std::memory_order_relaxed);
        vanilla_heap_allocs.store(0, std::memory_order_relaxed);
        lookup_ro_calls.store(0, std::memory_order_relaxed);
        rng_draws.store(0, std::memory_order_relaxed);
        rng_state = 0x9E3779B97F4A7C15ULL;
        reg_init_calls.store(0, std::memory_order_relaxed);
        error_logs.clear();
        reg_v462.count      = start_reg_uninit ? 0 : 4;
        reg_v314.init_count = start_reg_uninit ? 0 : 4;
    }
};

StatefulWorld* g_world = nullptr;

constexpr char kMockTriggerUtilsFile[] = "C:\\mnt\\gsg\\stellaris\\augustus\\augustus\\source\\trigger_utils.cpp";
constexpr char kMockDynFlagFmt[]       = "Could not get dynamic flag '%s' with target '%s' in scope: '%s' at %s";

OwnedPdxStringV462 g_reent_prefixes_v462[8];
OwnedStdStringV314 g_reent_prefixes_v314[8];
thread_local bool  g_reent_use_v314    = false;
thread_local bool  g_throw_next_lookup = false;
thread_local bool  g_throw_next_log    = false;

void mock_mt_logger(const char* fmt, ...) {
    if (g_world && fmt && std::strstr(fmt, "VERIFY-MISMATCH") != nullptr) {
        g_world->verify_mismatch_logs.fetch_add(1, std::memory_order_relaxed);
    }
}

int32_t __fastcall mock_get_scope_type_index(uint64_t type_mask) {
    if (type_mask == 0x10ULL)  return 1; // "country" (SSO)
    if (type_mask == 0x200ULL) return 2; // "galactic_object_very_long_heap_scope_type_name" (Heap)
    if (type_mask == 0x80ULL)  return 3; // "species" (SSO)
    return 0;
}

void* __fastcall mock_get_scope_registry_v462() {
    return &g_world->reg_v462;
}

void __fastcall mock_init_scope_registry_v462() {
    g_world->reg_init_calls.fetch_add(1, std::memory_order_relaxed);
    g_world->reg_v462.count = g_world->reg_v462.capacity;
}

void* __fastcall mock_get_scope_registry_v314() {
    return &g_world->reg_v314;
}

void __fastcall mock_init_scope_registry_v314() {
    g_world->reg_init_calls.fetch_add(1, std::memory_order_relaxed);
    g_world->reg_v314.init_count = g_world->reg_v314.total_count;
}

void __fastcall mock_pdx_log_script_error(
    const mts::e11::PdxLogSourceLoc* loc,
    const char*                      fmt,
    const char*                      flag_prefix_cstr,
    const char*                      target_name_cstr,
    const char*                      scope_type_cstr,
    const char*                      err_file_loc_cstr)
{
    if (g_throw_next_log) {
        g_throw_next_log = false;
        throw std::runtime_error("simulated exception inside PdxLogScriptError");
    }
    if (!g_world || !g_world->capture_logs) {
        return;
    }
    CapturedErrorLog rec{};
    rec.file           = (loc && loc->file) ? loc->file : "";
    rec.line           = loc ? loc->line : 0u;
    rec.category_flags = loc ? loc->category_flags : 0u;
    rec.fmt            = fmt ? fmt : "";
    rec.flag_prefix    = flag_prefix_cstr ? flag_prefix_cstr : "";
    rec.target_name    = target_name_cstr ? target_name_cstr : "";
    rec.scope_type     = scope_type_cstr ? scope_type_cstr : "";
    rec.err_file_loc   = err_file_loc_cstr ? err_file_loc_cstr : "";

    char formatted[1024]{};
    std::snprintf(
        formatted, sizeof(formatted),
        "Could not get dynamic flag '%s' with target '%s' in scope: '%s' at %s",
        rec.flag_prefix.c_str(),
        rec.target_name.c_str(),
        rec.scope_type.c_str(),
        rec.err_file_loc.c_str());
    rec.formatted_msg = formatted;
    g_world->error_logs.push_back(std::move(rec));
}

void* __fastcall mock_resolve_event_target(
    const void* target_ext_raw,
    void*       out_scope_raw,
    const void* in_scope_raw,
    uint8_t     /*flags*/)
{
    const uint64_t call_idx = g_world->resolve_calls.fetch_add(1, std::memory_order_relaxed);
    g_world->rng_draws.fetch_add(1, std::memory_order_relaxed);
    if (g_world->stateful_mode) {
        g_world->rng_state = g_world->rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
    }

    auto* out = static_cast<uint8_t*>(out_scope_raw);
    const auto* in = static_cast<const MockInputScope*>(in_scope_raw);

    if (g_world->stateful_mode) {
        const EvalStepOutcome& step = (call_idx == 0u) ? g_world->eval_first : g_world->eval_second;
        if (step.do_throw) {
            // Verify pre-zeroed stack buffer before exception unwind (Stage B Finding B-2)
            bool all_zero = true;
            for (size_t i = 0; i < mts::e11::kEventScopeStackBufBytes; ++i) {
                if (out[i] != 0u) { all_zero = false; break; }
            }
            check(all_zero, "resolved_scope[0x180] pre-zeroed prior to ResolveEventTarget throw");
            throw std::runtime_error("simulated exception inside ResolveEventTarget");
        }

        std::memset(out, 0, 0x170u);
        std::memcpy(out + 0x00u, &kConstructedScopeMagic, sizeof(kConstructedScopeMagic));
        out[0x08u] = step.valid ? 1u : 0u;
        std::memcpy(out + 0x10u, &step.target_id, sizeof(step.target_id));
    } else {
        // Non-stateful reentrancy / multi-threaded stress mode
        int reent_depth = 0;
        uint32_t addend = 0u;
        if (!g_reent_use_v314) {
            const auto* ext = static_cast<const MockTargetExtractorV462*>(target_ext_raw);
            if (ext) { reent_depth = ext->reentrant_depth; addend = ext->id_addend; }
            if (reent_depth > 0) {
                MockTargetExtractorV462 child_ext{};
                child_ext.set_name("child_target");
                child_ext.reentrant_depth = reent_depth - 1;
                child_ext.id_addend       = addend + 100u;
                MockInputScope child_in{};
                child_in.entity_id = (in ? in->entity_id : 0u) + 7u;
                uint16_t child_out = 0xBEEFu;
                uint16_t* r = mts::e11::test_invoke_resolve_v462(
                    &child_out, &child_in, &child_ext, &g_reent_prefixes_v462[reent_depth].raw, nullptr, 1u);
                check(r == &child_out, "v4.6.2 reentrant child return pointer matches");
            }
        } else {
            const auto* ext = static_cast<const MockTargetExtractorV314*>(target_ext_raw);
            if (ext) { reent_depth = ext->reentrant_depth; addend = ext->id_addend; }
            if (reent_depth > 0) {
                MockTargetExtractorV314 child_ext{};
                child_ext.set_name("child_target");
                child_ext.reentrant_depth = reent_depth - 1;
                child_ext.id_addend       = addend + 100u;
                MockInputScope child_in{};
                child_in.entity_id = (in ? in->entity_id : 0u) + 7u;
                uint16_t child_out = 0xBEEFu;
                uint16_t* r = mts::v314::test_invoke_resolve_v314(
                    &child_out, &child_in, &child_ext, &g_reent_prefixes_v314[reent_depth].raw, nullptr);
                check(r == &child_out, "v3.14 reentrant child return pointer matches");
            }
        }

        const uint32_t resolved_id = (in ? in->entity_id : 0u) + addend;
        std::memset(out, 0, 0x170u);
        std::memcpy(out + 0x00u, &kConstructedScopeMagic, sizeof(kConstructedScopeMagic));
        out[0x08u] = 1u;
        std::memcpy(out + 0x10u, &resolved_id, sizeof(resolved_id));
    }

    g_world->scope_ctors.fetch_add(1, std::memory_order_relaxed);
    g_world->live_scopes.fetch_add(1, std::memory_order_relaxed);
    return out_scope_raw;
}

uint8_t __fastcall mock_scope_is_valid(const void* scope_raw) {
    const auto* s = static_cast<const uint8_t*>(scope_raw);
    uint64_t magic = 0;
    std::memcpy(&magic, s, sizeof(magic));
    if (magic != kConstructedScopeMagic) {
        check(false, "IsValid called on unconstructed or already-destroyed CEventScope!");
        return 0u;
    }
    return s[0x08u];
}

void __fastcall mock_scope_dtor(void* scope_raw) {
    auto* s = static_cast<uint8_t*>(scope_raw);
    uint64_t magic = 0;
    std::memcpy(&magic, s, sizeof(magic));
    if (magic != kConstructedScopeMagic) {
        check(false, "Double-destroy or unconstructed dtor on CEventScope!");
        return;
    }
    std::memcpy(s, &kDestroyedScopeMagic, sizeof(kDestroyedScopeMagic));
    g_world->scope_dtors.fetch_add(1, std::memory_order_relaxed);
    g_world->live_scopes.fetch_sub(1, std::memory_order_relaxed);
}

uint16_t* __fastcall mock_flag_lookup_ro(uint16_t* out_id, const mts::e11::PdxStringView* view) {
    if (g_throw_next_lookup) {
        g_throw_next_lookup = false;
        throw std::runtime_error("simulated exception inside CFlagDatabase::LookupRO");
    }
    g_world->lookup_ro_calls.fetch_add(1, std::memory_order_relaxed);
    check(view != nullptr && view->data != nullptr, "LookupRO view non-null");
    check(view->is_literal == 0u, "LookupRO view.is_literal == 0");
    check(view->data[view->length] == '\0', "LookupRO view buffer NUL-terminated at view->length");

    const std::string key(view->data, view->length);
    const auto it = g_world->flag_db.find(key);
    *out_id = (it != g_world->flag_db.end()) ? it->second : mts::e11::kInvalidFlagId;
    return out_id;
}

// ============================================================================
// Faithful Reference Vanilla Models (0x00b06b00 on v4.6.2, 0x007c6220 on v3.14)
// ============================================================================
std::string ref_read_v462_str(const void* raw, bool* ok_out = nullptr) {
    if (!raw) { if (ok_out) *ok_out = false; return {}; }
    const auto* b = static_cast<const uint8_t*>(raw);
    uint64_t len = 0, cap = 0;
    std::memcpy(&len, b + 0x20u, 8);
    std::memcpy(&cap, b + 0x28u, 8);
    if (cap < 15u || len > cap) { if (ok_out) *ok_out = false; return {}; }
    if (cap >= 16u) {
        const char* p = nullptr;
        std::memcpy(&p, b + 0x10u, 8);
        if (!p) { if (ok_out) *ok_out = false; return {}; }
        if (ok_out) *ok_out = true;
        return std::string(p, static_cast<size_t>(len));
    }
    if (ok_out) *ok_out = true;
    return std::string(reinterpret_cast<const char*>(b + 0x10u), static_cast<size_t>(len));
}

std::string ref_read_v462_cstr(const void* raw) {
    if (!raw) return {};
    const auto* b = static_cast<const uint8_t*>(raw);
    uint64_t cap = 0;
    std::memcpy(&cap, b + 0x28u, 8);
    if (cap >= 16u) {
        const char* p = nullptr;
        std::memcpy(&p, b + 0x10u, 8);
        return p ? std::string(p) : std::string{};
    }
    return std::string(reinterpret_cast<const char*>(b + 0x10u));
}

std::string ref_read_v314_str(const void* raw, bool* ok_out = nullptr) {
    if (!raw) { if (ok_out) *ok_out = false; return {}; }
    const auto* b = static_cast<const uint8_t*>(raw);
    uint64_t len = 0, cap = 0;
    std::memcpy(&len, b + 0x10u, 8);
    std::memcpy(&cap, b + 0x18u, 8);
    if (cap < 15u || len > cap) { if (ok_out) *ok_out = false; return {}; }
    if (cap >= 16u) {
        const char* p = nullptr;
        std::memcpy(&p, b + 0x00u, 8);
        if (!p) { if (ok_out) *ok_out = false; return {}; }
        if (ok_out) *ok_out = true;
        return std::string(p, static_cast<size_t>(len));
    }
    if (ok_out) *ok_out = true;
    return std::string(reinterpret_cast<const char*>(b + 0x00u), static_cast<size_t>(len));
}

std::string ref_read_v314_cstr(const void* raw) {
    if (!raw) return {};
    const auto* b = static_cast<const uint8_t*>(raw);
    uint64_t cap = 0;
    std::memcpy(&cap, b + 0x18u, 8);
    if (cap >= 16u) {
        const char* p = nullptr;
        std::memcpy(&p, b + 0x00u, 8);
        return p ? std::string(p) : std::string{};
    }
    return std::string(reinterpret_cast<const char*>(b + 0x00u));
}

uint16_t* __fastcall ref_vanilla_resolve_v462(
    uint16_t*   out_id,
    const void* scope_raw,
    const void* target_ext_raw,
    const void* base_prefix_raw,
    const void* err_loc_raw,
    uint8_t     log_err)
{
    if (!out_id) return nullptr;
    *out_id = mts::e11::kInvalidFlagId; // 0x00b06b00+0x24..0x29 pre-write BEFORE FormatDynamicFlagStr
    if (!scope_raw || !target_ext_raw || !base_prefix_raw) {
        return out_id;
    }

    bool str_ok = false;
    const std::string prefix = ref_read_v462_str(base_prefix_raw, &str_ok);
    if (!str_ok) {
        return out_id;
    }
    if (prefix.size() + 10u >= 16u) {
        g_world->vanilla_heap_allocs.fetch_add(1, std::memory_order_relaxed);
    }

    alignas(16) uint8_t tmp_scope[0x180]{};
    mock_resolve_event_target(target_ext_raw, tmp_scope, scope_raw, 0u);
    const bool valid = (mock_scope_is_valid(tmp_scope) != 0u);
    uint32_t target_id = 0u;
    std::memcpy(&target_id, tmp_scope + 0x10u, sizeof(target_id));
    mock_scope_dtor(tmp_scope);

    // Note: in real 0x00b06840 (+0x80..0xc1), when valid == true, FormatDynamicFlagStr appends
    // base_prefix (even if empty!) and then appends decimal(target_id)!
    std::string formatted;
    if (valid) {
        formatted = prefix + std::to_string(target_id);
    }

    if (formatted.empty()) {
        if (log_err != 0u) {
            const auto* in_sc = static_cast<const MockInputScope*>(scope_raw);
            const int32_t tidx = mock_get_scope_type_index(in_sc->type_mask);
            auto* reg = static_cast<MockScopeRegistryV462*>(mock_get_scope_registry_v462());
            if (tidx >= reg->count && reg->count != reg->capacity) {
                mock_init_scope_registry_v462();
            }
            const auto* entries = static_cast<const MockPdxStringV462*>(reg->entries_ptr);
            const std::string scope_type_s = (entries && reg->count > 0 && tidx >= 0 && tidx < reg->count)
                ? ref_read_v462_cstr(&entries[tidx])
                : std::string{};
            const auto* ext = static_cast<const MockTargetExtractorV462*>(target_ext_raw);
            const std::string target_name_s = ref_read_v462_cstr(&ext->target_name);
            const std::string flag_s        = ref_read_v462_cstr(base_prefix_raw);
            const std::string err_loc_s     = ref_read_v462_cstr(err_loc_raw);
            const mts::e11::PdxLogSourceLoc loc{ kMockTriggerUtilsFile, 0x7Au, 0x1000u };
            mock_pdx_log_script_error(
                &loc, kMockDynFlagFmt,
                flag_s.c_str(), target_name_s.c_str(), scope_type_s.c_str(), err_loc_s.c_str());
        }
        return out_id;
    }

    const mts::e11::PdxStringView view{ formatted.c_str(), static_cast<uint32_t>(formatted.size()), 0u, {0, 0, 0} };
    uint16_t tmp_id = mts::e11::kInvalidFlagId;
    mock_flag_lookup_ro(&tmp_id, &view);
    *out_id = tmp_id;
    return out_id;
}

uint16_t* __fastcall ref_vanilla_resolve_v314(
    uint16_t*   out_id,
    const void* scope_raw,
    const void* target_ext_raw,
    const void* base_prefix_raw,
    const void* err_loc_raw)
{
    if (!out_id) return nullptr;
    *out_id = mts::e11::kInvalidFlagId; // 0x007c6220+0x24..0x29 pre-write BEFORE FormatDynamicFlagStr
    if (!scope_raw || !target_ext_raw || !base_prefix_raw) {
        return out_id;
    }

    bool str_ok = false;
    const std::string prefix = ref_read_v314_str(base_prefix_raw, &str_ok);
    if (!str_ok) {
        return out_id;
    }
    if (prefix.size() + 10u >= 16u) {
        g_world->vanilla_heap_allocs.fetch_add(1, std::memory_order_relaxed);
    }

    alignas(16) uint8_t tmp_scope[0x180]{};
    mock_resolve_event_target(target_ext_raw, tmp_scope, scope_raw, 0u);
    const bool valid = (mock_scope_is_valid(tmp_scope) != 0u);
    uint32_t target_id = 0u;
    std::memcpy(&target_id, tmp_scope + 0x10u, sizeof(target_id));
    mock_scope_dtor(tmp_scope);

    std::string formatted;
    if (valid) {
        formatted = prefix + std::to_string(target_id);
    }

    if (formatted.empty()) {
        // v3.14 0x007c6268 -> 0x007c62b2 unconditionally emits error log
        const auto* in_sc = static_cast<const MockInputScope*>(scope_raw);
        const int32_t tidx = mock_get_scope_type_index(in_sc->type_mask);
        auto* reg = static_cast<MockScopeRegistryV314*>(mock_get_scope_registry_v314());
        if (reg->init_count != reg->total_count) {
            mock_init_scope_registry_v314();
        }
        const auto* entries = static_cast<const MockStdStringV314*>(reg->entries_ptr);
        const std::string scope_type_s = (entries && reg->init_count > 0 && tidx >= 0 && tidx < reg->init_count)
            ? ref_read_v314_cstr(&entries[tidx])
            : std::string{};
        const auto* ext = static_cast<const MockTargetExtractorV314*>(target_ext_raw);
        const std::string target_name_s = ref_read_v314_cstr(&ext->target_name);
        const std::string flag_s        = ref_read_v314_cstr(base_prefix_raw);
        const std::string err_loc_s     = ref_read_v314_cstr(err_loc_raw);
        const mts::e11::PdxLogSourceLoc loc{ kMockTriggerUtilsFile, 0x7Au, 0x1000u };
        mock_pdx_log_script_error(
            &loc, kMockDynFlagFmt,
            flag_s.c_str(), target_name_s.c_str(), scope_type_s.c_str(), err_loc_s.c_str());
        return out_id;
    }

    const mts::e11::PdxStringView view{ formatted.c_str(), static_cast<uint32_t>(formatted.size()), 0u, {0, 0, 0} };
    uint16_t tmp_id = mts::e11::kInvalidFlagId;
    mock_flag_lookup_ro(&tmp_id, &view);
    *out_id = tmp_id;
    return out_id;
}

mts::e11::E11V462TestEnv make_v462_env(bool verify) {
    mts::e11::E11V462TestEnv env{};
    env.verify_mode                 = verify;
    env.orig_resolve_v462           = &ref_vanilla_resolve_v462;
    env.fn_resolve_target           = &mock_resolve_event_target;
    env.fn_scope_is_valid           = &mock_scope_is_valid;
    env.fn_scope_dtor               = &mock_scope_dtor;
    env.fn_flag_lookup_ro           = &mock_flag_lookup_ro;
    env.fn_get_scope_type_index     = &mock_get_scope_type_index;
    env.fn_get_scope_type_registry  = &mock_get_scope_registry_v462;
    env.fn_init_scope_type_registry = &mock_init_scope_registry_v462;
    env.fn_pdx_log_error            = &mock_pdx_log_script_error;
    env.err_trigger_utils_file      = kMockTriggerUtilsFile;
    env.err_dynflag_fmt             = kMockDynFlagFmt;
    env.log_fn                      = &mock_mt_logger;
    return env;
}

mts::v314::E11V314TestEnv make_v314_env(bool verify) {
    mts::v314::E11V314TestEnv env{};
    env.verify_mode                 = verify;
    env.orig_resolve_v314           = &ref_vanilla_resolve_v314;
    env.fn_resolve_target           = &mock_resolve_event_target;
    env.fn_scope_is_valid           = &mock_scope_is_valid;
    env.fn_scope_dtor               = &mock_scope_dtor;
    env.fn_flag_lookup_ro           = &mock_flag_lookup_ro;
    env.fn_get_scope_type_index     = &mock_get_scope_type_index;
    env.fn_get_scope_type_registry  = &mock_get_scope_registry_v314;
    env.fn_init_scope_type_registry = &mock_init_scope_registry_v314;
    env.fn_pdx_log_error            = &mock_pdx_log_script_error;
    env.err_trigger_utils_file      = kMockTriggerUtilsFile;
    env.err_dynflag_fmt             = kMockDynFlagFmt;
    env.log_fn                      = &mock_mt_logger;
    return env;
}

template <typename Fn>
SideEffectSnapshot capture_single_call(bool start_reg_uninit, uint16_t init_out_val, Fn&& invoke) {
    struct GuardedSlot {
        uint16_t pre_canary  = 0xA55Au;
        uint16_t out_id      = 0u;
        uint16_t post_canary = 0x5AA5u;
    } slot;
    slot.out_id = init_out_val;

    g_world->reset_invocation(start_reg_uninit);
    SideEffectSnapshot snap{};
    try {
        uint16_t* ret = invoke(&slot.out_id);
        snap.ret_matches_out_ptr = (ret == &slot.out_id);
    } catch (const std::exception&) {
        snap.threw_exception = true;
    }
    check(slot.pre_canary == 0xA55Au && slot.post_canary == 0x5AA5u, "stack canary around out_flag_id intact");
    snap.out_id         = slot.out_id;
    snap.resolve_calls  = g_world->resolve_calls.load();
    snap.scope_ctors    = g_world->scope_ctors.load();
    snap.scope_dtors    = g_world->scope_dtors.load();
    snap.live_scopes    = g_world->live_scopes.load();
    snap.rng_draws      = g_world->rng_draws.load();
    snap.rng_state      = g_world->rng_state;
    snap.reg_init_calls = g_world->reg_init_calls.load();
    snap.error_logs     = g_world->error_logs;
    return snap;
}

void assert_side_effects_equal(
    const SideEffectSnapshot& van,
    const SideEffectSnapshot& cand,
    const char*               label)
{
    checkf(cand.resolve_calls <= 1u, "%s: resolve_calls (%llu) <= 1", label, (unsigned long long)cand.resolve_calls);
    checkf(van.out_id == cand.out_id, "%s: out_id (van=0x%04x cand=0x%04x)", label, van.out_id, cand.out_id);
    checkf(van.ret_matches_out_ptr == cand.ret_matches_out_ptr, "%s: ret pointer match", label);
    checkf(van.threw_exception == cand.threw_exception, "%s: exception parity", label);
    checkf(van.resolve_calls == cand.resolve_calls, "%s: resolve_calls parity (van=%llu cand=%llu)",
           label, (unsigned long long)van.resolve_calls, (unsigned long long)cand.resolve_calls);
    checkf(van.scope_ctors == cand.scope_ctors && van.scope_dtors == cand.scope_dtors && cand.live_scopes == 0,
           "%s: scope ctor/dtor parity (van=%llu/%llu cand=%llu/%llu live=%lld)",
           label,
           (unsigned long long)van.scope_ctors, (unsigned long long)van.scope_dtors,
           (unsigned long long)cand.scope_ctors, (unsigned long long)cand.scope_dtors,
           (long long)cand.live_scopes);
    checkf(van.rng_draws == cand.rng_draws && van.rng_state == cand.rng_state,
           "%s: RNG draws & state parity (van=%llu cand=%llu)",
           label, (unsigned long long)van.rng_draws, (unsigned long long)cand.rng_draws);
    checkf(van.reg_init_calls == cand.reg_init_calls,
           "%s: lazy ScopeTypeRegistry init parity (van=%llu cand=%llu)",
           label, (unsigned long long)van.reg_init_calls, (unsigned long long)cand.reg_init_calls);
    checkf(van.error_logs == cand.error_logs,
           "%s: error_logs exact parity (van_cnt=%zu cand_cnt=%zu)",
           label, van.error_logs.size(), cand.error_logs.size());
}

// ============================================================================
// Suite 1: Stateful Single-Evaluation & Full Side-Effect Parity (QA E-1)
// ============================================================================
void test_stateful_single_evaluation_parity() {
    StatefulWorld world{};
    world.init_registries(false);
    g_world = &world;

    // Populate distinct flag IDs for 1st vs 2nd evaluation targets so ANY accidental
    // 2nd ResolveEventTarget call immediately diverges in out_id / error_logs / RNG!
    const std::string sso_pfx  = "assim_sp@";
    const std::string heap_pfx = "very_long_assimilation_country_species_dynamic_flag_prefix@";
    const std::string utf8_pfx = "同化物种_\xD0\xAF\xD0\xB4\xD1\x80\xD0\xBE_\xC3\xBF\xFE@";
    const std::string over_246(246u, 'z');
    const std::string over_512(512u, 'w');

    world.flag_db[sso_pfx  + "101"]        = 0x1101u;
    world.flag_db[sso_pfx  + "999"]        = 0x1999u;
    world.flag_db[heap_pfx + "202405"]     = 0x2202u;
    world.flag_db[heap_pfx + "777777"]     = 0x2777u;
    world.flag_db[utf8_pfx + "4294967295"] = 0x3FFFu;
    world.flag_db[utf8_pfx + "1"]          = 0x3001u;
    world.flag_db[over_246 + "4294967295"] = 0x4256u;
    world.flag_db[over_246 + "7"]          = 0x4247u;
    world.flag_db[over_512 + "88888"]      = 0x5512u;
    world.flag_db[over_512 + "2"]          = 0x5002u;
    world.flag_db["101"]                   = 0x6101u; // empty prefix "" + "101" in vanilla!
    world.flag_db["999"]                   = 0x6999u;

    struct StatefulScenario {
        const char*     name;
        std::string     prefix;
        uint32_t        alloc_mode;
        EvalStepOutcome first_eval;
        EvalStepOutcome second_eval; // Poisoned alternative!
        uint64_t        scope_type_mask;
        std::string     target_name;
        std::string     err_file_loc;
        uint8_t         v462_log_err;
        bool            start_reg_uninit;
    };

    const StatefulScenario scenarios[] = {
        { "valid_sso_hit",
          sso_pfx, 0u, { true, 101u, false }, { true, 999u, false },
          0x10ULL, "event_target:assim_sp", "events/assim.txt:44", 1u, false },
        { "valid_heap_hit",
          heap_pfx, 0u, { true, 202405u, false }, { true, 777777u, false },
          0x200ULL, "event_target:very_long_heap_saved_target_identifier_01",
          "common/scripted_effects/00_very_long_assimilation_script_path.txt:912", 1u, false },
        { "valid_utf8_u32max_hit",
          utf8_pfx, 0u, { true, 4294967295u, false }, { true, 1u, false },
          0x80ULL, "root.owner.species", "events/utf8_loc.txt:7", 0u, false },
        { "valid_unregistered_flag_miss_0xffff",
          sso_pfx, 0u, { true, 54321u, false }, { true, 101u, false },
          0x10ULL, "prev", "events/miss.txt:12", 1u, false },
        { "silent_invalid_v462_log0_sso",
          sso_pfx, 0u, { false, 0u, false }, { true, 101u, false },
          0x10ULL, "from", "events/silent.txt:19", 0u, false },
        { "logged_invalid_sso_strings_lazy_reg_init",
          sso_pfx, 0u, { false, 0u, false }, { true, 101u, false },
          0x10ULL, "prev.owner", "events/err.txt:88", 1u, true },
        { "logged_invalid_all_heap_strings_lazy_reg_init",
          heap_pfx, 0u, { false, 0u, false }, { true, 202405u, false },
          0x200ULL, "event_target:missing_long_heap_target_name_for_error_log",
          "common/scripted_triggers/01_long_heap_file_location_reference.txt:1337", 1u, true },
        { "overlong_246B_plus_10d_256B_precheck_fallback",
          over_246, 0u, { true, 4294967295u, false }, { true, 7u, false },
          0x10ULL, "root", "events/over246.txt:1", 1u, false },
        { "overlong_512B_precheck_fallback",
          over_512, 0u, { true, 88888u, false }, { true, 2u, false },
          0x10ULL, "root", "events/over512.txt:2", 1u, false },
        { "empty_0B_prefix_precheck_fallback",
          "", 0u, { true, 101u, false }, { true, 999u, false },
          0x10ULL, "root", "events/empty.txt:3", 1u, false },
        { "custom_alloc_mode_gt1_precheck_fallback",
          heap_pfx, 2u, { true, 202405u, false }, { false, 0u, false },
          0x10ULL, "root", "events/mode2.txt:4", 1u, false },
    };

    for (bool verify_on : { false, true }) {
        const auto env462 = make_v462_env(verify_on);
        const auto env314 = make_v314_env(verify_on);
        mts::e11::configure_e11_v462_test_env(&env462);
        mts::v314::configure_e11_v314_test_env(&env314);
        mts::e11::reset_opt_e11_dynflag_shortstr_stats_for_test();
        mts::v314::reset_opt_v314_e11_dynflag_shortstr_stats_for_test();

        for (const auto& sc : scenarios) {
            world.eval_first  = sc.first_eval;
            world.eval_second = sc.second_eval;

            MockInputScope in_scope{};
            in_scope.type_mask = sc.scope_type_mask;

            // --- v4.6.2 parity ---
            {
                OwnedPdxStringV462 pstr;
                pstr.set(sc.prefix, sc.alloc_mode);
                OwnedPdxStringV462 err_loc;
                err_loc.set(sc.err_file_loc);
                MockTargetExtractorV462 ext;
                ext.set_name(sc.target_name);

                const auto van = capture_single_call(sc.start_reg_uninit, 0x7777u, [&](uint16_t* out) {
                    return ref_vanilla_resolve_v462(out, &in_scope, &ext, &pstr.raw, &err_loc.raw, sc.v462_log_err);
                });
                const auto cand = capture_single_call(sc.start_reg_uninit, 0x7777u, [&](uint16_t* out) {
                    return mts::e11::test_invoke_resolve_v462(out, &in_scope, &ext, &pstr.raw, &err_loc.raw, sc.v462_log_err);
                });

                char tag[160]{};
                std::snprintf(tag, sizeof(tag), "v462[verify=%d]::%s", verify_on ? 1 : 0, sc.name);
                assert_side_effects_equal(van, cand, tag);
            }

            // --- v3.14 parity ---
            {
                OwnedStdStringV314 sstr;
                sstr.set(sc.prefix);
                OwnedStdStringV314 err_loc;
                err_loc.set(sc.err_file_loc);
                MockTargetExtractorV314 ext;
                ext.set_name(sc.target_name);

                const auto van = capture_single_call(sc.start_reg_uninit, 0x7777u, [&](uint16_t* out) {
                    return ref_vanilla_resolve_v314(out, &in_scope, &ext, &sstr.raw, &err_loc.raw);
                });
                const auto cand = capture_single_call(sc.start_reg_uninit, 0x7777u, [&](uint16_t* out) {
                    return mts::v314::test_invoke_resolve_v314(out, &in_scope, &ext, &sstr.raw, &err_loc.raw);
                });

                char tag[160]{};
                std::snprintf(tag, sizeof(tag), "v314[verify=%d]::%s", verify_on ? 1 : 0, sc.name);
                assert_side_effects_equal(van, cand, tag);
            }
        }

        const auto st462 = mts::e11::get_opt_e11_dynflag_shortstr_stats();
        const auto st314 = mts::v314::get_opt_v314_e11_dynflag_shortstr_stats();
        check(st462.post_resolve_orig_reentries == 0u && st314.post_resolve_orig_reentries == 0u,
              "post_resolve_orig_reentries == 0 on both targets");
        check(st462.verify_mismatches == 0u && !st462.circuit_breaker_tripped, "v4.6.2 verify_mismatches == 0");
        check(st314.verify_mismatches == 0u && !st314.circuit_breaker_tripped, "v3.14 verify_mismatches == 0");
        if (verify_on) {
            check(st462.verify_checks == st462.fastpath_lookup_hits,
                  "v4.6.2 verify_checks == fastpath_lookup_hits (zero fake checks on invalid/fallback)");
            check(st314.verify_checks == st314.fastpath_lookup_hits,
                  "v3.14 verify_checks == fastpath_lookup_hits (zero fake checks on invalid/fallback)");
            check(st462.verify_skipped_invalid == st462.fastpath_silent_invalid + st462.fastpath_logged_invalid,
                  "v4.6.2 verify_skipped_invalid == silent + logged invalid");
            check(st314.verify_skipped_invalid == st314.fastpath_logged_invalid,
                  "v3.14 verify_skipped_invalid == logged invalid");
        }

        // [QA-E-B1] Zero-count ScopeTypeRegistry (`count == 0, capacity == 0` / `init_count == 0, total_count == 0`)
        // with non-null `entries_ptr` pointing directly at a PAGE_NOACCESS page: must NEVER dereference `entries_ptr`!
        {
            void* noaccess_page = VirtualAlloc(nullptr, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            check(noaccess_page != nullptr, "allocated PAGE_NOACCESS guard page for QA-E-B1 zero-count registry test");
            if (noaccess_page) {
                world.eval_first  = { false, 0u, false };
                world.eval_second = { true, 101u, false };

                MockInputScope in_scope{};
                in_scope.type_mask = 0x10ULL;

                // v4.6.2 zero-count registry backed by PAGE_NOACCESS
                world.reg_v462.entries_ptr = noaccess_page;
                world.reg_v462.count       = 0;
                world.reg_v462.capacity    = 0;

                OwnedPdxStringV462 pstr;
                pstr.set(sso_pfx);
                OwnedPdxStringV462 err_loc462;
                err_loc462.set("events/zero_reg.txt:1");
                MockTargetExtractorV462 ext462;
                ext462.set_name("prev");

                g_world->error_logs.clear();
                g_world->resolve_calls.store(0, std::memory_order_relaxed);
                g_world->scope_ctors.store(0, std::memory_order_relaxed);
                g_world->scope_dtors.store(0, std::memory_order_relaxed);
                g_world->live_scopes.store(0, std::memory_order_relaxed);
                g_world->rng_draws.store(0, std::memory_order_relaxed);
                g_world->rng_state = 0x12345678ULL;
                uint16_t van_out462 = 0x7777u;
                ref_vanilla_resolve_v462(&van_out462, &in_scope, &ext462, &pstr.raw, &err_loc462.raw, 1u);
                const auto van_logs462 = g_world->error_logs;

                g_world->error_logs.clear();
                g_world->resolve_calls.store(0, std::memory_order_relaxed);
                g_world->scope_ctors.store(0, std::memory_order_relaxed);
                g_world->scope_dtors.store(0, std::memory_order_relaxed);
                g_world->live_scopes.store(0, std::memory_order_relaxed);
                g_world->rng_draws.store(0, std::memory_order_relaxed);
                g_world->rng_state = 0x12345678ULL;
                uint16_t cand_out462 = 0x7777u;
                mts::e11::test_invoke_resolve_v462(&cand_out462, &in_scope, &ext462, &pstr.raw, &err_loc462.raw, 1u);
                check(cand_out462 == 0xFFFFu && g_world->resolve_calls.load() == 1u &&
                      g_world->error_logs == van_logs462,
                      "QA-E-B1 v4.6.2 zero-count registry with PAGE_NOACCESS entries_ptr: 0 OOB read & exact log parity");

                // v3.14 zero-count registry backed by PAGE_NOACCESS
                world.reg_v314.entries_ptr = noaccess_page;
                world.reg_v314.init_count  = 0;
                world.reg_v314.total_count = 0;

                OwnedStdStringV314 sstr;
                sstr.set(sso_pfx);
                OwnedStdStringV314 err_loc314;
                err_loc314.set("events/zero_reg.txt:1");
                MockTargetExtractorV314 ext314;
                ext314.set_name("prev");

                g_world->error_logs.clear();
                g_world->resolve_calls.store(0, std::memory_order_relaxed);
                uint16_t van_out314 = 0x7777u;
                ref_vanilla_resolve_v314(&van_out314, &in_scope, &ext314, &sstr.raw, &err_loc314.raw);
                const auto van_logs314 = g_world->error_logs;

                g_world->error_logs.clear();
                g_world->resolve_calls.store(0, std::memory_order_relaxed);
                uint16_t cand_out314 = 0x7777u;
                mts::v314::test_invoke_resolve_v314(&cand_out314, &in_scope, &ext314, &sstr.raw, &err_loc314.raw);
                check(cand_out314 == 0xFFFFu && g_world->resolve_calls.load() == 1u &&
                      g_world->error_logs == van_logs314,
                      "QA-E-B1 v3.14 zero-count registry with PAGE_NOACCESS entries_ptr: 0 OOB read & exact log parity");

                world.init_registries(false);
                VirtualFree(noaccess_page, 0, MEM_RELEASE);
            }
        }
    }
}

// ============================================================================
// Suite 2: Full 245..255 Byte Prefix x 1..10 Digit Suffix Cartesian Boundary Matrix
//          (11 x 10 = 110 Combinations, Explicitly Covering Total Lengths 255 & 256)
// ============================================================================
void test_245_to_255_by_1_to_10_cartesian_boundaries() {
    StatefulWorld world{};
    world.init_registries(false);
    g_world = &world;

    // Exact 1..10 decimal digit uint32_t representatives (including 0 and UINT32_MAX)
    const uint32_t digit_reps[10] = {
        7u,          // 1 digit
        42u,         // 2 digits
        314u,        // 3 digits
        9281u,       // 4 digits
        65535u,      // 5 digits
        104857u,     // 6 digits
        9876543u,    // 7 digits
        87654321u,   // 8 digits
        987654321u,  // 9 digits
        4294967295u  // 10 digits (UINT32_MAX)
    };

    // 2a. Pure stack formatter `format_dynamic_flag_stack256` across all 110 pairs + 0u / 0x80000000u
    size_t count_len_255 = 0u;
    size_t count_len_256 = 0u;
    uint16_t next_id = 0x0100u;

    for (size_t plen = 245u; plen <= 255u; ++plen) {
        const std::string prefix(plen, static_cast<char>('a' + (plen % 26u)));
        for (size_t d = 0u; d < 10u; ++d) {
            const uint32_t tid = digit_reps[d];
            const size_t expected_digits = d + 1u;
            const size_t total_len = plen + expected_digits;
            const std::string expected_full = prefix + std::to_string(tid);
            check(expected_full.size() == total_len, "expected_full length sanity");

            world.flag_db[expected_full] = next_id++;
            // Also register poison 2nd-eval ID (`0u` or `1u`) to catch any double resolve
            world.flag_db[prefix + "0"] = 0xEE00u;

            if (total_len == 255u) count_len_255++;
            if (total_len == 256u) count_len_256++;

            char buf[mts::e11::kStackShortStrBufBytes];
            std::memset(buf, 0xCC, sizeof(buf));
            size_t out_len = 999u;
            const bool ok = mts::e11::format_dynamic_flag_stack256(
                prefix.data(), prefix.size(), tid, buf, &out_len);

            if (total_len <= 255u) {
                checkf(ok && out_len == total_len && buf[total_len] == '\0' &&
                       std::memcmp(buf, expected_full.data(), total_len) == 0,
                       "pure stack256 fit plen=%zu digits=%zu total=%zu", plen, expected_digits, total_len);
            } else {
                checkf(!ok && out_len == 0u,
                       "pure stack256 reject plen=%zu digits=%zu total=%zu", plen, expected_digits, total_len);
            }
        }
    }
    // Verify all 10 exact-255 pairs (245+10, 246+9, ..., 254+1) and all 10 exact-256 pairs (246+10, ..., 255+1) were covered!
    check(count_len_255 == 10u && count_len_256 == 10u,
          "245..255 x 1..10 covered all 10 exact-255B pairs and all 10 exact-256B pairs");

    // 2b. End-to-end stateful single-evaluation check across all 110 pairs x {v4.6.2, v3.14} x {VERIFY=0, VERIFY=1}
    MockInputScope in_scope{};
    in_scope.type_mask = 0x10ULL;
    MockTargetExtractorV462 ext462{};
    ext462.set_name("root");
    MockTargetExtractorV314 ext314{};
    ext314.set_name("root");

    for (bool verify_on : { false, true }) {
        const auto env462 = make_v462_env(verify_on);
        const auto env314 = make_v314_env(verify_on);
        mts::e11::configure_e11_v462_test_env(&env462);
        mts::v314::configure_e11_v314_test_env(&env314);
        mts::e11::reset_opt_e11_dynflag_shortstr_stats_for_test();
        mts::v314::reset_opt_v314_e11_dynflag_shortstr_stats_for_test();

        for (size_t plen = 245u; plen <= 255u; ++plen) {
            const std::string prefix(plen, static_cast<char>('a' + (plen % 26u)));
            OwnedPdxStringV462 pstr462;
            pstr462.set(prefix);
            OwnedStdStringV314 sstr314;
            sstr314.set(prefix);

            for (size_t d = 0u; d < 10u; ++d) {
                const uint32_t tid = digit_reps[d];
                world.eval_first  = { true, tid, false };
                world.eval_second = { true, 0u,  false }; // Poisoned 2nd eval!

                // v4.6.2
                const auto van462 = capture_single_call(false, 0x9999u, [&](uint16_t* out) {
                    return ref_vanilla_resolve_v462(out, &in_scope, &ext462, &pstr462.raw, nullptr, 1u);
                });
                world.reset_invocation(false);
                const uint64_t heap_before_462 = world.vanilla_heap_allocs.load();
                uint16_t cand_out_462 = 0x9999u;
                uint16_t* ret462 = mts::e11::test_invoke_resolve_v462(
                    &cand_out_462, &in_scope, &ext462, &pstr462.raw, nullptr, 1u);
                const uint64_t heap_after_462 = world.vanilla_heap_allocs.load();

                checkf(ret462 == &cand_out_462 && cand_out_462 == van462.out_id &&
                       world.resolve_calls.load() == 1u && world.scope_dtors.load() == 1u &&
                       world.rng_draws.load() == 1u,
                       "v462[verify=%d] plen=%zu digits=%zu single-eval parity", verify_on ? 1 : 0, plen, d + 1u);
                if (plen == 245u) {
                    check(heap_after_462 == heap_before_462, "v4.6.2 plen=245 took zero-vanilla-alloc stack fast path");
                } else {
                    check(heap_after_462 == heap_before_462 + 1u, "v4.6.2 plen>=246 took conservative pre-resolve orig_fn fallback");
                }

                // v3.14
                const auto van314 = capture_single_call(false, 0x9999u, [&](uint16_t* out) {
                    return ref_vanilla_resolve_v314(out, &in_scope, &ext314, &sstr314.raw, nullptr);
                });
                world.reset_invocation(false);
                const uint64_t heap_before_314 = world.vanilla_heap_allocs.load();
                uint16_t cand_out_314 = 0x9999u;
                uint16_t* ret314 = mts::v314::test_invoke_resolve_v314(
                    &cand_out_314, &in_scope, &ext314, &sstr314.raw, nullptr);
                const uint64_t heap_after_314 = world.vanilla_heap_allocs.load();

                checkf(ret314 == &cand_out_314 && cand_out_314 == van314.out_id &&
                       world.resolve_calls.load() == 1u && world.scope_dtors.load() == 1u &&
                       world.rng_draws.load() == 1u,
                       "v314[verify=%d] plen=%zu digits=%zu single-eval parity", verify_on ? 1 : 0, plen, d + 1u);
                if (plen == 245u) {
                    check(heap_after_314 == heap_before_314, "v3.14 plen=245 took zero-vanilla-alloc stack fast path");
                } else {
                    check(heap_after_314 == heap_before_314 + 1u, "v3.14 plen>=246 took conservative pre-resolve orig_fn fallback");
                }
            }
        }

        // Verify exact partition: 10 fastpath hits (plen=245 x 10 digits) + 100 precheck overlong fallbacks (plen=246..255 x 10 digits)
        const auto s462 = mts::e11::get_opt_e11_dynflag_shortstr_stats();
        const auto s314 = mts::v314::get_opt_v314_e11_dynflag_shortstr_stats();
        check(s462.total_calls == 110u && s462.fastpath_lookup_hits == 10u &&
              s462.precheck_fallback_calls == 100u && s462.precheck_fallback_overlong_prefix == 100u &&
              s462.post_resolve_orig_reentries == 0u,
              "v4.6.2 110-case telemetry partition exact (10 fastpath + 100 precheck_overlong)");
        check(s314.total_calls == 110u && s314.fastpath_lookup_hits == 10u &&
              s314.precheck_fallback_calls == 100u && s314.precheck_fallback_overlong_prefix == 100u &&
              s314.post_resolve_orig_reentries == 0u,
              "v3.14 110-case telemetry partition exact (10 fastpath + 100 precheck_overlong)");
    }
}

// ============================================================================
// Suite 3: Exception Unwind (*out_flag_id == 0xFFFF Pre-Write + Unarmed/Armed RAII)
//          & Multi-Depth Reentrancy Isolation
// ============================================================================
void test_exception_unwind_and_reentrancy() {
    StatefulWorld world{};
    world.init_registries(false);
    g_world = &world;

    const auto env462 = make_v462_env(false);
    const auto env314 = make_v314_env(false);
    mts::e11::configure_e11_v462_test_env(&env462);
    mts::v314::configure_e11_v314_test_env(&env314);

    MockInputScope in_scope{};
    MockTargetExtractorV462 ext462{};
    ext462.set_name("root");
    MockTargetExtractorV314 ext314{};
    ext314.set_name("root");
    OwnedPdxStringV462 pstr462;
    pstr462.set("throw_test@");
    OwnedStdStringV314 sstr314;
    sstr314.set("throw_test@");

    // 3a. Exception thrown INSIDE ResolveEventTarget before returning:
    //     Must pre-write *out_flag_id = 0xFFFF (matching +0x24) and MUST NOT call ~CEventScope!
    world.eval_first  = { true, 1u, true };
    world.eval_second = { true, 2u, false };
    {
        const auto van462 = capture_single_call(false, 0x1234u, [&](uint16_t* out) {
            return ref_vanilla_resolve_v462(out, &in_scope, &ext462, &pstr462.raw, nullptr, 1u);
        });
        const auto cand462 = capture_single_call(false, 0x1234u, [&](uint16_t* out) {
            return mts::e11::test_invoke_resolve_v462(out, &in_scope, &ext462, &pstr462.raw, nullptr, 1u);
        });
        check(cand462.threw_exception && cand462.out_id == 0xFFFFu && cand462.scope_dtors == 0u,
              "v4.6.2 ResolveEventTarget throw: *out_flag_id == 0xFFFF and scope_dtors == 0");
        assert_side_effects_equal(van462, cand462, "v462::throw_in_resolve_target");

        const auto van314 = capture_single_call(false, 0x1234u, [&](uint16_t* out) {
            return ref_vanilla_resolve_v314(out, &in_scope, &ext314, &sstr314.raw, nullptr);
        });
        const auto cand314 = capture_single_call(false, 0x1234u, [&](uint16_t* out) {
            return mts::v314::test_invoke_resolve_v314(out, &in_scope, &ext314, &sstr314.raw, nullptr);
        });
        check(cand314.threw_exception && cand314.out_id == 0xFFFFu && cand314.scope_dtors == 0u,
              "v3.14 ResolveEventTarget throw: *out_flag_id == 0xFFFF and scope_dtors == 0");
        assert_side_effects_equal(van314, cand314, "v314::throw_in_resolve_target");
    }

    // 3b. Exception thrown INSIDE LookupRO after ResolveEventTarget returned:
    //     Scope already constructed & released before LookupRO -> scope_dtors == 1, live_scopes == 0, *out_id == 0xFFFF!
    world.eval_first = { true, 77u, false };
    {
        g_throw_next_lookup = true;
        const auto cand462 = capture_single_call(false, 0x4321u, [&](uint16_t* out) {
            return mts::e11::test_invoke_resolve_v462(out, &in_scope, &ext462, &pstr462.raw, nullptr, 1u);
        });
        check(cand462.threw_exception && cand462.out_id == 0xFFFFu &&
              cand462.resolve_calls == 1u && cand462.scope_dtors == 1u && cand462.live_scopes == 0,
              "v4.6.2 LookupRO throw: 1 resolve, 1 dtor, 0 leaked scopes, *out_id == 0xFFFF");

        g_throw_next_lookup = true;
        const auto cand314 = capture_single_call(false, 0x4321u, [&](uint16_t* out) {
            return mts::v314::test_invoke_resolve_v314(out, &in_scope, &ext314, &sstr314.raw, nullptr);
        });
        check(cand314.threw_exception && cand314.out_id == 0xFFFFu &&
              cand314.resolve_calls == 1u && cand314.scope_dtors == 1u && cand314.live_scopes == 0,
              "v3.14 LookupRO throw: 1 resolve, 1 dtor, 0 leaked scopes, *out_id == 0xFFFF");
    }

    // 3c. Exception thrown INSIDE PdxLogScriptError on invalid target:
    //     resolved_scope was released once prior to logging -> 0 double-dtor during unwind!
    world.eval_first = { false, 0u, false };
    {
        g_throw_next_log = true;
        const auto cand462 = capture_single_call(false, 0x5678u, [&](uint16_t* out) {
            return mts::e11::test_invoke_resolve_v462(out, &in_scope, &ext462, &pstr462.raw, nullptr, 1u);
        });
        check(cand462.threw_exception && cand462.out_id == 0xFFFFu &&
              cand462.resolve_calls == 1u && cand462.scope_dtors == 1u && cand462.live_scopes == 0,
              "v4.6.2 PdxLogScriptError throw: zero double-dtor, *out_id == 0xFFFF");

        g_throw_next_log = true;
        const auto cand314 = capture_single_call(false, 0x5678u, [&](uint16_t* out) {
            return mts::v314::test_invoke_resolve_v314(out, &in_scope, &ext314, &sstr314.raw, nullptr);
        });
        check(cand314.threw_exception && cand314.out_id == 0xFFFFu &&
              cand314.resolve_calls == 1u && cand314.scope_dtors == 1u && cand314.live_scopes == 0,
              "v3.14 PdxLogScriptError throw: zero double-dtor, *out_id == 0xFFFF");
    }

    // 3d. Multi-depth reentrancy (depth = 6 => 7 nested stack frames on both v4.6.2 & v3.14)
    world.stateful_mode = false;
    for (int d = 1; d <= 6; ++d) {
        const std::string p = "reent_d" + std::to_string(d) + "_long_prefix@";
        g_reent_prefixes_v462[d].set(p);
        g_reent_prefixes_v314[d].set(p);
    }
    world.flag_db["outer_reent@55"] = 0x7A55u;

    {
        g_reent_use_v314 = false;
        world.reset_invocation(false);
        OwnedPdxStringV462 outer_p;
        outer_p.set("outer_reent@");
        MockInputScope sc{};
        sc.entity_id = 50u;
        MockTargetExtractorV462 rx{};
        rx.set_name("outer");
        rx.id_addend       = 5u;
        rx.reentrant_depth = 6;
        uint16_t out_id = 0u;
        uint16_t* ret = mts::e11::test_invoke_resolve_v462(&out_id, &sc, &rx, &outer_p.raw, nullptr, 1u);
        check(ret == &out_id && out_id == 0x7A55u &&
              world.resolve_calls.load() == 7u && world.scope_dtors.load() == 7u && world.live_scopes.load() == 0,
              "v4.6.2 7-level nested reentrancy clean");
    }
    {
        g_reent_use_v314 = true;
        world.reset_invocation(false);
        OwnedStdStringV314 outer_s;
        outer_s.set("outer_reent@");
        MockInputScope sc{};
        sc.entity_id = 50u;
        MockTargetExtractorV314 rx{};
        rx.set_name("outer");
        rx.id_addend       = 5u;
        rx.reentrant_depth = 6;
        uint16_t out_id = 0u;
        uint16_t* ret = mts::v314::test_invoke_resolve_v314(&out_id, &sc, &rx, &outer_s.raw, nullptr);
        check(ret == &out_id && out_id == 0x7A55u &&
              world.resolve_calls.load() == 7u && world.scope_dtors.load() == 7u && world.live_scopes.load() == 0,
              "v3.14 7-level nested reentrancy clean");
        g_reent_use_v314 = false;
    }
}

// ============================================================================
// Suite 4: Single-Evaluation VERIFY=1 Fault Injection, Repair & Circuit Breaker
// ============================================================================
// Independent byte fixtures follow the game's layout, not the SDK constants.
// The hash deliberately collides. The key bytes and current probe order decide.
static std::atomic<uint32_t> key_hash_calls{};
static uint32_t __fastcall fixture_flag_hash(uint32_t, const char*, uint32_t) {
    ++key_hash_calls;
    return 3u;
}
void test_flag_lookup_current_table() {
    using namespace mts::e11;
    StatefulWorld world{};
    world.init_registries(false);
    g_world = &world;
    world.eval_first = {true, 27u, false};
    world.eval_second = {true, 999u, false};
    MockInputScope scope{};
    MockTargetExtractorV462 ext{};
    ext.set_name("root");
    OwnedPdxStringV462 prefix;
    prefix.set("flag_");
    alignas(8) uint8_t table[24]{}, entries[10][64]{}, moved[10][64]{};
    auto put = [](void* dst, size_t off, auto v) {
        std::memcpy(static_cast<uint8_t*>(dst) + off, &v, sizeof(v));
    };
    auto set_key = [&](uint8_t* bucket, uint8_t dist, const std::string& s, uint16_t value) {
        std::memset(bucket, 0, 64);
        bucket[4] = dist;
        if (s.size() < 16u) std::memcpy(bucket + 24, s.data(), s.size());
        else put(bucket, 24, s.c_str());
        put(bucket, 40, uint64_t(s.size()));
        put(bucket, 48, uint64_t(s.size() < 16u ? 15u : s.size()));
        put(bucket, 56, value);
    };
    put(table, 0, &entries[0][0]);
    put(table, 12, uint32_t(3));
    table[16] = 5;
    auto env = make_v462_env(true);
    env.fn_hash = &fixture_flag_hash;
    env.flag_table = table;
    configure_e11_v462_test_env(&env);
    reset_opt_e11_dynflag_shortstr_stats_for_test();
    key_hash_calls.store(0);
    auto run = [&](uint16_t want, bool direct) {
        world.reset_invocation(false);
        const auto before = get_opt_e11_dynflag_shortstr_stats().live_key_hits;
        uint16_t result = 0;
        auto* p = test_invoke_resolve_v462(&result, &scope, &ext, &prefix.raw, nullptr, 1u);
        check(p == &result && result == want, "live flag value matches new or relocated table");
        check(world.resolve_calls.load() == 1 && world.rng_draws.load() == 1, "exactly one evaluation");
        check(get_opt_e11_dynflag_shortstr_stats().live_key_hits == before + unsigned(direct), "expected lookup route");
    };
    run(0xffff, false); // A miss cannot survive registration in the very next call.
    set_key(entries[3], 1, "other27", 18);
    set_key(entries[4], 2, "flag_27", 85);
    world.flag_db["flag_27"] = 85;
    run(85, true);
    set_key(entries[4], 2, "flag_27", 110);
    world.flag_db["flag_27"] = 110;
    run(110, true); // Identical key and allocation, changed value.
    put(table, 0, &moved[0][0]);
    set_key(moved[3], 1, "flag_27", 19);
    set_key(moved[4], 2, "flag_27", 999);
    world.flag_db["flag_27"] = 19;
    run(19, true); // First occurrence wins. Do not retain the old address.
    moved[3][4] = 0;
    world.flag_db.erase("flag_27");
    run(0xffff, false);
    check(key_hash_calls.load() == 1, "reused only the key and hash");
    prefix.set("flagX");
    set_key(moved[3], 1, "flagX27", 200);
    world.flag_db["flagX27"] = 200;
    run(200, true);
    check(key_hash_calls.load() == 2, "changed prefix in the same storage invalidates the hash");
    put(moved[3], 48, uint64_t(1));
    run(200, false); // invalid bucket capacity
    put(moved[3], 48, uint64_t(15));
    moved[3][4] = 0xff;
    run(200, false);
    moved[3][4] = 1;
    put(table, 12, uint32_t(5));
    run(200, false);
    put(table, 12, uint32_t(3));
    table[16] = 0;
    run(200, false);
    table[16] = 5;
    const std::string long_name(245, 'x');
    const std::string max_key = long_name + "4294967295";
    prefix.set(long_name);
    set_key(moved[3], 1, max_key, 65534);
    world.eval_first = {true, 0xffffffffu, false};
    world.flag_db[max_key] = 65534;
    run(65534, true);
    const auto valid = get_opt_e11_dynflag_shortstr_stats();
    check(valid.verify_checks == 11u && valid.verify_mismatches == 0u, "all live and fallback names checked");
    // Disagree deliberately. Verification must return the reference and trip.
    put(moved[3], 56, uint16_t(42));
    run(65534, true);
    check(get_opt_e11_dynflag_shortstr_stats().circuit_breaker_tripped, "stale live value repaired and tripped");
    configure_e11_v462_test_env(nullptr);
    reset_opt_e11_dynflag_shortstr_stats_for_test();
    g_world = nullptr;
}

namespace saved_fixture {
static const void* first;
static const void* second;
static uint32_t calls;
static bool named;
static const void* __fastcall primary(const void*, uint16_t) { return first; }
static const void* __fastcall secondary(const void*, uint16_t) { return second; }
static uint8_t __fastcall is_named(const void*) { return named ? 1 : 0; }
static void* __fastcall resolve(const void*, void* out, const void*, uint8_t) {
    ++calls;
    const uint64_t kind = 0x800;
    const uint32_t id = 1;
    std::memcpy(static_cast<uint8_t*>(out)+8, &kind, sizeof(kind));
    std::memcpy(static_cast<uint8_t*>(out)+16, &id, sizeof(id));
    return out;
}
static uint8_t __fastcall valid(const void*) { return 1; }
static void __fastcall destroy(void*) {}
}

void test_saved_species_guards() {
    using namespace mts::e11;
    namespace f = saved_fixture;
    StatefulWorld world{};
    world.init_registries(false);
    world.flag_db["sp@1"] = 33;
    world.flag_db["sp@16777217"] = 44;
    g_world = &world;

    uint8_t table[24]{}, selector[416]{}, none[46]{}, saved[46]{}, species[32]{};
    uint8_t pool[48]{}, slots[32]{};
    uint8_t profiler = 0;
    uintptr_t absent_vt[8]{}, saved_vt[8]{}, species_vt[2]{};
    absent_vt[7] = 29;
    saved_vt[7] = reinterpret_cast<uintptr_t>(&f::is_named);
    species_vt[1] = 31;
    auto put = [](void* dst, size_t off, auto v) {
        std::memcpy(static_cast<uint8_t*>(dst) + off, &v, sizeof(v));
    };
    put(selector, 104, uint32_t(12));
    put(selector, 400, uint16_t(26));
    selector[408] = 1;
    put(none, 0, &absent_vt[0]);
    put(saved, 0, &saved_vt[0]);
    put(saved, 8, uint64_t(0x800));
    put(saved, 16, uint32_t(1));
    put(saved, 44, uint16_t(26));
    put(species, 8, &species_vt[0]);
    put(species, 16, uint32_t(1));
    put(pool, 24, &slots[0]);
    put(pool, 32, uint32_t(2));
    put(slots, 24, &species[0]);
    const void* null_target = none;
    const void* null_species = nullptr;
    const void* live_pool = pool;
    f::first = none;
    f::second = saved;
    f::named = true;
    auto env = make_v462_env(false);
    env.fn_resolve_target = &f::resolve;
    env.fn_scope_is_valid = &f::valid;
    env.fn_scope_dtor = &f::destroy;
    env.flag_table = table;
    env.fn_hash = &fixture_flag_hash;
    env.species = {&f::primary, &f::secondary, &f::is_named, &null_target, &live_pool, &null_species, &profiler,
                   reinterpret_cast<uintptr_t>(absent_vt), reinterpret_cast<uintptr_t>(saved_vt),
                   reinterpret_cast<uintptr_t>(species_vt), 29u, 31u};
    MockInputScope scope{};
    OwnedPdxStringV462 text;
    text.set("sp@");
    auto probe = [&](uint32_t count, uint16_t want = 33) {
        f::calls = 0;
        uint16_t got = 0xffff;
        test_invoke_resolve_v462(&got, &scope, selector, &text.raw, nullptr, 1u);
        check(f::calls == count && got == want, "typed species or single original resolution");
    };
    configure_e11_v462_test_env(&env);
    reset_opt_e11_dynflag_shortstr_stats_for_test();
    probe(0);
    f::first = saved; probe(1); f::first = none;
    f::second = nullptr; probe(1); f::second = saved;
    f::named = false; probe(1); f::named = true;
    profiler = 1; probe(1); profiler = 0;
    selector[408] = 0; probe(1); selector[408] = 1;
    selector[104] = 13; probe(1); selector[104] = 12;
    selector[32] = 1; probe(1); selector[32] = 0;
    selector[392] = 1; probe(1); selector[392] = 0;
    selector[400] = 27; probe(1); selector[400] = 26;
    saved[28] = 1; probe(1); saved[28] = 0;
    saved[8] = 1; probe(1); saved[8] = 0;
    absent_vt[7] = 0; probe(1); absent_vt[7] = 29;
    auto named_impl = saved_vt[7];
    saved_vt[7] = 0; probe(1); saved_vt[7] = named_impl;
    species_vt[1] = 0; probe(1); species_vt[1] = 31;
    null_species = species; probe(1); null_species = nullptr;
    live_pool = nullptr; probe(1); live_pool = pool;
    pool[32] = 1; probe(1); pool[32] = 2;
    species[19] = 1; probe(1); // Same slot, different handle generation.
    saved[19] = 1; probe(0, 44);
    saved[19] = species[19] = 0; probe(0);
    check(get_opt_e11_dynflag_shortstr_stats().saved_species_hits == 3, "only proven bindings bypassed original");
    env.verify_mode = true;
    configure_e11_v462_test_env(&env);
    reset_opt_e11_dynflag_shortstr_stats_for_test();
    probe(1);
    check(get_opt_e11_dynflag_shortstr_stats().verify_mismatches == 0, "binding shadow agrees");
    saved[19] = species[19] = 1;
    probe(1, 33);
    check(get_opt_e11_dynflag_shortstr_stats().circuit_breaker_tripped, "wrong binding repaired and tripped");
    configure_e11_v462_test_env(nullptr);
    reset_opt_e11_dynflag_shortstr_stats_for_test();
    g_world = nullptr;
}

void test_verify_circuit_breaker_single_eval() {
    StatefulWorld world{};
    world.init_registries(false);
    g_world = &world;

    world.flag_db["cb_test@88"]  = 0x0880u;
    world.flag_db["cb_test@999"] = 0x0999u;
    world.eval_first  = { true, 88u,  false };
    world.eval_second = { true, 999u, false }; // Would diverge if ResolveEventTarget ran twice!

    MockInputScope sc{};
    MockTargetExtractorV462 ext462{};
    ext462.set_name("root");
    OwnedPdxStringV462 pstr462;
    pstr462.set("cb_test@");

    auto env462 = make_v462_env(true);
    env462.inject_verify_mismatch_for_test = true;
    mts::e11::configure_e11_v462_test_env(&env462);
    mts::e11::reset_opt_e11_dynflag_shortstr_stats_for_test();

    // Call 1: mismatch injected in post-resolve verifier -> trips circuit breaker, repairs to ref_id,
    //         AND still evaluates ResolveEventTarget STRICTLY ONCE!
    world.reset_invocation(false);
    uint16_t out1 = 0u;
    mts::e11::test_invoke_resolve_v462(&out1, &sc, &ext462, &pstr462.raw, nullptr, 1u);
    check(world.resolve_calls.load() == 1u && out1 == (0x0880u ^ 0x1234u),
          "v4.6.2 VERIFY=1 mismatch trip: resolve_calls == 1 and repaired to ref_id");

    // Call 2: circuit breaker open -> routes directly to orig_fn BEFORE ResolveEventTarget (resolve_calls == 1!)
    mts::e11::set_e11_v462_inject_verify_mismatch_for_test(false);
    world.reset_invocation(false);
    uint16_t out2 = 0u;
    mts::e11::test_invoke_resolve_v462(&out2, &sc, &ext462, &pstr462.raw, nullptr, 1u);
    const auto st462 = mts::e11::get_opt_e11_dynflag_shortstr_stats();
    check(world.resolve_calls.load() == 1u && out2 == 0x0880u &&
          st462.circuit_breaker_tripped && st462.verify_mismatches == 1u &&
          st462.precheck_fallback_circuit_open == 1u && world.verify_mismatch_logs.load() == 1u,
          "v4.6.2 open circuit breaker routes to orig_fn with resolve_calls == 1");

    // Same on v3.14
    MockTargetExtractorV314 ext314{};
    ext314.set_name("root");
    OwnedStdStringV314 sstr314;
    sstr314.set("cb_test@");

    auto env314 = make_v314_env(true);
    env314.inject_verify_mismatch_for_test = true;
    mts::v314::configure_e11_v314_test_env(&env314);
    mts::v314::reset_opt_v314_e11_dynflag_shortstr_stats_for_test();

    world.reset_invocation(false);
    uint16_t out3 = 0u;
    mts::v314::test_invoke_resolve_v314(&out3, &sc, &ext314, &sstr314.raw, nullptr);
    check(world.resolve_calls.load() == 1u && out3 == (0x0880u ^ 0x1234u),
          "v3.14 VERIFY=1 mismatch trip: resolve_calls == 1 and repaired to ref_id");

    mts::v314::set_e11_v314_inject_verify_mismatch_for_test(false);
    world.reset_invocation(false);
    uint16_t out4 = 0u;
    mts::v314::test_invoke_resolve_v314(&out4, &sc, &ext314, &sstr314.raw, nullptr);
    const auto st314 = mts::v314::get_opt_v314_e11_dynflag_shortstr_stats();
    check(world.resolve_calls.load() == 1u && out4 == 0x0880u &&
          st314.circuit_breaker_tripped && st314.verify_mismatches == 1u &&
          st314.precheck_fallback_circuit_open == 1u,
          "v3.14 open circuit breaker routes to orig_fn with resolve_calls == 1");
}

// ============================================================================
// Suite 5: Four-State Default-Off Switch Matrix (QA E-2) + Synthetic Image
//          Live Detour Installation, Atomic Signature Failure & JSON Audit
// ============================================================================
struct EnvVarRestoreGuard {
    std::wstring name;
    bool         had_prev = false;
    std::wstring prev_val;

    explicit EnvVarRestoreGuard(const wchar_t* n) : name(n) {
        wchar_t buf[1024]{};
        const DWORD k = GetEnvironmentVariableW(n, buf, 1024);
        if (k > 0 && k < 1024) {
            had_prev = true;
            prev_val.assign(buf, k);
        } else if (k == 0 && GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
            had_prev = true;
        }
    }

    ~EnvVarRestoreGuard() {
        SetEnvironmentVariableW(name.c_str(), had_prev ? prev_val.c_str() : nullptr);
    }
};

struct SyntheticExeImage {
    uint8_t* ptr  = nullptr;
    size_t   size = 0;

    explicit SyntheticExeImage(size_t bytes) : size(bytes) {
        ptr = static_cast<uint8_t*>(VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    }
    ~SyntheticExeImage() {
        if (ptr) {
            VirtualFree(ptr, 0, MEM_RELEASE);
        }
    }
    SyntheticExeImage(const SyntheticExeImage&)            = delete;
    SyntheticExeImage& operator=(const SyntheticExeImage&) = delete;
};

void populate_synthetic_v462_anchors(uint8_t* base) {
    const mts::e11::E11SigVerifyEntry* tbl = nullptr;
    const size_t n = mts::e11::get_e11_v462_sig_verify_table(&tbl);
    for (size_t i = 0; i < n; ++i) {
        std::memcpy(base + tbl[i].rva, tbl[i].expected_sig, tbl[i].sig_len);
        // Ensure valid instructions follow the 12-byte prologue for detour decoder (`nop; ret`)
        base[tbl[i].rva + 12] = 0x90;
        base[tbl[i].rva + 13] = 0x90;
        base[tbl[i].rva + 14] = 0x90;
        base[tbl[i].rva + 15] = 0xC3;
    }
    std::memcpy(base + mts::e11::rva_v462::kErrTriggerUtilsFileStrRva,
                kMockTriggerUtilsFile, sizeof(kMockTriggerUtilsFile));
    std::memcpy(base + mts::e11::rva_v462::kErrDynFlagFmtStrRva,
                kMockDynFlagFmt, sizeof(kMockDynFlagFmt));
}

void populate_synthetic_v314_anchors(uint8_t* base) {
    const mts::e11::E11SigVerifyEntry* tbl = nullptr;
    const size_t n = mts::v314::get_e11_v314_sig_verify_table(&tbl);
    for (size_t i = 0; i < n; ++i) {
        std::memcpy(base + tbl[i].rva, tbl[i].expected_sig, tbl[i].sig_len);
        base[tbl[i].rva + 12] = 0x90;
        base[tbl[i].rva + 13] = 0x90;
        base[tbl[i].rva + 14] = 0x90;
        base[tbl[i].rva + 15] = 0xC3;
    }
    std::memcpy(base + mts::v314::rva_v314_e11::kErrTriggerUtilsFileStrRva,
                kMockTriggerUtilsFile, sizeof(kMockTriggerUtilsFile));
    std::memcpy(base + mts::v314::rva_v314_e11::kErrDynFlagFmtStrRva,
                kMockDynFlagFmt, sizeof(kMockDynFlagFmt));
}

void test_four_state_switches_and_synthetic_lifecycle() {
    EnvVarRestoreGuard g_shortstr(L"MTS_OPT_DYNFLAG_SHORTSTR");
    EnvVarRestoreGuard g_verify(L"MTS_OPT_DYNFLAG_SHORTSTR_VERIFY");
    EnvVarRestoreGuard g_probe(L"MTS_PROBE_OUT");

    // 44 MiB synthetic executable image covers highest v4.6.2 RVA (0x025abf20) & v3.14 RVA (0x01eedce0)
    SyntheticExeImage img462(0x02700000u);
    SyntheticExeImage img314(0x02000000u);
    check(img462.ptr != nullptr && img314.ptr != nullptr, "allocated synthetic v4.6.2 & v3.14 images");
    if (!img462.ptr || !img314.ptr) return;

    populate_synthetic_v462_anchors(img462.ptr);
    populate_synthetic_v314_anchors(img314.ptr);
    check(mts::hook_engine_init(reinterpret_cast<uintptr_t>(img462.ptr)), "hook_engine_init for synthetic image");

    mts::MtContext ctx462{};
    ctx462.exe_base = reinterpret_cast<uintptr_t>(img462.ptr);
    mts::MtContext ctx314{};
    ctx314.exe_base = reinterpret_cast<uintptr_t>(img314.ptr);

    // ------------------------------------------------------------------------
    // State 1: Key Absent (no INI, no MTS_OPT_DYNFLAG_SHORTSTR env var) -> default FALSE!
    // ------------------------------------------------------------------------
    SetEnvironmentVariableW(L"MTS_OPT_DYNFLAG_SHORTSTR", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_DYNFLAG_SHORTSTR_VERIFY", nullptr);
    SetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr);
    {
        const auto r462 = mts::e11::init_opt_e11_dynflag_shortstr(ctx462);
        const auto r314 = mts::v314::init_opt_v314_e11_dynflag_shortstr(ctx314);
        check(!r462.enabled && !r462.installed && r462.hooks_ok == 0u && r462.hooks_failed == 0u,
              "State 1 (absent key) v4.6.2: default false, 0 hooks installed");
        check(!r314.enabled && !r314.installed && r314.hooks_ok == 0u && r314.hooks_failed == 0u,
              "State 1 (absent key) v3.14: default false, 0 hooks installed");
    }

    // ------------------------------------------------------------------------
    // State 2: Explicit 0 (via INI buffer & env `MTS_OPT_DYNFLAG_SHORTSTR=0`) -> FALSE!
    // ------------------------------------------------------------------------
    SetEnvironmentVariableW(L"MTS_OPT_DYNFLAG_SHORTSTR", nullptr);
    {
        const char ini_zero[] = "[optimization]\r\nMTS_OPT_DYNFLAG_SHORTSTR = 0\r\n";
        const auto ini_res = mts::config_apply_ini_buffer(ini_zero, sizeof(ini_zero) - 1u);
        check(ini_res.keys_loaded == 1u, "INI loaded MTS_OPT_DYNFLAG_SHORTSTR = 0");
        const auto r462 = mts::e11::init_opt_e11_dynflag_shortstr(ctx462);
        const auto r314 = mts::v314::init_opt_v314_e11_dynflag_shortstr(ctx314);
        check(!r462.enabled && !r462.installed && r462.hooks_ok == 0u && r462.hooks_failed == 0u,
              "State 2 (explicit 0) v4.6.2: disabled, 0 hooks installed");
        check(!r314.enabled && !r314.installed && r314.hooks_ok == 0u && r314.hooks_failed == 0u,
              "State 2 (explicit 0) v3.14: disabled, 0 hooks installed");
    }

    // ------------------------------------------------------------------------
    // State 4: Only `MTS_PROBE_OUT` set (no INI / no MTS_OPT_*) -> ZERO opt hooks!
    // ------------------------------------------------------------------------
    SetEnvironmentVariableW(L"MTS_OPT_DYNFLAG_SHORTSTR", nullptr);
    SetEnvironmentVariableW(L"MTS_PROBE_OUT", L"probe_only_zero_opt_hooks.json");
    {
        check(!mts::mts_env_bool(L"MTS_OPT_DYNFLAG_SHORTSTR", false),
              "State 4 (only MTS_PROBE_OUT): any_opt_feature_requested E11 term == false");
        const auto r462 = mts::e11::init_opt_e11_dynflag_shortstr(ctx462);
        const auto r314 = mts::v314::init_opt_v314_e11_dynflag_shortstr(ctx314);
        check(!r462.enabled && !r462.installed && r462.hooks_ok == 0u && r462.hooks_failed == 0u,
              "State 4 (only MTS_PROBE_OUT) v4.6.2: 0 optimization hooks installed");
        check(!r314.enabled && !r314.installed && r314.hooks_ok == 0u && r314.hooks_failed == 0u,
              "State 4 (only MTS_PROBE_OUT) v3.14: 0 optimization hooks installed");
    }
    SetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr);

    // ------------------------------------------------------------------------
    // State 3: Explicit 1 (`MTS_OPT_DYNFLAG_SHORTSTR=1`) -> 1 detour installed & cleanly uninstalled!
    // ------------------------------------------------------------------------
    uint8_t orig_bytes_462[12]{};
    uint8_t orig_bytes_314[12]{};
    std::memcpy(orig_bytes_462, img462.ptr + mts::e11::rva_v462::kResolveDynamicFlagRoRva, 12);
    std::memcpy(orig_bytes_314, img314.ptr + mts::v314::rva_v314_e11::kResolveDynamicFlagRoRva, 12);

    SetEnvironmentVariableW(L"MTS_OPT_DYNFLAG_SHORTSTR", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_DYNFLAG_SHORTSTR_VERIFY", L"1");
    {
        const auto r462 = mts::e11::init_opt_e11_dynflag_shortstr(ctx462);
        check(r462.enabled && r462.installed && r462.hooks_ok == 1u && r462.hooks_failed == 0u,
              "State 3 (explicit 1) v4.6.2: installed 1 detour cleanly");
        check(img462.ptr[mts::e11::rva_v462::kResolveDynamicFlagRoRva] == 0xE9 ||
              img462.ptr[mts::e11::rva_v462::kResolveDynamicFlagRoRva] == 0xFF,
              "State 3 v4.6.2: detour jump opcode written at 0x00b06b00");

        char json462[1024]{};
        size_t pos462 = 0;
        mts::e11::append_opt_e11_dynflag_shortstr_json(json462, sizeof(json462), &pos462);
        check(std::strstr(json462, "\"target\":\"v4.6.2\"") != nullptr &&
              std::strstr(json462, "\"installed\":true") != nullptr &&
              std::strstr(json462, "\"verify_scope\":\"post_resolve_format_and_lookup\"") != nullptr &&
              std::strstr(json462, "\"post_resolve_orig_reentries\":0") != nullptr,
              "State 3 v4.6.2 JSON telemetry contains target, verify_scope, and 0 reentries");

        mts::e11::shutdown_opt_e11_dynflag_shortstr(false);
        check(std::memcmp(img462.ptr + mts::e11::rva_v462::kResolveDynamicFlagRoRva, orig_bytes_462, 12) == 0,
              "State 3 v4.6.2 shutdown restored all 12 prologue bytes");

        const auto r314 = mts::v314::init_opt_v314_e11_dynflag_shortstr(ctx314);
        check(r314.enabled && r314.installed && r314.hooks_ok == 1u && r314.hooks_failed == 0u,
              "State 3 (explicit 1) v3.14: installed 1 detour cleanly");

        char json314[1024]{};
        size_t pos314 = 0;
        mts::v314::append_opt_v314_e11_dynflag_shortstr_json(json314, sizeof(json314), &pos314);
        check(std::strstr(json314, "\"target\":\"v3.14\"") != nullptr &&
              std::strstr(json314, "\"installed\":true") != nullptr &&
              std::strstr(json314, "\"post_resolve_orig_reentries\":0") != nullptr,
              "State 3 v3.14 JSON telemetry contains target and 0 reentries");

        mts::v314::shutdown_opt_v314_e11_dynflag_shortstr(false);
        check(std::memcmp(img314.ptr + mts::v314::rva_v314_e11::kResolveDynamicFlagRoRva, orig_bytes_314, 12) == 0,
              "State 3 v3.14 shutdown restored all 12 prologue bytes");
    }

    // ------------------------------------------------------------------------
    // Atomic Signature Failure Check: corrupt 1 byte of helper RVA or .rdata string -> 0 hooks!
    // ------------------------------------------------------------------------
    {
        img462.ptr[mts::e11::rva_v462::kPdxLogScriptErrorRva] ^= 0xFFu;
        const auto bad_code = mts::e11::init_opt_e11_dynflag_shortstr(ctx462);
        check(bad_code.enabled && !bad_code.installed && bad_code.hooks_ok == 0u && bad_code.hooks_failed == 1u &&
              std::memcmp(img462.ptr + mts::e11::rva_v462::kResolveDynamicFlagRoRva, orig_bytes_462, 12) == 0,
              "v4.6.2 helper signature mismatch aborts cleanly with 0 detours installed");
        img462.ptr[mts::e11::rva_v462::kPdxLogScriptErrorRva] ^= 0xFFu;

        img314.ptr[mts::v314::rva_v314_e11::kErrDynFlagFmtStrRva] ^= 0xFFu;
        const auto bad_str = mts::v314::init_opt_v314_e11_dynflag_shortstr(ctx314);
        check(bad_str.enabled && !bad_str.installed && bad_str.hooks_ok == 0u && bad_str.hooks_failed == 1u &&
              std::memcmp(img314.ptr + mts::v314::rva_v314_e11::kResolveDynamicFlagRoRva, orig_bytes_314, 12) == 0,
              "v3.14 .rdata error string mismatch aborts cleanly with 0 detours installed");
        img314.ptr[mts::v314::rva_v314_e11::kErrDynFlagFmtStrRva] ^= 0xFFu;
    }
}

// ============================================================================
// Suite 6: 8-Thread x 20,000 Concurrent Stress & Optional Local PE64 Verification
// ============================================================================
void test_multithreaded_stress() {
    StatefulWorld world{};
    world.init_registries(false);
    world.stateful_mode = false;
    world.capture_logs  = false;
    g_world = &world;

    OwnedPdxStringV462 prefixes[8];
    for (uint32_t p = 0; p < 8u; ++p) {
        const std::string s = (p % 2u == 0u)
            ? ("mt_sso_" + std::to_string(p) + "@")
            : ("mt_heap_assimilation_concurrent_prefix_" + std::to_string(p) + "@");
        prefixes[p].set(s);
        for (uint32_t id = 0; id < 64u; ++id) {
            world.flag_db[s + std::to_string(id)] = static_cast<uint16_t>((p << 8) | id);
        }
    }

    const auto env462 = make_v462_env(false);
    mts::e11::configure_e11_v462_test_env(&env462);
    mts::e11::reset_opt_e11_dynflag_shortstr_stats_for_test();

    constexpr int kThreads   = 8;
    constexpr int kItersPerT = 20000;
    std::atomic<int> thread_mismatches{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            MockTargetExtractorV462 ext{};
            ext.set_name("root");
            for (int i = 0; i < kItersPerT; ++i) {
                const uint32_t p_idx = static_cast<uint32_t>((t + i) & 7);
                const uint32_t id    = static_cast<uint32_t>((i * 13 + t) & 63);
                MockInputScope sc{};
                sc.entity_id = id;
                uint16_t out = 0xDEADu;
                uint16_t* ret = mts::e11::test_invoke_resolve_v462(
                    &out, &sc, &ext, &prefixes[p_idx].raw, nullptr, 1u);
                const uint16_t exp = static_cast<uint16_t>((p_idx << 8) | id);
                if (ret != &out || out != exp) {
                    thread_mismatches.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : workers) th.join();

    const auto st = mts::e11::get_opt_e11_dynflag_shortstr_stats();
    const uint64_t expected_total = static_cast<uint64_t>(kThreads) * static_cast<uint64_t>(kItersPerT);
    check(thread_mismatches.load() == 0, "8-thread x 20,000 concurrent fast-path stress: 0 mismatches");
    check(st.total_calls == expected_total && st.fastpath_lookup_hits == expected_total &&
          world.live_scopes.load() == 0,
          "8-thread x 20,000 concurrent telemetry & scope lifecycle exact");
}

bool map_and_verify_local_pe(
    const wchar_t*                   exe_path,
    uint32_t                         expected_tds,
    uint32_t                         expected_img_size,
    const mts::e11::E11SigVerifyEntry* entries,
    size_t                           entry_count,
    uint32_t                         file_str_rva,
    uint32_t                         fmt_str_rva,
    const char*                      target_label)
{
    HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(hf, &fsz) || fsz.QuadPart < 0x1000) {
        CloseHandle(hf);
        return false;
    }
    std::vector<uint8_t> pe(static_cast<size_t>(fsz.QuadPart));
    DWORD got = 0;
    const bool rd_ok = ReadFile(hf, pe.data(), static_cast<DWORD>(pe.size()), &got, nullptr) != 0;
    CloseHandle(hf);
    if (!rd_ok || got != pe.size()) return false;

    uint32_t lfanew = 0;
    std::memcpy(&lfanew, pe.data() + 0x3Cu, 4);
    uint16_t nsec = 0, opt_sz = 0;
    uint32_t tds = 0, img_sz = 0;
    std::memcpy(&nsec,   pe.data() + lfanew + 6u,  2);
    std::memcpy(&tds,    pe.data() + lfanew + 8u,  4);
    std::memcpy(&opt_sz, pe.data() + lfanew + 20u, 2);
    std::memcpy(&img_sz, pe.data() + lfanew + 24u + 56u, 4);
    if (tds != expected_tds || img_sz != expected_img_size) {
        return false;
    }

    auto rva_to_file_off = [&](uint32_t rva, size_t* out_off) -> bool {
        const size_t sec_base = static_cast<size_t>(lfanew) + 24u + opt_sz;
        for (uint16_t i = 0; i < nsec; ++i) {
            uint32_t vsz = 0, va = 0, rsz = 0, rptr = 0;
            std::memcpy(&vsz,  pe.data() + sec_base + i * 40u + 8u,  4);
            std::memcpy(&va,   pe.data() + sec_base + i * 40u + 12u, 4);
            std::memcpy(&rsz,  pe.data() + sec_base + i * 40u + 16u, 4);
            std::memcpy(&rptr, pe.data() + sec_base + i * 40u + 20u, 4);
            const uint32_t span = vsz > rsz ? vsz : rsz;
            if (rva >= va && rva < va + span && (rva - va) < rsz) {
                *out_off = static_cast<size_t>(rptr) + static_cast<size_t>(rva - va);
                return true;
            }
        }
        return false;
    };

    for (size_t i = 0; i < entry_count; ++i) {
        size_t foff = 0;
        const bool mapped = rva_to_file_off(entries[i].rva, &foff);
        checkf(mapped && foff + entries[i].sig_len <= pe.size() &&
               std::memcmp(pe.data() + foff, entries[i].expected_sig, entries[i].sig_len) == 0,
               "%s real PE64 12B prologue match: %s @ 0x%08x", target_label, entries[i].name, entries[i].rva);
        if (entries[i].is_detour_site && mapped) {
            uint32_t stolen = 0;
            while (stolen < 5u) {
                const auto ins = mts::decode_x64_insn(pe.data() + foff + stolen, 16u);
                check(ins.valid && !ins.is_short_br && !ins.is_ret, "real PE64 detour stolen bytes branch/ret-free");
                if (!ins.valid) break;
                stolen += ins.len;
            }
            check(stolen >= 5u, "real PE64 detour stolen_len >= 5");
        }
    }

    size_t off_file = 0, off_fmt = 0;
    check(rva_to_file_off(file_str_rva, &off_file) &&
          std::memcmp(pe.data() + off_file, kMockTriggerUtilsFile, sizeof(kMockTriggerUtilsFile)) == 0,
          "real PE64 .rdata trigger_utils.cpp string exact match");
    check(rva_to_file_off(fmt_str_rva, &off_fmt) &&
          std::memcmp(pe.data() + off_fmt, kMockDynFlagFmt, sizeof(kMockDynFlagFmt)) == 0,
          "real PE64 .rdata dynamic flag error format string exact match");
    return true;
}

void test_optional_local_game_binaries() {
    const wchar_t* v462_candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    const mts::e11::E11SigVerifyEntry* tbl462 = nullptr;
    const size_t n462 = mts::e11::get_e11_v462_sig_verify_table(&tbl462);
    bool ran462 = false;
    for (const wchar_t* p : v462_candidates) {
        if (map_and_verify_local_pe(p, 0x6b12a621u, 0x03a68000u, tbl462, n462,
                mts::e11::rva_v462::kErrTriggerUtilsFileStrRva,
                mts::e11::rva_v462::kErrDynFlagFmtStrRva, "v4.6.2")) {
            ran462 = true;
            break;
        }
    }
    if (!ran462) {
        std::printf("[SKIP] Local Stellaris v4.6.2 (9281) binary not present; synthetic suites ran.\n");
    }

    const wchar_t* v314_candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe",
    };
    const mts::e11::E11SigVerifyEntry* tbl314 = nullptr;
    const size_t n314 = mts::v314::get_e11_v314_sig_verify_table(&tbl314);
    bool ran314 = false;
    for (const wchar_t* p : v314_candidates) {
        if (map_and_verify_local_pe(p, 0x67e6baf7u, 0x03011000u, tbl314, n314,
                mts::v314::rva_v314_e11::kErrTriggerUtilsFileStrRva,
                mts::v314::rva_v314_e11::kErrDynFlagFmtStrRva, "v3.14")) {
            ran314 = true;
            break;
        }
    }
    if (!ran314) {
        std::printf("[SKIP] Local Stellaris v3.14 (b9c5) binary not present; synthetic suites ran.\n");
    }
}

} // namespace

int main() {
    std::printf("=== test_e11_short_string (Dual-Target Zero-Double-Eval & Four-State Suite) ===\n");
    test_stateful_single_evaluation_parity();
    test_245_to_255_by_1_to_10_cartesian_boundaries();
    test_exception_unwind_and_reentrancy();
    test_flag_lookup_current_table();
    test_saved_species_guards();
    test_verify_circuit_breaker_single_eval();
    test_four_state_switches_and_synthetic_lifecycle();
    test_multithreaded_stress();
    test_optional_local_game_binaries();

    const int passed = g_pass.load();
    const int failed = g_fail.load();
    std::printf("=== RESULT: %d passed, %d failed ===\n", passed, failed);
    return (failed == 0) ? 0 : 1;
}
