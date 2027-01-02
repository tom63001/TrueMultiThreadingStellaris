#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "opt_j6_b38030_ro_mod_lookup.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#define J6_CHECK(cond)                                                                       \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            std::exit(1);                                                                    \
        }                                                                                    \
    } while (0)

namespace {

using namespace mts::j6;

constexpr size_t kCountryModifierOffset = 0x3670u;
constexpr size_t kFactionModifierOffset = 0x00f8u;
constexpr size_t kCModifierByteSize     = 0x00b8u;
constexpr size_t kCModifierDefStride    = 0x00b0u;
constexpr size_t kModValElemStride      = 0x0010u;

// ============================================================================
// Synthetic v4.6.2 Binary Object Layouts (mirrors verified ABI offsets)
// ============================================================================
struct FakeModVal16 {
    int64_t val_fp;
    int64_t aux;
};
static_assert(sizeof(FakeModVal16) == kModValElemStride);

struct alignas(8) FakeCModifier {
    uint8_t bytes[kCModifierByteSize]{};

    void set_arrays(const int32_t* ids, int32_t count, const FakeModVal16* vals, uintptr_t poison_children) noexcept {
        std::memcpy(bytes + 0x10, &ids, sizeof(ids));
        std::memcpy(bytes + 0x1c, &count, sizeof(count));
        std::memcpy(bytes + 0x38, &vals, sizeof(vals));
        // Poison m_Children (+0x88, +0x90, +0x9c) to catch ANY accidental read/refcount touch!
        std::memcpy(bytes + 0x88, &poison_children, sizeof(poison_children));
        std::memcpy(bytes + 0x90, &poison_children, sizeof(poison_children));
        int32_t bad_cnt = 0x7f7f7f7f;
        std::memcpy(bytes + 0x9c, &bad_cnt, sizeof(bad_cnt));
    }

    const int32_t* ids() const noexcept {
        const int32_t* p = nullptr;
        std::memcpy(&p, bytes + 0x10, sizeof(p));
        return p;
    }
    int32_t count() const noexcept {
        int32_t c = 0;
        std::memcpy(&c, bytes + 0x1c, sizeof(c));
        return c;
    }
    const FakeModVal16* vals() const noexcept {
        const FakeModVal16* p = nullptr;
        std::memcpy(&p, bytes + 0x38, sizeof(p));
        return p;
    }
};

struct alignas(8) FakeModDef {
    uint8_t bytes[kCModifierDefStride]{};

    void set(int64_t min_floor, uint32_t flags) noexcept {
        std::memcpy(bytes + 0xa0, &min_floor, sizeof(min_floor));
        std::memcpy(bytes + 0xa8, &flags, sizeof(flags));
    }
};

struct alignas(8) FakeCountry {
    uint8_t bytes[kCountryModifierOffset + kCModifierByteSize]{};

    void set_handle(uint32_t h) noexcept {
        std::memcpy(bytes + 0x20, &h, sizeof(h));
    }
    FakeCModifier* mod() noexcept {
        return reinterpret_cast<FakeCModifier*>(bytes + kCountryModifierOffset);
    }
};

struct alignas(8) FakeFaction {
    uint8_t bytes[0x250]{};

    void set_owner_country_handle(uint32_t h) noexcept {
        std::memcpy(bytes + 0x28, &h, sizeof(h));
    }
    FakeCModifier* mod() noexcept {
        return reinterpret_cast<FakeCModifier*>(bytes + kFactionModifierOffset);
    }
};

struct alignas(8) FakeDemand {
    uint8_t bytes[0x140]{};

    void set_values(int64_t fulfilled_raw, int64_t unfulfilled_raw) noexcept {
        std::memcpy(bytes + 0x98, &fulfilled_raw, sizeof(fulfilled_raw));
        std::memcpy(bytes + 0xa0, &unfulfilled_raw, sizeof(unfulfilled_raw));
    }
};

struct FakePoolSlot {
    uint32_t next_free = 0x00ffffffu;
    uint32_t prev_free = 0x00ffffffu;
    void*    object    = nullptr;
};
static_assert(sizeof(FakePoolSlot) == 16);

struct FakeCountryPool {
    uint8_t       pad0[0x18]{};
    FakePoolSlot* slots    = nullptr;
    uint32_t      capacity = 0;
    int32_t       max_id   = -1;
};

// ============================================================================
// Independent Vanilla 4x-Deep-Clone Oracle (mirrors 0x00b38030 + 0x00403ee0)
// ============================================================================
struct OracleState {
    uint8_t  next_trigger_result = 0;
    uint64_t trigger_calls       = 0;
    uint64_t orig_calls          = 0;
    uint64_t shadow_eval_calls   = 0;
    uint64_t deep_clone_count    = 0;
    uint64_t child_refcount_ops  = 0;
    int64_t  last_orig_return    = 0;
    void*    country_pool_ptr    = nullptr;
    void*    null_country_ptr    = nullptr;
    const FakeModDef* defs       = nullptr;
    uint64_t log_calls           = 0;
};

OracleState g_oracle{};

static void test_logger(const char*, ...) {
    ++g_oracle.log_calls;
}

static uint8_t __fastcall mock_check_trigger(const void*, const void*) {
    ++g_oracle.trigger_calls;
    return g_oracle.next_trigger_result;
}

// Reference implementation matching 0x00403ee0 instruction-for-instruction on a CModifier vector
static int64_t* __fastcall mock_eval_mod_list_mult(
    int64_t*    out_mult_fp,
    int64_t*    io_base_fp,
    const void* mod_vec,
    int32_t     mod_id)
{
    ++g_oracle.shadow_eval_calls;
    if (mod_id >= 0x7fffffff) {
        *out_mult_fp = kFixedScaleUnit;
        return out_mult_fp;
    }

    const auto* vec = static_cast<const J6ShadowModVec*>(mod_vec);
    J6_CHECK(vec != nullptr && vec->size == 2 && vec->data != nullptr);

    const auto* mods = static_cast<const FakeCModifier*>(vec->data);
    const FakeModDef& def = g_oracle.defs[mod_id];
    int64_t min_floor = 0;
    uint32_t flags = 0;
    std::memcpy(&min_floor, def.bytes + 0xa0, sizeof(min_floor));
    std::memcpy(&flags, def.bytes + 0xa8, sizeof(flags));
    const bool clamp_unit = ((flags >> 5) & 1u) != 0u;

    int64_t sum = 0;
    int64_t floor_acc = 0;
    for (int32_t m = 0; m < vec->size; ++m) {
        if (min_floor > floor_acc) {
            floor_acc = min_floor;
        }
        const int32_t cnt = mods[m].count();
        if (cnt > 0) {
            const int32_t* ids = mods[m].ids();
            const FakeModVal16* vals = mods[m].vals();
            for (int32_t i = 0; i < cnt; ++i) {
                if (ids[i] == mod_id) {
                    int64_t v = vals[i].val_fp;
                    if (clamp_unit) {
                        if (v < 0) v = 0;
                        else if (v > kFixedScaleUnit) v = kFixedScaleUnit;
                    }
                    sum = static_cast<int64_t>(static_cast<uint64_t>(sum) + static_cast<uint64_t>(v));
                    break;
                }
            }
        }
    }

    int64_t mult = static_cast<int64_t>(static_cast<uint64_t>(sum) + static_cast<uint64_t>(kFixedScaleUnit));
    if (floor_acc > mult) {
        mult = floor_acc;
    }

    *io_base_fp = j6_fixed_mul_exact(*io_base_fp, mult);
    *out_mult_fp = mult;
    return out_mult_fp;
}

static int64_t* __fastcall mock_orig_eval_b38030(
    const void* demand_obj,
    int64_t*    out_fp,
    const void* faction_obj)
{
    ++g_oracle.orig_calls;
    const uint8_t trig = mock_check_trigger(demand_obj, faction_obj);
    int64_t raw_base = 0;
    int32_t mod_id = 0;
    if (trig != 0u) {
        std::memcpy(&raw_base, static_cast<const uint8_t*>(demand_obj) + 0x98, sizeof(raw_base));
        mod_id = kModIdFulfilled;
    } else {
        std::memcpy(&raw_base, static_cast<const uint8_t*>(demand_obj) + 0xa0, sizeof(raw_base));
        mod_id = kModIdUnfulfilled;
    }

    int64_t base_fp = j6_fixed_mul_exact(raw_base, kBaseScaleMilli);

    uint32_t owner_h = 0;
    std::memcpy(&owner_h, static_cast<const uint8_t*>(faction_obj) + 0x28, sizeof(owner_h));
    const uint8_t* country = static_cast<const uint8_t*>(g_oracle.null_country_ptr);
    if (g_oracle.country_pool_ptr) {
        const auto* pool = static_cast<const FakeCountryPool*>(g_oracle.country_pool_ptr);
        const uint32_t idx = owner_h & kPoolIndexMask;
        if (idx < pool->capacity && pool->slots && pool->slots[idx].object) {
            const auto* cand = static_cast<const uint8_t*>(pool->slots[idx].object);
            uint32_t cand_h = 0;
            std::memcpy(&cand_h, cand + 0x20, sizeof(cand_h));
            if (cand_h == owner_h) {
                country = cand;
            }
        }
    }

    // Simulate 4x deep clone + child refcount work (exact vanilla cost pattern)
    const auto* src_a = reinterpret_cast<const FakeCModifier*>(country + kCountryModifierOffset);
    const auto* src_b = reinterpret_cast<const FakeCModifier*>(
        static_cast<const uint8_t*>(faction_obj) + kFactionModifierOffset);

    std::vector<int32_t> tmp_ids_a1, tmp_ids_b1, tmp_ids_a2, tmp_ids_b2;
    std::vector<FakeModVal16> tmp_vals_a1, tmp_vals_b1, tmp_vals_a2, tmp_vals_b2;
    auto deep_copy = [&](const FakeCModifier& src, std::vector<int32_t>& ids_o, std::vector<FakeModVal16>& vals_o) {
        ++g_oracle.deep_clone_count;
        const int32_t n = src.count();
        if (n > 0) {
            ids_o.assign(src.ids(), src.ids() + n);
            vals_o.assign(src.vals(), src.vals() + n);
            g_oracle.child_refcount_ops += static_cast<uint64_t>(n) * 3u;
        }
    };
    // Pass 1 (initializer_list temporaries)
    deep_copy(*src_a, tmp_ids_a1, tmp_vals_a1);
    deep_copy(*src_b, tmp_ids_b1, tmp_vals_b1);
    // Pass 2 (CPdxArray<CModifier>::insert)
    deep_copy(*src_a, tmp_ids_a2, tmp_vals_a2);
    deep_copy(*src_b, tmp_ids_b2, tmp_vals_b2);

    FakeCModifier arr[2]{};
    arr[0].set_arrays(tmp_ids_a2.data(), static_cast<int32_t>(tmp_ids_a2.size()), tmp_vals_a2.data(), 0);
    arr[1].set_arrays(tmp_ids_b2.data(), static_cast<int32_t>(tmp_ids_b2.size()), tmp_vals_b2.data(), 0);
    J6ShadowModVec vec{ nullptr, arr, 2, 2 };
    int64_t dummy_mult = 0;
    mock_eval_mod_list_mult(&dummy_mult, &base_fp, &vec, mod_id);

    *out_fp = base_fp;
    g_oracle.last_orig_return = base_fp;
    return out_fp;
}

// ============================================================================
// Test 1: Default OFF contract
// ============================================================================
static void test_default_off() {
    SetEnvironmentVariableW(L"MTS_OPT_J6_B38030", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_J6_B38030_VERIFY", nullptr);
    mts::MtContext ctx{};
    ctx.exe_base = 0x140000000ULL;
    const mts::OptModuleResult r1 = init_opt_j6_b38030_ro_mod_lookup(ctx);
    J6_CHECK(!r1.enabled);
    J6_CHECK(!r1.installed);
    J6_CHECK(r1.hooks_ok == 0u);
    J6_CHECK(r1.hooks_failed == 0u);

    SetEnvironmentVariableW(L"MTS_OPT_J6_B38030", L"0");
    const mts::OptModuleResult r2 = init_opt_j6_b38030_ro_mod_lookup(ctx);
    J6_CHECK(!r2.enabled);
    J6_CHECK(!r2.installed);
    J6_CHECK(r2.hooks_ok == 0u);
    SetEnvironmentVariableW(L"MTS_OPT_J6_B38030", nullptr);
    std::printf("[PASS] test_default_off\n");
}

// ============================================================================
// Test 2: Exact PE64 signature & RIP-relative global checks (optional local exe)
// ============================================================================
static bool file_exists_a(const char* p) {
    DWORD attr = GetFileAttributesA(p);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static void test_pe64_signatures_if_present() {
    const char* candidates[] = {
        "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    std::string exe_path;
    char env_buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableA("STELLARIS_V462_EXE", env_buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH && file_exists_a(env_buf)) {
        exe_path = env_buf;
    } else {
        for (const char* c : candidates) {
            if (file_exists_a(c)) {
                exe_path = c;
                break;
            }
        }
    }
    if (exe_path.empty()) {
        std::printf("[SKIP] test_pe64_signatures_if_present (no local v4.6.2 stellaris.exe)\n");
        return;
    }

    FILE* fp = std::fopen(exe_path.c_str(), "rb");
    J6_CHECK(fp != nullptr);
    uint8_t dos[0x40]{};
    J6_CHECK(std::fread(dos, 1, sizeof(dos), fp) == sizeof(dos));
    uint32_t pe_off = 0;
    std::memcpy(&pe_off, dos + 0x3c, sizeof(pe_off));
    J6_CHECK(std::fseek(fp, static_cast<long>(pe_off), SEEK_SET) == 0);
    uint32_t sig = 0;
    J6_CHECK(std::fread(&sig, 1, 4, fp) == 4 && sig == 0x00004550u);
    uint8_t coff[20]{};
    J6_CHECK(std::fread(coff, 1, sizeof(coff), fp) == sizeof(coff));
    uint16_t nsec = 0, opt_sz = 0;
    uint32_t ts = 0;
    std::memcpy(&nsec, coff + 2, 2);
    std::memcpy(&ts, coff + 4, 4);
    std::memcpy(&opt_sz, coff + 16, 2);
    if (ts != 0x6b12a621u) {
        std::fclose(fp);
        std::printf("[SKIP] test_pe64_signatures_if_present (timestamp 0x%08x != 0x6b12a621)\n", ts);
        return;
    }

    struct Sec { uint32_t va, span, raw; };
    std::vector<Sec> secs;
    J6_CHECK(std::fseek(fp, static_cast<long>(pe_off + 24 + opt_sz), SEEK_SET) == 0);
    for (uint16_t i = 0; i < nsec; ++i) {
        uint8_t hdr[40]{};
        J6_CHECK(std::fread(hdr, 1, sizeof(hdr), fp) == sizeof(hdr));
        uint32_t vsz = 0, va = 0, rsz = 0, raw = 0;
        std::memcpy(&vsz, hdr + 8, 4);
        std::memcpy(&va, hdr + 12, 4);
        std::memcpy(&rsz, hdr + 16, 4);
        std::memcpy(&raw, hdr + 20, 4);
        secs.push_back({ va, (vsz > rsz ? vsz : rsz), raw });
    }

    auto read_rva = [&](uint32_t rva, void* out, size_t len) -> bool {
        for (const auto& s : secs) {
            if (rva >= s.va && rva + len <= s.va + s.span) {
                if (std::fseek(fp, static_cast<long>(s.raw + (rva - s.va)), SEEK_SET) != 0) return false;
                return std::fread(out, 1, len, fp) == len;
            }
        }
        return false;
    };

    const J6SigVerifyEntry* table = nullptr;
    const size_t count = get_j6_v462_sig_verify_table(&table);
    J6_CHECK(count == 3u && table != nullptr);
    for (size_t i = 0; i < count; ++i) {
        uint8_t buf[16]{};
        J6_CHECK(read_rva(table[i].rva, buf, table[i].sig_len));
        J6_CHECK(std::memcmp(buf, table[i].expected_sig, table[i].sig_len) == 0);
    }

    // Verify RIP-relative global RVAs embedded inside 0x00b38030 & 0x00403ee0
    auto read_disp32_target = [&](uint32_t disp_rva, uint32_t next_rva) -> uint32_t {
        int32_t disp = 0;
        J6_CHECK(read_rva(disp_rva, &disp, 4));
        return static_cast<uint32_t>(static_cast<int64_t>(next_rva) + disp);
    };
    J6_CHECK(read_disp32_target(0x00b38119u, 0x00b3811du) == rva_v462::kCountryPoolPtrRva);
    J6_CHECK(read_disp32_target(0x00b3814bu, 0x00b3814fu) == rva_v462::kNullCountryPtrRva);
    J6_CHECK(read_disp32_target(0x00403f4eu, 0x00403f52u) == rva_v462::kModDefsTablePtrRva);

    std::fclose(fp);
    std::printf("[PASS] test_pe64_signatures_if_present (3/3 sigs + 3/3 RIP-rel globals verified)\n");
}

// ============================================================================
// Test 3: Fixed-point multiply boundary exactness
// ============================================================================
static void test_fixed_mul_boundaries() {
    auto ref_mul = [](int64_t x, int64_t y) -> int64_t {
        const uint64_t ux = static_cast<uint64_t>(x) + static_cast<uint64_t>(kFastMulBound);
        const uint64_t uy = static_cast<uint64_t>(y) + static_cast<uint64_t>(kFastMulBound);
        if (ux <= kFastMulSpan && uy <= kFastMulSpan) {
            return (x * y) / kFixedScaleUnit;
        }
        const int64_t hi = (x >= y) ? x : y;
        const int64_t lo = (x <  y) ? x : y;
        const int64_t q  = hi / kFixedScaleUnit;
        const int64_t r  = hi - q * kFixedScaleUnit;
        return static_cast<int64_t>(
            static_cast<uint64_t>(q) * static_cast<uint64_t>(lo) +
            static_cast<uint64_t>(static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo)) / kFixedScaleUnit));
    };

    const int64_t vals[] = {
        0LL, 1LL, -1LL, 99999LL, -99999LL, 100000LL, -100000LL, 100001LL, -100001LL,
        1000LL, -1000LL, 1234567LL, -1234567LL,
        kFastMulBound, kFastMulBound + 1LL, -kFastMulBound, -kFastMulBound - 1LL,
        1000000000000LL, -1000000000000LL,
        0x7fffffffffff0000LL, -0x7fffffffffff0000LL
    };
    for (int64_t a : vals) {
        for (int64_t b : vals) {
            J6_CHECK(j6_fixed_mul_exact(a, b) == ref_mul(a, b));
        }
    }
    std::printf("[PASS] test_fixed_mul_boundaries (%zu cases)\n",
                (sizeof(vals) / sizeof(vals[0])) * (sizeof(vals) / sizeof(vals[0])));
}

// ============================================================================
// Test 4: Full detour harness, pool/sentinel, order, clamp, floor, VERIFY=1
// ============================================================================
static void test_detour_harness_and_verify_breaker() {
    std::vector<FakeModDef> defs(0x120);
    defs[kModIdFulfilled].set(0LL, 0u);                                    // no floor, no clamp
    defs[kModIdUnfulfilled].set(25000LL, kModDefClampUnitBit);             // floor 0.25, clamp [0, 1.0]

    // Setup country pool with 1 valid country (gen=0x03, idx=1) + null sentinel
    FakeCountry null_country{};
    null_country.set_handle(0xffffffffu);
    null_country.mod()->set_arrays(nullptr, 0, nullptr, 0xDEADBEEFDEADBEEFULL);

    FakeCountry valid_country{};
    const uint32_t valid_h = 0x03000001u;
    valid_country.set_handle(valid_h);
    // Country modifier: duplicate 0x10d (first=50000, second=99999 -> MUST pick 50000!)
    // and 0x10e = 150000 (clamped to 100000 because bit 5 set!)
    const int32_t c_ids[] = { 0x010, kModIdFulfilled, kModIdUnfulfilled, kModIdFulfilled };
    const FakeModVal16 c_vals[] = {
        { 12345LL, 0 }, { 50000LL, 1 }, { 150000LL, 2 }, { 99999LL, 3 }
    };
    valid_country.mod()->set_arrays(c_ids, 4, c_vals, 0xBAD0C0DEBAD0C0DEULL);

    FakePoolSlot slots[4]{};
    slots[1].object = &valid_country;
    FakeCountryPool pool{};
    pool.slots    = slots;
    pool.capacity = 4u;
    pool.max_id   = 1;

    // Faction modifier: 0x10d = -20000 (no clamp), 0x10e = -50000 (clamped to 0!)
    FakeFaction faction{};
    faction.set_owner_country_handle(valid_h);
    const int32_t f_ids[] = { kModIdFulfilled, kModIdUnfulfilled };
    const FakeModVal16 f_vals[] = { { -20000LL, 0 }, { -50000LL, 0 } };
    faction.mod()->set_arrays(f_ids, 2, f_vals, 0xCAFEBABECAFEBABEULL);

    FakeDemand demand{};
    demand.set_values(40000000LL, 20000000LL); // base*0.01 = 400000 / 200000

    g_oracle = {};
    g_oracle.country_pool_ptr = &pool;
    g_oracle.null_country_ptr = &null_country;
    g_oracle.defs             = defs.data();

    void* pool_slot = &pool;
    void* null_slot = &null_country;
    const void* defs_slot = defs.data();

    J6V462TestEnv env{};
    env.verify_mode           = true;
    env.orig_eval_b38030      = &mock_orig_eval_b38030;
    env.fn_check_trigger      = &mock_check_trigger;
    env.fn_eval_mod_list_mult = &mock_eval_mod_list_mult;
    env.country_pool_ptr_slot = &pool_slot;
    env.null_country_ptr_slot = &null_slot;
    env.mod_defs_base_slot    = &defs_slot;
    env.log_fn                = &test_logger;
    configure_j6_v462_test_env(&env);
    reset_opt_j6_b38030_ro_mod_lookup_stats_for_test();

    // Case A: Fulfilled branch (0x10d): base = 400000, country first-match = +50000, faction = -20000 => mult = 130000 => out = 520000
    g_oracle.next_trigger_result = 1u;
    int64_t fast_out = 0, orig_out = 0;
    g_oracle.trigger_calls = 0;
    g_oracle.shadow_eval_calls = 0;
    J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
    J6_CHECK(g_oracle.trigger_calls == 1u); // ZERO double evaluation!
    J6_CHECK(g_oracle.shadow_eval_calls == 1u);
    J6_CHECK(g_oracle.orig_calls == 0u);
    J6_CHECK(fast_out == 520000LL);
    mock_orig_eval_b38030(&demand, &orig_out, &faction);
    J6_CHECK(fast_out == orig_out);

    // Case B: Unfulfilled branch (0x10e): base = 200000, country clamped 150000->100000, faction clamped -50000->0 => mult = 200000 => out = 400000
    g_oracle.next_trigger_result = 0u;
    g_oracle.trigger_calls = 0;
    J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
    J6_CHECK(g_oracle.trigger_calls == 1u);
    J6_CHECK(fast_out == 400000LL);
    mock_orig_eval_b38030(&demand, &orig_out, &faction);
    J6_CHECK(fast_out == orig_out);

    // Case C: Generation mismatch -> sentinel fallback (country contributes 0)
    faction.set_owner_country_handle(0x04000001u); // wrong generation!
    g_oracle.next_trigger_result = 1u;
    J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
    // base=400000, country=sentinel(0), faction=-20000 => mult=80000 => out=320000
    J6_CHECK(fast_out == 320000LL);
    faction.set_owner_country_handle(valid_h);

    // Case D: Bad-input precheck fallback (null demand_obj -> orig, trigger NOT double-called)
    const uint64_t before_orig = g_oracle.orig_calls;
    J6_CHECK(g_oracle.orig_calls == before_orig);
    {
        const void* null_defs = nullptr;
        J6V462TestEnv bad_env = env;
        bad_env.mod_defs_base_slot = &null_defs;
        configure_j6_v462_test_env(&bad_env);
        g_oracle.trigger_calls = 0;
        J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
        J6_CHECK(g_oracle.orig_calls == before_orig + 1u);
        J6_CHECK(g_oracle.trigger_calls == 1u); // called once inside orig only!
        configure_j6_v462_test_env(&env);
    }

    // Case E: Floor dominates negative unclamped sum
    defs[kModIdFulfilled].set(30000LL, 0u);
    const FakeModVal16 neg_vals[] = { { -90000LL, 0 } };
    const int32_t neg_ids[] = { kModIdFulfilled };
    valid_country.mod()->set_arrays(neg_ids, 1, neg_vals, 0x1111ULL);
    faction.mod()->set_arrays(neg_ids, 1, neg_vals, 0x2222ULL);
    // sum = -180000, mult_raw = -80000, floor = 30000 => mult = 30000, out = 400000 * 30000 / 100000 = 120000
    J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
    J6_CHECK(fast_out == 120000LL);

    // Case F: Pre-trigger malformed header fallback (J6-2: ids_size>0 with null ids_data or vals_data)
    valid_country.mod()->set_arrays(nullptr, 3, nullptr, 0x3333ULL);
    int64_t m_out = 0, f_out = 0;
    J6_CHECK(!j6_eval_mod_pair_ro(valid_country.mod(), faction.mod(), defs.data(), kModIdFulfilled, 400000LL, &m_out, &f_out));
    {
        static uint64_t s_bad_orig_calls = 0;
        s_bad_orig_calls = 0;
        auto bad_hdr_orig_stub = [](const void* d, int64_t* o, const void* f) -> int64_t* {
            ++s_bad_orig_calls;
            mock_check_trigger(d, f);
            *o = -1LL;
            return o;
        };
        J6V462TestEnv bad_hdr_env = env;
        bad_hdr_env.orig_eval_b38030 = +bad_hdr_orig_stub;
        configure_j6_v462_test_env(&bad_hdr_env);
        const uint64_t sh_b4 = g_oracle.shadow_eval_calls;
        g_oracle.trigger_calls = 0;
        J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
        J6_CHECK(s_bad_orig_calls == 1u);
        J6_CHECK(g_oracle.shadow_eval_calls == sh_b4); // MUST NOT call 0x00403ee0 with null!
        J6_CHECK(g_oracle.trigger_calls == 1u);        // called once inside orig only
        configure_j6_v462_test_env(&env);
    }
    valid_country.mod()->set_arrays(c_ids, 4, c_vals, 0x4444ULL);

    // If the trigger changes the owner and replaces the faction arrays, neither
    // the fast path nor its shallow verifier may keep the pre-trigger pointers.
    {
        J6V462TestEnv changed = env;
        changed.fn_check_trigger = +[](const void* d, const void* f) -> uint8_t {
            auto* faction_now = static_cast<FakeFaction*>(const_cast<void*>(f));
            faction_now->set_owner_country_handle(0x04000001u); // invalid generation -> null country
            faction_now->mod()->set_arrays(nullptr, 0, nullptr, 0u);
            return mock_check_trigger(d, f);
        };
        for (bool verify : {false, true}) {
            faction.set_owner_country_handle(valid_h);
            faction.mod()->set_arrays(f_ids, 2, f_vals, 0xCAFEBABECAFEBABEULL);
            changed.verify_mode = verify;
            configure_j6_v462_test_env(&changed);
            g_oracle.next_trigger_result = 1u;
            g_oracle.trigger_calls = 0;
            const auto old_orig = g_oracle.orig_calls;
            J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
            J6_CHECK(fast_out == 400000LL); // base only, neither modifier survives
            J6_CHECK(g_oracle.trigger_calls == 1u && g_oracle.orig_calls == old_orig);
            J6_CHECK(!get_opt_j6_b38030_ro_mod_lookup_stats().circuit_breaker_tripped);
        }
        faction.set_owner_country_handle(valid_h);
        faction.mod()->set_arrays(f_ids, 2, f_vals, 0xCAFEBABECAFEBABEULL);
        configure_j6_v462_test_env(&env);
    }

    // Case G: VERIFY=1 mismatch injection trips circuit breaker and routes next call to orig
    g_oracle.log_calls = 0;
    const uint64_t orig_before_cb = g_oracle.orig_calls;
    set_j6_v462_inject_verify_mismatch_for_test(true);
    J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
    J6StatsSnapshot st = get_opt_j6_b38030_ro_mod_lookup_stats();
    J6_CHECK(st.circuit_breaker_tripped);
    J6_CHECK(st.verify_mismatches == 1u);
    J6_CHECK(g_oracle.log_calls == 1u);
    // Next call MUST go straight to orig_eval_b38030
    set_j6_v462_inject_verify_mismatch_for_test(false);
    J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
    J6_CHECK(g_oracle.orig_calls == orig_before_cb + 1u);
    st = get_opt_j6_b38030_ro_mod_lookup_stats();
    J6_CHECK(st.precheck_fallback_circuit == 1u);

    // Case G2: verify_ref_failed when engine 0x00403ee0 shadow returns unexpected pointer
    {
        reset_opt_j6_b38030_ro_mod_lookup_stats_for_test();
        auto bad_shadow_fn = [](int64_t*, int64_t*, const void*, int32_t) -> int64_t* { return nullptr; };
        J6V462TestEnv ref_fail_env = env;
        ref_fail_env.fn_eval_mod_list_mult = +bad_shadow_fn;
        configure_j6_v462_test_env(&ref_fail_env);
        J6_CHECK(test_invoke_eval_b38030(&demand, &fast_out, &faction) == &fast_out);
        J6StatsSnapshot rf_st = get_opt_j6_b38030_ro_mod_lookup_stats();
        J6_CHECK(rf_st.verify_ref_failed == 1u && rf_st.verify_mismatches == 0u && rf_st.circuit_breaker_tripped);
        configure_j6_v462_test_env(&env);
    }

    // Case H: JSON output smoke test (J6-1 explicit coverage disclosure + verify_ref_failed)
    char json[1280]{};
    size_t pos = 0;
    append_opt_j6_b38030_ro_mod_lookup_json(json, sizeof(json), &pos);
    J6_CHECK(pos > 0 && std::strstr(json, "\"circuit_breaker_tripped\": true") != nullptr);
    J6_CHECK(std::strstr(json, "\"target_version\": \"v4.6.2\"") != nullptr);
    J6_CHECK(std::strstr(json, "\"verify_ref_failed\": 1") != nullptr);
    J6_CHECK(std::strstr(json, "\"verify_scope\": \"mod_pair_0x00403ee0_and_fixed_mul_128\"") != nullptr);
    J6_CHECK(std::strstr(json, "\"verify_uncovered\": \"country_pool_and_trigger_branch_not_double_evaluated\"") != nullptr);

    configure_j6_v462_test_env(nullptr);
    std::printf("[PASS] test_detour_harness_and_verify_breaker\n");
}

// ============================================================================
// Test 5: 5,000-case deterministic randomized parity vs 4x deep-clone oracle
// ============================================================================
static void test_randomized_parity_5000() {
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    auto next_u64 = [&]() -> uint64_t {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        return rng * 0x2545F4914F6CDD1DULL;
    };

    std::vector<FakeModDef> defs(0x120);
    FakeCountry null_c{}, valid_c{};
    null_c.set_handle(0xffffffffu);
    null_c.mod()->set_arrays(nullptr, 0, nullptr, 0xAAAAULL);
    valid_c.set_handle(0x01000002u);

    FakePoolSlot slots[4]{};
    slots[2].object = &valid_c;
    FakeCountryPool pool{};
    pool.slots    = slots;
    pool.capacity = 4u;
    pool.max_id   = 2;

    FakeFaction faction{};
    FakeDemand  demand{};

    g_oracle = {};
    g_oracle.country_pool_ptr = &pool;
    g_oracle.null_country_ptr = &null_c;
    g_oracle.defs             = defs.data();

    void* pool_slot = &pool;
    void* null_slot = &null_c;
    const void* defs_slot = defs.data();

    J6V462TestEnv env{};
    env.verify_mode           = false;
    env.orig_eval_b38030      = &mock_orig_eval_b38030;
    env.fn_check_trigger      = &mock_check_trigger;
    env.fn_eval_mod_list_mult = &mock_eval_mod_list_mult;
    env.country_pool_ptr_slot = &pool_slot;
    env.null_country_ptr_slot = &null_slot;
    env.mod_defs_base_slot    = &defs_slot;
    configure_j6_v462_test_env(&env);
    reset_opt_j6_b38030_ro_mod_lookup_stats_for_test();

    std::vector<int32_t> c_ids, f_ids;
    std::vector<FakeModVal16> c_vals, f_vals;

    for (int iter = 0; iter < 5000; ++iter) {
        const bool trig = (next_u64() & 1u) != 0u;
        const int32_t mod_id = trig ? kModIdFulfilled : kModIdUnfulfilled;
        const int64_t floor_v = static_cast<int64_t>(next_u64() % 200001ULL) - 50000LL;
        const uint32_t flags = ((next_u64() & 1u) != 0u) ? kModDefClampUnitBit : 0u;
        defs[mod_id].set(floor_v, flags);

        const int64_t r_ful = static_cast<int64_t>(next_u64() % 200000001ULL) - 100000000LL;
        const int64_t r_unf = static_cast<int64_t>(next_u64() % 200000001ULL) - 100000000LL;
        demand.set_values(r_ful, r_unf);

        const bool use_valid_c = (next_u64() % 4u) != 0u;
        faction.set_owner_country_handle(use_valid_c ? 0x01000002u : 0x09000002u);

        auto fill_mod = [&](std::vector<int32_t>& ids, std::vector<FakeModVal16>& vals) {
            const int n = static_cast<int>(next_u64() % 40u);
            ids.resize(static_cast<size_t>(n));
            vals.resize(static_cast<size_t>(n));
            for (int i = 0; i < n; ++i) {
                const uint64_t r = next_u64() % 8u;
                if (r == 0u) ids[static_cast<size_t>(i)] = kModIdFulfilled;
                else if (r == 1u) ids[static_cast<size_t>(i)] = kModIdUnfulfilled;
                else ids[static_cast<size_t>(i)] = static_cast<int32_t>(next_u64() % 500u);
                vals[static_cast<size_t>(i)].val_fp = static_cast<int64_t>(next_u64() % 600001ULL) - 300000LL;
                vals[static_cast<size_t>(i)].aux    = static_cast<int64_t>(next_u64());
            }
        };
        fill_mod(c_ids, c_vals);
        fill_mod(f_ids, f_vals);
        valid_c.mod()->set_arrays(c_ids.data(), static_cast<int32_t>(c_ids.size()), c_vals.data(), 0xDEADBEEFULL);
        faction.mod()->set_arrays(f_ids.data(), static_cast<int32_t>(f_ids.size()), f_vals.data(), 0xCAFEBABEULL);

        g_oracle.next_trigger_result = trig ? 1u : 0u;
        const uint64_t clones_before = g_oracle.deep_clone_count;
        const uint64_t rc_before     = g_oracle.child_refcount_ops;
        int64_t fast_out = 0, orig_out = 0;
        test_invoke_eval_b38030(&demand, &fast_out, &faction);
        J6_CHECK(g_oracle.deep_clone_count == clones_before);
        J6_CHECK(g_oracle.child_refcount_ops == rc_before);

        // Exercise both the ordinary and the counters-only path on the same input.
        env.report_counters = true;
        configure_j6_v462_test_env(&env);
        int64_t counted_out = 0;
        test_invoke_eval_b38030(&demand, &counted_out, &faction);
        J6_CHECK(counted_out == fast_out);
        env.report_counters = false;
        configure_j6_v462_test_env(&env);
        mock_orig_eval_b38030(&demand, &orig_out, &faction);
        J6_CHECK(fast_out == orig_out);
    }

    const J6StatsSnapshot st = get_opt_j6_b38030_ro_mod_lookup_stats();
    J6_CHECK(st.total_calls == 5000u && st.fastpath_calls == 5000u);
    J6_CHECK(st.branch_fulfilled_calls + st.branch_unfulfilled_calls == 5000u);
    J6_CHECK(st.country_pool_hits + st.country_sentinel_fallbacks == 5000u);
    J6_CHECK(g_oracle.deep_clone_count == 20000u); // 4x per oracle call, 0x per fast-path call!
    configure_j6_v462_test_env(nullptr);
    std::printf("[PASS] test_randomized_parity_5000 (0 mismatches, fast_clones=0 vs oracle_clones=20000)\n");
}

} // namespace

int main() {
    test_default_off();
    test_pe64_signatures_if_present();
    test_fixed_mul_boundaries();
    test_detour_harness_and_verify_breaker();
    test_randomized_parity_5000();
    std::printf("[PASS] ALL test_opt_j6_b38030_ro_mod_lookup checks passed.\n");
    return 0;
}
