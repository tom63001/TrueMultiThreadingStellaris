#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_e11_dynflag_shortstr.h"

#include "mts_sdk/pdx_string_view.h"
#include "mts_sdk/ref_database_view.h"
#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

#include <atomic>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <windows.h>

namespace mts::e11 {

namespace {

namespace gen_v462 = ::mts::sdk::gen::win64_v462_9281;

// ============================================================================
// Verified 12-Byte Prologue Signatures & .rdata String Anchors
// Stellaris v4.6.2 "Corona Borealis" (9281), TimeDateStamp = 0x6b12a621
// ============================================================================
constexpr uint8_t kSigV462_ResolveDynamicFlagRO[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigV462_FormatDynamicFlagStr[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigV462_FlagDbLookupRO[12] = {
    0x40, 0x53, 0x41, 0x56, 0x48, 0x83, 0xec, 0x38, 0x0f, 0x10, 0x0a, 0x48
};
constexpr uint8_t kSigV462_ResolveEventTarget[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x48, 0x89, 0x54, 0x24, 0x10, 0x55, 0x53
};
constexpr uint8_t kSigV462_EventScopeIsValid[12] = {
    0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x41, 0x08, 0x49, 0xb9, 0x00, 0x00
};
constexpr uint8_t kSigV462_EventScopeDtor[12] = {
    0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x48, 0x83, 0xc1
};
constexpr uint8_t kSigV462_GetScopeTypeIndex[12] = {
    0x48, 0x83, 0xf9, 0x0a, 0x75, 0x06, 0xb8, 0x40, 0x46, 0x00, 0x00, 0xc3
};
constexpr uint8_t kSigV462_GetScopeTypeRegistry[12] = {
    0x48, 0x83, 0xec, 0x28, 0xba, 0x14, 0x00, 0x00, 0x00, 0x65, 0x48, 0x8b
};
constexpr uint8_t kSigV462_InitScopeTypeRegistry[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x48, 0x89, 0x6c, 0x24, 0x20, 0x56, 0x57
};
constexpr uint8_t kSigV462_PdxLogScriptError[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x4c, 0x89
};

constexpr char kExpectedTriggerUtilsPrefix[] = "C:\\mnt\\gsg\\stellaris\\";
constexpr char kExpectedDynFlagFmtPrefix[]   = "Could not get dynamic flag ";

constexpr E11SigVerifyEntry kV462VerifyTable[] = {
    { rva_v462::kResolveDynamicFlagRoRva,  kSigV462_ResolveDynamicFlagRO,  12, true,  E11TargetKind::V462_9281, "V462_ResolveDynamicFlagId_RO" },
    { rva_v462::kFormatDynamicFlagStrRva,  kSigV462_FormatDynamicFlagStr,  12, false, E11TargetKind::V462_9281, "V462_FormatDynamicFlagStr"    },
    { rva_v462::kFlagDbLookupRoRva,        kSigV462_FlagDbLookupRO,        12, false, E11TargetKind::V462_9281, "V462_CFlagDatabase_LookupRO"  },
    { rva_v462::kResolveEventTargetRva,    kSigV462_ResolveEventTarget,    12, false, E11TargetKind::V462_9281, "V462_ResolveEventTarget"      },
    { rva_v462::kEventScopeIsValidRva,     kSigV462_EventScopeIsValid,     12, false, E11TargetKind::V462_9281, "V462_CEventScope_IsValid"     },
    { rva_v462::kEventScopeDtorRva,        kSigV462_EventScopeDtor,        12, false, E11TargetKind::V462_9281, "V462_CEventScope_Dtor"        },
    { rva_v462::kGetScopeTypeIndexRva,     kSigV462_GetScopeTypeIndex,     12, false, E11TargetKind::V462_9281, "V462_GetScopeTypeIndex"       },
    { rva_v462::kGetScopeTypeRegistryRva,  kSigV462_GetScopeTypeRegistry,  12, false, E11TargetKind::V462_9281, "V462_GetScopeTypeRegistry"    },
    { rva_v462::kInitScopeTypeRegistryRva, kSigV462_InitScopeTypeRegistry, 12, false, E11TargetKind::V462_9281, "V462_InitScopeTypeRegistry"   },
    { rva_v462::kPdxLogScriptErrorRva,     kSigV462_PdxLogScriptError,     12, false, E11TargetKind::V462_9281, "V462_PdxLogScriptError"       },
};

struct RuntimeStateV462 {
    bool                    collect_stats               = false;
    uintptr_t               exe_base                    = 0;
    uintptr_t               detoured_va                 = 0;
    MtLogFn                 log_fn                      = nullptr;
    bool                    enabled                     = false;
    bool                    installed                   = false;
    bool                    verify_mode                 = false;
    bool                    test_mode                   = false;
    std::atomic<bool>       inject_verify_mismatch{false};

    ResolveDynFlagV462Fn    orig_resolve_v462           = nullptr;
    ResolveEventTargetFn    fn_resolve_target           = nullptr;
    EventScopeIsValidFn     fn_scope_is_valid           = nullptr;
    EventScopeDtorFn        fn_scope_dtor               = nullptr;
    FlagDbLookupROFn        fn_flag_lookup_ro           = nullptr;
    GetScopeTypeIndexFn     fn_get_scope_type_index     = nullptr;
    GetScopeTypeRegistryFn  fn_get_scope_type_registry  = nullptr;
    InitScopeTypeRegistryFn fn_init_scope_type_registry = nullptr;
    PdxLogScriptErrorFn     fn_pdx_log_error            = nullptr;
    const char*             err_trigger_utils_file      = nullptr;
    const char*             err_dynflag_fmt             = nullptr;
};

RuntimeStateV462 g_rt462{};

struct AtomicTelemetryV462 {
    std::atomic<uint64_t> live_key_hits{0};
    std::atomic<uint64_t> saved_species_hits{0};
    std::atomic<uint64_t> total_calls{0};
    std::atomic<uint64_t> fastpath_lookup_hits{0};
    std::atomic<uint64_t> fastpath_silent_invalid{0};
    std::atomic<uint64_t> fastpath_logged_invalid{0};
    std::atomic<uint64_t> precheck_fallback_calls{0};
    std::atomic<uint64_t> precheck_fallback_overlong_prefix{0};
    std::atomic<uint64_t> precheck_fallback_empty_or_bad{0};
    std::atomic<uint64_t> precheck_fallback_circuit_open{0};
    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_skipped_invalid{0};
    std::atomic<uint64_t> verify_mismatches{0};
    std::atomic<bool>     circuit_breaker_tripped{false};
};

AtomicTelemetryV462 g_tel462{};

// A cache of text and its hash, never of a flag ID, a pointer into the table,
// or the outcome of a miss. A script can register the same name between calls.
struct FormattedFlagKey {
    char text[kStackShortStrBufBytes]{};
    uint32_t target = 0;
    uint32_t prefix_len = 0;
    uint32_t length = 0;
    uint32_t hash = 0;

    void prepare(const char* prefix, size_t len, uint32_t id, FlagHashV462Fn hash_fn) noexcept {
        if (target == id && prefix_len == len && std::memcmp(text, prefix, len) == 0) {
            return;
        }
        // inspect_v462_prefix reserved ten digits and a trailing NUL.
        static_assert(kMaxPreResolvePrefixLen + kMaxU32DecimalDigits + 1 <= sizeof(text));
        std::memcpy(text, prefix, len);
        auto* end = std::to_chars(text + len, text + len + kMaxU32DecimalDigits, id).ptr;
        *end = '\0';
        target = id;
        prefix_len = static_cast<uint32_t>(len);
        length = static_cast<uint32_t>(end - text);
        hash = hash_fn(0u, text, length);
    }
};

struct FlagLookupState {
    FormattedFlagKey key{};
    DWORD owner = 0;
    bool busy = false;
    const void* table = nullptr;
    FlagHashV462Fn hash_fn = nullptr;
};
FlagLookupState g_keys{};

// Only the owner thread is allowed to read or modify the scratch space.
// A nested invocation uses the regular stack path.
struct KeyLease {
    KeyLease() noexcept { g_keys.busy = true; }
    ~KeyLease() { g_keys.busy = false; }
    KeyLease(const KeyLease&) = delete;
    KeyLease& operator=(const KeyLease&) = delete;
};

// Match 0x01c407fc..0x01c40894 in insertion-order-independent probe order.
// Only positive matches are returned here. On absence, odd metadata or a long
// probe chain, defer to the game with the already formatted key.
bool try_read_live_flag(const void* table, const FormattedFlagKey& key, uint16_t& result) noexcept {
    using Table = gen_v462::CFlagLookupTableLayout;
    using Bucket = gen_v462::CFlagLookupBucketLayout;
    using ::mts::sdk::read_field;
    const auto mask = read_field<Table::MaskValueType>(table, Table::kMaskOffset);
    const auto base = read_field<Table::EntriesPtrValueType>(table, Table::kEntriesPtrOffset);
    const auto max_lookups = read_field<Table::MaxLookupsValueType>(table, Table::kMaxLookupsOffset);
    if (!base || mask == 0u || mask > 0x7ffffffu || (mask & (mask + 1u)) != 0u || !max_lookups) {
        return false;
    }
    const auto* entries = reinterpret_cast<const std::byte*>(base);
    const size_t start = key.hash & mask;
    static_assert(Bucket::kKnownExactSize == 64u);
    for (size_t i = 0; i < max_lookups && i < 16u; ++i) {
        const auto* slot = entries + (start + i) * Bucket::kKnownExactSize;
        const auto distance = read_field<Bucket::ProbeDistanceValueType>(slot, Bucket::kProbeDistanceOffset);
        if (distance <= i || distance == 0xffu) return false;
        if (read_field<Bucket::KeySizeValueType>(slot, Bucket::kKeySizeOffset) != key.length) continue;
        const auto cap = read_field<Bucket::KeyCapacityValueType>(slot, Bucket::kKeyCapacityOffset);
        if (cap < key.length) return false;
        const void* text = cap < 16u
            ? slot + Bucket::kKeyStorageOffset.bytes()
            : reinterpret_cast<const void*>(read_field<Bucket::KeyStorageValueType>(slot, Bucket::kKeyStorageOffset));
        if (!text) return false;
        if (std::memcmp(text, key.text, key.length) != 0) continue;
        result = read_field<Bucket::ValueValueType>(slot, Bucket::kValueOffset);
        return true;
    }
    return false;
}

struct ScopedProcessHeapBuf {
    char* ptr = nullptr;
    explicit ScopedProcessHeapBuf(size_t n) noexcept {
        ptr = static_cast<char*>(HeapAlloc(GetProcessHeap(), 0, n));
    }
    ~ScopedProcessHeapBuf() {
        if (ptr) {
            HeapFree(GetProcessHeap(), 0, ptr);
        }
    }
    ScopedProcessHeapBuf(const ScopedProcessHeapBuf&)            = delete;
    ScopedProcessHeapBuf& operator=(const ScopedProcessHeapBuf&) = delete;
};

// Inspect 48-byte Clausewitz CPdxString using generated SDK layout + PdxStringConstView
// (`0` raw offsets, `0` pointer-offset arithmetic in consuming TU).
// Conservatively flags `len > 245` (`kMaxPreResolvePrefixLen`) BEFORE `ResolveEventTarget`
// so `base_len + [1..10 digits]` can NEVER overflow `char[256]` after target evaluation.
PrefixInspectStatus inspect_v462_prefix(
    const void*  raw_str_obj,
    const char** out_chars,
    size_t*      out_len) noexcept
{
    using StrL    = gen_v462::CPdxStringLayout;
    using StrView = ::mts::sdk::PdxStringConstView<StrL>;
    if (!raw_str_obj || !out_chars || !out_len) {
        return PrefixInspectStatus::EmptyOrBad;
    }

    const uint32_t alloc_mode = ::mts::sdk::read_field<StrL::AllocModeValueType>(
        raw_str_obj, StrL::kAllocModeOffset);
    if (alloc_mode > 1u) {
        return PrefixInspectStatus::EmptyOrBad;
    }

    const StrView sv = StrView::from_raw(raw_str_obj);
    const uint64_t len = sv.size();
    const uint64_t cap = sv.capacity();

    if (len == 0u || cap < kMaxMsvcSsoChars || len > cap) {
        return PrefixInspectStatus::EmptyOrBad;
    }
    if (len > kMaxPreResolvePrefixLen) {
        return PrefixInspectStatus::Overlong;
    }

    const char* data_ptr = sv.data_if_valid_cap();
    if (!data_ptr) {
        return PrefixInspectStatus::EmptyOrBad;
    }

    *out_chars = data_ptr;
    *out_len   = static_cast<size_t>(len);
    return PrefixInspectStatus::Ok;
}

const char* extract_v462_cstr(const void* raw_str_obj) noexcept {
    using StrL    = gen_v462::CPdxStringLayout;
    using StrView = ::mts::sdk::PdxStringConstView<StrL>;
    if (!raw_str_obj) {
        return "";
    }
    const char* p = StrView::from_raw(raw_str_obj).data_if_valid_cap();
    return p ? p : "";
}

const char* extract_v462_target_name_cstr(const void* target_extractor_obj) noexcept {
    using ExtL = gen_v462::CEventTargetExtractorLayout;
    const char* p = ::mts::sdk::read_extractor_target_name_cstr<ExtL>(target_extractor_obj);
    return p ? p : "";
}

// Replays `0x00b06b9f..0x00b06c54` instruction-for-instruction without calling `orig_resolve_v462`,
// guaranteeing `ResolveEventTarget` is NEVER evaluated a second time on invalid targets.
void emit_v462_missing_flag_error(
    const void* current_scope_obj,
    const void* target_extractor_obj,
    const void* base_flag_prefix_obj,
    const void* err_file_loc_obj)
{
    using ScopeL  = gen_v462::CEventScopeLayout;
    using RegL    = gen_v462::CScopeTypeRegistryLayout;
    using StrL    = gen_v462::CPdxStringLayout;
    using StrView = ::mts::sdk::PdxStringConstView<StrL>;

    if (!g_rt462.fn_pdx_log_error) {
        return;
    }

    const char* err_loc_cstr = extract_v462_cstr(err_file_loc_obj);

    const char* scope_type_cstr = "";
    if (current_scope_obj && g_rt462.fn_get_scope_type_index && g_rt462.fn_get_scope_type_registry) {
        const uint64_t type_mask = ::mts::sdk::read_field<ScopeL::TypeMaskValueType>(
            current_scope_obj, ScopeL::kTypeMaskOffset);
        const int32_t type_idx = g_rt462.fn_get_scope_type_index(type_mask);
        void* reg = g_rt462.fn_get_scope_type_registry();
        if (reg && type_idx >= 0) {
            int32_t reg_count = ::mts::sdk::read_field<RegL::CountValueType>(reg, RegL::kCountOffset);
            const int32_t reg_cap = ::mts::sdk::read_field<RegL::CapacityValueType>(reg, RegL::kCapacityOffset);
            // Exact `0x00b06be5..0x00b06bf4` lazy registry initialization check:
            if (type_idx >= reg_count && reg_count != reg_cap && g_rt462.fn_init_scope_type_registry) {
                g_rt462.fn_init_scope_type_registry();
                reg_count = ::mts::sdk::read_field<RegL::CountValueType>(reg, RegL::kCountOffset);
            }
            const uintptr_t entries_addr = ::mts::sdk::read_field<RegL::EntriesPtrValueType>(
                reg, RegL::kEntriesPtrOffset);
            if (entries_addr != 0u && reg_count > 0 && type_idx < reg_count) {
                const char* p = StrView::c_str_at_index(
                    reinterpret_cast<const void*>(entries_addr),
                    static_cast<size_t>(static_cast<uint32_t>(type_idx)));
                scope_type_cstr = p ? p : "";
            }
        }
    }

    const char* target_name_cstr = extract_v462_target_name_cstr(target_extractor_obj);
    const char* flag_prefix_cstr = extract_v462_cstr(base_flag_prefix_obj);

    const PdxLogSourceLoc loc{
        g_rt462.err_trigger_utils_file ? g_rt462.err_trigger_utils_file
                                       : "C:\\mnt\\gsg\\stellaris\\augustus\\augustus\\source\\trigger_utils.cpp",
        0x7Au,
        0x1000u
    };
    const char* fmt = g_rt462.err_dynflag_fmt
        ? g_rt462.err_dynflag_fmt
        : "Could not get dynamic flag '%s' with target '%s' in scope: '%s' at %s";

    g_rt462.fn_pdx_log_error(&loc, fmt, flag_prefix_cstr, target_name_cstr, scope_type_cstr, err_loc_cstr);
}

void trip_v462_verify_mismatch(
    const char* tag,
    size_t      formatted_len,
    uint16_t    fast_id,
    uint16_t    ref_id,
    bool        str_or_ptr_mismatch) noexcept
{
    const uint64_t prev = g_tel462.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
    g_tel462.circuit_breaker_tripped.store(true, std::memory_order_release);
    if (prev == 0u && g_rt462.log_fn) {
        g_rt462.log_fn(
            "[stellaris_mt][E11][VERIFY-MISMATCH] %s len=%zu fast_id=0x%04x ref_id=0x%04x str_or_ptr=%d -> circuit breaker tripped!",
            tag, formatted_len, static_cast<unsigned>(fast_id), static_cast<unsigned>(ref_id), str_or_ptr_mismatch ? 1 : 0);
    }
}

// Single-evaluation post-resolve verification (`VERIFY=1`):
// Reuses the already-resolved `target_id` without re-calling `orig_resolve_v462` or `ResolveEventTarget`.
// Independently re-extracts prefix from `base_flag_prefix_obj`, formats `target_id` via `snprintf("%u")`,
// concatenates on a fresh process-heap buffer, and performs an independent `LookupRO` query.
uint16_t verify_v462_post_resolve_lookup(
    const void* base_flag_prefix_obj,
    uint32_t    target_id,
    const char* fast_buf,
    size_t      fast_len,
    uint16_t    fast_id)
{
    const char* ref_prefix = nullptr;
    size_t      ref_plen   = 0u;
    const PrefixInspectStatus st = inspect_v462_prefix(base_flag_prefix_obj, &ref_prefix, &ref_plen);

    char dec_ref[32]{};
    const int dec_n = std::snprintf(dec_ref, sizeof(dec_ref), "%u", target_id);
    if (st != PrefixInspectStatus::Ok || dec_n <= 0) {
        g_tel462.verify_checks.fetch_add(1, std::memory_order_relaxed);
        trip_v462_verify_mismatch("v462_ref_extract", fast_len, fast_id, kInvalidFlagId, true);
        return fast_id;
    }

    const size_t ref_len = ref_plen + static_cast<size_t>(dec_n);
    ScopedProcessHeapBuf heap_buf(ref_len + 1u);
    if (!heap_buf.ptr) {
        // Out-of-memory on verification scratch should not corrupt simulation state
        return fast_id;
    }
    std::memcpy(heap_buf.ptr, ref_prefix, ref_plen);
    std::memcpy(&heap_buf.ptr[ref_plen], dec_ref, static_cast<size_t>(dec_n));
    heap_buf.ptr[ref_len] = '\0';

    const PdxStringView ref_view{ heap_buf.ptr, static_cast<uint32_t>(ref_len), 0u, { 0u, 0u, 0u } };
    uint16_t  ref_out = 0xEEEEu;
    uint16_t* ref_ret = g_rt462.fn_flag_lookup_ro(&ref_out, &ref_view);
    uint16_t  ref_id  = ref_ret ? *ref_ret : ref_out;
    if (g_rt462.inject_verify_mismatch.load(std::memory_order_relaxed)) {
        ref_id ^= 0x1234u;
    }

    g_tel462.verify_checks.fetch_add(1, std::memory_order_relaxed);

    const bool str_mismatch = (ref_len != fast_len) || (std::memcmp(fast_buf, heap_buf.ptr, ref_len + 1u) != 0);
    const bool ptr_mismatch = (ref_ret != &ref_out);
    if (str_mismatch || ptr_mismatch || ref_id != fast_id) {
        trip_v462_verify_mismatch("v462_post_resolve_lookup", fast_len, fast_id, ref_id, str_mismatch || ptr_mismatch);
        return ref_id;
    }
    return fast_id;
}

// All getters below are the game's read-only named-target queries. Inspect
// only the concrete, terminal saved species case. In particular, never cache
// the binding of a saved name between two evaluations.
SavedSpeciesBindings g_species{};

// Each address names a standalone pointer variable in the loaded image.
// Copy its current value on every lookup, including rebinds after load.
const void* load_global_pointer(const void* slot) noexcept {
    const void* value;
    std::memcpy(&value, slot, sizeof(value));
    return value;
}

bool try_saved_species(const void* extractor, const void* scope, uint32_t& out_id) noexcept {
    using Selector = gen_v462::CDynamicFlagExtractorLayout;
    using Saved = gen_v462::CSavedFlagTargetLayout;
    using Species = gen_v462::CSpeciesLayout;
    using Db = ::mts::sdk::PdxRefDatabaseLayout<gen_v462::CPdxRefDatabaseHeaderLayout,
                                                gen_v462::CPdxRefDatabaseSlotLayout, Species>;
    using SpeciesDb = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CSpecies, Db>;
    using ::mts::sdk::read_field;
    const auto& fn = g_species;
    if (!fn.primary || (fn.script_profiler && *fn.script_profiler)) return false;
    // 0x00674775: a nonempty name template can recursively evaluate script.
    // 0x00674432: an extractor chain also requires the complete original scope.
    if (read_field<Selector::OpValueType>(extractor, Selector::kOpOffset) != 12u ||
        read_field<Selector::NextPtrValueType>(extractor, Selector::kNextPtrOffset) ||
        !read_field<Selector::SavedValueType>(extractor, Selector::kSavedOffset) ||
        read_field<Selector::DynamicNameSizeValueType>(extractor, Selector::kDynamicNameSizeOffset)) return false;
    const auto name = read_field<Selector::SavedNameValueType>(extractor, Selector::kSavedNameOffset);
    if (name == kInvalidFlagId) return false;

    // Only bypass the first validity call when it is exactly the false stub.
    using TargetMethods = gen_v462::CSavedFlagValidityMethodsLayout;
    const void* primary = fn.primary(scope, name);
    if (!primary || primary != load_global_pointer(fn.null_slot) ||
        read_field<Saved::VptrValueType>(primary, Saved::kVptrOffset) != fn.null_vtable ||
        read_field<TargetMethods::IsValidValueType>(reinterpret_cast<const void*>(fn.null_vtable), TargetMethods::kIsValidOffset) != fn.false_stub) {
        return false;
    }
    const void* target = fn.secondary(scope, name);
    if (!target || read_field<Saved::VptrValueType>(target, Saved::kVptrOffset) != fn.saved_vtable ||
        read_field<TargetMethods::IsValidValueType>(reinterpret_cast<const void*>(fn.saved_vtable), TargetMethods::kIsValidOffset) !=
            reinterpret_cast<uintptr_t>(fn.is_named) ||
        read_field<Saved::TypeMaskValueType>(target, Saved::kTypeMaskOffset) != 0x800u ||
        read_field<Saved::DirectPtrValueType>(target, Saved::kDirectPtrOffset) ||
        read_field<Saved::NameValueType>(target, Saved::kNameOffset) != name ||
        !fn.is_named(target)) return false;

    // Scope::IsValid for 0x800 resolves the full species handle and invokes the
    // validity method of the +8 subobject. The real, non-sentinel implementation
    // must be the constant-true stub. Unknown subclasses use the full resolver.
    const auto id = read_field<Saved::TargetIdValueType>(target, Saved::kTargetIdOffset);
    if (id == 0xffffffffu) return false;
    const auto handle = ::mts::sdk::PdxRef<::mts::sdk::CSpecies>::from_raw(id);
    const auto db = SpeciesDb::from_raw(load_global_pointer(fn.species_pool_slot));
    const auto* object = db.resolve_non_sentinel_or_nullptr(handle, load_global_pointer(fn.null_species_slot));
    using SpeciesMethods = gen_v462::CSpeciesValidityMethodsLayout;
    if (!object || read_field<Species::ValidityVptrValueType>(object, Species::kValidityVptrOffset) != fn.species_vtable ||
        read_field<SpeciesMethods::IsValidValueType>(reinterpret_cast<const void*>(fn.species_vtable), SpeciesMethods::kIsValidOffset) != fn.true_stub) return false;
    out_id = id;
    return true;
}

uint16_t* __fastcall hk_resolve_dynflag_v462(
    uint16_t*   out_flag_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc,
    uint8_t     log_missing_error)
{
    using ScopeL = gen_v462::CEventScopeLayout;

    const bool count = g_rt462.collect_stats;
    if (count) g_tel462.total_calls.fetch_add(1, std::memory_order_relaxed);

    if (g_tel462.circuit_breaker_tripped.load(std::memory_order_acquire)) {
        if (count) g_tel462.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        if (count) g_tel462.precheck_fallback_circuit_open.fetch_add(1, std::memory_order_relaxed);
        return g_rt462.orig_resolve_v462(
            out_flag_id, current_scope, target_extractor, base_flag_prefix, err_file_loc, log_missing_error);
    }

    if (!out_flag_id || !current_scope || !target_extractor || !base_flag_prefix ||
        !g_rt462.fn_resolve_target || !g_rt462.fn_scope_is_valid ||
        !g_rt462.fn_scope_dtor || !g_rt462.fn_flag_lookup_ro)
    {
        if (count) g_tel462.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        if (count) g_tel462.precheck_fallback_empty_or_bad.fetch_add(1, std::memory_order_relaxed);
        return g_rt462.orig_resolve_v462(
            out_flag_id, current_scope, target_extractor, base_flag_prefix, err_file_loc, log_missing_error);
    }

    const char* prefix_chars = nullptr;
    size_t      base_len     = 0u;
    const PrefixInspectStatus pst = inspect_v462_prefix(
        base_flag_prefix, &prefix_chars, &base_len);
    if (pst != PrefixInspectStatus::Ok) {
        if (count) g_tel462.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        if (pst == PrefixInspectStatus::Overlong) {
            if (count) g_tel462.precheck_fallback_overlong_prefix.fetch_add(1, std::memory_order_relaxed);
        } else {
            if (count) g_tel462.precheck_fallback_empty_or_bad.fetch_add(1, std::memory_order_relaxed);
        }
        return g_rt462.orig_resolve_v462(
            out_flag_id, current_scope, target_extractor, base_flag_prefix, err_file_loc, log_missing_error);
    }

    // Exact parity with 0x00b06b00+0x24..0x29: pre-write 0xFFFF BEFORE ResolveEventTarget
    // so exception unwind inside ResolveEventTarget leaves *out_flag_id == 0xFFFF.
    *out_flag_id = kInvalidFlagId;

    const bool owner = g_keys.owner && GetCurrentThreadId() == g_keys.owner && !g_keys.busy;
    uint32_t hinted = 0;
    const bool saved = owner && try_saved_species(target_extractor, current_scope, hinted);
    if (saved && count) g_tel462.saved_species_hits.fetch_add(1, std::memory_order_relaxed);
    uint32_t target_id = hinted;
    if (!saved || g_rt462.verify_mode) {
        alignas(16) uint8_t resolved_scope[kEventScopeStackBufBytes]{};
        EventScopeGuard scope_guard{};
        g_rt462.fn_resolve_target(target_extractor, resolved_scope, current_scope, 0u);
        scope_guard.arm(resolved_scope, g_rt462.fn_scope_dtor);

        const bool is_valid = (g_rt462.fn_scope_is_valid(resolved_scope) != 0u);
        if (!is_valid) {
            if (saved) trip_v462_verify_mismatch("saved species invalid", 0u, 0u, 0u, true);
            scope_guard.release();
            if (g_rt462.verify_mode) {
                g_tel462.verify_skipped_invalid.fetch_add(1, std::memory_order_relaxed);
            }
            if (log_missing_error != 0u) {
                emit_v462_missing_flag_error(current_scope, target_extractor, base_flag_prefix, err_file_loc);
                if (count) g_tel462.fastpath_logged_invalid.fetch_add(1, std::memory_order_relaxed);
            } else {
                if (count) g_tel462.fastpath_silent_invalid.fetch_add(1, std::memory_order_relaxed);
            }
            return out_flag_id;
        }

        target_id = ::mts::sdk::read_field<ScopeL::TargetIdValueType>(
            resolved_scope, ScopeL::kTargetIdOffset);
        if (saved && (target_id != hinted ||
                      ::mts::sdk::read_field<ScopeL::TypeMaskValueType>(resolved_scope, ScopeL::kTypeMaskOffset) != 0x800u)) {
            trip_v462_verify_mismatch("saved species binding", 0u, 0u, 0u, true);
        }
        scope_guard.release();
    }

    if (owner) {
        KeyLease lease;
        auto& key = g_keys.key;
        key.prepare(prefix_chars, base_len, target_id, g_keys.hash_fn);
        uint16_t value = kInvalidFlagId;
        if (try_read_live_flag(g_keys.table, key, value)) {
            if (count) g_tel462.live_key_hits.fetch_add(1, std::memory_order_relaxed);
        } else {
            const PdxStringView view{key.text, key.length, 0u, {0u, 0u, 0u}};
            if (const auto* found = g_rt462.fn_flag_lookup_ro(&value, &view)) value = *found;
        }
        if (g_rt462.verify_mode) {
            value = verify_v462_post_resolve_lookup(base_flag_prefix, target_id, key.text, key.length, value);
        }
        *out_flag_id = value;
        if (count) g_tel462.fastpath_lookup_hits.fetch_add(1, std::memory_order_relaxed);
        return out_flag_id;
    }

    // `1 <= base_len <= 245` + `1 <= dec_len <= 10` => `2 <= formatted_len <= 255` (100% fits!)
    char   stack_buf[kStackShortStrBufBytes];
    size_t formatted_len = 0u;
    format_dynamic_flag_stack256(prefix_chars, base_len, target_id, stack_buf, &formatted_len);

    const PdxStringView view{ stack_buf, static_cast<uint32_t>(formatted_len), 0u, { 0u, 0u, 0u } };
    uint16_t lookup_out = kInvalidFlagId;
    const uint16_t* lookup_ptr = g_rt462.fn_flag_lookup_ro(&lookup_out, &view);
    uint16_t fast_id = lookup_ptr ? *lookup_ptr : lookup_out;

    if (g_rt462.verify_mode) {
        fast_id = verify_v462_post_resolve_lookup(
            base_flag_prefix, target_id, stack_buf, formatted_len, fast_id);
    }

    *out_flag_id = fast_id;
    if (count) g_tel462.fastpath_lookup_hits.fetch_add(1, std::memory_order_relaxed);
    return out_flag_id;
}

bool verify_v462_bytes(uintptr_t va, const void* expected, size_t len, const char* label) noexcept {
    if (!mts_is_readable_range(va, len)) {
        if (g_rt462.log_fn) {
            g_rt462.log_fn("[stellaris_mt][E11-v462] %s at 0x%llx is not readable", label, static_cast<unsigned long long>(va));
        }
        return false;
    }
    if (std::memcmp(reinterpret_cast<const void*>(va), expected, len) != 0) {
        if (g_rt462.log_fn) {
            g_rt462.log_fn("[stellaris_mt][E11-v462] %s signature mismatch at 0x%llx", label, static_cast<unsigned long long>(va));
        }
        return false;
    }
    return true;
}

// These are optional read-only dependencies. No patch or detour is installed
// at any of them. A different implementation disables the specialization.
bool bind_saved_species(uintptr_t base) noexcept {
    using namespace rva_v462;
    struct Dependency { uint32_t offset; uint8_t bytes[12]; };
    constexpr Dependency checks[] = {
        {kGetPrimary, {0x48,0x83,0xec,0x28,0x48,0x8b,0x41,0x38,0x48,0x3b,0xc8,0x75}},
        {kGetSecondary, {0x48,0x83,0xec,0x28,0x48,0x8b,0x41,0x38,0x48,0x3b,0xc8,0x75}},
        {kFindSavedContext, {0x48,0x8b,0x41,0x38,0x48,0x3b,0xc8,0x74,0x13,0x0f,0x1f,0x80}},
        {kIsNamed, {0x0f,0xb7,0x41,0x2c,0x3b,0x05,0x5a,0xa3,0x6a,0x02,0x7d,0x11}},
        {kSelectSaved, {0x41,0x80,0xbd,0x98,0x01,0x00,0x00,0x00,0x0f,0x84,0xe2,0x01}},
        {kStaticName, {0x41,0x0f,0xb7,0x95,0x90,0x01,0x00,0x00,0x66,0x89,0x95,0x90}},
        {kSpeciesValidity, {0xe8,0x2b,0xe9,0xff,0xff,0x48,0x8d,0x48,0x08,0x48,0x8b,0x40}},
        {kAlwaysFalse, {0x32,0xc0,0xc3,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc}},
        {kAlwaysTrue, {0xb0,0x01,0xc3,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc}},
    };
    for (const auto& check : checks) {
        if (!verify_v462_bytes(base + check.offset, check.bytes, sizeof(check.bytes), "SavedSpecies")) return false;
    }
    const auto* image = reinterpret_cast<const uint8_t*>(base);
    g_species = {
        reinterpret_cast<GetSavedTargetFn>(base + kGetPrimary),
        reinterpret_cast<GetSavedTargetFn>(base + kGetSecondary),
        reinterpret_cast<IsNamedTargetFn>(base + kIsNamed),
        image + kNoSavedTarget, image + kSpeciesPool, image + kNoSpecies,
        image + kScriptProfiler,
        base + kNullTargetVtable, base + kSavedTargetVtable, base + kSpeciesValidityVtable,
        base + kAlwaysFalse, base + kAlwaysTrue
    };
    return true;
}

} // namespace

size_t get_e11_v462_sig_verify_table(const E11SigVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kV462VerifyTable;
    }
    return sizeof(kV462VerifyTable) / sizeof(kV462VerifyTable[0]);
}

void reset_opt_e11_dynflag_shortstr_stats_for_test() noexcept {
    g_tel462.saved_species_hits.store(0, std::memory_order_relaxed);
    g_tel462.live_key_hits.store(0, std::memory_order_relaxed);
    g_tel462.total_calls.store(0, std::memory_order_relaxed);
    g_tel462.fastpath_lookup_hits.store(0, std::memory_order_relaxed);
    g_tel462.fastpath_silent_invalid.store(0, std::memory_order_relaxed);
    g_tel462.fastpath_logged_invalid.store(0, std::memory_order_relaxed);
    g_tel462.precheck_fallback_calls.store(0, std::memory_order_relaxed);
    g_tel462.precheck_fallback_overlong_prefix.store(0, std::memory_order_relaxed);
    g_tel462.precheck_fallback_empty_or_bad.store(0, std::memory_order_relaxed);
    g_tel462.precheck_fallback_circuit_open.store(0, std::memory_order_relaxed);
    g_tel462.verify_checks.store(0, std::memory_order_relaxed);
    g_tel462.verify_skipped_invalid.store(0, std::memory_order_relaxed);
    g_tel462.verify_mismatches.store(0, std::memory_order_relaxed);
    g_tel462.circuit_breaker_tripped.store(false, std::memory_order_release);
}

E11Stats get_opt_e11_dynflag_shortstr_stats() noexcept {
    E11Stats s{};
    s.target_kind                       = E11TargetKind::V462_9281;
    s.saved_species_hits                = g_tel462.saved_species_hits.load(std::memory_order_relaxed);
    s.live_key_hits                     = g_tel462.live_key_hits.load(std::memory_order_relaxed);
    s.enabled                           = g_rt462.enabled;
    s.installed                         = g_rt462.installed;
    s.verify_mode                       = g_rt462.verify_mode;
    s.total_calls                       = g_tel462.total_calls.load(std::memory_order_relaxed);
    s.fastpath_lookup_hits              = g_tel462.fastpath_lookup_hits.load(std::memory_order_relaxed);
    s.fastpath_silent_invalid           = g_tel462.fastpath_silent_invalid.load(std::memory_order_relaxed);
    s.fastpath_logged_invalid           = g_tel462.fastpath_logged_invalid.load(std::memory_order_relaxed);
    s.precheck_fallback_calls           = g_tel462.precheck_fallback_calls.load(std::memory_order_relaxed);
    s.precheck_fallback_overlong_prefix = g_tel462.precheck_fallback_overlong_prefix.load(std::memory_order_relaxed);
    s.precheck_fallback_empty_or_bad    = g_tel462.precheck_fallback_empty_or_bad.load(std::memory_order_relaxed);
    s.precheck_fallback_circuit_open    = g_tel462.precheck_fallback_circuit_open.load(std::memory_order_relaxed);
    s.post_resolve_orig_reentries       = 0u;
    s.verify_checks                     = g_tel462.verify_checks.load(std::memory_order_relaxed);
    s.verify_skipped_invalid            = g_tel462.verify_skipped_invalid.load(std::memory_order_relaxed);
    s.verify_mismatches                 = g_tel462.verify_mismatches.load(std::memory_order_relaxed);
    s.circuit_breaker_tripped           = g_tel462.circuit_breaker_tripped.load(std::memory_order_acquire);
    return s;
}

void configure_e11_v462_test_env(const E11V462TestEnv* env) noexcept {
    g_species = {};
    g_keys = {};
    g_rt462.collect_stats               = false;
    g_rt462.exe_base                    = 0;
    g_rt462.detoured_va                 = 0;
    g_rt462.log_fn                      = nullptr;
    g_rt462.enabled                     = false;
    g_rt462.installed                   = false;
    g_rt462.verify_mode                 = false;
    g_rt462.test_mode                   = false;
    g_rt462.inject_verify_mismatch.store(false, std::memory_order_relaxed);
    g_rt462.orig_resolve_v462           = nullptr;
    g_rt462.fn_resolve_target           = nullptr;
    g_rt462.fn_scope_is_valid           = nullptr;
    g_rt462.fn_scope_dtor               = nullptr;
    g_rt462.fn_flag_lookup_ro           = nullptr;
    g_rt462.fn_get_scope_type_index     = nullptr;
    g_rt462.fn_get_scope_type_registry  = nullptr;
    g_rt462.fn_init_scope_type_registry = nullptr;
    g_rt462.fn_pdx_log_error            = nullptr;
    g_rt462.err_trigger_utils_file      = nullptr;
    g_rt462.err_dynflag_fmt             = nullptr;

    if (!env) {
        return;
    }
    if (env->flag_table && env->fn_hash) {
        g_keys.owner = GetCurrentThreadId();
        g_keys.table = env->flag_table;
        g_keys.hash_fn = env->fn_hash;
        g_species = env->species;
    }
    g_rt462.collect_stats               = env->report_counters || env->verify_mode;
    g_rt462.test_mode                   = true;
    g_rt462.enabled                     = true;
    g_rt462.installed                   = true;
    g_rt462.verify_mode                 = env->verify_mode;
    g_rt462.inject_verify_mismatch.store(env->inject_verify_mismatch_for_test, std::memory_order_relaxed);
    g_rt462.orig_resolve_v462           = env->orig_resolve_v462;
    g_rt462.fn_resolve_target           = env->fn_resolve_target;
    g_rt462.fn_scope_is_valid           = env->fn_scope_is_valid;
    g_rt462.fn_scope_dtor               = env->fn_scope_dtor;
    g_rt462.fn_flag_lookup_ro           = env->fn_flag_lookup_ro;
    g_rt462.fn_get_scope_type_index     = env->fn_get_scope_type_index;
    g_rt462.fn_get_scope_type_registry  = env->fn_get_scope_type_registry;
    g_rt462.fn_init_scope_type_registry = env->fn_init_scope_type_registry;
    g_rt462.fn_pdx_log_error            = env->fn_pdx_log_error;
    g_rt462.err_trigger_utils_file      = env->err_trigger_utils_file;
    g_rt462.err_dynflag_fmt             = env->err_dynflag_fmt;
    g_rt462.log_fn                      = env->log_fn;
}

void set_e11_v462_inject_verify_mismatch_for_test(bool inject) noexcept {
    g_rt462.inject_verify_mismatch.store(inject, std::memory_order_relaxed);
}

uint16_t* test_invoke_resolve_v462(
    uint16_t*   out_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc,
    uint8_t     log_missing_error)
{
    return hk_resolve_dynflag_v462(
        out_id, current_scope, target_extractor, base_flag_prefix, err_file_loc, log_missing_error);
}

OptModuleResult init_opt_e11_dynflag_shortstr(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "e11_dynflag_shortstr";

    configure_e11_v462_test_env(nullptr);
    reset_opt_e11_dynflag_shortstr_stats_for_test();

    // E11-INT-1 & QA E-2: Top-level switch MUST default to false when absent from INI/env!
    res.enabled = mts_env_bool(L"MTS_OPT_DYNFLAG_SHORTSTR", false);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (default=false or MTS_OPT_DYNFLAG_SHORTSTR=0)");
        return res;
    }

    if (ctx.exe_base == 0) {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "null exe_base");
        return res;
    }

    g_rt462.exe_base    = ctx.exe_base;
    g_rt462.log_fn      = ctx.log_fn;
    g_rt462.enabled     = true;
    g_rt462.verify_mode = mts_env_bool(L"MTS_OPT_DYNFLAG_SHORTSTR_VERIFY", false);

    // Pre-verify all 10 audited 12-byte code prologues + 2 .rdata error string anchors before installing detour
    for (const auto& entry : kV462VerifyTable) {
        if (!verify_v462_bytes(ctx.exe_base + entry.rva, entry.expected_sig, entry.sig_len, entry.name)) {
            res.hooks_failed = 1u;
            std::snprintf(res.summary, sizeof(res.summary), "12B signature check failed on %s", entry.name);
            configure_e11_v462_test_env(nullptr);
            g_rt462.enabled = true;
            return res;
        }
    }
    if (!verify_v462_bytes(
            ctx.exe_base + rva_v462::kErrTriggerUtilsFileStrRva,
            kExpectedTriggerUtilsPrefix,
            sizeof(kExpectedTriggerUtilsPrefix) - 1u,
            "V462_ErrTriggerUtilsFileStr") ||
        !verify_v462_bytes(
            ctx.exe_base + rva_v462::kErrDynFlagFmtStrRva,
            kExpectedDynFlagFmtPrefix,
            sizeof(kExpectedDynFlagFmtPrefix) - 1u,
            "V462_ErrDynFlagFmtStr"))
    {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), ".rdata error string anchor check failed");
        configure_e11_v462_test_env(nullptr);
        g_rt462.enabled = true;
        return res;
    }

    if (mts_env_bool(L"MTS_OPT_DYNFLAG_KEY_REUSE", false)) {
        // The hash and RIP-relative table access are read-only dependencies.
        // A changed anchor disables only this optional path.
        constexpr uint8_t hash_head[] = {0x40,0x53,0x48,0x83,0xec,0x20,0x41,0x8b,0xd8,0x89,0x4c,0x24};
        constexpr uint8_t select_table[] = {
            0x4c,0x8b,0x3d,0xd9,0x69,0x72,0x01,0x40,0xb7,0x01,0x49,0x63,0xdf,
            0x48,0x98,0x48,0x23,0xd8,0x48,0xc1,0xe3,0x06,0x48,0x03,0x1d,0xb7,0x69,0x72,0x01};
        if (verify_v462_bytes(ctx.exe_base + rva_v462::kFlagHashRva, hash_head, sizeof(hash_head), "FlagKeyHash") &&
            verify_v462_bytes(ctx.exe_base + rva_v462::kFlagDbLookupRoRva + 0x3cu,
                              select_table, sizeof(select_table), "FlagTableSelect") &&
            mts_is_readable_range(ctx.exe_base + rva_v462::kFlagLookupTableRva,
                                  gen_v462::CFlagLookupTableLayout::kMinReadableSize)) {
            g_keys.table = reinterpret_cast<const void*>(ctx.exe_base + rva_v462::kFlagLookupTableRva);
            g_keys.hash_fn = reinterpret_cast<FlagHashV462Fn>(ctx.exe_base + rva_v462::kFlagHashRva);
            g_keys.owner = GetCurrentThreadId();
        }
    }
    if (g_keys.owner && mts_env_bool(L"MTS_OPT_DYNFLAG_SAVED_SPECIES", false)) {
        bind_saved_species(ctx.exe_base);
    }
    g_rt462.collect_stats = !g_keys.owner || g_rt462.verify_mode ||
                            GetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr, 0) != 0;
    g_rt462.fn_resolve_target           = reinterpret_cast<ResolveEventTargetFn>(ctx.exe_base + rva_v462::kResolveEventTargetRva);
    g_rt462.fn_scope_is_valid           = reinterpret_cast<EventScopeIsValidFn>(ctx.exe_base + rva_v462::kEventScopeIsValidRva);
    g_rt462.fn_scope_dtor               = reinterpret_cast<EventScopeDtorFn>(ctx.exe_base + rva_v462::kEventScopeDtorRva);
    g_rt462.fn_flag_lookup_ro           = reinterpret_cast<FlagDbLookupROFn>(ctx.exe_base + rva_v462::kFlagDbLookupRoRva);
    g_rt462.fn_get_scope_type_index     = reinterpret_cast<GetScopeTypeIndexFn>(ctx.exe_base + rva_v462::kGetScopeTypeIndexRva);
    g_rt462.fn_get_scope_type_registry  = reinterpret_cast<GetScopeTypeRegistryFn>(ctx.exe_base + rva_v462::kGetScopeTypeRegistryRva);
    g_rt462.fn_init_scope_type_registry = reinterpret_cast<InitScopeTypeRegistryFn>(ctx.exe_base + rva_v462::kInitScopeTypeRegistryRva);
    g_rt462.fn_pdx_log_error            = reinterpret_cast<PdxLogScriptErrorFn>(ctx.exe_base + rva_v462::kPdxLogScriptErrorRva);
    g_rt462.err_trigger_utils_file      = reinterpret_cast<const char*>(ctx.exe_base + rva_v462::kErrTriggerUtilsFileStrRva);
    g_rt462.err_dynflag_fmt             = reinterpret_cast<const char*>(ctx.exe_base + rva_v462::kErrDynFlagFmtStrRva);

    const uintptr_t target_va = ctx.exe_base + rva_v462::kResolveDynamicFlagRoRva;
    void* orig_tramp = nullptr;
    if (!mts_install_detour(
            "E11_V462_ResolveDynamicFlagId_RO",
            target_va,
            reinterpret_cast<void*>(&hk_resolve_dynflag_v462),
            &orig_tramp,
            kSigV462_ResolveDynamicFlagRO,
            sizeof(kSigV462_ResolveDynamicFlagRO)))
    {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "mts_install_detour failed at 0x00b06b00");
        configure_e11_v462_test_env(nullptr);
        g_rt462.enabled = true;
        return res;
    }

    g_rt462.orig_resolve_v462 = reinterpret_cast<ResolveDynFlagV462Fn>(orig_tramp);
    g_rt462.detoured_va       = target_va;
    g_rt462.installed         = true;

    res.installed = true;
    res.hooks_ok  = 1u;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "installed 1 detour (target=v4.6.2, verify=%d, max_prefix=245B, stack_cap=256B, live_key=%d, saved_species=%d)",
        g_rt462.verify_mode ? 1 : 0, g_keys.owner ? 1 : 0, g_species.primary ? 1 : 0);
    return res;
}

void shutdown_opt_e11_dynflag_shortstr(bool process_terminating) noexcept {
    if (!process_terminating && !g_rt462.test_mode && g_rt462.installed && g_rt462.detoured_va != 0) {
        mts_uninstall_detour(g_rt462.detoured_va);
    }
    g_rt462.installed   = false;
    g_rt462.detoured_va = 0;
}

void append_opt_e11_dynflag_shortstr_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    const E11Stats s = get_opt_e11_dynflag_shortstr_stats();
    append_e11_stats_json_body(buf, buf_cap, pos, "v4.6.2", s);
}

} // namespace mts::e11
