// Appended to the selected AI translation unit in a private test copy only.
// The GS:[58h] expression is the only input replaced in the consumer bodies.

namespace tls_fixture {
#ifdef MTS_4D_V462
namespace impl = mts;
constexpr size_t template_size = 0x106b8;
constexpr size_t index_rva = 0x334f560;
constexpr size_t global_rva = 0x339a030;
constexpr size_t flags_off = 0x10620;
constexpr size_t switch_off = 0x10624;
#else
namespace impl = mts::v314;
constexpr size_t template_size = 504;
constexpr size_t index_rva = 0x2aefd20;
constexpr size_t global_rva = 0x2c16e28;
constexpr size_t flags_off = 0x178;
constexpr size_t switch_off = 0x17c;
#endif

static_assert(switch_off + 1 <= template_size && flags_off + 4 <= template_size);
constexpr uint32_t test_index = 0x103u; // distinguish a byte-sized load from a PE DWORD

int failures = 0;
void require(bool ok, const char* label) {
    if (!ok) {
        std::printf("[FAIL] 4D %s\n", label);
        ++failures;
    }
}

struct ThreadState {
    std::vector<uint8_t> block = std::vector<uint8_t>(template_size, 0x5au);
    uintptr_t slots[test_index + 1]{};
    unsigned calls = 0;
    bool nested = false;
    uint8_t expected = 0;
    uint32_t expected_flags = 0;
    uint32_t& flags() { return *reinterpret_cast<uint32_t*>(block.data() + flags_off); }
    uint8_t& enabled() { return block[switch_off]; }
};
thread_local ThreadState state;

void __fastcall original(void* ctx, void* range) {
    ++state.calls;
    require(ctx == &state && range == state.slots, "forwarded ctx and range");
    require(state.enabled() == state.expected && state.flags() == state.expected_flags,
            "binding visible during original");
    if (state.nested && state.calls == 1) {
        impl::detour_diplo_parallel_chunk(ctx, range);
        require(state.enabled() == 1, "inner return preserves outer binding");
        // The parent is paused until join. The child must use its own block.
        std::thread child([] {
            state.slots[test_index] = reinterpret_cast<uintptr_t>(state.block.data());
            fixture_slots = state.slots;
            state.flags() = state.expected_flags = 0x99u;
            state.enabled() = 0;
            state.expected = 1;
#ifdef MTS_4D_V462
            state.block[0x10630] = 1;
            state.block[0x10648] = 0;
            require(!impl::is_interactive_midtick_main_thread(impl::g_ai.exe_base), "worker status");
#endif
            impl::detour_diplo_parallel_chunk(&state, state.slots);
            require(state.calls == 1 && state.enabled() == 0 && state.flags() == 0x99u, "worker restore");
        });
        child.join();
        require(state.enabled() == 1 && state.flags() == state.expected_flags, "parent isolated");
    }
}

struct ChunkExit {};

void __fastcall throwing_original(void* ctx, void* range) {
    if (state.nested && state.calls == 0) {
        ++state.calls;
        try {
            impl::detour_diplo_parallel_chunk(ctx, range);
        } catch (const ChunkExit&) {
            require(state.enabled() == 1, "inner unwind preserves outer binding");
            throw;
        }
    }
    original(ctx, range);
    throw ChunkExit{};
}

void chunk(uint32_t flags, uint8_t before, uint8_t during, uint8_t after,
           uint32_t final_flags, bool nested = false, bool unwind = false) {
    state.flags() = flags;
    state.enabled() = before;
    state.expected = during;
    state.expected_flags = final_flags;
    state.calls = 0;
    state.nested = nested;
    auto expected = state.block;
    std::memcpy(expected.data() + flags_off, &final_flags, sizeof(final_flags));
    expected[switch_off] = after;
    if (unwind) {
        impl::g_ai.orig_diplo_chunk = &throwing_original;
        bool caught = false;
        try {
            impl::detour_diplo_parallel_chunk(&state, state.slots);
        } catch (const ChunkExit&) {
            caught = true;
        }
        require(caught, "original exception propagated");
        impl::g_ai.orig_diplo_chunk = &original;
    } else {
        impl::detour_diplo_parallel_chunk(&state, state.slots);
    }
    require(state.calls == (nested ? 2u : 1u), "exact original count");
    require(expected == state.block, unwind ? "unwind restore" : "persistent initialization and temporary byte restore");
}

int exercise() {
    std::vector<uint8_t> image(global_rva + 0x2000);
    const auto base = reinterpret_cast<uintptr_t>(image.data());
    impl::g_ai.exe_base = base;
    impl::g_ai.orig_diplo_chunk = &original;
    auto& index = *reinterpret_cast<uint32_t*>(base + index_rva);
    auto& global = *reinterpret_cast<void**>(base + global_rva);
    index = test_index;
    std::vector<uint8_t> decoy(template_size, 0u);
    state.slots[0] = reinterpret_cast<uintptr_t>(decoy.data());
    const auto block = reinterpret_cast<uintptr_t>(state.block.data());
    state.slots[test_index] = block;
    fixture_slots = state.slots;
#ifdef MTS_4D_V462
    std::vector<uint8_t> app(0xb00);
    *reinterpret_cast<uint8_t**>(base + 0x335a3d8) = app.data();
    image[0x339b400] = 1;
    *reinterpret_cast<int32_t*>(base + 0x2a35844) = 1;
    auto main = [&](bool expected) {
        const auto previous = state.block;
        require(impl::is_interactive_midtick_main_thread(base) == expected, "main thread read");
        require(previous == state.block, "read-only main check");
    };
    state.block[0x10630] = 1;
    state.block[0x10648] = 1;
    main(false);
    app[0x5d0] = 1;
    main(true);
    app[0xaf0] = 1;
    main(false);
    app[0xaf0] = 0;
    state.block[0x10630] = 0xfe;
    main(false);
    state.block[0x10630] = 1;
    state.block[0x10648] = 0; // adjacent bytes remain nonzero
    main(false);
    state.block[0x10648] = 0x80;
    main(true);
    fixture_slots = nullptr;
    main(false);
    fixture_slots = state.slots;
    state.slots[test_index] = 0;
    main(false);
    state.slots[test_index] = block;
#endif
    chunk(0x80, 0, 0, 0, 0x80); // no global cache
    chunk(0x80, 0, 0, 0, 0x80, false, true);
    global = &state;
    fixture_slots = nullptr;
    chunk(0x80, 0, 0, 0, 0x80);
    fixture_slots = state.slots;
    state.slots[test_index] = 0;
    chunk(0x80, 0, 0, 0, 0x80);
    state.slots[test_index] = block;
    chunk(0xabc00080, 1, 1, 0, 0xabc00081, true);
    chunk(0xabc00081, 1, 1, 1, 0xabc00081);
    chunk(0xabc00081, 0, 1, 0, 0xabc00081);
    chunk(0xabc00080, 1, 1, 0, 0xabc00081, false, true); // first use
    chunk(0xabc00081, 1, 1, 1, 0xabc00081, false, true); // inherited binding
    chunk(0xabc00081, 0, 1, 0, 0xabc00081, true, true);  // unwind through both frames
    chunk(state.flags(), state.enabled(), 1, 0, 0xabc00081); // reuse the same thread
    require(decoy == std::vector<uint8_t>(template_size), "untouched decoy slot");
    index = 0; // native direct-slot sample, including b9c5 /GA
    state.slots[0] = block;
    state.slots[test_index] = 0;
    chunk(0, 0, 1, 0, 1);
    chunk(0, 0, 1, 0, 1, false, true);
    impl::g_ai.orig_diplo_chunk = nullptr;
    impl::g_ai.exe_base = 0;
    fixture_slots = nullptr;
    std::printf("4D PE fixture failures=%d\n", failures);
    return failures;
}
} // namespace tls_fixture
