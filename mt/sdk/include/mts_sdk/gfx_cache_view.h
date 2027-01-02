#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mts::sdk {

// Clear the engine's shadow bindings after restoring the GPU state.
// The caller supplies the target layout and the restored IA topology.
template <typename SGfxLayoutT>
void rv2_invalidate_sgfx_cache_t(void* sgfx_context, uint32_t restored_ia_topology) noexcept {
    if (!sgfx_context) return;
    static_assert(SGfxLayoutT::kCurrentShaderProgCanWrite);
    static_assert(SGfxLayoutT::kCurrentBlendStateCanWrite);
    static_assert(SGfxLayoutT::kCurrentDepthStencilStateCanWrite);
    static_assert(SGfxLayoutT::kCurrentRasterizerStateCanWrite);
    static_assert(SGfxLayoutT::kCurrentTopologyCanWrite);
    static_assert(SGfxLayoutT::kPsSrvCacheBaseCanWrite);
    static_assert(SGfxLayoutT::kPsSamplerCacheBaseCanWrite);
    static_assert(SGfxLayoutT::kVsSrvCacheBaseCanWrite);
    static_assert(SGfxLayoutT::kVsSamplerCacheBaseCanWrite);

    auto write_val = [](void* base, auto byte_off, auto val) noexcept {
        std::memcpy(static_cast<uint8_t*>(base) + byte_off.bytes(), &val, sizeof(val));
    };
    auto clear_ptr_slot = [](void* base, auto base_off, size_t idx) noexcept {
        const std::uintptr_t zero = 0u;
        std::memcpy(
            static_cast<uint8_t*>(base) + base_off.bytes() + idx * sizeof(std::uintptr_t),
            &zero,
            sizeof(zero));
    };

    write_val(sgfx_context, SGfxLayoutT::kCurrentShaderProgOffset, typename SGfxLayoutT::CurrentShaderProgValueType{0u});
    write_val(sgfx_context, SGfxLayoutT::kCurrentBlendStateOffset, typename SGfxLayoutT::CurrentBlendStateValueType{0u});
    write_val(sgfx_context, SGfxLayoutT::kCurrentDepthStencilStateOffset, typename SGfxLayoutT::CurrentDepthStencilStateValueType{0u});
    write_val(sgfx_context, SGfxLayoutT::kCurrentRasterizerStateOffset, typename SGfxLayoutT::CurrentRasterizerStateValueType{0u});
    write_val(sgfx_context, SGfxLayoutT::kCurrentTopologyOffset, static_cast<typename SGfxLayoutT::CurrentTopologyValueType>(restored_ia_topology));

    for (size_t i = 0u; i < 16u; ++i) {
        clear_ptr_slot(sgfx_context, SGfxLayoutT::kPsSrvCacheBaseOffset, i);
        clear_ptr_slot(sgfx_context, SGfxLayoutT::kPsSamplerCacheBaseOffset, i);
        clear_ptr_slot(sgfx_context, SGfxLayoutT::kVsSrvCacheBaseOffset, i);
        clear_ptr_slot(sgfx_context, SGfxLayoutT::kVsSamplerCacheBaseOffset, i);
    }
}

} // namespace mts::sdk
