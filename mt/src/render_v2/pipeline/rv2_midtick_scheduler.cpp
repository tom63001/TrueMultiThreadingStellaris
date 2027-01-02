#include "rv2_midtick_scheduler.h"

#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace mts::rv2 {

namespace {

inline constexpr float  kMaxFrameDtRealSec      = 0.25f;
inline constexpr float  kMinPos0InterpAlpha     = 0.05f;
inline constexpr float  kMaxPos0InitialAlpha    = 0.50f; // Preserves >=50% subtick glide headroom after heavy day-boundary ticks
inline constexpr double kMaxPos0RenderLeadAlpha = 0.35;  // Max render-begin lead fraction on heavy `pos0` prep frames

using MeshQueueLayout = ::mts::sdk::gen::win64_v462_9281::SGfxMeshQueueLayout;
using PassGroupLayout = ::mts::sdk::gen::win64_v462_9281::CPdxParticlePassGroupLayout;
using GuiLayout       = ::mts::sdk::gen::win64_v462_9281::CGuiLayout;

// 32-byte `CPdxParticlePassGroup` / `CPdxSpritePassGroup` layout (`CPdxParticlePassGroupLayout`):
//   `+0x00`: `uintptr_t tex_group` (`CPdxParticleTexGroup*`, 8 B)
//   `+0x08`: embedded 24-byte `CPdxArray` header (`SGfxMeshQueueLayout`: items @ +8, cap @ +16, count @ +20)
inline constexpr size_t kPassGroupEmbeddedArrayOffset = sizeof(std::uintptr_t);
inline constexpr size_t kPassGroupStrideBytes         = PassGroupLayout::kKnownExactSize;
static_assert(kPassGroupStrideBytes == 32u);

inline Rv2GfxMeshQueueItem80* read_queue_items_ptr(const uint8_t* q_hdr) noexcept {
    const std::uintptr_t raw = ::mts::sdk::read_field<std::uintptr_t>(q_hdr, MeshQueueLayout::kItemsOffset);
    return reinterpret_cast<Rv2GfxMeshQueueItem80*>(raw);
}

inline int32_t read_queue_capacity(const uint8_t* q_hdr) noexcept {
    return ::mts::sdk::read_field<int32_t>(q_hdr, MeshQueueLayout::kCapacityOffset);
}

inline int32_t read_queue_count(const uint8_t* q_hdr) noexcept {
    return ::mts::sdk::read_field<int32_t>(q_hdr, MeshQueueLayout::kCountOffset);
}

template <typename T>
inline void write_sdk_field(void* base, ::mts::sdk::ByteOffset off, const T& val) noexcept {
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &val, sizeof(T));
}

inline void write_queue_count(uint8_t* q_hdr, int32_t cnt) noexcept {
    write_sdk_field(q_hdr, MeshQueueLayout::kCountOffset, cnt);
}

inline uintptr_t read_pdx_array_data_ptr(const uint8_t* arr_hdr) noexcept {
    return ::mts::sdk::read_field<uintptr_t>(arr_hdr, MeshQueueLayout::kItemsOffset);
}

inline int32_t read_pdx_array_capacity(const uint8_t* arr_hdr) noexcept {
    return ::mts::sdk::read_field<int32_t>(arr_hdr, MeshQueueLayout::kCapacityOffset);
}

inline int32_t read_pdx_array_size(const uint8_t* arr_hdr) noexcept {
    return ::mts::sdk::read_field<int32_t>(arr_hdr, MeshQueueLayout::kCountOffset);
}

inline void write_pdx_array_size(uint8_t* arr_hdr, int32_t sz) noexcept {
    write_sdk_field(arr_hdr, MeshQueueLayout::kCountOffset, sz);
}

inline uintptr_t read_pass_group_def(const uint8_t* pg) noexcept {
    return ::mts::sdk::read_field<uintptr_t>(pg, PassGroupLayout::kTexGroupOffset);
}

inline uintptr_t* read_pass_group_objects_ptr(const uint8_t* pg) noexcept {
    const uintptr_t raw = read_pdx_array_data_ptr(pg + kPassGroupEmbeddedArrayOffset);
    return reinterpret_cast<uintptr_t*>(raw);
}

inline int32_t read_pass_group_objects_cap(const uint8_t* pg) noexcept {
    return read_pdx_array_capacity(pg + kPassGroupEmbeddedArrayOffset);
}

inline int32_t read_pass_group_object_count(const uint8_t* pg) noexcept {
    return read_pdx_array_size(pg + kPassGroupEmbeddedArrayOffset);
}

inline void write_pass_group_object_count(uint8_t* pg, int32_t cnt) noexcept {
    write_pdx_array_size(pg + kPassGroupEmbeddedArrayOffset, cnt);
}

inline size_t hash_obj_ptr(uintptr_t p) noexcept {
    uint64_t x = static_cast<uint64_t>(p) >> 4u;
    x ^= x >> 30u;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27u;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31u;
    return static_cast<size_t>(x);
}

} // namespace

// ============================================================================
// Rv2FallbackMeshQueueCache
// ============================================================================

uint16_t Rv2NativeHullPoses::root_lookup(uint8_t tbl, uint32_t handle) const noexcept {
    const auto& rtbl = root_tables_[tbl & 1u];
    const uint16_t rgen = table_root_gen_[tbl & 1u];
    if (rgen == 0u) return 0u;
    size_t rslot = hash_handle(handle);
    for (size_t probe = 0u; probe < kRoots; ++probe, rslot = (rslot + 1u) & (kRoots - 1u)) {
        const auto& rs = rtbl[rslot];
        if (rs.gen != rgen) return 0u;
        if (rs.handle == handle) return rs.slot_plus1;
    }
    return 0u;
}

void Rv2NativeHullPoses::root_insert(uint32_t handle, uint16_t hull_idx) noexcept {
    auto& rtbl = root_tables_[cur_tbl_];
    const uint16_t rgen = table_root_gen_[cur_tbl_];
    size_t rslot = hash_handle(handle);
    for (size_t probe = 0u; probe < kRoots; ++probe, rslot = (rslot + 1u) & (kRoots - 1u)) {
        auto& rs = rtbl[rslot];
        if (rs.gen != rgen) {
            rs = { handle, static_cast<uint16_t>(hull_idx + 1u), rgen };
            return;
        }
        if (rs.handle == handle) {
            if (rs.slot_plus1 > 0u && rs.slot_plus1 <= size_) {
                hull_tables_[cur_tbl_][rs.slot_plus1 - 1u].valid = false;
            }
            rs.slot_plus1 = static_cast<uint16_t>(hull_idx + 1u);
            return;
        }
    }
}

void Rv2NativeHullPoses::begin(uint64_t sequence, bool continuous) noexcept {
    const bool keep_prev =
        (continuous || native_) && sequence_ != 0u && sequence == sequence_ + 1u && size_ > 0u;
    if (keep_prev) {
        previous_size_ = size_;
        cur_tbl_ ^= 1u;
    } else {
        previous_size_ = 0u;
    }
    sampling_ = false;
    native_   = false;

    uint16_t next_rgen = static_cast<uint16_t>(table_root_gen_[cur_tbl_] + 1u);
    if (next_rgen == 0u) {
        root_tables_[cur_tbl_].fill({});
        next_rgen = 1u;
    }
    table_root_gen_[cur_tbl_] = next_rgen;

    ++mesh_gen_;
    if (mesh_gen_ == 0u) {
        meshes_.fill({});
        mesh_gen_ = 1u;
    }

    previous_progress_ = progress_;
    size_              = 0u;
    sequence_          = sequence;
    progress_          = 0.0f;
}

// Guarded ship updates run serially. Keep only roots previously identified as
// native shader fallbacks. A full native frame has no GPU snapshot sequence of
// its own; its live world matrix is still a valid new interpolation target.
void Rv2NativeHullPoses::start_native() noexcept {
    sampling_ = native_ = (size_ > 0u);
    previous_progress_  = progress_;
    progress_           = 0.0f;
    auto& cur = hull_tables_[cur_tbl_];
    for (uint32_t i = 0u; i < size_; ++i) {
        cur[i].sampled = false;
    }
}

void Rv2NativeHullPoses::sample(uint32_t handle, uintptr_t root, const float* target) noexcept {
    if (!sampling_ || !target) return;
    const uint16_t slot = root_lookup(cur_tbl_, handle);
    if (!slot || slot > size_) return;
    auto& h = hull_tables_[cur_tbl_][slot - 1u];
    if (!h.valid || h.sampled || h.root != root || h.handle != handle) return;
    float dist2 = 0.0f;
    for (unsigned i = 0u; i < 3u; ++i) {
        h.from[i] += previous_progress_ * (h.target[i] - h.from[i]);
        const float jump = target[i] - h.from[i];
        dist2 += jump * jump;
        h.target[i] = target[i];
    }
    h.sampled = (dist2 <= 40000.0f);
}

void Rv2NativeHullPoses::finish_native() noexcept {
    if (!sampling_) return;
    sampling_ = false;
    auto& cur = hull_tables_[cur_tbl_];
    for (uint32_t i = 0u; i < size_; ++i) {
        if (!cur[i].sampled) cur[i].valid = false;
    }
}

// Only called after native quadtree completion, on the render owner before
// drawing. The input here is a fresh native queue, never the replay cache.
uint32_t Rv2NativeHullPoses::draw_native(void* queues_base) const noexcept {
    if (!queues_base || !size_ || sampling_ || progress_ >= 1.0f) return 0u;
    uint32_t moved = 0u;
    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        auto* hdr = static_cast<uint8_t*>(queues_base) + qi * kRv2GfxMeshQueueStrideBytes;
        auto* dst = read_queue_items_ptr(hdr);
        const int32_t count = read_queue_count(hdr);
        if (!dst || count <= 0 || count > read_queue_capacity(hdr)) continue;
        for (int32_t i = 0; i < count; ++i) {
            moved += translate(sequence_, dst[i], dst[i]) ? 1u : 0u;
        }
    }
    return moved;
}

void Rv2NativeHullPoses::track(uint32_t handle, uintptr_t root, const float* target,
                               const uintptr_t* keys, size_t count) noexcept {
    if (!sequence_ || !root || !target || !keys || !count || size_ >= kHulls) return;
    for (unsigned i = 0u; i < 3u; ++i) {
        if (!std::isfinite(target[i])) return;
    }
    auto& cur = hull_tables_[cur_tbl_];
    auto& h = cur[size_];
    h.handle  = handle;
    h.root    = root;
    h.valid   = true;
    h.sampled = false;
    std::copy_n(target, 3, h.target);
    std::copy_n(target, 3, h.from);
    if (previous_size_ > 0u) {
        const uint8_t prev_tbl = cur_tbl_ ^ 1u;
        const uint16_t prev_slot = root_lookup(prev_tbl, handle);
        if (prev_slot > 0u && prev_slot <= previous_size_) {
            const auto& old = hull_tables_[prev_tbl][prev_slot - 1u];
            if (old.valid && old.handle == handle && old.root == root) {
                float dist2 = 0.0f;
                for (unsigned i = 0u; i < 3u; ++i) {
                    h.from[i] = old.from[i] + previous_progress_ * (old.target[i] - old.from[i]);
                    const float offset = target[i] - h.from[i];
                    dist2 += offset * offset;
                }
                // Same teleport cutoff as the GPU hierarchy.
                if (!(dist2 <= 40000.0f)) {
                    std::copy_n(target, 3, h.from);
                }
            }
        }
    }
    const auto index = static_cast<uint16_t>(size_++);
    root_insert(handle, index);
    for (size_t j = 0u; j < count; ++j) {
        const auto key = keys[j];
        if (!key || key == UINTPTR_MAX) continue;
        size_t slot = ((key >> 4u) ^ (key >> 17u)) & (kMeshes - 1u);
        size_t first_tomb = SIZE_MAX;
        bool placed = false;
        for (size_t probe = 0u; probe < 64u; ++probe, slot = (slot + 1u) & (kMeshes - 1u)) {
            auto& m = meshes_[slot];
            if (m.gen != mesh_gen_) {
                auto& dst = (first_tomb != SIZE_MAX) ? meshes_[first_tomb] : m;
                dst = { key, mesh_gen_, index, 0u };
                placed = true;
                break;
            }
            if (m.key == UINTPTR_MAX) {
                if (first_tomb == SIZE_MAX) first_tomb = slot;
                continue;
            }
            if (m.key == key) {
                if (m.owner != index) {
                    h.valid = false;
                    cur[m.owner].valid = false;
                }
                placed = true;
                break;
            }
        }
        if (!placed) {
            if (first_tomb != SIZE_MAX) {
                meshes_[first_tomb] = { key, mesh_gen_, index, 0u };
            } else {
                h.valid = false;
                return;
            }
        }
    }
}

void Rv2NativeHullPoses::evict_mesh(uintptr_t mesh_obj) noexcept {
    if (!mesh_obj || mesh_obj == UINTPTR_MAX || !size_) return;
    size_t slot = ((mesh_obj >> 4u) ^ (mesh_obj >> 17u)) & (kMeshes - 1u);
    for (size_t probe = 0u; probe < 64u; ++probe, slot = (slot + 1u) & (kMeshes - 1u)) {
        auto& m = meshes_[slot];
        if (m.gen != mesh_gen_) break;
        if (m.key == mesh_obj) {
            m.key = UINTPTR_MAX; // Tombstone preserves probe chain while preventing ABA match
            break;
        }
    }
}

bool Rv2FleetIconPoses::project(uint64_t scene, uint64_t sequence, uintptr_t identity,
                                uint32_t handle, float alpha, bool paused,
                                float (&position)[3]) noexcept {
    if (!identity || !sequence || handle == UINT32_MAX || !std::isfinite(alpha) ||
        !std::isfinite(position[0]) || !std::isfinite(position[1]) ||
        !std::isfinite(position[2])) return false;

    auto& e = entries_[handle % kSlots];
    const bool consecutive = e.pass + 1 == pass_ && e.scene == scene &&
        e.identity == identity && e.handle == handle && e.seq <= sequence;
    e.pass = pass_;
    if (!consecutive || sequence != e.seq ||
        std::memcmp(position, e.target, sizeof(position)) != 0) {
        float d2 = 0.0f;
        for (unsigned i = 0; i < 3; ++i) {
            const float d = position[i] - e.shown[i];
            d2 += d * d;
        }
        // Match the hull teleport threshold. Reset instead of interpolating
        // between unrelated poses on slot reuse, view changes or jumps.
        const bool reset = !consecutive || !(d2 <= 40000.0f);
        std::memcpy(e.origin, reset ? position : e.shown, sizeof(position));
        std::memcpy(e.target, position, sizeof(position));
        e.identity = identity;
        e.handle = handle;
        e.scene = scene;
        e.seq = sequence;
        e.progress = 0.0f;
        if (reset) {
            std::memcpy(e.shown, position, sizeof(position));
            return false;
        }
    }
    if (!paused) {
        e.progress = std::clamp(alpha, e.progress, 1.0f);
        for (unsigned i = 0; i < 3; ++i) {
            e.shown[i] = position[i] + (1.0f - e.progress) * (e.origin[i] - position[i]);
        }
    }
    if (std::memcmp(position, e.shown, sizeof(position)) == 0) return false;
    std::memcpy(position, e.shown, sizeof(position));
    return true;
}

float Rv2NativeHullPoses::advance(uint64_t sequence, float progress) noexcept {
    if (sequence != sequence_ || !std::isfinite(progress)) return 1.0f;
    progress_ = std::clamp(progress, progress_, 1.0f);
    return progress_;
}

bool Rv2NativeHullPoses::translate(uint64_t sequence, const Rv2GfxMeshQueueItem80& source,
                                   Rv2GfxMeshQueueItem80& draw) const noexcept {
    if (!size_ || sequence != sequence_ || !source.mesh_obj || source.mesh_obj == UINTPTR_MAX ||
        source.mesh_obj != draw.mesh_obj || source.mesh_idx != draw.mesh_idx) return false;
    const uintptr_t key = source.mesh_obj;
    const auto& cur = hull_tables_[cur_tbl_];
    size_t slot = ((key >> 4u) ^ (key >> 17u)) & (kMeshes - 1u);
    for (size_t probe = 0u; probe < 64u; ++probe, slot = (slot + 1u) & (kMeshes - 1u)) {
        const auto& m = meshes_[slot];
        if (m.gen != mesh_gen_) break;
        if (m.key != key) continue;
        const auto& h = cur[m.owner];
        if (!h.valid) return false;
        for (unsigned i = 0u; i < 3u; ++i) {
            draw.world_m[12u + i] = source.world_m[12u + i] +
                (1.0f - progress_) * (h.from[i] - h.target[i]);
        }
        return true;
    }
    return false;
}

uint32_t Rv2FallbackMeshQueueCache::interpolate_hulls(
    void* base, uint64_t sequence, const Rv2NativeHullPoses& poses) const noexcept {
    if (!base || !token_.valid || token_.snapshot_seq != sequence) return 0;
    uint32_t moved = 0;
    for (uint32_t qi = 0; qi < kRv2GfxMeshQueueCount; ++qi) {
        const auto& items = queues_[qi];
        if (items.empty()) continue;
        auto* hdr = static_cast<uint8_t*>(base) + qi * kRv2GfxMeshQueueStrideBytes;
        auto* dst = read_queue_items_ptr(hdr);
        const int32_t count = read_queue_count(hdr);
        if (!dst || count < 0 || count > read_queue_capacity(hdr) ||
            static_cast<size_t>(count) < items.size()) continue;
        dst += static_cast<size_t>(count) - items.size();
        for (size_t j = 0; j < items.size(); ++j)
            moved += poses.translate(sequence, items[j], dst[j]) ? 1u : 0u;
    }
    return moved;
}

void Rv2FallbackMeshQueueCache::invalidate() noexcept {
    for (auto& q : queues_) {
        q.clear();
    }
    token_ = {};
}

void Rv2FallbackMeshQueueCache::clear_raw_queues(void* queues_base) noexcept {
    if (!queues_base) return;
    auto* base = static_cast<uint8_t*>(queues_base);
    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        write_queue_count(base + static_cast<size_t>(qi) * kRv2GfxMeshQueueStrideBytes, 0);
    }
}

Rv2FallbackReplayToken Rv2FallbackMeshQueueCache::capture_from_raw_queues(
    const void* queues_base,
    uint64_t    scene_gen,
    uint64_t    snapshot_seq,
    int32_t     viewed_system_id) {
    invalidate();
    if (!queues_base || viewed_system_id < 0) {
        return token_;
    }

    const auto* base = static_cast<const uint8_t*>(queues_base);
    uint32_t total = 0u;
    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        const uint8_t* hdr = base + static_cast<size_t>(qi) * kRv2GfxMeshQueueStrideBytes;
        const Rv2GfxMeshQueueItem80* items = read_queue_items_ptr(hdr);
        const int32_t cap = read_queue_capacity(hdr);
        const int32_t cnt = read_queue_count(hdr);
        if (!items || cnt <= 0 || cap < cnt) {
            continue;
        }
        const auto n = static_cast<size_t>(cnt);
        queues_[qi].resize(n);
        std::memcpy(queues_[qi].data(), items, n * sizeof(Rv2GfxMeshQueueItem80));
        total += static_cast<uint32_t>(n);
    }

    token_.scene_gen        = scene_gen;
    token_.snapshot_seq     = snapshot_seq;
    token_.viewed_system_id = viewed_system_id;
    token_.total_items      = total;
    token_.valid            = true;
    return token_;
}

bool Rv2FallbackMeshQueueCache::replay_into_raw_queues(
    void*                         queues_base,
    const Rv2FallbackReplayToken& expected_token,
    uint64_t                      current_scene_gen,
    int32_t                       current_viewed_system_id) noexcept {
    if (!queues_base || !token_.valid || !expected_token.valid ||
        token_.scene_gen != current_scene_gen ||
        expected_token.scene_gen != current_scene_gen ||
        token_.viewed_system_id != current_viewed_system_id ||
        expected_token.viewed_system_id != current_viewed_system_id ||
        current_viewed_system_id < 0) {
        ++replays_rejected_;
        return false;
    }

    auto* base = static_cast<uint8_t*>(queues_base);
    // Pre-verify all 6 target queue capacities before mutating any queue count.
    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        const size_t want = queues_[qi].size();
        if (want == 0u) continue;
        const uint8_t* hdr = base + static_cast<size_t>(qi) * kRv2GfxMeshQueueStrideBytes;
        const Rv2GfxMeshQueueItem80* dst = read_queue_items_ptr(hdr);
        const int32_t cap = read_queue_capacity(hdr);
        const int32_t cur = read_queue_count(hdr);
        if (!dst || cur < 0 || cap < cur || static_cast<size_t>(cap - cur) < want) {
            ++replays_rejected_;
            return false;
        }
    }

    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        const size_t want = queues_[qi].size();
        if (want == 0u) continue;
        uint8_t* hdr = base + static_cast<size_t>(qi) * kRv2GfxMeshQueueStrideBytes;
        Rv2GfxMeshQueueItem80* dst = read_queue_items_ptr(hdr);
        const int32_t cur = read_queue_count(hdr);
        std::memcpy(dst + cur, queues_[qi].data(), want * sizeof(Rv2GfxMeshQueueItem80));
        write_queue_count(hdr, cur + static_cast<int32_t>(want));
    }

    ++replays_succeeded_;
    return true;
}

uint32_t Rv2FallbackMeshQueueCache::evict_mesh_object(uintptr_t mesh_obj) noexcept {
    if (!token_.valid || mesh_obj == 0u || token_.total_items == 0u) {
        return 0u;
    }
    uint32_t removed = 0u;
    for (auto& q : queues_) {
        size_t write_idx = 0u;
        const size_t n = q.size();
        for (size_t i = 0u; i < n; ++i) {
            if (q[i].mesh_obj == mesh_obj) {
                ++removed;
                continue;
            }
            if (write_idx != i) {
                q[write_idx] = q[i];
            }
            ++write_idx;
        }
        if (write_idx != n) {
            q.resize(write_idx);
        }
    }
    if (removed > 0u) {
        token_.total_items = (token_.total_items > removed) ? (token_.total_items - removed) : 0u;
    }
    return removed;
}

// ============================================================================
// Rv2FallbackParticlePassCache
// ============================================================================

void Rv2FallbackParticlePassCache::invalidate() noexcept {
    for (auto& p : passes_) {
        p.clear();
    }
    obj_index_.clear();
    obj_index_mask_ = 0u;
    token_          = {};
}

void Rv2FallbackParticlePassCache::index_insert(uintptr_t obj_ptr, uint32_t pass_idx) noexcept {
    if (obj_ptr == 0u || obj_index_.empty() || pass_idx >= kRv2GfxMeshQueueCount) {
        return;
    }
    const uint8_t bit = static_cast<uint8_t>(1u << pass_idx);
    size_t idx = hash_obj_ptr(obj_ptr) & obj_index_mask_;
    for (size_t probe = 0u; probe <= obj_index_mask_; ++probe) {
        HashSlot& sl = obj_index_[idx];
        if (sl.obj_ptr == 0u || sl.obj_ptr == UINTPTR_MAX) {
            sl.obj_ptr   = obj_ptr;
            sl.pass_mask = bit;
            return;
        }
        if (sl.obj_ptr == obj_ptr) {
            sl.pass_mask = static_cast<uint8_t>(sl.pass_mask | bit);
            return;
        }
        idx = (idx + 1u) & obj_index_mask_;
    }
}

uint8_t Rv2FallbackParticlePassCache::index_take(uintptr_t obj_ptr) noexcept {
    if (obj_ptr == 0u || obj_ptr == UINTPTR_MAX || obj_index_.empty()) {
        return 0u;
    }
    size_t idx = hash_obj_ptr(obj_ptr) & obj_index_mask_;
    for (size_t probe = 0u; probe <= obj_index_mask_; ++probe) {
        HashSlot& sl = obj_index_[idx];
        if (sl.obj_ptr == 0u) {
            return 0u; // Empty slot terminates probe chain in O(1)
        }
        if (sl.obj_ptr == obj_ptr) {
            const uint8_t mask = sl.pass_mask;
            sl.obj_ptr         = UINTPTR_MAX; // Tombstone preserves probe chain
            sl.pass_mask       = 0u;
            return mask;
        }
        idx = (idx + 1u) & obj_index_mask_;
    }
    return 0u;
}

void Rv2FallbackParticlePassCache::rebuild_object_index() {
    obj_index_.clear();
    obj_index_mask_ = 0u;
    if (token_.total_items == 0u) {
        return;
    }
    size_t cap = 64u;
    const size_t min_cap = static_cast<size_t>(token_.total_items) * 2u + 16u;
    while (cap < min_cap) {
        cap <<= 1u;
    }
    obj_index_.assign(cap, HashSlot{});
    obj_index_mask_ = cap - 1u;
    for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
        for (const auto& cg : passes_[pi]) {
            for (uintptr_t obj : cg.objects) {
                index_insert(obj, pi);
            }
        }
    }
}

Rv2FallbackReplayToken Rv2FallbackParticlePassCache::capture_from_raw_passes(
    const void* pass_groups_hdr_base,
    const void* pass_list_hdr_base,
    uint64_t    scene_gen,
    uint64_t    snapshot_seq,
    int32_t     viewed_system_id) {
    invalidate();
    if (!pass_groups_hdr_base || viewed_system_id < 0) {
        return token_;
    }

    const auto* grp_hdr_base  = static_cast<const uint8_t*>(pass_groups_hdr_base);
    const auto* list_hdr_base = static_cast<const uint8_t*>(pass_list_hdr_base);
    uint32_t total = 0u;

    for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
        const uint8_t* grp_hdr = grp_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
        const auto* grp_arr    = reinterpret_cast<const uint8_t*>(read_pdx_array_data_ptr(grp_hdr));
        const int32_t grp_cap  = read_pdx_array_capacity(grp_hdr);
        const int32_t grp_cnt  = read_pdx_array_size(grp_hdr);
        if (!grp_arr || grp_cnt <= 0 || grp_cap < grp_cnt || grp_cnt > 16384) {
            continue;
        }

        auto capture_one_group = [&](int32_t gidx) {
            if (gidx < 0 || gidx >= grp_cnt) return;
            const uint8_t* pg = grp_arr + static_cast<size_t>(gidx) * kPassGroupStrideBytes;
            const uintptr_t* objs = read_pass_group_objects_ptr(pg);
            const int32_t obj_cap = read_pass_group_objects_cap(pg);
            const int32_t obj_cnt = read_pass_group_object_count(pg);
            if (!objs || obj_cnt <= 0 || obj_cap < obj_cnt || obj_cnt > 131072) {
                return;
            }
            CachedPassGroup cg{};
            cg.group_idx = static_cast<int16_t>(gidx);
            cg.group_def = read_pass_group_def(pg);
            cg.objects.reserve(static_cast<size_t>(obj_cnt));
            for (int32_t oi = 0; oi < obj_cnt; ++oi) {
                if (objs[oi] != 0u) {
                    cg.objects.push_back(objs[oi]);
                }
            }
            if (!cg.objects.empty()) {
                total += static_cast<uint32_t>(cg.objects.size());
                passes_[pi].push_back(std::move(cg));
            }
        };

        if (list_hdr_base != nullptr) {
            const uint8_t* list_hdr = list_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
            const auto* list_ids    = reinterpret_cast<const int16_t*>(read_pdx_array_data_ptr(list_hdr));
            const int32_t list_cap  = read_pdx_array_capacity(list_hdr);
            const int32_t list_cnt  = read_pdx_array_size(list_hdr);
            if (!list_ids || list_cnt <= 0 || list_cap < list_cnt || list_cnt > 16384) {
                continue;
            }
            passes_[pi].reserve(static_cast<size_t>(list_cnt));
            for (int32_t li = 0; li < list_cnt; ++li) {
                capture_one_group(static_cast<int32_t>(list_ids[li]));
            }
        } else {
            for (int32_t gi = 0; gi < grp_cnt; ++gi) {
                capture_one_group(gi);
            }
        }
    }

    token_.scene_gen        = scene_gen;
    token_.snapshot_seq     = snapshot_seq;
    token_.viewed_system_id = viewed_system_id;
    token_.total_items      = total;
    token_.valid            = true;
    rebuild_object_index();
    return token_;
}

bool Rv2FallbackParticlePassCache::replay_into_raw_passes(
    void*                         pass_groups_hdr_base,
    void*                         pass_list_hdr_base,
    const Rv2FallbackReplayToken& expected_token,
    uint64_t                      current_scene_gen,
    int32_t                       current_viewed_system_id) noexcept {
    if (!pass_groups_hdr_base || !token_.valid || !expected_token.valid ||
        token_.scene_gen != current_scene_gen ||
        expected_token.scene_gen != current_scene_gen ||
        token_.viewed_system_id != current_viewed_system_id ||
        expected_token.viewed_system_id != current_viewed_system_id ||
        current_viewed_system_id < 0) {
        ++replays_rejected_;
        return false;
    }

    auto* grp_hdr_base  = static_cast<uint8_t*>(pass_groups_hdr_base);
    auto* list_hdr_base = static_cast<uint8_t*>(pass_list_hdr_base);

    // Phase 1: Atomic pre-verification across all 6 passes before writing a single byte.
    for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
        const auto& cgroups = passes_[pi];
        if (cgroups.empty()) {
            continue;
        }
        const uint8_t* grp_hdr = grp_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
        const auto* grp_arr    = reinterpret_cast<const uint8_t*>(read_pdx_array_data_ptr(grp_hdr));
        const int32_t grp_cap  = read_pdx_array_capacity(grp_hdr);
        const int32_t grp_cnt  = read_pdx_array_size(grp_hdr);
        if (!grp_arr || grp_cnt <= 0 || grp_cap < grp_cnt) {
            ++replays_rejected_;
            return false;
        }

        if (list_hdr_base != nullptr) {
            const uint8_t* list_hdr = list_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
            const auto* list_ids    = reinterpret_cast<const int16_t*>(read_pdx_array_data_ptr(list_hdr));
            const int32_t list_cap  = read_pdx_array_capacity(list_hdr);
            const int32_t list_cur  = read_pdx_array_size(list_hdr);
            // Require freshly-cleared `list_cur == 0` so replay can never duplicate entries
            if (!list_ids || list_cur != 0 || list_cap < static_cast<int32_t>(cgroups.size())) {
                ++replays_rejected_;
                return false;
            }
        }

        for (const auto& cg : cgroups) {
            if (cg.objects.empty()) continue;
            const int32_t gidx = static_cast<int32_t>(cg.group_idx);
            if (gidx < 0 || gidx >= grp_cnt) {
                ++replays_rejected_;
                return false;
            }
            const uint8_t* pg = grp_arr + static_cast<size_t>(gidx) * kPassGroupStrideBytes;
            const uintptr_t* dst_objs = read_pass_group_objects_ptr(pg);
            const int32_t obj_cap     = read_pass_group_objects_cap(pg);
            const int32_t obj_cur     = read_pass_group_object_count(pg);
            if (!dst_objs || obj_cur != 0 || obj_cap < static_cast<int32_t>(cg.objects.size()) ||
                read_pass_group_def(pg) != cg.group_def) {
                ++replays_rejected_;
                return false;
            }
        }
    }

    // Phase 2: Commit `PassList` group indices & `PassGroup` object pointers across all 6 passes.
    for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
        const auto& cgroups = passes_[pi];
        if (cgroups.empty()) {
            continue;
        }
        uint8_t* grp_hdr = grp_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
        auto* grp_arr    = reinterpret_cast<uint8_t*>(read_pdx_array_data_ptr(grp_hdr));

        int16_t* list_ids = nullptr;
        uint8_t* list_hdr = nullptr;
        int32_t  list_out = 0;
        if (list_hdr_base != nullptr) {
            list_hdr = list_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
            list_ids = reinterpret_cast<int16_t*>(read_pdx_array_data_ptr(list_hdr));
        }

        for (const auto& cg : cgroups) {
            const size_t n_obj = cg.objects.size();
            if (n_obj == 0u) continue;
            uint8_t* pg = grp_arr + static_cast<size_t>(cg.group_idx) * kPassGroupStrideBytes;
            uintptr_t* dst_objs = read_pass_group_objects_ptr(pg);
            std::memcpy(dst_objs, cg.objects.data(), n_obj * sizeof(uintptr_t));
            write_pass_group_object_count(pg, static_cast<int32_t>(n_obj));
            if (list_ids != nullptr) {
                list_ids[list_out++] = cg.group_idx;
            }
        }

        if (list_hdr != nullptr) {
            write_pdx_array_size(list_hdr, list_out);
        }
    }

    ++replays_succeeded_;
    return true;
}

void Rv2FallbackParticlePassCache::clear_raw_passes(void* pass_groups_hdr_base, void* pass_list_hdr_base) noexcept {
    if (pass_groups_hdr_base != nullptr) {
        auto* grp_hdr_base = static_cast<uint8_t*>(pass_groups_hdr_base);
        for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
            const uint8_t* grp_hdr = grp_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes;
            auto* grp_arr          = reinterpret_cast<uint8_t*>(read_pdx_array_data_ptr(grp_hdr));
            const int32_t grp_cnt  = read_pdx_array_size(grp_hdr);
            if (!grp_arr || grp_cnt <= 0 || grp_cnt > 16384) continue;
            for (int32_t gi = 0; gi < grp_cnt; ++gi) {
                write_pass_group_object_count(grp_arr + static_cast<size_t>(gi) * kPassGroupStrideBytes, 0);
            }
        }
    }
    if (pass_list_hdr_base != nullptr) {
        auto* list_hdr_base = static_cast<uint8_t*>(pass_list_hdr_base);
        for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
            write_pdx_array_size(list_hdr_base + static_cast<size_t>(pi) * kRv2GfxMeshQueueStrideBytes, 0);
        }
    }
}

uint32_t Rv2FallbackParticlePassCache::evict_object(uintptr_t sys_obj) noexcept {
    if (!token_.valid || sys_obj == 0u || sys_obj == UINTPTR_MAX || token_.total_items == 0u) {
        return 0u;
    }
    const uint8_t pass_mask = index_take(sys_obj);
    if (pass_mask == 0u) {
        return 0u; // O(1) fast reject when destroyed object is not in active viewed-system pass cache!
    }

    uint32_t removed = 0u;
    for (uint32_t pi = 0u; pi < kRv2GfxMeshQueueCount; ++pi) {
        if ((pass_mask & static_cast<uint8_t>(1u << pi)) == 0u) {
            continue;
        }
        auto& cgroups = passes_[pi];
        size_t g_write = 0u;
        for (size_t gi = 0u; gi < cgroups.size(); ++gi) {
            auto& objs = cgroups[gi].objects;
            size_t o_write = 0u;
            for (size_t oi = 0u; oi < objs.size(); ++oi) {
                if (objs[oi] == sys_obj) {
                    ++removed;
                    continue;
                }
                if (o_write != oi) {
                    objs[o_write] = objs[oi];
                }
                ++o_write;
            }
            if (o_write != objs.size()) {
                objs.resize(o_write);
            }
            // Drop emptied groups so `CPdxParticlePassList` only lists groups with >= 1 active object
            if (!objs.empty()) {
                if (g_write != gi) {
                    cgroups[g_write] = std::move(cgroups[gi]);
                }
                ++g_write;
            }
        }
        if (g_write != cgroups.size()) {
            cgroups.resize(g_write);
        }
    }

    if (removed > 0u) {
        token_.total_items = (token_.total_items > removed) ? (token_.total_items - removed) : 0u;
        objects_evicted_ += removed;
    }
    return removed;
}

// ============================================================================
// Rv2DtConservationTracker
// ============================================================================

Rv2DtConservationTracker::Rv2DtConservationTracker(double max_accum_sec) noexcept {
    reset_all(max_accum_sec);
}

void Rv2DtConservationTracker::set_enabled(bool enabled) noexcept {
    enabled_ = enabled;
    if (!enabled_) reset_accumulators();
}

void Rv2DtConservationTracker::set_max_accum_sec(double max_accum_sec) noexcept {
    max_accum_sec_ = (max_accum_sec > 1e-4) ? max_accum_sec : kRv2DefaultMaxConservedDtSec;
    if (accum_ship_dt_real_ > max_accum_sec_) accum_ship_dt_real_ = max_accum_sec_;
    if (accum_ship_dt_sim_ > max_accum_sec_) accum_ship_dt_sim_ = max_accum_sec_;
    if (accum_particle_dt_ > max_accum_sec_) accum_particle_dt_ = max_accum_sec_;
}

void Rv2DtConservationTracker::reset_accumulators() noexcept {
    if (ship_repay_due_) ++ship_time_.cancelled;
    guarded_ship_skip_ = false;
    ship_repay_due_ = false;
    if (accum_ship_dt_real_ != 0.0 || accum_ship_dt_sim_ != 0.0 || accum_particle_dt_ != 0.0) {
        ++reset_events_;
    }
    accum_ship_dt_real_           = 0.0;
    accum_ship_dt_sim_            = 0.0;
    accum_particle_dt_            = 0.0;
    last_full_deferred_particles_ = false;
}

void Rv2DtConservationTracker::reset_all(double max_accum_sec) noexcept {
    max_accum_sec_                = (max_accum_sec > 1e-4) ? max_accum_sec : kRv2DefaultMaxConservedDtSec;
    accum_ship_dt_real_           = 0.0;
    accum_ship_dt_sim_            = 0.0;
    accum_particle_dt_            = 0.0;
    ship_skips_                   = 0u;
    ship_flushes_                 = 0u;
    particle_skips_               = 0u;
    particle_flushes_             = 0u;
    clamp_events_                 = 0u;
    reset_events_                 = 0u;
    guarded_ship_skip_            = false;
    ship_repay_due_               = false;
    ship_time_                    = {};
    last_full_deferred_particles_ = false;
}

bool Rv2DtConservationTracker::filter_ship_mgr_dt(
    bool   skip_light_frame,
    bool   is_paused,
    float* io_dt_real,
    float* io_dt_sim,
    bool   guarded_light) noexcept {
    if (!enabled_) {
        return false;
    }
    if (is_paused) {
        reset_accumulators();
        if (skip_light_frame) {
            ++ship_skips_;
            return true;
        }
        if (io_dt_sim) {
            *io_dt_sim = 0.0f;
        }
        ++ship_flushes_;
        return false;
    }

    const double in_real = (io_dt_real && std::isfinite(*io_dt_real) && *io_dt_real > 0.0f)
                               ? static_cast<double>(*io_dt_real)
                               : 0.0;
    const double in_sim  = (io_dt_sim && std::isfinite(*io_dt_sim) && *io_dt_sim > 0.0f)
                               ? static_cast<double>(*io_dt_sim)
                               : 0.0;

    // In `UpdateInternal (0x00a391e8..0x00a391ee)`, `xmm1` (`io_dt_real`) is `idler->vt[+0xd8]()`
    // (speed table at 0x0259de68, 2x at Fastest `speed=4`), while `xmm2` (`io_dt_sim`) is
    // unscaled wall-clock `[idler + 0xe0]` (`~0.016..0.05s`). Scale the faster channel's hang-cap
    // proportionally to the observed speed multiplier so Fastest speed never false-clamps `dt`,
    // while equal-rate wall-clock stalls still clamp strictly at `max_accum_sec_` (`0.5s`)!
    double cap_real = max_accum_sec_;
    double cap_sim  = max_accum_sec_;
    if (in_real > in_sim * 1.05 && in_sim > 1e-5) {
        cap_real = max_accum_sec_ * std::clamp(in_real / in_sim, 1.0, 24.0);
    } else if (in_sim > in_real * 1.05 && in_real > 1e-5) {
        cap_sim = max_accum_sec_ * std::clamp(in_sim / in_real, 1.0, 24.0);
    }

    // An active parallel block forbids refreshing the ship pose. Retain at
    // most one extra step across this boundary. A single stalled input or
    // an ordinary run of skipped frames still takes the original safety path.
    const bool blocked = skip_light_frame && guarded_light;
    const bool can_split = (blocked || guarded_ship_skip_ || ship_repay_due_) &&
                           in_real <= cap_real && in_sim <= cap_sim;
    guarded_ship_skip_ = blocked;
    double real = accum_ship_dt_real_ + in_real;
    double sim  = accum_ship_dt_sim_ + in_sim;
    const double limit_real = can_split ? cap_real + cap_real : cap_real;
    const double limit_sim  = can_split ? cap_sim + cap_sim : cap_sim;
    if (real > limit_real) {
        ship_time_.lost_real += real - limit_real;
        ++ship_time_.real_clips;
        ++clamp_events_;
        real = limit_real;
    }
    if (sim > limit_sim) {
        ship_time_.lost_sim += sim - limit_sim;
        ++ship_time_.sim_clips;
        ++clamp_events_;
        sim = limit_sim;
    }
    if (skip_light_frame) {
        accum_ship_dt_real_ = real;
        accum_ship_dt_sim_  = sim;
        ++ship_skips_;
        return true;
    }

    // A full step uses the same fraction of both channels, including on a
    // speed change. Keep the remainder in double precision for the next
    // safe update. Never run the manager twice or replay native hits.
    double used_real = real;
    double used_sim  = sim;
    if (real > cap_real || sim > cap_sim) {
        const double fraction = 1.0 / std::max(real / cap_real, sim / cap_sim);
        used_real = std::min(cap_real, real * fraction);
        used_sim  = std::min(cap_sim, sim * fraction);
    }
    accum_ship_dt_real_ = real - used_real;
    accum_ship_dt_sim_ = sim - used_sim;
    if (ship_repay_due_) ++ship_time_.completed;
    ship_repay_due_ = accum_ship_dt_real_ > 0.0 || accum_ship_dt_sim_ > 0.0;
    if (ship_repay_due_) {
        ++ship_time_.split_steps;
        ship_time_.carried_real += accum_ship_dt_real_;
        ship_time_.carried_sim  += accum_ship_dt_sim_;
    }
    if (io_dt_real) *io_dt_real = static_cast<float>(used_real);
    if (io_dt_sim)  *io_dt_sim  = static_cast<float>(used_sim);
    ++ship_flushes_;
    return false;
}

bool Rv2DtConservationTracker::filter_particle_mgr_dt(
    bool    skip_light_frame,
    bool    is_paused,
    double* io_dt, bool pace_substeps) noexcept {
    if (!enabled_) {
        return false;
    }
    if (is_paused) {
        last_full_deferred_particles_ = false;
        if (accum_particle_dt_ != 0.0) {
            accum_particle_dt_ = 0.0;
            ++reset_events_;
        }
        if (skip_light_frame) {
            ++particle_skips_;
            return true;
        }
        if (io_dt) {
            *io_dt = 0.0;
        }
        ++particle_flushes_;
        return false;
    }

    const double in_dt = (io_dt && std::isfinite(*io_dt) && *io_dt > 0.0) ? *io_dt : 0.0;
    if (skip_light_frame) {
        accum_particle_dt_ += in_dt;
        if (accum_particle_dt_ > max_accum_sec_) {
            accum_particle_dt_ = max_accum_sec_;
            ++clamp_events_;
        }
        ++particle_skips_;
        return true;
    }

    last_full_deferred_particles_ = false;
    double tot_dt = in_dt + accum_particle_dt_;
    accum_particle_dt_ = 0.0;
    if (tot_dt > max_accum_sec_) {
        tot_dt = max_accum_sec_;
        ++clamp_events_;
    }
    // 0x01e93d74..0x01e93d96: max(abs((float)dt * .25f), .1f).
    // Limit a normal split to one native slice and keep the rest in double.
    // Above two steps, pay two. Above three, let the engine consume the
    // entire amount so a backlog cannot grow without bound.
    constexpr double quantum = static_cast<double>(0.1f);
    if (io_dt && pace_substeps && tot_dt > quantum && tot_dt <= 3 * quantum) {
        const double paid = (tot_dt <= (2 * quantum)) ? quantum : 2 * quantum;
        accum_particle_dt_ = tot_dt - paid;
        tot_dt = paid;
    }
    if (io_dt) {
        *io_dt = tot_dt;
    }
    ++particle_flushes_;
    return false;
}

bool Rv2DtConservationTracker::filter_particle_p1_sub_dt(
    bool   skip_light_frame,
    bool   is_paused,
    float* io_sub_dt) noexcept {
    if (!enabled_) {
        return false;
    }
    double dt_d = (io_sub_dt && std::isfinite(*io_sub_dt)) ? static_cast<double>(*io_sub_dt) : 0.0;
    const bool skip = filter_particle_mgr_dt(skip_light_frame, is_paused, &dt_d);
    if (!skip && io_sub_dt) {
        *io_sub_dt = static_cast<float>(dt_d);
    }
    return skip;
}

// ============================================================================
// Guard 3: Issue #3 CGui::HandleInput Hover / Focus Safety
// ============================================================================

Rv2GuiHoverFocusState read_raw_gui_hover_focus(const void* gui_ptr) noexcept {
    Rv2GuiHoverFocusState st{};
    if (!gui_ptr) return st;
    st.top_hovered_element = ::mts::sdk::read_field<uint64_t>(gui_ptr, GuiLayout::kTopHoveredOffset);
    st.hovered_count       = ::mts::sdk::read_field<uint32_t>(gui_ptr, GuiLayout::kHoveredCountOffset);
    st.focused_element     = ::mts::sdk::read_field<uint64_t>(gui_ptr, GuiLayout::kFocusedOffset);
    return st;
}

Rv2GuiInputAction eval_gui_handle_input_guard(
    const void* gui_ptr,
    bool        window_visible,
    bool        wants_light_skip,
    uint32_t    queued_os_events) noexcept {
    if (!gui_ptr || queued_os_events > 0u) {
        return Rv2GuiInputAction::MustRunNative;
    }
    if (!window_visible) {
        return Rv2GuiInputAction::FastSkipMinimized;
    }
    if (!wants_light_skip) {
        return Rv2GuiInputAction::MustRunNative;
    }
    const Rv2GuiHoverFocusState hf = read_raw_gui_hover_focus(gui_ptr);
    if (hf.any_active()) {
        // Issue #3 invariant: NEVER skip or zero hover/focus when any widget is hovered/focused!
        return Rv2GuiInputAction::MustRunNative;
    }
    return Rv2GuiInputAction::FastSkipVisible;
}

bool apply_gui_handle_input_guard(
    void*    gui_ptr,
    bool     window_visible,
    bool     wants_light_skip,
    uint32_t queued_os_events) noexcept {
    const Rv2GuiInputAction act = eval_gui_handle_input_guard(
        gui_ptr, window_visible, wants_light_skip, queued_os_events);
    if (act == Rv2GuiInputAction::MustRunNative) {
        return false;
    }
    if (act == Rv2GuiInputAction::FastSkipMinimized) {
        write_sdk_field(gui_ptr, GuiLayout::kTopHoveredOffset, uint64_t{0u});
        write_sdk_field(gui_ptr, GuiLayout::kHoveredCountOffset, uint32_t{0u});
    }
    // Clear transient per-frame input latch bytes only (never touches +0x180/+0x19c/+0x1f8 on visible)
    write_sdk_field(gui_ptr, GuiLayout::kHoverDirty1f0Offset, uint8_t{0u});
    write_sdk_field(gui_ptr, GuiLayout::kFocusDirty238Offset, uint8_t{0u});
    return true;
}

// ============================================================================
// Guard 4: S6R5b 4 Hz / 2 Hz Mandatory Drain Metronome
// ============================================================================

Rv2DrainMetronome::Rv2DrainMetronome(int64_t qpc_freq) noexcept {
    reset(qpc_freq);
}

void Rv2DrainMetronome::reset(int64_t qpc_freq) noexcept {
    qpc_freq_               = (qpc_freq > 0) ? qpc_freq : 10000000LL;
    min_drain_interval_qpc_ = std::max<int64_t>(1LL, qpc_freq_ / 4LL); // 4 Hz = 250 ms
    ff_drain_interval_qpc_  = std::max<int64_t>(1LL, qpc_freq_ / 2LL); // 2 Hz = 500 ms
    last_outer_render_qpc_  = 0LL;
    initialized_            = false;
    min_drains_fired_       = 0u;
    ff_drains_fired_        = 0u;
    midtick_min_skips_      = 0u;
    outer_skips_            = 0u;
}

Rv2DrainDecision Rv2DrainMetronome::evaluate(
    int64_t now_qpc,
    bool    in_midtick,
    bool    is_minimized,
    bool    should_pace_fast_forward,
    int32_t fast_hz,
    int64_t fast_pace_interval_qpc,
    uint8_t orig_allow_throttle) noexcept {
    Rv2DrainDecision out{};
    out.effective_allow_throttle = orig_allow_throttle;

    if (in_midtick) {
        if (is_minimized) {
            out.skip_render = true;
            ++midtick_min_skips_;
            return out;
        }
        if (should_pace_fast_forward && fast_hz >= 0) {
            if (fast_hz == 0 ||
                (initialized_ && (now_qpc - last_outer_render_qpc_) < fast_pace_interval_qpc)) {
                out.skip_render = true;
                return out;
            }
        }
        return out;
    }

    // Outer CInGameIdler::Render (0x00a3b140)
    if (is_minimized) {
        if (!initialized_ || (now_qpc - last_outer_render_qpc_) >= min_drain_interval_qpc_) {
            out.skip_render              = false;
            out.is_mandatory_drain_frame = true;
            out.effective_allow_throttle = 0u; // Bypass 0x00a44970 RDTSC/QPC gate
            last_outer_render_qpc_       = now_qpc;
            initialized_                 = true;
            ++min_drains_fired_;
            return out;
        }
        out.skip_render = true;
        ++outer_skips_;
        return out;
    }

    if (should_pace_fast_forward && fast_hz >= 0) {
        const int64_t interval = (fast_hz == 0) ? ff_drain_interval_qpc_ : fast_pace_interval_qpc;
        if (!initialized_ || (now_qpc - last_outer_render_qpc_) >= interval) {
            out.skip_render              = false;
            out.is_mandatory_drain_frame = (fast_hz == 0);
            if (fast_hz == 0) {
                out.effective_allow_throttle = 0u;
                ++ff_drains_fired_;
            }
            last_outer_render_qpc_ = now_qpc;
            initialized_           = true;
            return out;
        }
        out.skip_render = true;
        ++outer_skips_;
        return out;
    }

    last_outer_render_qpc_ = now_qpc;
    initialized_           = true;
    return out;
}

// ============================================================================
// Rv2MidTickScheduler
// ============================================================================

Rv2MidTickScheduler::Rv2MidTickScheduler(int64_t qpc_freq) noexcept
    : drain_metronome_(qpc_freq) {
    reset(qpc_freq);
}

void Rv2PoseClock::observe(int32_t date_ticks, int32_t subtick, double elapsed, double paid) noexcept {
    if (date_ticks < 0 || subtick < 0 || subtick > 9 || !(elapsed >= 0.0 && elapsed <= 0.5) ||
        !(paid >= 0.0 && paid <= 0.5)) {
        *this = {};
        return;
    }
    const int64_t tick = static_cast<int64_t>(date_ticks / 24) * 10 + subtick;
    if (tick_ < 0 || tick < tick_ || tick > tick_ + 1) {
        *this = {};
        tick_ = tick;
        return;
    }
    // At a transition the input from this frame closes the preceding
    // interval (9281 CInGameIdler +0x1014, code at 0x00a384a0).
    elapsed_ += elapsed;
    if (tick != tick_) {
        tick_ = tick;
        periods_[cursor_] = elapsed_;
        cursor_ = (cursor_ + 1u) % 10u;
        if (count_ < 10) ++count_;
        elapsed_ = 0;
        if (count_ == 10) {
            lag_ += 1.0;
            at_start_ += 1.0;
        }
    }
    marker_input_ = elapsed;
    if (count_ != 10 || paid == 0.0) return;
    double span = 0;
    for (double x : periods_) span += x;
    if (span <= paid || !std::isfinite(span)) {
        *this = {};
        return;
    }
    // 0x010b3710 advances the steady translating root by dt / (10*T).
    // One normal payment per tick has a fixed point (9 + 1) * .9 == 9.
    // The origin of each transition is the last pose actually shown,
    // including any unfinished part of the preceding transition.
    at_start_ += (lag_ - at_start_) * static_cast<double>(shown_);
    const double payment = paid / span;
    lag_ *= 1.0 - payment;
    // A newly visible moving group has already been smoothed by the
    // engine. The steady-state seed above cannot describe its arrival.
    // Fade the uncertainty over the two successive responses (native
    // pose, presentation) using time actually paid, never wall time.
    unobserved_ *= 1.0 - 0.5 * payment;
    if (unobserved_ < 1.e-6) unobserved_ = 0.0;
    // In steady translation the native first-order filter is one
    // time constant behind the moving target. Its endpoint already
    // represents the next subtick. The input sample is one frame old.
    // A long daily or AI update is part of the actual damping interval
    // above. For presentation, estimate a typical step without letting
    // these few longer updates slow down every following transition.
    auto recent = periods_;
    std::sort(recent.begin(), recent.end());
    const double median = (recent[4] + recent[5]) * 0.5;
    const double tick_time = std::clamp(median, span * 0.08, span * 0.12);
    // Icon culling precedes Render. Predict the next long interval
    // from its last observed duration, without inspecting game state.
    marker_period_ = tick_time;
    const double next = periods_[(cursor_ + 1u) % periods_.size()];
    next_pressure_ = std::clamp(10.0 * next / span - 1.0, 0.0, 1.0);
    const double phase = std::min(1.0, (elapsed_ + elapsed) / tick_time);
    // In regular motion the presentation clock smooths between two
    // successive lag samples. A partial or late payment can move the
    // endpoint by much less or more than one tick. Include that
    // endpoint in the rate correction to prevent alternating steps.
    const double origin_error = at_start_ - (11.0 - phase);
    // Linear interpolation over one whole tick has half a tick of
    // average phase lag. Only the unelapsed part remains at refresh.
    const double endpoint_error = lag_ - 9.0 - 0.5 * (1.0 - phase);
    // Both estimates contain the history of the same motion. Blend
    // them with unit total gain so a common error is paid once.
    // During acquisition, apply less additional delay to an already
    // deferred pose. No effect on direct payments or steady motion.
    const double catch_up = elapsed_ > 0.0 ? std::min(0.25, unobserved_) : 0.0;
    const double error = 0.75 * origin_error + 0.25 * endpoint_error + catch_up;
    const double horizon = std::max(0.4, 1.0 - phase);
    const double speed = std::clamp(1.0 + error / horizon, 0.6, 1.4);
    travel_sec_ = (at_start_ - lag_) * tick_time / speed;
    shown_ = 1.0f;
}

float Rv2PoseClock::marker_progress(float alpha) const noexcept {
    const double distance = at_start_ - lag_;
    if (!(alpha > 0.f && alpha < 1.f && marker_period_ > 0.0 && distance > 0.0)) return alpha;
    // Keep the discrete UI sample near the native moving average.
    // Allow half a step of hold and a tenth for cull-to-draw delay.
    const double u = static_cast<double>(alpha);
    const double phase = std::min(1.15, (elapsed_ + marker_input_) / marker_period_);
    const double lag_now = at_start_ - u * distance;
    const double error = lag_now - (10.6 - phase);
    // Only damp early endpoints before recurrently long intervals.
    // During acquisition, compensate for an already deferred first pose.
    const double early = std::clamp(2.0 * (10.0 - lag_), 0.0, 1.0);
    const double ready = 1.0 - std::min(1.0, 6.0 * unobserved_);
    const double hold = 0.25 * early * ready - 0.5 * std::min(0.2, unobserved_);
    const double shift = (0.2 * error - next_pressure_ * hold) / std::max(0.5, distance);
    // The bend vanishes at both endpoints. Bound its slope below
    // unity. The icon cache also enforces monotonicity across samples.
    const double bend = std::clamp(shift, -0.22, 0.22);
    return static_cast<float>(u + 4.0 * u * (1.0 - u) * bend);
}

double Rv2PoseClock::duration_scale(double interval) const noexcept {
    if (!(travel_sec_ > 0.0 && interval > 0.0)) return 1.5;
    // Leave one quarter of the smoothing estimate in the driver.
    // Hold the rate for the whole transition, even at a tick edge.
    return std::clamp(0.375 + 0.75 * travel_sec_ / interval, 0.75, 2.5);
}

int64_t Rv2MidTickScheduler::effective_cycle_est_qpc() const noexcept {
    const int64_t sample = std::max<int64_t>(1LL, active_cycle_est_qpc_ > 0 ?
        active_cycle_est_qpc_ : est_snap_cycle_qpc_);
    if (!staggered_cycle_) return sample;
    const double interval = static_cast<double>(sample) / static_cast<double>(qpc_freq_);
    return std::max<int64_t>(1, static_cast<int64_t>(
        static_cast<double>(sample) * pose_clock_.duration_scale(interval)));
}

void Rv2MidTickScheduler::reset(int64_t qpc_freq) noexcept {
    qpc_freq_                         = (qpc_freq > 0) ? qpc_freq : 10000000LL;
    est_snap_cycle_qpc_               = std::max<int64_t>(1LL, (qpc_freq_ * 30LL) / 1000LL);  // 30 ms cold-start snapshot interval (EWMA [40..450 ms])
    est_subtick_qpc_                  = std::max<int64_t>(1LL, (qpc_freq_ * 30LL) / 1000LL);  // 30 ms initial normal subtick duration estimate
    est_daytick_qpc_                  = std::max<int64_t>(1LL, (qpc_freq_ * 350LL) / 1000LL); // 350 ms initial day-boundary duration estimate (up to 1.2s)
    est_ai_subtick_qpc_               = std::max<int64_t>(1LL, (qpc_freq_ * 250LL) / 1000LL); // 250 ms initial subtick==4 AI duration estimate (up to 1.0s)
    normal_subtick_origin_qpc_        = 0LL;
    daytick_origin_qpc_               = 0LL;
    ai_subtick_origin_qpc_            = 0LL;
    active_cycle_est_qpc_             = 0LL;
    prev_snap_publish_qpc_            = 0LL;
    curr_snap_publish_qpc_            = 0LL;
    cycle_origin_qpc_                 = 0LL;
    last_frame_qpc_                   = 0LL;
    last_render_begin_qpc_            = 0LL;
    pos0_eval_qpc_                    = 0LL;
    last_seen_snap_seq_               = 0u;
    last_rendered_snap_               = 0u;
    last_cam_hash_                    = 0u;
    last_subtick_alpha_               = midtick_light_enabled_ ? kMinPos0InterpAlpha : 1.0f;
    last_rendered_alpha_              = midtick_light_enabled_ ? -1.0f : 1.0f;
    last_dt_frame_qpc_                = 0LL;
    has_active_cycle_                 = false;
    in_pos0_cycle_start_              = false;
    daytick_observed_                 = false;
    ai_subtick_observed_              = false;
    active_cycle_is_daytick_          = false;
    active_cycle_is_ai_subtick_       = false;
    pending_is_day_boundary_          = false;
    pending_is_ai_subtick_            = false;
    pending_is_intra_subtick_refresh_ = false;
    ease_late_pose_active_            = false;
    staggered_cycle_                  = false;
    pose_clock_                       = {};
    midtick_light_frames_             = 0u;
    full_frames_                      = 0u;
    fallback_cache_.invalidate();
    particle_pass_cache_.invalidate();
    sprite_pass_cache_.invalidate();
    if (attached_native_hulls_ != nullptr) {
        attached_native_hulls_->begin(0u, false);
    }
    dt_tracker_.reset_all();
    dt_tracker_.set_enabled(midtick_light_enabled_);
    drain_metronome_.reset(qpc_freq_);
}

void Rv2MidTickScheduler::set_midtick_light_enabled(bool enabled) noexcept {
    midtick_light_enabled_ = enabled;
    dt_tracker_.set_enabled(enabled);
    if (!enabled) {
        fallback_cache_.invalidate();
        particle_pass_cache_.invalidate();
        sprite_pass_cache_.invalidate();
        has_active_cycle_    = false;
        in_pos0_cycle_start_ = false;
        last_subtick_alpha_  = 1.0f;
        last_rendered_alpha_ = 1.0f;
    }
}

void Rv2MidTickScheduler::invalidate_scene_caches() noexcept {
    fallback_cache_.invalidate();
    particle_pass_cache_.invalidate();
    sprite_pass_cache_.invalidate();
    if (attached_native_hulls_ != nullptr) {
        attached_native_hulls_->begin(0u, false);
    }
    dt_tracker_.reset_accumulators();
    est_snap_cycle_qpc_               = std::max<int64_t>(1LL, (qpc_freq_ * 30LL) / 1000LL);
    est_daytick_qpc_                  = std::max<int64_t>(1LL, (qpc_freq_ * 350LL) / 1000LL);
    est_ai_subtick_qpc_               = std::max<int64_t>(1LL, (qpc_freq_ * 250LL) / 1000LL);
    normal_subtick_origin_qpc_        = 0LL;
    daytick_origin_qpc_               = 0LL;
    ai_subtick_origin_qpc_            = 0LL;
    active_cycle_est_qpc_             = 0LL;
    prev_snap_publish_qpc_            = 0LL;
    curr_snap_publish_qpc_            = 0LL;
    cycle_origin_qpc_                 = 0LL;
    last_render_begin_qpc_            = 0LL;
    pos0_eval_qpc_                    = 0LL;
    last_seen_snap_seq_               = 0u;
    last_rendered_snap_               = 0u;
    last_subtick_alpha_               = midtick_light_enabled_ ? kMinPos0InterpAlpha : 1.0f;
    last_rendered_alpha_              = midtick_light_enabled_ ? -1.0f : 1.0f;
    last_dt_frame_qpc_                = 0LL;
    has_active_cycle_                 = false;
    in_pos0_cycle_start_              = false;
    daytick_observed_                 = false;
    ai_subtick_observed_              = false;
    active_cycle_is_daytick_          = false;
    active_cycle_is_ai_subtick_       = false;
    pending_is_day_boundary_          = false;
    pending_is_ai_subtick_            = false;
    pending_is_intra_subtick_refresh_ = false;
    ease_late_pose_active_            = false;
    staggered_cycle_                  = false;
    pose_clock_                       = {};
}

void Rv2MidTickScheduler::on_snapshot_observed(
    uint64_t snapshot_seq,
    int64_t  publish_qpc,
    bool     is_day_boundary,
    bool     is_ai_subtick,
    bool     is_intra_subtick_refresh) noexcept
{
    if (snapshot_seq == 0u || snapshot_seq <= last_seen_snap_seq_) {
        return;
    }
    if (is_day_boundary) {
        is_ai_subtick = false;
    }
    if (curr_snap_publish_qpc_ > 0LL && publish_qpc > curr_snap_publish_qpc_) {
        const int64_t delta_qpc = publish_qpc - curr_snap_publish_qpc_;
        const uint64_t seq_step = snapshot_seq - last_seen_snap_seq_;
        const int64_t per_snap  = delta_qpc / static_cast<int64_t>(seq_step > 0u ? seq_step : 1u);

        // 1. Unified snapshot-to-snapshot publish interval EWMA (`[40 ms .. 450 ms]`) driving `alpha`:
        //    Because `ship_pose_cap_s` refreshes `st == 0` and `st == 4` at the same ~150-195 ms
        //    cadence as normal subticks, `alpha` MUST divide by the actual inter-snapshot period
        //    rather than the full 780 ms / 500 ms subtick duration (eliminating 4x spring-coiling!).
        const int64_t min_snap     = std::max<int64_t>(1LL, (qpc_freq_ * 40LL) / 1000LL);
        const int64_t max_snap     = std::max<int64_t>(min_snap, (qpc_freq_ * 450LL) / 1000LL);
        const int64_t clamped_snap = std::clamp(per_snap, min_snap, max_snap);
        est_snap_cycle_qpc_        = (est_snap_cycle_qpc_ * 3LL + clamped_snap) / 4LL;

        // 2. True per-subtick duration EWMAs (`est_daytick_qpc_`, `est_ai_subtick_qpc_`, `est_subtick_qpc_`),
        //    finalized ONLY on genuine subtick transitions (`!is_intra_subtick_refresh`) so `subtick == 9`
        //    pose-cap sizing (`estimated_subtick_qpc()`) sees full subtick duration without refresh shrinkage!
        if (!is_intra_subtick_refresh) {
            if (active_cycle_is_daytick_) {
                if (!is_day_boundary) {
                    const int64_t origin_qpc = (daytick_origin_qpc_ > 0LL && publish_qpc > daytick_origin_qpc_)
                        ? daytick_origin_qpc_
                        : curr_snap_publish_qpc_;
                    const int64_t day_delta = publish_qpc - origin_qpc;
                    const int64_t min_day   = std::max<int64_t>(est_subtick_qpc_, qpc_freq_ / 20LL);
                    const int64_t max_day   = (qpc_freq_ * 12LL) / 10LL; // 1.2 s cap
                    const int64_t clamped   = std::clamp(day_delta, min_day, max_day);
                    if (!daytick_observed_) {
                        est_daytick_qpc_  = clamped;
                        daytick_observed_ = true;
                    } else {
                        est_daytick_qpc_ = (est_daytick_qpc_ * 3LL + clamped) / 4LL;
                    }
                }
            } else if (active_cycle_is_ai_subtick_) {
                if (!is_ai_subtick) {
                    const int64_t origin_qpc = (ai_subtick_origin_qpc_ > 0LL && publish_qpc > ai_subtick_origin_qpc_)
                        ? ai_subtick_origin_qpc_
                        : curr_snap_publish_qpc_;
                    const int64_t ai_delta = publish_qpc - origin_qpc;
                    const int64_t min_ai   = std::max<int64_t>(est_subtick_qpc_, qpc_freq_ / 20LL);
                    const int64_t max_ai   = qpc_freq_; // 1.0 s cap
                    const int64_t clamped  = std::clamp(ai_delta, min_ai, max_ai);
                    if (!ai_subtick_observed_) {
                        est_ai_subtick_qpc_  = clamped;
                        ai_subtick_observed_ = true;
                    } else {
                        est_ai_subtick_qpc_ = (est_ai_subtick_qpc_ * 3LL + clamped) / 4LL;
                    }
                }
            } else {
                const int64_t sub_delta =
                    (normal_subtick_origin_qpc_ > 0LL && publish_qpc > normal_subtick_origin_qpc_ && seq_step == 1u)
                        ? (publish_qpc - normal_subtick_origin_qpc_)
                        : per_snap;
                const int64_t min_est = std::max<int64_t>(1LL, qpc_freq_ / 200LL); // 5 ms floor
                const int64_t max_est = qpc_freq_ / 2LL;                           // 500 ms cap
                const int64_t clamped = std::clamp(sub_delta, min_est, max_est);
                est_subtick_qpc_      = (est_subtick_qpc_ * 3LL + clamped) / 4LL;
            }
        }
    }

    if (is_day_boundary) {
        active_cycle_is_ai_subtick_ = false;
        ai_subtick_origin_qpc_      = 0LL;
        normal_subtick_origin_qpc_  = 0LL;
        if (!active_cycle_is_daytick_) {
            active_cycle_is_daytick_ = true;
            daytick_origin_qpc_      = publish_qpc;
        }
    } else if (is_ai_subtick) {
        active_cycle_is_daytick_   = false;
        daytick_origin_qpc_        = 0LL;
        normal_subtick_origin_qpc_ = 0LL;
        if (!active_cycle_is_ai_subtick_) {
            active_cycle_is_ai_subtick_ = true;
            ai_subtick_origin_qpc_      = publish_qpc;
        }
    } else {
        active_cycle_is_daytick_    = false;
        active_cycle_is_ai_subtick_ = false;
        daytick_origin_qpc_         = 0LL;
        ai_subtick_origin_qpc_      = 0LL;
        if (!is_intra_subtick_refresh || normal_subtick_origin_qpc_ == 0LL) {
            normal_subtick_origin_qpc_ = publish_qpc;
        }
    }
    active_cycle_est_qpc_ = std::max<int64_t>(1LL, est_snap_cycle_qpc_);

    prev_snap_publish_qpc_ = curr_snap_publish_qpc_;
    curr_snap_publish_qpc_ = publish_qpc;
    last_seen_snap_seq_    = snapshot_seq;

    // Seed initial cycle origin if observed prior to any `compute_frame_step` call
    if (midtick_light_enabled_ && !has_active_cycle_ && last_frame_qpc_ == 0LL && publish_qpc > 0LL) {
        cycle_origin_qpc_   = publish_qpc;
        last_subtick_alpha_ = kMinPos0InterpAlpha;
        has_active_cycle_   = true;
    }
}

float Rv2MidTickScheduler::notify_pos0_snapshot_published(
    uint64_t snapshot_seq,
    int64_t  publish_qpc,
    bool     is_day_boundary,
    bool     is_ai_subtick) noexcept
{
    const bool eff_day           = is_day_boundary || pending_is_day_boundary_;
    const bool eff_ai            = !eff_day && (is_ai_subtick || pending_is_ai_subtick_);
    const bool eff_intra_refresh = pending_is_intra_subtick_refresh_;
    pending_is_day_boundary_          = false;
    pending_is_ai_subtick_            = false;
    pending_is_intra_subtick_refresh_ = false;
    on_snapshot_observed(snapshot_seq, publish_qpc, eff_day, eff_ai, eff_intra_refresh);
    if (snapshot_seq > 0u) {
        last_rendered_snap_ = snapshot_seq;
    }
    if (!midtick_light_enabled_) {
        if (publish_qpc > last_frame_qpc_) {
            last_frame_qpc_ = publish_qpc;
        }
        has_active_cycle_    = false;
        in_pos0_cycle_start_ = false;
        last_subtick_alpha_  = 1.0f;
        last_rendered_alpha_ = 1.0f;
        return 1.0f;
    }

    const int64_t eff_est_qpc  = effective_cycle_est_qpc();
    const int64_t min_lead_qpc = std::max<int64_t>(1LL, (eff_est_qpc * 5LL) / 100LL);
    const int64_t max_pos0_lead_qpc = std::max<int64_t>(
        min_lead_qpc,
        static_cast<int64_t>(static_cast<double>(eff_est_qpc) * kMaxPos0RenderLeadAlpha));
    const int64_t anchor_now = std::max<int64_t>(last_frame_qpc_, publish_qpc);
    if (anchor_now > last_frame_qpc_) {
        last_frame_qpc_ = anchor_now;
    }

    int64_t lead_qpc = 0LL;
    if (last_render_begin_qpc_ > 0LL && anchor_now > last_render_begin_qpc_) {
        lead_qpc = std::clamp<int64_t>(anchor_now - last_render_begin_qpc_, min_lead_qpc, max_pos0_lead_qpc);
    } else if (last_dt_frame_qpc_ > 0LL) {
        const int64_t prep_so_far = (pos0_eval_qpc_ > 0LL && anchor_now > pos0_eval_qpc_)
            ? (anchor_now - pos0_eval_qpc_)
            : 0LL;
        lead_qpc = std::clamp<int64_t>(last_dt_frame_qpc_ + prep_so_far, min_lead_qpc, max_pos0_lead_qpc);
    } else if (in_pos0_cycle_start_ && anchor_now > cycle_origin_qpc_) {
        lead_qpc = std::clamp<int64_t>(anchor_now - cycle_origin_qpc_, min_lead_qpc, max_pos0_lead_qpc);
    } else {
        const int64_t nom_qpc = std::min<int64_t>(qpc_freq_ / 60LL, eff_est_qpc / 4LL);
        lead_qpc = std::clamp<int64_t>(nom_qpc, min_lead_qpc, max_pos0_lead_qpc);
    }

    cycle_origin_qpc_    = anchor_now - lead_qpc;
    has_active_cycle_    = true;
    in_pos0_cycle_start_ = true;
    const double frac    = static_cast<double>(lead_qpc) / static_cast<double>(eff_est_qpc);
    const float alpha    = static_cast<float>(
        std::clamp(frac, static_cast<double>(kMinPos0InterpAlpha), kMaxPos0RenderLeadAlpha));
    last_subtick_alpha_  = alpha;
    last_rendered_alpha_ = alpha;
    return alpha;
}

void Rv2MidTickScheduler::notify_render_begin_qpc(int64_t render_now_qpc) noexcept {
    if (render_now_qpc > last_render_begin_qpc_) {
        last_render_begin_qpc_ = render_now_qpc;
    }
}

float Rv2MidTickScheduler::sample_pose(int64_t render_now_qpc, bool is_paused, int64_t* anchor) const noexcept {
    const int64_t prev_render_qpc = last_render_begin_qpc_;
    const int64_t dt_render_qpc =
        (prev_render_qpc > 0LL && render_now_qpc > prev_render_qpc)
            ? (render_now_qpc - prev_render_qpc)
            : 0LL;
    if (!midtick_light_enabled_) return 1.0f;
    if (is_paused) return last_rendered_alpha_ >= 0.0f ? last_rendered_alpha_ : 1.0f;

    const int64_t eff_est_qpc  = effective_cycle_est_qpc();
    const int64_t min_lead_qpc = std::max<int64_t>(1LL, (eff_est_qpc * 5LL) / 100LL);

    if (in_pos0_cycle_start_ || !has_active_cycle_) {
        const int64_t max_pos0_lead_qpc = std::max<int64_t>(
            min_lead_qpc,
            static_cast<int64_t>(static_cast<double>(eff_est_qpc) * kMaxPos0RenderLeadAlpha));
        int64_t lead_qpc = 0LL;
        if (dt_render_qpc > 0LL) {
            lead_qpc = std::clamp<int64_t>(dt_render_qpc, min_lead_qpc, max_pos0_lead_qpc);
        } else {
            const int64_t prep_qpc = (pos0_eval_qpc_ > 0LL && render_now_qpc > pos0_eval_qpc_)
                ? (render_now_qpc - pos0_eval_qpc_)
                : 0LL;
            const int64_t cand_qpc = last_dt_frame_qpc_ + prep_qpc;
            if (cand_qpc > 0LL) {
                lead_qpc = std::clamp<int64_t>(cand_qpc, min_lead_qpc, max_pos0_lead_qpc);
            } else if (curr_snap_publish_qpc_ > 0LL && render_now_qpc > curr_snap_publish_qpc_) {
                lead_qpc = std::clamp<int64_t>(
                    render_now_qpc - curr_snap_publish_qpc_, min_lead_qpc, max_pos0_lead_qpc);
            } else {
                const int64_t nom_qpc = std::min<int64_t>(qpc_freq_ / 60LL, eff_est_qpc / 4LL);
                lead_qpc = std::clamp<int64_t>(nom_qpc, min_lead_qpc, max_pos0_lead_qpc);
            }
        }
        if (anchor) *anchor = render_now_qpc - lead_qpc;
        const double frac    = static_cast<double>(lead_qpc) / static_cast<double>(eff_est_qpc);
        const float alpha    = static_cast<float>(
            std::clamp(frac, static_cast<double>(kMinPos0InterpAlpha), kMaxPos0RenderLeadAlpha));
        return alpha;
    }

    const int64_t elapsed = (render_now_qpc > cycle_origin_qpc_)
        ? (render_now_qpc - cycle_origin_qpc_)
        : 0LL;
    const double frac = static_cast<double>(elapsed) / static_cast<double>(eff_est_qpc);
    double phase = frac;
    if (ease_late_pose_active_ && frac > 0.70) {
        const double remaining = std::max(0.0, 1.30 - frac);
        phase = 1.0 - (remaining * remaining) / 1.20;
    }
    const float raw_alpha = static_cast<float>(
        std::clamp(phase, static_cast<double>(kMinPos0InterpAlpha), 1.0));
    return std::max(last_subtick_alpha_, raw_alpha);
}

float Rv2MidTickScheduler::refresh_alpha_at_render_begin(int64_t render_now_qpc, bool is_paused) noexcept {
    int64_t anchor = cycle_origin_qpc_;
    const float alpha = sample_pose(render_now_qpc, is_paused, &anchor);
    notify_render_begin_qpc(render_now_qpc);
    in_pos0_cycle_start_ = false;
    if (!midtick_light_enabled_) {
        has_active_cycle_ = false;
        last_subtick_alpha_ = 1.0f;
    } else if (!is_paused) {
        cycle_origin_qpc_ = anchor;
        has_active_cycle_ = true;
        last_subtick_alpha_ = alpha;
        pose_clock_.presented(alpha);
    }
    last_rendered_alpha_ = alpha;
    return alpha;
}

bool Rv2MidTickScheduler::eval_midtick_light_gate(const Rv2MidTickGateInput& in) noexcept {
    if (!in.rv2_enable || !in.rv2_pipeline || !in.rv2_midtick_light || in.fallback_tripped) {
        return false;
    }
    if (in.is_mandatory_drain) {
        return false; // S6R5b 4Hz minimized / 2Hz fast_hz==0 drain frames must run full drain
    }
    if (in.num_players > 1) {
        return false; // Single-player only
    }
    if (in.viewed_system_id < 0 || in.idler_exiting != 0u) {
        return false; // Must be inside 3D system view and not exiting
    }
    if (!in.has_completed_snap ||
        in.snapshot_scene_gen != in.current_scene_gen ||
        in.snapshot_viewed_sys != in.viewed_system_id) {
        return false; // Must hold a valid matching snapshot & fallback queues for the current system
    }
    // Accept EITHER genuine MidTickRender (`b_outer_loop == 0` with both engine midtick flags set)
    // OR V2.1 same-subtick `b_outer_loop == 1` outer-loop deduplication when `(date_ticks, subtick)`
    // already completed a full snapshot & fallback queue capture!
    const bool is_true_midtick =
        (in.b_outer_loop == 0u && in.midtick_flag_a != 0u && in.midtick_flag_b != 0u);
    const bool is_same_subtick_outer_dedup =
        (in.b_outer_loop != 0u && in.same_subtick_or_paused);
    if (!is_true_midtick && !is_same_subtick_outer_dedup) {
        return false;
    }
    return true;
}

Rv2InterpolationStep Rv2MidTickScheduler::compute_frame_step(
    const Rv2MidTickGateInput& gate_in,
    int64_t                    now_qpc,
    uint64_t                   latest_snapshot_seq,
    int64_t                    latest_publish_qpc,
    uint64_t                   camera_view_hash) noexcept {
    const int64_t prev_frame_qpc = last_frame_qpc_;
    const bool is_intra_refresh = gate_in.same_subtick_or_paused && (gate_in.is_paused == 0u);
    on_snapshot_observed(
        latest_snapshot_seq,
        latest_publish_qpc,
        gate_in.is_day_boundary,
        gate_in.is_ai_subtick,
        is_intra_refresh);

    Rv2InterpolationStep step{};
    step.use_midtick_light = midtick_light_enabled_ && eval_midtick_light_gate(gate_in);
    ease_late_pose_active_ = gate_in.ease_late_pose;
    if (!step.use_midtick_light) {
        // A refresh within this subtick still belongs to the same delayed
        // pose. Keep its phase rate instead of accelerating at the refresh.
        staggered_cycle_ = gate_in.ease_late_pose && !gate_in.is_paused &&
            (gate_in.staggered_refresh || (is_intra_refresh && staggered_cycle_));
        pending_is_day_boundary_          = gate_in.is_day_boundary;
        pending_is_ai_subtick_            = !gate_in.is_day_boundary && gate_in.is_ai_subtick;
        pending_is_intra_subtick_refresh_ = is_intra_refresh;
        pos0_eval_qpc_                    = now_qpc;
    }

    float dt_real = 0.0f;
    int64_t dt_frame_qpc = 0LL;
    if (prev_frame_qpc > 0LL && now_qpc > prev_frame_qpc) {
        dt_frame_qpc = now_qpc - prev_frame_qpc;
        const double raw_s = static_cast<double>(dt_frame_qpc) / static_cast<double>(qpc_freq_);
        dt_real = static_cast<float>(std::clamp(raw_s, 0.0, static_cast<double>(kMaxFrameDtRealSec)));
    }
    if (now_qpc > last_frame_qpc_) {
        last_frame_qpc_ = now_qpc;
    }
    last_dt_frame_qpc_ = dt_frame_qpc;
    step.dt_real       = dt_real;

    if (!midtick_light_enabled_) {
        // V2.2 Uniform Every-Frame Full-Advancement Mode (`MTS_RV2_MIDTICK_LIGHT=0`):
        // Every rendered frame (both MidTickRender and outer CGameIdler::Idle) executes a fresh
        // `CShipGraphicsManager::Update(dt_real, dt_sim)`, so `curr_pos / curr_quat` is the exact
        // ground-truth pose for this render timestamp. Pin `alpha = 1.0f` for zero 1-frame phase
        // lag and strict `1T == 16T` pause/single-step parity.
        step.alpha = 1.0f;
        if (gate_in.is_paused != 0u) {
            step.dt_sim        = 0.0f;
            step.camera_flags |= kRv2CamFlagPaused;
            if (dt_frame_qpc > 0LL && curr_snap_publish_qpc_ > 0LL) {
                curr_snap_publish_qpc_ += dt_frame_qpc;
            }
        } else {
            step.dt_sim = dt_real;
        }
        has_active_cycle_    = false;
        in_pos0_cycle_start_ = false;
        last_subtick_alpha_  = 1.0f;
        ++full_frames_;

        const bool snap_changed = (latest_snapshot_seq != last_rendered_snap_);
        const bool cam_changed  = (camera_view_hash != 0u && camera_view_hash != last_cam_hash_);
        step.unique_content     = (snap_changed || cam_changed || step.dt_sim > 0.0f) ? 1u : 0u;
        if (latest_snapshot_seq > 0u) {
            last_rendered_snap_ = latest_snapshot_seq;
        }
        last_cam_hash_       = camera_view_hash;
        last_rendered_alpha_ = 1.0f;
        return step;
    }

    if (gate_in.is_paused != 0u) {
        // V2.1 C0 Pause Invariant: freeze current interpolation `alpha` (`dt_sim = 0.0f`)
        // with ZERO phase snap/twitch, and shift BOTH `cycle_origin_qpc_` and `curr_snap_publish_qpc_`
        // forward by `dt_frame_qpc` so paused wall-clock neither jumps phase on unpause nor
        // pollutes `est_subtick_qpc_` / `est_daytick_qpc_` EWMA on the next subtick!
        step.dt_sim        = 0.0f;
        step.camera_flags |= kRv2CamFlagPaused;
        step.alpha         = (last_rendered_alpha_ >= 0.0f) ? last_rendered_alpha_ : 1.0f;
        if (dt_frame_qpc > 0LL) {
            if (has_active_cycle_) {
                cycle_origin_qpc_ += dt_frame_qpc;
            }
            if (curr_snap_publish_qpc_ > 0LL) {
                curr_snap_publish_qpc_ += dt_frame_qpc;
            }
            if (normal_subtick_origin_qpc_ > 0LL) {
                normal_subtick_origin_qpc_ += dt_frame_qpc;
            }
            if (daytick_origin_qpc_ > 0LL) {
                daytick_origin_qpc_ += dt_frame_qpc;
            }
            if (ai_subtick_origin_qpc_ > 0LL) {
                ai_subtick_origin_qpc_ += dt_frame_qpc;
            }
        }
        in_pos0_cycle_start_ = false;
        dt_tracker_.reset_accumulators();
    } else {
        step.dt_sim = dt_real;

        const bool snap_advanced =
            (latest_snapshot_seq > 0u && last_rendered_snap_ > 0u &&
             latest_snapshot_seq != last_rendered_snap_);
        const bool is_new_subtick_pos0 =
            (!step.use_midtick_light && !gate_in.same_subtick_or_paused) || snap_advanced;

        if (is_new_subtick_pos0 || !has_active_cycle_) {
            if (!step.use_midtick_light && !snap_advanced) {
                active_cycle_est_qpc_ = std::max<int64_t>(1LL, est_snap_cycle_qpc_);
            }
            const int64_t eff_est_qpc  = effective_cycle_est_qpc();
            const int64_t min_lead_qpc = std::max<int64_t>(1LL, (eff_est_qpc * 5LL) / 100LL);
            const int64_t max_pos0_lead_qpc = std::max<int64_t>(
                min_lead_qpc,
                static_cast<int64_t>(static_cast<double>(eff_est_qpc) * static_cast<double>(kMaxPos0InitialAlpha)));
            int64_t lead_qpc = 0LL;
            if (dt_frame_qpc > 0LL) {
                lead_qpc = std::clamp<int64_t>(dt_frame_qpc, min_lead_qpc, max_pos0_lead_qpc);
            } else if (snap_advanced && latest_publish_qpc > 0LL && now_qpc > latest_publish_qpc) {
                lead_qpc = std::clamp<int64_t>(now_qpc - latest_publish_qpc, min_lead_qpc, max_pos0_lead_qpc);
            } else {
                const int64_t nom_qpc = std::min<int64_t>(qpc_freq_ / 60LL, eff_est_qpc / 4LL);
                lead_qpc = std::clamp<int64_t>(nom_qpc, min_lead_qpc, max_pos0_lead_qpc);
            }
            cycle_origin_qpc_    = now_qpc - lead_qpc;
            has_active_cycle_    = true;
            in_pos0_cycle_start_ = true;
            const double frac    = static_cast<double>(lead_qpc) / static_cast<double>(eff_est_qpc);
            step.alpha           = static_cast<float>(
                std::clamp(frac, static_cast<double>(kMinPos0InterpAlpha), static_cast<double>(kMaxPos0InitialAlpha)));
            last_subtick_alpha_  = step.alpha;
        } else {
            const int64_t eff_est_qpc = effective_cycle_est_qpc();
            in_pos0_cycle_start_  = false;
            const int64_t elapsed = (now_qpc > cycle_origin_qpc_) ? (now_qpc - cycle_origin_qpc_) : 0LL;
            const double frac     = static_cast<double>(elapsed) / static_cast<double>(eff_est_qpc);
            // Allow for a late next snapshot without extrapolating. Match the
            // linear slope at 70% and come to rest at 130% of the estimate.
            double phase = frac;
            if (gate_in.ease_late_pose && frac > 0.70) {
                const double remaining = std::max(0.0, 1.30 - frac);
                phase = 1.0 - (remaining * remaining) / 1.20;
            }
            const float raw_alpha = static_cast<float>(
                std::clamp(phase, static_cast<double>(kMinPos0InterpAlpha), 1.0));
            // Enforce strict monotonicity within the subtick cycle even if EWMA estimate widens
            step.alpha          = std::max(last_subtick_alpha_, raw_alpha);
            last_subtick_alpha_ = step.alpha;
        }
    }

    if (step.use_midtick_light) {
        step.camera_flags |= kRv2CamFlagMidTickInterp;
        ++midtick_light_frames_;
    } else {
        ++full_frames_;
    }

    const bool snap_changed  = (latest_snapshot_seq != last_rendered_snap_);
    const bool cam_changed   = (camera_view_hash != 0u && camera_view_hash != last_cam_hash_);
    const bool alpha_changed = (std::fabs(step.alpha - last_rendered_alpha_) > 1e-4f);
    step.unique_content = (snap_changed || cam_changed || alpha_changed || step.dt_sim > 0.0f) ? 1u : 0u;

    if (latest_snapshot_seq > 0u) {
        last_rendered_snap_ = latest_snapshot_seq;
    }
    last_cam_hash_       = camera_view_hash;
    last_rendered_alpha_ = step.alpha;
    return step;
}

} // namespace mts::rv2
