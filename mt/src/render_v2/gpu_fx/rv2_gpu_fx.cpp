#include "rv2_gpu_fx.h"
#include "rv2_gpu_fx_shaders_dxbc.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace mts::rv2::gpu_fx {

namespace {

constexpr uint32_t kCullNone          = 1u;  // D3D11_CULL_NONE = 1
constexpr uint32_t kParticleBaseBytes = 32u; // sizeof(Rv2GpuParticleBase) in HLSL

inline void unbind_cs_all(com::Rv2ID3D11DeviceContext* ctx) noexcept {
    com::Rv2ID3D11UnorderedAccessView* null_uavs[4]{};
    com::Rv2ID3D11ShaderResourceView*  null_srvs[17]{};
    ctx->lpVtbl->CSSetUnorderedAccessViews(ctx, 0u, 4u, null_uavs, nullptr);
    ctx->lpVtbl->CSSetShaderResources(ctx, 0u, 17u, null_srvs);
    ctx->lpVtbl->CSSetShader(ctx, nullptr, nullptr, 0u);
}

inline void unbind_cs_uavs(com::Rv2ID3D11DeviceContext* ctx) noexcept {
    com::Rv2ID3D11UnorderedAccessView* null_uavs[4]{};
    ctx->lpVtbl->CSSetUnorderedAccessViews(ctx, 0u, 4u, null_uavs, nullptr);
}

inline void unbind_vs_ps_particle_srvs(com::Rv2ID3D11DeviceContext* ctx) noexcept {
    com::Rv2ID3D11ShaderResourceView* null_vs_srvs[6]{};
    com::Rv2ID3D11ShaderResourceView* null_ps_srvs[1]{};
    ctx->lpVtbl->VSSetShaderResources(ctx, 0u, 6u, null_vs_srvs);
    ctx->lpVtbl->PSSetShaderResources(ctx, 0u, 1u, null_ps_srvs);
}

} // namespace

// ============================================================================
// Rv2EmitterDrainTracker — Deterministic O(1) Per-Emitter Drain & Alive Count
// ============================================================================

Rv2EmitterDrainTracker::Rv2EmitterDrainTracker(uint32_t max_emitters) {
    resize_clear(max_emitters, 0u);
}

void Rv2EmitterDrainTracker::resize_clear(uint32_t max_emitters, uint64_t scene_gen) {
    const uint32_t cap = (max_emitters > 0u) ? max_emitters : kDefaultMaxEmitters;
    emitters_.assign(cap, EmitterEntry{});
    active_scene_gen_   = scene_gen;
    total_active_alive_ = 0u;
    for (auto& e : emitters_) {
        e.scene_gen = scene_gen;
    }
}

void Rv2EmitterDrainTracker::reset_all(uint64_t new_scene_gen) noexcept {
    active_scene_gen_   = new_scene_gen;
    total_active_alive_ = 0u;
    for (auto& e : emitters_) {
        e.local_clock_s   = 0.0;
        e.latest_expiry_s = 0.0;
        e.scene_gen       = new_scene_gen;
        e.logical_alive   = 0u;
        e.head            = 0u;
        e.size            = 0u;
    }
}

void Rv2EmitterDrainTracker::reset_emitter(uint32_t emitter_slot) noexcept {
    if (emitter_slot >= emitters_.size()) return;
    auto& e = emitters_[emitter_slot];
    if (total_active_alive_ >= e.logical_alive) {
        total_active_alive_ -= e.logical_alive;
    } else {
        total_active_alive_ = 0u;
    }
    e.local_clock_s   = 0.0;
    e.latest_expiry_s = 0.0;
    e.scene_gen       = active_scene_gen_;
    e.logical_alive   = 0u;
    e.head            = 0u;
    e.size            = 0u;
}

uint32_t Rv2EmitterDrainTracker::advance_before_spawn(uint32_t emitter_slot, float dt_eff) noexcept {
    if (emitter_slot >= emitters_.size()) return 0u;
    auto& e = emitters_[emitter_slot];

    // Pause (`dt_eff <= 0`) freezes emitter local clock so zero particles expire
    if (!(dt_eff > 0.0f)) {
        return e.logical_alive;
    }

    e.local_clock_s += static_cast<double>(dt_eff);
    const double eps = 1e-7;

    // Fast exact drain check against latest_expiry_s
    if (e.logical_alive > 0u && (e.local_clock_s + eps) >= e.latest_expiry_s) {
        if (total_active_alive_ >= e.logical_alive) {
            total_active_alive_ -= e.logical_alive;
        } else {
            total_active_alive_ = 0u;
        }
        e.logical_alive = 0u;
        e.head          = 0u;
        e.size          = 0u;
        return 0u;
    }

    // Pop expired cohorts from fixed 64-slot circular ring in O(1) bounded steps
    uint32_t expired_sum = 0u;
    while (e.size > 0u) {
        const Cohort& front = e.ring[e.head];
        if ((e.local_clock_s + eps) >= front.expiry_clock_s) {
            expired_sum += front.count;
            e.head = static_cast<uint16_t>((e.head + 1u) % kCohortRingSlots);
            --e.size;
        } else {
            break;
        }
    }

    if (expired_sum > 0u) {
        const uint32_t prev_alive = e.logical_alive;
        uint32_t next_alive = (expired_sum < prev_alive) ? (prev_alive - expired_sum) : 0u;
        // Guarantee non-zero alive count while local_clock_s < latest_expiry_s
        if (next_alive == 0u && (e.local_clock_s + eps) < e.latest_expiry_s) {
            next_alive = 1u;
        }
        const uint32_t delta = prev_alive - next_alive;
        if (total_active_alive_ >= delta) {
            total_active_alive_ -= delta;
        } else {
            total_active_alive_ = 0u;
        }
        e.logical_alive = next_alive;
    }

    return e.logical_alive;
}

uint32_t Rv2EmitterDrainTracker::record_spawn(
    uint32_t emitter_slot, float max_lifetime_s, uint32_t count) noexcept {
    if (emitter_slot >= emitters_.size()) return 0u;
    auto& e = emitters_[emitter_slot];
    if (count == 0u || !(max_lifetime_s > 0.0f)) {
        return e.logical_alive;
    }

    const double expiry = e.local_clock_s + static_cast<double>(max_lifetime_s);
    if (expiry > e.latest_expiry_s) {
        e.latest_expiry_s = expiry;
    }

    // Merge into tail cohort if expiry matches closely or if all 64 slots are occupied
    if (e.size > 0u) {
        const uint16_t tail_idx = static_cast<uint16_t>((e.head + e.size - 1u) % kCohortRingSlots);
        Cohort& tail = e.ring[tail_idx];
        if (e.size == kCohortRingSlots || std::abs(tail.expiry_clock_s - expiry) <= 1e-4) {
            if (expiry > tail.expiry_clock_s) {
                tail.expiry_clock_s = expiry;
            }
            tail.count += count;
            e.logical_alive += count;
            total_active_alive_ += count;
            return e.logical_alive;
        }
    }

    const uint16_t push_idx = static_cast<uint16_t>((e.head + e.size) % kCohortRingSlots);
    e.ring[push_idx] = Cohort{expiry, count};
    ++e.size;
    e.logical_alive += count;
    total_active_alive_ += count;
    return e.logical_alive;
}

uint32_t Rv2EmitterDrainTracker::logical_alive(uint32_t emitter_slot) const noexcept {
    return (emitter_slot < emitters_.size()) ? emitters_[emitter_slot].logical_alive : 0u;
}

double Rv2EmitterDrainTracker::emitter_clock(uint32_t emitter_slot) const noexcept {
    return (emitter_slot < emitters_.size()) ? emitters_[emitter_slot].local_clock_s : 0.0;
}

double Rv2EmitterDrainTracker::latest_expiry(uint32_t emitter_slot) const noexcept {
    return (emitter_slot < emitters_.size()) ? emitters_[emitter_slot].latest_expiry_s : 0.0;
}

bool Rv2EmitterDrainTracker::is_emitter_drained(
    uint32_t emitter_slot, bool emission_finished) const noexcept {
    if (!emission_finished) return false;
    return logical_alive(emitter_slot) == 0u;
}

bool Rv2EmitterDrainTracker::can_reclaim_system(
    const uint32_t* emitter_slots, size_t slot_count, bool all_emission_finished) const noexcept {
    if (!all_emission_finished) return false;
    if (!emitter_slots || slot_count == 0u) return true;
    for (size_t i = 0u; i < slot_count; ++i) {
        if (logical_alive(emitter_slots[i]) != 0u) {
            return false;
        }
    }
    return true;
}

// ============================================================================
// Rv2GpuFxEngine — Buffer & Resource Allocation Helpers
// ============================================================================

bool Rv2GpuFxEngine::create_structured_buffer(
    uint32_t count, uint32_t stride, bool gpu_writable, bool cpu_dynamic, GpuBuffer& out) noexcept {
    out.reset();
    if (!device_ || count == 0u || stride == 0u) return false;

    com::Rv2BufferDesc bd{};
    bd.ByteWidth           = count * stride;
    bd.Usage               = cpu_dynamic ? com::d3d::kUsageDynamic : com::d3d::kUsageDefault;
    bd.BindFlags           = com::d3d::kBindShaderResource |
                             (gpu_writable ? com::d3d::kBindUnorderedAccess : 0u);
    bd.CPUAccessFlags      = cpu_dynamic ? com::d3d::kCpuAccessWrite : 0u;
    bd.MiscFlags           = com::d3d::kMiscBufferStructured;
    bd.StructureByteStride = stride;

    if (FAILED(device_->lpVtbl->CreateBuffer(device_.get(), &bd, nullptr, out.buf.put()))) {
        out.reset();
        return false;
    }

    com::Rv2SrvDesc sd{};
    sd.Format              = com::d3d::kFmtUnknown;
    sd.ViewDimension       = com::d3d::kSrvDimBuffer;
    sd.Buffer.FirstElement = 0u;
    sd.Buffer.NumElements  = count;
    if (FAILED(device_->lpVtbl->CreateShaderResourceView(
            device_.get(), out.buf.get(), &sd, out.srv.put()))) {
        out.reset();
        return false;
    }

    if (gpu_writable) {
        com::Rv2UavDesc ud{};
        ud.Format              = com::d3d::kFmtUnknown;
        ud.ViewDimension       = com::d3d::kUavDimBuffer;
        ud.Buffer.FirstElement = 0u;
        ud.Buffer.NumElements  = count;
        ud.Buffer.Flags        = 0u;
        if (FAILED(device_->lpVtbl->CreateUnorderedAccessView(
                device_.get(), out.buf.get(), &ud, out.uav.put()))) {
            out.reset();
            return false;
        }
    }
    return true;
}

bool Rv2GpuFxEngine::create_raw_indirect_buffer(
    uint32_t byte_width, const void* init_bytes, GpuBuffer& out) noexcept {
    out.reset();
    if (!device_ || byte_width == 0u || (byte_width & 3u) != 0u) return false;

    com::Rv2BufferDesc bd{};
    bd.ByteWidth           = byte_width;
    bd.Usage               = com::d3d::kUsageDefault;
    bd.BindFlags           = com::d3d::kBindShaderResource | com::d3d::kBindUnorderedAccess;
    bd.CPUAccessFlags      = 0u;
    bd.MiscFlags           = com::d3d::kMiscDrawIndirectArgs | com::d3d::kMiscBufferAllowRawViews;
    bd.StructureByteStride = 0u;

    com::Rv2SubresourceData init_data{};
    init_data.pSysMem = init_bytes;
    const com::Rv2SubresourceData* p_init = init_bytes ? &init_data : nullptr;

    if (FAILED(device_->lpVtbl->CreateBuffer(device_.get(), &bd, p_init, out.buf.put()))) {
        out.reset();
        return false;
    }

    const uint32_t num_u32 = byte_width >> 2u;

    com::Rv2SrvDesc sd{};
    sd.Format                = com::d3d::kFmtR32Typeless;
    sd.ViewDimension         = com::d3d::kSrvDimBufferEx;
    sd.BufferEx.FirstElement = 0u;
    sd.BufferEx.NumElements  = num_u32;
    sd.BufferEx.Flags        = com::d3d::kBufferExSrvFlagRaw;
    if (FAILED(device_->lpVtbl->CreateShaderResourceView(
            device_.get(), out.buf.get(), &sd, out.srv.put()))) {
        out.reset();
        return false;
    }

    com::Rv2UavDesc ud{};
    ud.Format              = com::d3d::kFmtR32Typeless;
    ud.ViewDimension       = com::d3d::kUavDimBuffer;
    ud.Buffer.FirstElement = 0u;
    ud.Buffer.NumElements  = num_u32;
    ud.Buffer.Flags        = com::d3d::kBufferUavFlagRaw;
    if (FAILED(device_->lpVtbl->CreateUnorderedAccessView(
            device_.get(), out.buf.get(), &ud, out.uav.put()))) {
        out.reset();
        return false;
    }
    return true;
}

bool Rv2GpuFxEngine::create_immutable_pass_cb(
    uint32_t p0, uint32_t p1, uint32_t p2, uint32_t p3,
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>& out) noexcept {
    out.reset();
    if (!device_) return false;

    const uint32_t words[4] = {p0, p1, p2, p3};
    com::Rv2BufferDesc bd{};
    bd.ByteWidth      = sizeof(words);
    bd.Usage          = com::d3d::kUsageImmutable;
    bd.BindFlags      = com::d3d::kBindConstantBuffer;
    bd.CPUAccessFlags = 0u;

    com::Rv2SubresourceData init{};
    init.pSysMem = words;
    return SUCCEEDED(device_->lpVtbl->CreateBuffer(device_.get(), &bd, &init, out.put()));
}

bool Rv2GpuFxEngine::upload_default_buffer_prefix(
    com::Rv2ID3D11DeviceContext* ctx,
    com::Rv2ID3D11Buffer* buf,
    const void* src,
    size_t byte_count,
    bool is_constant_buffer) noexcept {
    if (!ctx || !buf) return false;
    if (byte_count == 0u) return true;
    if (!src) return false;

    if (is_constant_buffer) {
        ctx->lpVtbl->UpdateSubresource(ctx, buf, 0u, nullptr, src, 0u, 0u);
    } else {
        com::Rv2Box box{0u, 0u, 0u, static_cast<uint32_t>(byte_count), 1u, 1u};
        ctx->lpVtbl->UpdateSubresource(ctx, buf, 0u, &box, src, 0u, 0u);
    }
    return true;
}

bool Rv2GpuFxEngine::flush_dirty_def_luts(com::Rv2ID3D11DeviceContext* ctx) noexcept {
    if (dirty_lut_lo_ > dirty_lut_hi_ || def_lut_bound_ == 0u) {
        return true;
    }
    if (!ctx || !def_luts_.buf || def_luts_cpu_.size() < def_lut_bound_) {
        return false;
    }
    const uint32_t lo = std::min(dirty_lut_lo_, def_lut_bound_ - 1u);
    const uint32_t hi = std::min(dirty_lut_hi_, def_lut_bound_ - 1u);
    if (lo <= hi) {
        com::Rv2Box box{
            static_cast<uint32_t>(lo * sizeof(Rv2GpuEmitterDefLut)),
            0u,
            0u,
            static_cast<uint32_t>((hi + 1u) * sizeof(Rv2GpuEmitterDefLut)),
            1u,
            1u
        };
        ctx->lpVtbl->UpdateSubresource(ctx, def_luts_.buf.get(), 0u, &box, &def_luts_cpu_[lo], 0u, 0u);
        ++stats_.def_lut_uploads;
    }
    dirty_lut_lo_ = 0xFFFFFFFFu;
    dirty_lut_hi_ = 0u;
    stats_.active_def_luts = def_lut_bound_;
    return true;
}

bool Rv2GpuFxEngine::check_device_healthy() noexcept {
    if (!device_) return false;
    const HRESULT hr = device_->lpVtbl->GetDeviceRemovedReason(device_.get());
    if (FAILED(hr)) {
        if (fallback_latch_) {
            fallback_latch_->trip(Rv2FallbackReason::DeviceLostOrReset);
        }
        return false;
    }
    return true;
}

void Rv2GpuFxEngine::clear_cpu_occupancy(uint64_t new_scene_gen) noexcept {
    active_scene_gen_         = new_scene_gen;
    sim_clock_s_              = 0.0;
    cpu_live_upper_bound_     = 0u;
    pending_gpu_clear_        = 1u;
    uploaded_emitter_bound_   = 0u;
    persistent_emitter_bound_ = 0u;
    prev_pos_needs_sync_      = false;
    trail_vertex_count_       = 0u;
    active_group_mask_        = {0u, 0u, 0u, 0u};
    group_live_counts_.fill(0u);
    global_cohorts_.clear();
    std::fill(emitter_stage_.begin(), emitter_stage_.end(), Rv2GpuEmitterParams{});
    std::fill(emitter_prev_cpu_.begin(), emitter_prev_cpu_.end(), EmitterPrevRecord{});
    drain_tracker_.reset_all(new_scene_gen);
    stats_.cpu_live_upper_bound = 0u;
}

void Rv2GpuFxEngine::expire_cpu_cohorts(double now_s) noexcept {
    if (global_cohorts_.empty()) return;
    size_t write_pos = 0u;
    for (size_t i = 0u; i < global_cohorts_.size(); ++i) {
        const GlobalCohort& c = global_cohorts_[i];
        if (now_s >= c.expiry_s) {
            cpu_live_upper_bound_ = (c.count < cpu_live_upper_bound_)
                                        ? (cpu_live_upper_bound_ - c.count)
                                        : 0u;
            const uint16_t g = c.group_id;
            if (g < kMaxBlendGroups) {
                group_live_counts_[g] = (c.count < group_live_counts_[g])
                                            ? (group_live_counts_[g] - c.count)
                                            : 0u;
                if (group_live_counts_[g] == 0u) {
                    active_group_mask_[g >> 6u] &= ~(1ULL << (g & 63u));
                }
            }
        } else {
            global_cohorts_[write_pos++] = c;
        }
    }
    global_cohorts_.resize(write_pos);
}

void Rv2GpuFxEngine::mark_group_active(uint16_t g, uint32_t add_count) noexcept {
    const uint16_t clamped = (g < kMaxBlendGroups) ? g : static_cast<uint16_t>(kMaxBlendGroups - 1u);
    group_live_counts_[clamped] += add_count;
    active_group_mask_[clamped >> 6u] |= (1ULL << (clamped & 63u));
}

void Rv2GpuFxEngine::release_all_gpu_resources() noexcept {
    if (imm_ctx_) {
        unbind_cs_all(imm_ctx_.get());
        unbind_vs_ps_particle_srvs(imm_ctx_.get());
        com::Rv2ID3D11SamplerState* null_smp = nullptr;
        imm_ctx_->lpVtbl->PSSetSamplers(imm_ctx_.get(), 0u, 1u, &null_smp);
    }

    trail_verts_.reset();
    def_luts_.reset();
    emitter_prev_pos_.reset();
    emitters_.reset();
    spawn_work_items_.reset();
    spawn_events_.reset();

    instanced_draw_args_.reset();
    indexed_draw_args_.reset();
    group_bounds_.reset();
    radix_block_offsets_.reset();
    radix_block_sums_.reset();
    radix_offsets_.reset();
    radix_hist_.reset();
    group_survive_offsets_.reset();
    group_survive_counts_.reset();

    for (int i = 0; i < 2; ++i) {
        dispatch_args_[i].reset();
        counters_[i].reset();
        keys_[i].reset();
        base_[i].reset();
        pool_[i].reset();
    }

    for (auto& cb : draw_merged_cbs_) cb.reset();
    for (auto& mode_arr : draw_group_cbs_) {
        for (auto& cb : mode_arr) cb.reset();
    }
    for (auto& cb : radix_pass_cbs_) cb.reset();
    for (auto& cb : spawn_pass_cbs_) cb.reset();

    frame_cb_.reset();
    quad_ib_.reset();
    rs_no_cull_.reset();
    depth_disabled_.reset();
    depth_read_no_write_.reset();
    for (auto& bs : blend_states_) bs.reset();

    ps_trail_.reset();
    vs_trail_.reset();
    ps_particle_.reset();
    vs_particle_.reset();

    cs_finalize_draw_args_.reset();
    cs_find_group_bounds_.reset();
    cs_radix_scatter_.reset();
    cs_radix_scan_blocks_.reset();
    cs_radix_prefix_scan_.reset();
    cs_radix_hist_.reset();
    cs_spawn_.reset();
    cs_physics_compact_.reset();
    cs_prefix_scan_groups_.reset();
    cs_compact_count_.reset();

    imm_ctx_.reset();
    device_.reset();
    initialized_ = false;
}

// ============================================================================
// Rv2GpuFxEngine — Lifecycle, Initialization & Device Reset
// ============================================================================

bool Rv2GpuFxEngine::init(
    com::Rv2ID3D11Device* device,
    const Rv2Config& cfg,
    Rv2FallbackLatch* fallback_latch) noexcept {
    shutdown();
    fallback_latch_ = fallback_latch;
    cfg_            = cfg;

    if (!device) {
        if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    if (device->lpVtbl->GetFeatureLevel(device) < com::d3d::kFeatureLevel11_0) {
        if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::UnsupportedShader);
        return false;
    }

    particle_capacity_    = std::clamp(cfg.max_particles, kMinSupportedParticles, kMaxSupportedParticles);
    max_spawn_events_     = std::clamp(cfg.max_spawn_events, 1024u, 262144u);
    max_spawn_work_items_ = std::min(particle_capacity_, std::max(max_spawn_events_, 262144u));
    max_emitters_         = std::clamp(cfg.max_emitters, 256u, 65536u);
    max_tiles_            = (particle_capacity_ + 1023u) >> 10u;

    device_.add_ref_from(device);
    device_->lpVtbl->GetImmediateContext(device_.get(), imm_ctx_.put());
    if (!imm_ctx_ || !check_device_healthy()) {
        release_all_gpu_resources();
        return false;
    }

    // Default blend group table: 0=Alpha, 1=Additive, 2=Premult, 3..255=Alpha
    for (uint32_t g = 0u; g < kMaxBlendGroups; ++g) {
        blend_groups_[g] = Rv2BlendGroupConfig{};
        if (g == 1u)      blend_groups_[g].blend_mode = kRv2BlendAdditive;
        else if (g == 2u) blend_groups_[g].blend_mode = kRv2BlendPremult;
        else              blend_groups_[g].blend_mode = kRv2BlendAlpha;
    }

    // 1. Create all precompiled embedded DXBC shaders
    const bool shaders_ok =
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_CompactCount, cs_compact_count_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_PrefixScanGroups, cs_prefix_scan_groups_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_PhysicsCompact, cs_physics_compact_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_Spawn, cs_spawn_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_RadixHistogram, cs_radix_hist_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_RadixPrefixScan, cs_radix_prefix_scan_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_RadixScanBlocks, cs_radix_scan_blocks_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_RadixScatter, cs_radix_scatter_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_FindGroupBounds, cs_find_group_bounds_)) &&
        SUCCEEDED(com::create_compute_shader(device_.get(), dxbc::kView_CS_FinalizeDrawArgs, cs_finalize_draw_args_)) &&
        SUCCEEDED(com::create_vertex_shader(device_.get(), dxbc::kView_VS_ParticleBillboard, vs_particle_)) &&
        SUCCEEDED(com::create_pixel_shader(device_.get(), dxbc::kView_PS_ParticleBillboard, ps_particle_)) &&
        SUCCEEDED(com::create_vertex_shader(device_.get(), dxbc::kView_VS_TrailRibbon, vs_trail_)) &&
        SUCCEEDED(com::create_pixel_shader(device_.get(), dxbc::kView_PS_TrailRibbon, ps_trail_));

    if (!shaders_ok) {
        if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::UnsupportedShader);
        release_all_gpu_resources();
        return false;
    }

    // 2. Create Alpha, Additive, and Premultiplied BlendStates + DepthStencilStates + NoCull RS
    {
        com::Rv2BlendDesc bd{};
        bd.RenderTarget[0].BlendEnable           = 1;
        bd.RenderTarget[0].SrcBlend              = com::d3d::kBlendSrcAlpha;
        bd.RenderTarget[0].DestBlend             = com::d3d::kBlendInvSrcAlpha;
        bd.RenderTarget[0].BlendOp               = com::d3d::kBlendOpAdd;
        bd.RenderTarget[0].SrcBlendAlpha         = com::d3d::kBlendOne;
        bd.RenderTarget[0].DestBlendAlpha        = com::d3d::kBlendInvSrcAlpha;
        bd.RenderTarget[0].BlendOpAlpha          = com::d3d::kBlendOpAdd;
        bd.RenderTarget[0].RenderTargetWriteMask = static_cast<uint8_t>(com::d3d::kColorWriteAll);
        if (FAILED(device_->lpVtbl->CreateBlendState(device_.get(), &bd, blend_states_[kRv2BlendAlpha].put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        bd.RenderTarget[0].SrcBlend       = com::d3d::kBlendSrcAlpha;
        bd.RenderTarget[0].DestBlend      = com::d3d::kBlendOne;
        bd.RenderTarget[0].SrcBlendAlpha  = com::d3d::kBlendZero;
        bd.RenderTarget[0].DestBlendAlpha = com::d3d::kBlendOne;
        if (FAILED(device_->lpVtbl->CreateBlendState(device_.get(), &bd, blend_states_[kRv2BlendAdditive].put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        bd.RenderTarget[0].SrcBlend       = com::d3d::kBlendOne;
        bd.RenderTarget[0].DestBlend      = com::d3d::kBlendInvSrcAlpha;
        bd.RenderTarget[0].SrcBlendAlpha  = com::d3d::kBlendOne;
        bd.RenderTarget[0].DestBlendAlpha = com::d3d::kBlendInvSrcAlpha;
        if (FAILED(device_->lpVtbl->CreateBlendState(device_.get(), &bd, blend_states_[kRv2BlendPremult].put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        com::Rv2DepthStencilDesc dsd{};
        dsd.DepthEnable    = 1;
        dsd.DepthWriteMask = com::d3d::kDepthWriteZero;
        dsd.DepthFunc      = com::d3d::kCompLessEqual;
        dsd.StencilEnable  = 0;
        if (FAILED(device_->lpVtbl->CreateDepthStencilState(device_.get(), &dsd, depth_read_no_write_.put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        dsd.DepthEnable = 0;
        if (FAILED(device_->lpVtbl->CreateDepthStencilState(device_.get(), &dsd, depth_disabled_.put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        com::Rv2RasterizerDesc rsd{};
        rsd.FillMode        = 3u; // D3D11_FILL_SOLID
        rsd.CullMode        = kCullNone;
        rsd.DepthClipEnable = 1;
        if (FAILED(device_->lpVtbl->CreateRasterizerState(device_.get(), &rsd, rs_no_cull_.put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }
    }

    // 3. Create immutable 6-index quad IB {0,1,2,3,4,5}, default 256B FrameCB, and immutable PassCBs
    {
        const uint16_t quad_indices[6] = {0u, 1u, 2u, 3u, 4u, 5u};
        com::Rv2BufferDesc ibd{};
        ibd.ByteWidth = sizeof(quad_indices);
        ibd.Usage     = com::d3d::kUsageImmutable;
        ibd.BindFlags = com::d3d::kBindIndexBuffer;
        com::Rv2SubresourceData ib_init{quad_indices, 0u, 0u};
        if (FAILED(device_->lpVtbl->CreateBuffer(device_.get(), &ibd, &ib_init, quad_ib_.put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        com::Rv2BufferDesc cbd{};
        cbd.ByteWidth      = sizeof(Rv2GpuCameraCB);
        cbd.Usage          = com::d3d::kUsageDefault;
        cbd.BindFlags      = com::d3d::kBindConstantBuffer;
        cbd.CPUAccessFlags = 0u;
        if (FAILED(device_->lpVtbl->CreateBuffer(device_.get(), &cbd, nullptr, frame_cb_.put()))) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        bool pass_cb_ok =
            create_immutable_pass_cb(0u, 0u, 0u, 0u, spawn_pass_cbs_[0]) &&
            create_immutable_pass_cb(1u, 0u, 0u, 0u, spawn_pass_cbs_[1]) &&
            create_immutable_pass_cb(0u, 0u,  kMaxBlendGroups, 0u, radix_pass_cbs_[0]) &&
            create_immutable_pass_cb(0u, 8u,  kMaxBlendGroups, 0u, radix_pass_cbs_[1]) &&
            create_immutable_pass_cb(0u, 16u, kMaxBlendGroups, 0u, radix_pass_cbs_[2]) &&
            create_immutable_pass_cb(0u, 24u, kMaxBlendGroups, 0u, radix_pass_cbs_[3]) &&
            create_immutable_pass_cb(1u, 0u,  kMaxBlendGroups, 0u, radix_pass_cbs_[4]) &&
            create_immutable_pass_cb(1u, 8u,  kMaxBlendGroups, 0u, radix_pass_cbs_[5]);

        for (uint32_t m = 0u; pass_cb_ok && m < kRv2PsModeCount; ++m) {
            pass_cb_ok = create_immutable_pass_cb(0xFFFFFFFFu, m, 0u, 0u, draw_merged_cbs_[m]);
        }

        if (!pass_cb_ok) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
            release_all_gpu_resources();
            return false;
        }

        // Pre-warm common group CBs (groups 0..7 across all ps_modes)
        for (uint32_t m = 0u; m < kRv2PsModeCount; ++m) {
            for (uint32_t g = 0u; g < 8u; ++g) {
                if (!create_immutable_pass_cb(g, m, 0u, 0u, draw_group_cbs_[m][g])) {
                    if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
                    release_all_gpu_resources();
                    return false;
                }
            }
        }
    }

    // 4. Create VRAM-resident >= 1.5M double-buffered particle pools, 64-step DefLUT SRV, radix & indirect buffers
    const uint32_t init_disp[12] = {1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u};
    std::vector<Rv2DrawIndexedInstancedArgs> init_idx_args(kMaxBlendGroups + 1u);
    std::vector<Rv2DrawInstancedArgs>        init_inst_args(kMaxBlendGroups + 1u);
    for (size_t i = 0u; i <= kMaxBlendGroups; ++i) {
        init_idx_args[i].index_count_per_instance   = 6u;
        init_inst_args[i].vertex_count_per_instance = 6u;
    }

    const uint32_t hist_entries = 256u * max_tiles_;
    const bool bufs_ok =
        create_structured_buffer(particle_capacity_, sizeof(Rv2GpuParticle), true, false, pool_[0]) &&
        create_structured_buffer(particle_capacity_, sizeof(Rv2GpuParticle), true, false, pool_[1]) &&
        create_structured_buffer(particle_capacity_, kParticleBaseBytes, true, false, base_[0]) &&
        create_structured_buffer(particle_capacity_, kParticleBaseBytes, true, false, base_[1]) &&
        create_structured_buffer(particle_capacity_, sizeof(Rv2GpuParticleSortKey), true, false, keys_[0]) &&
        create_structured_buffer(particle_capacity_, sizeof(Rv2GpuParticleSortKey), true, false, keys_[1]) &&
        create_structured_buffer(8u, sizeof(uint32_t), true, false, counters_[0]) &&
        create_structured_buffer(8u, sizeof(uint32_t), true, false, counters_[1]) &&
        create_raw_indirect_buffer(sizeof(init_disp), init_disp, dispatch_args_[0]) &&
        create_raw_indirect_buffer(sizeof(init_disp), init_disp, dispatch_args_[1]) &&
        create_structured_buffer(2048u, sizeof(uint32_t), true, false, group_survive_counts_) &&
        create_structured_buffer(2048u, sizeof(uint32_t), true, false, group_survive_offsets_) &&
        create_structured_buffer(hist_entries, sizeof(uint32_t), true, false, radix_hist_) &&
        create_structured_buffer(hist_entries, sizeof(uint32_t), true, false, radix_offsets_) &&
        create_structured_buffer(512u, sizeof(uint32_t), true, false, radix_block_sums_) &&
        create_structured_buffer(512u, sizeof(uint32_t), true, false, radix_block_offsets_) &&
        create_structured_buffer(2u * kMaxBlendGroups, sizeof(uint32_t), true, false, group_bounds_) &&
        create_raw_indirect_buffer(
            static_cast<uint32_t>(init_idx_args.size() * sizeof(Rv2DrawIndexedInstancedArgs)),
            init_idx_args.data(), indexed_draw_args_) &&
        create_raw_indirect_buffer(
            static_cast<uint32_t>(init_inst_args.size() * sizeof(Rv2DrawInstancedArgs)),
            init_inst_args.data(), instanced_draw_args_) &&
        create_structured_buffer(max_spawn_events_, sizeof(Rv2ParticleSpawnEvent), false, false, spawn_events_) &&
        create_structured_buffer(max_spawn_work_items_, 8u, false, false, spawn_work_items_) &&
        create_structured_buffer(max_emitters_, sizeof(Rv2GpuEmitterParams), false, false, emitters_) &&
        create_structured_buffer(max_emitters_, sizeof(Rv2Float4), false, false, emitter_prev_pos_) &&
        create_structured_buffer(kMaxEmitterDefLuts * kRv2LutVec4PerSlot, sizeof(Rv2Float4), false, false, def_luts_) &&
        create_structured_buffer(max_trail_vertices_, sizeof(Rv2GpuTrailVertex), false, false, trail_verts_);

    if (!bufs_ok) {
        if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::ResourceAllocFailed);
        release_all_gpu_resources();
        return false;
    }

    const uint32_t zeros[4] = {0u, 0u, 0u, 0u};
    imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), counters_[0].uav.get(), zeros);
    imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), counters_[1].uav.get(), zeros);

    drain_tracker_.resize_clear(max_emitters_, 0u);
    emitter_stage_.assign(max_emitters_, Rv2GpuEmitterParams{});
    emitter_prev_cpu_.assign(max_emitters_, EmitterPrevRecord{});
    def_luts_cpu_.assign(kMaxEmitterDefLuts, Rv2GpuEmitterDefLut{});
    def_lut_bound_ = 0u;
    dirty_lut_lo_  = 0xFFFFFFFFu;
    dirty_lut_hi_  = 0u;
    ring_drain_scratch_.reserve(max_spawn_events_);
    work_item_scratch_.reserve(static_cast<size_t>(max_spawn_work_items_) * 2u);
    global_cohorts_.reserve(4096u);

    active_ping_    = 0u;
    sorted_key_idx_ = 0u;
    serial_cursor_  = 0u;
    ++device_gen_;
    clear_cpu_occupancy(0u);

    enabled_     = cfg.enable && cfg.gpu_fx;
    initialized_ = true;
    return true;
}

void Rv2GpuFxEngine::shutdown() noexcept {
    clear_cpu_occupancy(0u);
    clear_emitter_def_luts();
    release_all_gpu_resources();
    enabled_ = false;
}

bool Rv2GpuFxEngine::on_device_reset(com::Rv2ID3D11Device* new_device) noexcept {
    ++stats_.device_resets;
    const Rv2Config saved_cfg            = cfg_;
    Rv2FallbackLatch* saved_latch        = fallback_latch_;
    const bool saved_enabled             = enabled_;
    const bool saved_strict              = strict_capacity_fallback_;
    const auto saved_groups              = blend_groups_;
    const auto saved_luts                = def_luts_cpu_;
    const uint32_t saved_lut_bound       = def_lut_bound_;

    release_all_gpu_resources();
    clear_cpu_occupancy(active_scene_gen_);

    if (!new_device) {
        return false;
    }
    if (saved_latch) {
        saved_latch->reset();
    }
    if (!init(new_device, saved_cfg, saved_latch)) {
        return false;
    }
    blend_groups_             = saved_groups;
    strict_capacity_fallback_ = saved_strict;
    enabled_                  = saved_enabled;
    if (saved_lut_bound > 0u && saved_luts.size() == kMaxEmitterDefLuts) {
        def_luts_cpu_  = saved_luts;
        def_lut_bound_ = saved_lut_bound;
        dirty_lut_lo_  = 0u;
        dirty_lut_hi_  = saved_lut_bound - 1u;
    }
    return true;
}

void Rv2GpuFxEngine::set_enabled(bool enable) noexcept {
    if (enabled_ == enable) return;
    enabled_ = enable;
    if (!enable) {
        clear_cpu_occupancy(active_scene_gen_);
        if (initialized_ && imm_ctx_) {
            const uint32_t zeros[4] = {0u, 0u, 0u, 0u};
            imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), counters_[0].uav.get(), zeros);
            imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), counters_[1].uav.get(), zeros);
            imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), indexed_draw_args_.uav.get(), zeros);
            imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), instanced_draw_args_.uav.get(), zeros);
        }
    }
}

void Rv2GpuFxEngine::set_blend_group_config(uint32_t group_id, const Rv2BlendGroupConfig& cfg) noexcept {
    if (group_id < kMaxBlendGroups) {
        blend_groups_[group_id] = cfg;
        if (blend_groups_[group_id].blend_mode > kRv2BlendPremult) {
            blend_groups_[group_id].blend_mode = kRv2BlendAlpha;
        }
        if (blend_groups_[group_id].ps_mode >= kRv2PsModeCount) {
            blend_groups_[group_id].ps_mode = kRv2PsModeDiscard;
        }
    }
}

const Rv2BlendGroupConfig& Rv2GpuFxEngine::blend_group_config(uint32_t group_id) const noexcept {
    return blend_groups_[(group_id < kMaxBlendGroups) ? group_id : 0u];
}

bool Rv2GpuFxEngine::set_emitter_def_lut(uint32_t def_lut_id, const Rv2GpuEmitterDefLut& lut) noexcept {
    if (def_lut_id == 0u || def_lut_id >= kMaxEmitterDefLuts) {
        return false;
    }
    if (def_luts_cpu_.size() < kMaxEmitterDefLuts) {
        def_luts_cpu_.assign(kMaxEmitterDefLuts, Rv2GpuEmitterDefLut{});
    }
    def_luts_cpu_[def_lut_id] = lut;
    def_lut_bound_            = std::max(def_lut_bound_, def_lut_id + 1u);
    dirty_lut_lo_             = std::min(dirty_lut_lo_, def_lut_id);
    dirty_lut_hi_             = std::max(dirty_lut_hi_, def_lut_id);
    stats_.active_def_luts    = def_lut_bound_;
    return true;
}

const Rv2GpuEmitterDefLut& Rv2GpuFxEngine::emitter_def_lut(uint32_t def_lut_id) const noexcept {
    static const Rv2GpuEmitterDefLut kEmpty{};
    if (def_lut_id >= def_luts_cpu_.size()) {
        return kEmpty;
    }
    return def_luts_cpu_[def_lut_id];
}

void Rv2GpuFxEngine::clear_emitter_def_luts() noexcept {
    if (!def_luts_cpu_.empty()) {
        std::fill(def_luts_cpu_.begin(), def_luts_cpu_.end(), Rv2GpuEmitterDefLut{});
    }
    def_lut_bound_         = 0u;
    dirty_lut_lo_          = 0xFFFFFFFFu;
    dirty_lut_hi_          = 0u;
    stats_.active_def_luts = 0u;
}

void Rv2GpuFxEngine::clear_scene(uint64_t new_scene_gen) noexcept {
    ++stats_.scene_clears;
    clear_cpu_occupancy(new_scene_gen);
    if (initialized_ && imm_ctx_) {
        const uint32_t zeros[4] = {0u, 0u, 0u, 0u};
        imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), counters_[0].uav.get(), zeros);
        imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), counters_[1].uav.get(), zeros);
        imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), indexed_draw_args_.uav.get(), zeros);
        imm_ctx_->lpVtbl->ClearUnorderedAccessViewUint(imm_ctx_.get(), instanced_draw_args_.uav.get(), zeros);
    }
}

// ============================================================================
// Rv2GpuFxEngine — Full GPU Compute Step (Spawn + Physics/Compact + Radix + IndirectArgs)
// ============================================================================

Rv2GpuFxStatus Rv2GpuFxEngine::step_frame(
    const Rv2GpuFxFrameInput& input,
    com::Rv2ID3D11DeviceContext* override_ctx,
    bool preserve_context_state) noexcept {
    if (!initialized_) return Rv2GpuFxStatus::NotInitialized;
    if (!enabled_)     return Rv2GpuFxStatus::Disabled;

    if (!check_device_healthy()) {
        return Rv2GpuFxStatus::DeviceLost;
    }

    com::Rv2ID3D11DeviceContext* ctx = override_ctx ? override_ctx : imm_ctx_.get();
    if (!ctx) return Rv2GpuFxStatus::NotInitialized;

    const int64_t t_begin_qpc = rv2_qpc_now();

    // 1. Handle lifecycle events & galaxy / system view switches (`scene_gen`)
    bool do_clear = input.force_clear ||
                    ((input.camera.flags & kRv2CamFlagClearParticles) != 0u) ||
                    (pending_gpu_clear_ != 0u);

    if (input.scene_gen != active_scene_gen_) {
        ++stats_.scene_clears;
        clear_cpu_occupancy(input.scene_gen);
        do_clear = true;
    }

    for (size_t i = 0u; i < input.lifecycle_event_count; ++i) {
        const Rv2LifecycleEvent& le = input.lifecycle_events[i];
        switch (le.kind) {
        case Rv2LifecycleEventKind::SystemSwitch:
        case Rv2LifecycleEventKind::ResetAll:
            ++stats_.scene_clears;
            clear_cpu_occupancy(le.scene_gen != 0u ? le.scene_gen : input.scene_gen);
            do_clear = true;
            break;
        case Rv2LifecycleEventKind::EmitterCreate:
            if (le.entity_handle < max_emitters_) {
                drain_tracker_.reset_emitter(le.entity_handle);
                emitter_stage_[le.entity_handle]    = Rv2GpuEmitterParams{};
                emitter_prev_cpu_[le.entity_handle] = EmitterPrevRecord{};
            }
            break;
        case Rv2LifecycleEventKind::EmitterDestroy:
            if (le.entity_handle < max_emitters_) {
                drain_tracker_.reset_emitter(le.entity_handle);
                emitter_stage_[le.entity_handle]    = Rv2GpuEmitterParams{};
                emitter_prev_cpu_[le.entity_handle] = EmitterPrevRecord{};
            }
            break;
        default:
            break;
        }
    }

    const bool paused = input.is_paused || ((input.camera.flags & kRv2CamFlagPaused) != 0u);
    const float dt_sim = paused ? 0.0f : std::max(0.0f, input.dt_real);

    if (dt_sim > 0.0f) {
        sim_clock_s_ += static_cast<double>(dt_sim);
        expire_cpu_cohorts(sim_clock_s_);
    }

    // 2. Validate emitter & spawn capacities and expand burst descriptors if needed
    if (input.emitter_count > max_emitters_) {
        ++stats_.capacity_fallbacks;
        if (strict_capacity_fallback_) {
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::CapacityExceeded);
            return Rv2GpuFxStatus::CapacityFallback;
        }
    }

    const size_t raw_event_count = input.spawn_events ? input.spawn_event_count : 0u;
    if (raw_event_count > max_spawn_events_ && strict_capacity_fallback_) {
        ++stats_.capacity_fallbacks;
        if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::CapacityExceeded);
        return Rv2GpuFxStatus::CapacityFallback;
    }

    const auto is_valid_lut_spawn = [&](const Rv2ParticleSpawnEvent& ev) noexcept -> bool {
        if ((ev.seed_and_flags & kRv2SpawnFlagLutMode) == 0u) return false;
        const uint32_t id = ev.seed_and_flags & 0x7FFu;
        return (id > 0u) && (id < def_lut_bound_) &&
               (id < def_luts_cpu_.size()) &&
               ((def_luts_cpu_[id].flags & kRv2LutFlagValid) != 0u);
    };

    const size_t clamped_raw_events = std::min<size_t>(raw_event_count, max_spawn_events_);
    bool has_bursts = false;
    uint64_t requested_particles = 0u;
    for (size_t i = 0u; i < clamped_raw_events; ++i) {
        const bool is_lut_ev = is_valid_lut_spawn(input.spawn_events[i]);
        const uint32_t bc    = is_lut_ev ? 1u : std::max(1u, input.spawn_events[i].burst_count);
        if (bc > 1u) has_bursts = true;
        requested_particles += bc;
    }

    if (strict_capacity_fallback_) {
        const uint32_t frame_cap = has_bursts ? max_spawn_work_items_ : max_spawn_events_;
        if (requested_particles > frame_cap ||
            (static_cast<uint64_t>(cpu_live_upper_bound_) + requested_particles) > particle_capacity_) {
            ++stats_.capacity_fallbacks;
            if (fallback_latch_) fallback_latch_->trip(Rv2FallbackReason::CapacityExceeded);
            return Rv2GpuFxStatus::CapacityFallback;
        }
    }

    const uint32_t room_cpu = (cpu_live_upper_bound_ < particle_capacity_)
                                  ? (particle_capacity_ - cpu_live_upper_bound_)
                                  : 0u;
    const uint32_t item_limit      = has_bursts ? max_spawn_work_items_ : max_spawn_events_;
    const uint32_t max_frame_items = std::min<uint32_t>(item_limit, room_cpu);
    uint32_t expanded_spawn_count  = 0u;

    work_item_scratch_.clear();
    if (!has_bursts) {
        expanded_spawn_count = static_cast<uint32_t>(
            std::min<uint64_t>(clamped_raw_events, max_frame_items));
    } else if (max_frame_items > 0u) {
        for (size_t i = 0u; i < clamped_raw_events && expanded_spawn_count < max_frame_items; ++i) {
            const bool is_lut_ev = is_valid_lut_spawn(input.spawn_events[i]);
            const uint32_t bc    = is_lut_ev ? 1u : std::max(1u, input.spawn_events[i].burst_count);
            for (uint32_t sub = 0u; sub < bc && expanded_spawn_count < max_frame_items; ++sub) {
                work_item_scratch_.push_back(static_cast<uint32_t>(i));
                work_item_scratch_.push_back(sub);
                ++expanded_spawn_count;
            }
        }
    }

    if (requested_particles > expanded_spawn_count) {
        stats_.total_dropped_particles += (requested_particles - expanded_spawn_count);
    }

    // 3. Merge updated emitters into persistent stage table (retains local-space anchors across MidTick light frames!)
    uint32_t frame_dirty_emitter_bound = 0u;
    if (input.emitters && input.emitter_count > 0u) {
        const size_t n_em = std::min<size_t>(input.emitter_count, max_emitters_);
        for (size_t i = 0u; i < n_em; ++i) {
            const auto& em = input.emitters[i];
            if (em.emitter_slot < max_emitters_) {
                emitter_stage_[em.emitter_slot] = em;
                frame_dirty_emitter_bound = std::max(frame_dirty_emitter_bound, em.emitter_slot + 1u);
                persistent_emitter_bound_ = std::max(persistent_emitter_bound_, em.emitter_slot + 1u);
            }
        }
    }
    const uint32_t emitter_bound = persistent_emitter_bound_;

    com::Rv2SavedContextState saved_state{};
    if (preserve_context_state) {
        saved_state.capture(ctx);
    }

    // Ensure no VS/PS SRVs retain particle pool / sorted key / LUT bindings from previous draw
    unbind_vs_ps_particle_srvs(ctx);

    // Flush any newly baked 64-step `EmitterDefLUT` slots via narrow 1D `UpdateSubresource`
    if (!flush_dirty_def_luts(ctx)) {
        if (preserve_context_state) saved_state.restore(ctx);
        return Rv2GpuFxStatus::UploadFailed;
    }

    if (emitter_bound > 0u) {
        const bool has_local_updates = do_clear || (frame_dirty_emitter_bound > 1u) || (uploaded_emitter_bound_ == 0u);
        if (has_local_updates || prev_pos_needs_sync_) {
            if (!upload_default_buffer_prefix(
                    ctx, emitter_prev_pos_.buf.get(),
                    emitter_prev_cpu_.data(), emitter_bound * sizeof(EmitterPrevRecord))) {
                if (preserve_context_state) saved_state.restore(ctx);
                return Rv2GpuFxStatus::UploadFailed;
            }
            prev_pos_needs_sync_ = false;
        }

        const uint32_t em_upload_cnt = has_local_updates ? emitter_bound : frame_dirty_emitter_bound;
        if (em_upload_cnt > 0u) {
            if (!upload_default_buffer_prefix(
                    ctx, emitters_.buf.get(),
                    emitter_stage_.data(), em_upload_cnt * sizeof(Rv2GpuEmitterParams))) {
                if (preserve_context_state) saved_state.restore(ctx);
                return Rv2GpuFxStatus::UploadFailed;
            }
        }

        if (!paused && dt_sim > 0.0f && has_local_updates) {
            for (uint32_t s = 0u; s < emitter_bound; ++s) {
                const auto& em = emitter_stage_[s];
                if ((em.flags & kRv2EmitterFlagAlive) != 0u) {
                    emitter_prev_cpu_[s].pos_valid = {
                        em.world_pos_drag.x, em.world_pos_drag.y, em.world_pos_drag.z, 1.0f
                    };
                } else {
                    emitter_prev_cpu_[s].pos_valid.w = 0.0f;
                }
            }
            prev_pos_needs_sync_ = true;
        }
    }
    uploaded_emitter_bound_ = emitter_bound;

    if (expanded_spawn_count > 0u) {
        const size_t raw_to_upload = has_bursts ? clamped_raw_events : expanded_spawn_count;
        if (!upload_default_buffer_prefix(
                ctx, spawn_events_.buf.get(),
                input.spawn_events, raw_to_upload * sizeof(Rv2ParticleSpawnEvent))) {
            if (preserve_context_state) saved_state.restore(ctx);
            return Rv2GpuFxStatus::UploadFailed;
        }
        if (has_bursts) {
            if (!upload_default_buffer_prefix(
                    ctx, spawn_work_items_.buf.get(),
                    work_item_scratch_.data(), work_item_scratch_.size() * sizeof(uint32_t))) {
                if (preserve_context_state) saved_state.restore(ctx);
                return Rv2GpuFxStatus::UploadFailed;
            }
        }
    }

    // Record conservative CPU capacity & blend-group cohorts for newly admitted particles
    for (size_t i = 0u; i < clamped_raw_events; ++i) {
        const auto& ev = input.spawn_events[i];
        const bool is_lut_ev = is_valid_lut_spawn(ev);
        const uint32_t bc    = is_lut_ev ? 1u : std::max(1u, ev.burst_count);
        const uint32_t remain = (cpu_live_upper_bound_ < particle_capacity_)
                                    ? (particle_capacity_ - cpu_live_upper_bound_)
                                    : 0u;
        const uint32_t take = std::min(bc, remain);
        if (take == 0u) break;

        const float base_life = std::max(1e-4f, ev.lifetime_s);
        const double max_life = (bc > 1u)
                                    ? (static_cast<double>(base_life) * 1.25 + 1e-4)
                                    : (static_cast<double>(base_life) + 1e-5);
        const uint16_t grp = static_cast<uint16_t>(
            std::min<uint32_t>(rv2_unpack_blend_group(ev.blend_group_id), kMaxBlendGroups - 1u));

        const double expiry = sim_clock_s_ + max_life;
        if (!global_cohorts_.empty() &&
            global_cohorts_.back().group_id == grp &&
            std::abs(global_cohorts_.back().expiry_s - expiry) <= 1e-4) {
            global_cohorts_.back().expiry_s = std::max(global_cohorts_.back().expiry_s, expiry);
            global_cohorts_.back().count += take;
        } else {
            global_cohorts_.push_back(GlobalCohort{expiry, take, grp});
        }
        cpu_live_upper_bound_ += take;
        mark_group_active(grp, take);
    }

    // 4. Upload 256B Rv2GpuCameraCB (`b0`, with offset 228 bucket_count = def_lut_bound_)
    Rv2GpuCameraCB cb       = input.camera;
    cb.cam_right_dt.w       = dt_sim;
    cb.bucket_count         = def_lut_bound_;
    cb.particle_capacity    = particle_capacity_;
    cb.frame_seq            = input.frame_seq;
    cb.spawn_event_count    = expanded_spawn_count;
    cb.active_emitter_count = emitter_bound;
    cb.flags                = (input.camera.flags & ~(kRv2CamFlagPaused | kRv2CamFlagClearParticles)) |
                              (paused ? kRv2CamFlagPaused : 0u) |
                              (do_clear ? kRv2CamFlagClearParticles : 0u);
    cb.serial_base          = serial_cursor_;

    if (!upload_default_buffer_prefix(ctx, frame_cb_.get(), &cb, sizeof(cb), /*is_constant_buffer=*/true)) {
        if (preserve_context_state) saved_state.restore(ctx);
        return Rv2GpuFxStatus::UploadFailed;
    }
    last_camera_cb_    = cb;
    pending_gpu_clear_ = 0u;
    serial_cursor_    += expanded_spawn_count;

    // 5. Execute GPU Compute Pipeline
    const auto* vt = ctx->lpVtbl;
    const uint32_t prev = active_ping_;
    const uint32_t curr = 1u - prev;

    com::Rv2ID3D11Buffer* b0 = frame_cb_.get();
    vt->CSSetConstantBuffers(ctx, 0u, 1u, &b0);

    // Stage A: CS_CompactCount
    {
        com::Rv2ID3D11ShaderResourceView* srvs[3] = {
            pool_[prev].srv.get(), nullptr, counters_[prev].srv.get()
        };
        com::Rv2ID3D11UnorderedAccessView* uav0 = group_survive_counts_.uav.get();
        vt->CSSetShaderResources(ctx, 0u, 3u, srvs);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &uav0, nullptr);
        vt->CSSetShader(ctx, cs_compact_count_.get(), nullptr, 0u);
        vt->DispatchIndirect(ctx, dispatch_args_[prev].buf.get(), 0u);
        unbind_cs_uavs(ctx);
    }

    // Stage B: CS_PrefixScanGroups
    {
        com::Rv2ID3D11ShaderResourceView* srvs[2] = {
            counters_[prev].srv.get(), group_survive_counts_.srv.get()
        };
        com::Rv2ID3D11UnorderedAccessView* uavs[4] = {
            group_survive_offsets_.uav.get(),
            counters_[curr].uav.get(),
            dispatch_args_[curr].uav.get(),
            group_bounds_.uav.get()
        };
        vt->CSSetShaderResources(ctx, 2u, 2u, srvs);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 4u, uavs, nullptr);
        vt->CSSetShader(ctx, cs_prefix_scan_groups_.get(), nullptr, 0u);
        vt->Dispatch(ctx, 1u, 1u, 1u);
        unbind_cs_uavs(ctx);
    }

    // Stage C: CS_PhysicsCompact (t16 = 64-step baked EmitterDefLUTs)
    {
        com::Rv2ID3D11ShaderResourceView* srvs[7] = {
            pool_[prev].srv.get(),
            base_[prev].srv.get(),
            counters_[prev].srv.get(),
            nullptr,
            group_survive_offsets_.srv.get(),
            emitters_.srv.get(),
            emitter_prev_pos_.srv.get()
        };
        com::Rv2ID3D11ShaderResourceView* lut_srv = def_luts_.srv.get();
        com::Rv2ID3D11UnorderedAccessView* uavs[3] = {
            pool_[curr].uav.get(),
            base_[curr].uav.get(),
            keys_[0].uav.get()
        };
        vt->CSSetShaderResources(ctx, 0u, 7u, srvs);
        vt->CSSetShaderResources(ctx, 16u, 1u, &lut_srv);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 3u, uavs, nullptr);
        vt->CSSetShader(ctx, cs_physics_compact_.get(), nullptr, 0u);
        vt->DispatchIndirect(ctx, dispatch_args_[prev].buf.get(), 0u);
    }

    // Stage D: CS_Spawn (shares u0=pool_[curr], u1=base_[curr], u2=keys_[0] & t16=def_luts_ cleanly after CS barrier)
    if (expanded_spawn_count > 0u) {
        com::Rv2ID3D11Buffer* b1 = spawn_pass_cbs_[has_bursts ? 1u : 0u].get();
        vt->CSSetConstantBuffers(ctx, 1u, 1u, &b1);

        com::Rv2ID3D11ShaderResourceView* srvs[3] = {
            spawn_events_.srv.get(),
            spawn_work_items_.srv.get(),
            counters_[curr].srv.get()
        };
        vt->CSSetShaderResources(ctx, 7u, 3u, srvs);
        vt->CSSetShader(ctx, cs_spawn_.get(), nullptr, 0u);
        vt->Dispatch(ctx, (expanded_spawn_count + 255u) >> 8u, 1u, 1u);
    }
    unbind_cs_uavs(ctx);

    // Determine whether blend groups beyond group 0 are active (4 passes for group 0 only, 5 passes for multi-group)
    const bool multi_group =
        ((active_group_mask_[0] & ~1ULL) != 0ULL) ||
        (active_group_mask_[1] != 0ULL) ||
        (active_group_mask_[2] != 0ULL) ||
        (active_group_mask_[3] != 0ULL);

    const uint32_t radix_passes = (cpu_live_upper_bound_ > 0u) ? (multi_group ? 5u : 4u) : 0u;
    uint32_t final_key_idx = 0u;

    // Stage E: Stable 8-Bit LSD Radix Depth & Blend-Group Sort
    if (radix_passes > 0u) {
        com::Rv2ID3D11ShaderResourceView* cnt_srv = counters_[curr].srv.get();
        vt->CSSetShaderResources(ctx, 9u, 1u, &cnt_srv);

        for (uint32_t pass = 0u; pass < radix_passes; ++pass) {
            const uint32_t src_k = pass & 1u;
            const uint32_t dst_k = 1u - src_k;

            com::Rv2ID3D11Buffer* b1 = radix_pass_cbs_[pass].get();
            vt->CSSetConstantBuffers(ctx, 1u, 1u, &b1);

            // E1: Per-tile 256-bin histogram
            {
                com::Rv2ID3D11ShaderResourceView* k_in = keys_[src_k].srv.get();
                com::Rv2ID3D11UnorderedAccessView* h_uav = radix_hist_.uav.get();
                vt->CSSetShaderResources(ctx, 10u, 1u, &k_in);
                vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &h_uav, nullptr);
                vt->CSSetShader(ctx, cs_radix_hist_.get(), nullptr, 0u);
                vt->DispatchIndirect(ctx, dispatch_args_[curr].buf.get(), 12u);
                unbind_cs_uavs(ctx);
            }

            // E2: Block-level exclusive scan over 256 * num_tiles histogram bins
            {
                com::Rv2ID3D11ShaderResourceView* h_srv = radix_hist_.srv.get();
                com::Rv2ID3D11UnorderedAccessView* uavs[2] = {
                    radix_offsets_.uav.get(), radix_block_sums_.uav.get()
                };
                vt->CSSetShaderResources(ctx, 11u, 1u, &h_srv);
                vt->CSSetUnorderedAccessViews(ctx, 0u, 2u, uavs, nullptr);
                vt->CSSetShader(ctx, cs_radix_prefix_scan_.get(), nullptr, 0u);
                vt->DispatchIndirect(ctx, dispatch_args_[curr].buf.get(), 24u);
                unbind_cs_uavs(ctx);
            }

            // E3: Top-level scan over <= 512 block sums
            {
                com::Rv2ID3D11ShaderResourceView* bs_srv = radix_block_sums_.srv.get();
                com::Rv2ID3D11UnorderedAccessView* bo_uav = radix_block_offsets_.uav.get();
                vt->CSSetShaderResources(ctx, 13u, 1u, &bs_srv);
                vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &bo_uav, nullptr);
                vt->CSSetShader(ctx, cs_radix_scan_blocks_.get(), nullptr, 0u);
                vt->Dispatch(ctx, 1u, 1u, 1u);
                unbind_cs_uavs(ctx);
            }

            // E4: Deterministic atomic-free stable key scatter
            {
                com::Rv2ID3D11ShaderResourceView* off_srv = radix_offsets_.srv.get();
                com::Rv2ID3D11ShaderResourceView* bo_srv  = radix_block_offsets_.srv.get();
                com::Rv2ID3D11UnorderedAccessView* uavs[3] = {
                    nullptr, nullptr, keys_[dst_k].uav.get()
                };
                vt->CSSetShaderResources(ctx, 12u, 1u, &off_srv);
                vt->CSSetShaderResources(ctx, 14u, 1u, &bo_srv);
                vt->CSSetUnorderedAccessViews(ctx, 0u, 3u, uavs, nullptr);
                vt->CSSetShader(ctx, cs_radix_scatter_.get(), nullptr, 0u);
                vt->DispatchIndirect(ctx, dispatch_args_[curr].buf.get(), 12u);

                com::Rv2ID3D11ShaderResourceView* null5[5]{};
                unbind_cs_uavs(ctx);
                vt->CSSetShaderResources(ctx, 10u, 5u, null5);
            }

            final_key_idx = dst_k;
        }
    }

    // Stage F: CS_FindGroupBounds & CS_FinalizeDrawArgs
    {
        com::Rv2ID3D11ShaderResourceView* srvs[2] = {
            counters_[curr].srv.get(), keys_[final_key_idx].srv.get()
        };
        com::Rv2ID3D11UnorderedAccessView* uavs[4] = {
            nullptr, nullptr, nullptr, group_bounds_.uav.get()
        };
        vt->CSSetShaderResources(ctx, 9u, 2u, srvs);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 4u, uavs, nullptr);
        vt->CSSetShader(ctx, cs_find_group_bounds_.get(), nullptr, 0u);
        vt->DispatchIndirect(ctx, dispatch_args_[curr].buf.get(), 36u);
        unbind_cs_uavs(ctx);
    }

    {
        com::Rv2ID3D11ShaderResourceView* cnt_srv = counters_[curr].srv.get();
        com::Rv2ID3D11ShaderResourceView* gb_srv  = group_bounds_.srv.get();
        com::Rv2ID3D11UnorderedAccessView* uavs[2] = {
            indexed_draw_args_.uav.get(), instanced_draw_args_.uav.get()
        };
        vt->CSSetShaderResources(ctx, 9u, 1u, &cnt_srv);
        vt->CSSetShaderResources(ctx, 15u, 1u, &gb_srv);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 2u, uavs, nullptr);
        vt->CSSetShader(ctx, cs_finalize_draw_args_.get(), nullptr, 0u);
        vt->Dispatch(ctx, 1u, 1u, 1u);
    }

    unbind_cs_all(ctx);
    if (preserve_context_state) {
        saved_state.restore(ctx);
    }

    active_ping_    = curr;
    sorted_key_idx_ = final_key_idx;

    uint32_t active_groups = 0u;
    for (uint64_t w : active_group_mask_) {
        uint64_t tmp = w;
        while (tmp != 0ULL) {
            tmp &= (tmp - 1ULL);
            ++active_groups;
        }
    }

    ++stats_.frames_stepped;
    stats_.total_spawned_particles += expanded_spawn_count;
    stats_.cpu_live_upper_bound     = cpu_live_upper_bound_;
    stats_.last_spawn_count         = expanded_spawn_count;
    stats_.last_radix_passes        = radix_passes;
    stats_.last_active_groups       = active_groups;
    stats_.active_def_luts          = def_lut_bound_;
    stats_.last_cpu_submit_ms       = rv2_qpc_to_ms(rv2_qpc_now() - t_begin_qpc);
    return Rv2GpuFxStatus::Ok;
}

// ============================================================================
// Rv2GpuFxEngine — Indirect Billboard Draw Recording (Immediate or Deferred Ctx)
// ============================================================================

bool Rv2GpuFxEngine::record_draws(
    com::Rv2ID3D11DeviceContext* target_ctx,
    Rv2GpuFxDrawMode mode,
    bool preserve_context_state) noexcept {
    if (!initialized_ || !enabled_) return false;
    com::Rv2ID3D11DeviceContext* ctx = target_ctx ? target_ctx : imm_ctx_.get();
    if (!ctx) return false;

    if (cpu_live_upper_bound_ == 0u) {
        ++stats_.frames_drawn;
        return true;
    }

    com::Rv2SavedContextState saved_state{};
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState> prev_ps_s0{};
    if (preserve_context_state) {
        saved_state.capture(ctx);
        ctx->lpVtbl->PSGetSamplers(ctx, 0u, 1u, prev_ps_s0.put());
    }

    const auto* vt = ctx->lpVtbl;
    vt->IASetInputLayout(ctx, nullptr);
    vt->IASetPrimitiveTopology(ctx, com::d3d::kTopoTriangleList);
    if (mode == Rv2GpuFxDrawMode::IndexedIndirect) {
        vt->IASetIndexBuffer(ctx, quad_ib_.get(), com::d3d::kFmtR16Uint, 0u);
    } else {
        vt->IASetIndexBuffer(ctx, nullptr, com::d3d::kFmtR16Uint, 0u);
    }

    vt->RSSetState(ctx, rs_no_cull_.get());
    vt->VSSetShader(ctx, vs_particle_.get(), nullptr, 0u);
    vt->PSSetShader(ctx, ps_particle_.get(), nullptr, 0u);

    com::Rv2ID3D11Buffer* b0 = frame_cb_.get();
    vt->VSSetConstantBuffers(ctx, 0u, 1u, &b0);
    vt->PSSetConstantBuffers(ctx, 0u, 1u, &b0);

    com::Rv2ID3D11ShaderResourceView* vs_srvs[6] = {
        pool_[active_ping_].srv.get(),
        keys_[sorted_key_idx_].srv.get(),
        group_bounds_.srv.get(),
        emitters_.srv.get(),
        base_[active_ping_].srv.get(),
        def_luts_.srv.get()
    };
    vt->VSSetShaderResources(ctx, 0u, 6u, vs_srvs);

    const float blend_factor[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    com::Rv2ID3D11DepthStencilState* bound_dss = nullptr;

    for (uint32_t word_idx = 0u; word_idx < 4u; ++word_idx) {
        uint64_t mask = active_group_mask_[word_idx];
        for (uint32_t bit = 0u; bit < 64u && mask != 0ULL; ++bit) {
            if ((mask & (1ULL << bit)) == 0ULL) continue;
            mask &= ~(1ULL << bit);

            const uint32_t g = (word_idx << 6u) + bit;
            const Rv2BlendGroupConfig& gcfg = blend_groups_[g];
            const uint32_t pmode = (gcfg.ps_mode < kRv2PsModeCount) ? gcfg.ps_mode : kRv2PsModeDiscard;

            // Strict zero-white-ball guard: never issue draws for unresolved / untextured atlas groups!
            if (pmode == kRv2PsModeDiscard) {
                continue;
            }
            const bool uses_tex = (pmode == kRv2PsModeTextured) || (pmode == kRv2PsModePdxParticle);
            if (uses_tex && gcfg.texture_srv == nullptr) {
                continue;
            }

            const uint32_t bmode = (gcfg.blend_mode <= kRv2BlendPremult) ? gcfg.blend_mode : kRv2BlendAlpha;
            com::Rv2ID3D11DepthStencilState* want_dss =
                gcfg.depth_enable ? depth_read_no_write_.get() : depth_disabled_.get();
            if (want_dss != bound_dss) {
                vt->OMSetDepthStencilState(ctx, want_dss, 0u);
                bound_dss = want_dss;
            }

            if (!draw_group_cbs_[pmode][g]) {
                if (!create_immutable_pass_cb(g, pmode, 0u, 0u, draw_group_cbs_[pmode][g])) {
                    unbind_vs_ps_particle_srvs(ctx);
                    if (preserve_context_state) {
                        com::Rv2ID3D11SamplerState* raw_s0 = prev_ps_s0.get();
                        vt->PSSetSamplers(ctx, 0u, 1u, &raw_s0);
                        saved_state.restore(ctx);
                    }
                    return false;
                }
            }

            com::Rv2ID3D11Buffer* b1 = draw_group_cbs_[pmode][g].get();
            vt->VSSetConstantBuffers(ctx, 1u, 1u, &b1);
            vt->PSSetConstantBuffers(ctx, 1u, 1u, &b1);
            vt->OMSetBlendState(ctx, blend_states_[bmode].get(), blend_factor, 0xFFFFFFFFu);

            com::Rv2ID3D11ShaderResourceView* ps_srv = uses_tex ? gcfg.texture_srv : nullptr;
            vt->PSSetShaderResources(ctx, 0u, 1u, &ps_srv);
            if (uses_tex && gcfg.sampler) {
                com::Rv2ID3D11SamplerState* samp = gcfg.sampler;
                vt->PSSetSamplers(ctx, 0u, 1u, &samp);
            }

            if (mode == Rv2GpuFxDrawMode::IndexedIndirect) {
                vt->DrawIndexedInstancedIndirect(
                    ctx, indexed_draw_args_.buf.get(),
                    static_cast<uint32_t>(g * sizeof(Rv2DrawIndexedInstancedArgs)));
            } else {
                vt->DrawInstancedIndirect(
                    ctx, instanced_draw_args_.buf.get(),
                    static_cast<uint32_t>(g * sizeof(Rv2DrawInstancedArgs)));
            }
        }
    }

    unbind_vs_ps_particle_srvs(ctx);
    if (preserve_context_state) {
        com::Rv2ID3D11SamplerState* raw_s0 = prev_ps_s0.get();
        vt->PSSetSamplers(ctx, 0u, 1u, &raw_s0);
        saved_state.restore(ctx);
    } else {
        com::Rv2ID3D11SamplerState* null_s0 = nullptr;
        vt->PSSetSamplers(ctx, 0u, 1u, &null_s0);
    }

    ++stats_.frames_drawn;
    return true;
}

// ============================================================================
// Rv2GpuFxEngine — Batched Ship Trail Ribbon Upload & Draw
// ============================================================================

bool Rv2GpuFxEngine::upload_trail_vertices(
    const Rv2GpuTrailVertex* verts,
    uint32_t vertex_count,
    com::Rv2ID3D11DeviceContext* target_ctx) noexcept {
    if (!initialized_ || !enabled_) return false;
    if (vertex_count == 0u) {
        trail_vertex_count_ = 0u;
        return true;
    }
    if (!verts || vertex_count > max_trail_vertices_) {
        return false;
    }
    com::Rv2ID3D11DeviceContext* ctx = target_ctx ? target_ctx : imm_ctx_.get();
    if (!upload_default_buffer_prefix(ctx, trail_verts_.buf.get(), verts, vertex_count * sizeof(Rv2GpuTrailVertex))) {
        trail_vertex_count_ = 0u;
        return false;
    }
    trail_vertex_count_ = vertex_count;
    return true;
}

bool Rv2GpuFxEngine::record_trail_draws(
    com::Rv2ID3D11DeviceContext* target_ctx,
    uint32_t blend_mode,
    com::Rv2ID3D11ShaderResourceView* tex_srv,
    com::Rv2ID3D11SamplerState* sampler,
    bool preserve_context_state) noexcept {
    if (!initialized_ || !enabled_) return false;
    if (trail_vertex_count_ == 0u) return true;

    com::Rv2ID3D11DeviceContext* ctx = target_ctx ? target_ctx : imm_ctx_.get();
    if (!ctx) return false;

    com::Rv2SavedContextState saved_state{};
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState> prev_ps_s0{};
    if (preserve_context_state) {
        saved_state.capture(ctx);
        ctx->lpVtbl->PSGetSamplers(ctx, 0u, 1u, prev_ps_s0.put());
    }

    const auto* vt = ctx->lpVtbl;
    vt->IASetInputLayout(ctx, nullptr);
    vt->IASetPrimitiveTopology(ctx, com::d3d::kTopoTriangleList);
    vt->IASetIndexBuffer(ctx, nullptr, com::d3d::kFmtR16Uint, 0u);
    vt->RSSetState(ctx, rs_no_cull_.get());
    vt->OMSetDepthStencilState(ctx, depth_read_no_write_.get(), 0u);

    const uint32_t bmode = (blend_mode <= kRv2BlendPremult) ? blend_mode : kRv2BlendAdditive;
    const float blend_factor[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    vt->OMSetBlendState(ctx, blend_states_[bmode].get(), blend_factor, 0xFFFFFFFFu);

    vt->VSSetShader(ctx, vs_trail_.get(), nullptr, 0u);
    vt->PSSetShader(ctx, ps_trail_.get(), nullptr, 0u);

    com::Rv2ID3D11Buffer* b0 = frame_cb_.get();
    const uint32_t pmode = (tex_srv != nullptr) ? kRv2PsModeTextured : kRv2PsModeFlat;
    com::Rv2ID3D11Buffer* b1 = draw_merged_cbs_[pmode].get();
    vt->VSSetConstantBuffers(ctx, 0u, 1u, &b0);
    vt->PSSetConstantBuffers(ctx, 0u, 1u, &b0);
    vt->PSSetConstantBuffers(ctx, 1u, 1u, &b1);

    com::Rv2ID3D11ShaderResourceView* vs_srv = trail_verts_.srv.get();
    vt->VSSetShaderResources(ctx, 0u, 1u, &vs_srv);
    vt->PSSetShaderResources(ctx, 0u, 1u, &tex_srv);
    if (tex_srv && sampler) {
        vt->PSSetSamplers(ctx, 0u, 1u, &sampler);
    }

    vt->Draw(ctx, trail_vertex_count_, 0u);

    unbind_vs_ps_particle_srvs(ctx);
    if (preserve_context_state) {
        com::Rv2ID3D11SamplerState* raw_s0 = prev_ps_s0.get();
        vt->PSSetSamplers(ctx, 0u, 1u, &raw_s0);
        saved_state.restore(ctx);
    } else {
        com::Rv2ID3D11SamplerState* null_s0 = nullptr;
        vt->PSSetSamplers(ctx, 0u, 1u, &null_s0);
    }
    return true;
}

} // namespace mts::rv2::gpu_fx
