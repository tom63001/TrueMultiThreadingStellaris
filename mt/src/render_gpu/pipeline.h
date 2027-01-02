#pragma once

// Experimental renderer for an exclusively owned D3D11 immediate context.
// The shader compiler and device creation are supplied by the host. No game
// objects, device pointers or callbacks are stored in published frames.
#include "frame.h"
#include <algorithm>
#include <bit>
#include <cmath>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <wrl/client.h>
#include <string>
#include <stdexcept>

namespace mts::render_gpu {
using Microsoft::WRL::ComPtr;

struct Mesh {
    ComPtr<ID3D11Buffer> vertices, indices; // float3, R32_UINT
    uint32_t index_count;
};
struct DrawArgs {
    uint32_t indices, count, first_index, base_vertex, first_instance;
};
struct Instance { Vec4 position, orientation, tint; };
struct Key { float depth; uint32_t serial, slot, valid; };
static_assert(sizeof(DrawArgs)==20 && sizeof(Instance)==48 && sizeof(Key)==16);

class Pipeline {
    static constexpr char source[] =
#include "shaders.inl"
    ;
    struct Constants {
        Camera camera;
        uint32_t time, births, serial_base;
        float dt, alpha;
        uint32_t stride, span, base;
    } cb_{};
    static_assert(sizeof(Constants)==240);
    struct Buffer {
        ComPtr<ID3D11Buffer> data;
        ComPtr<ID3D11ShaderResourceView> srv;
        ComPtr<ID3D11UnorderedAccessView> uav;
    };
    ComPtr<ID3D11Device> device_;
    ComPtr<ID3D11DeviceContext> ctx_;
    ComPtr<ID3D11ComputeShader> advance_, emit_, cull_, seed_, merge_;
    ComPtr<ID3D11VertexShader> ship_vs_, particle_vs_;
    ComPtr<ID3D11PixelShader> color_;
    ComPtr<ID3D11InputLayout> layout_;
    ComPtr<ID3D11BlendState> alpha_blend_;
    ComPtr<ID3D11DepthStencilState> transparent_depth_;
    ComPtr<ID3D11Buffer> constants_, quad_;
    Buffer args_[2], pool_[2], ships_, events_, bursts_, batches_, poses_, keys_;
    std::vector<Mesh> meshes_;
    std::vector<Batch> runs_;
    std::vector<DrawArgs> commands_;
    struct Cohort { uint32_t last_death, count; };
    std::vector<Cohort> cohorts_;
    uint64_t sequence_ = 0;
    uint32_t capacity_, max_runs_, current_ = 0, upper_ = 0, serial_ = 0;

    static void check(HRESULT hr) {
        if (FAILED(hr)) throw std::runtime_error("D3D11 error " + std::to_string(hr));
    }
    Buffer buffer(uint32_t count, uint32_t stride, bool write, bool raw=false) {
        D3D11_BUFFER_DESC d{};
        d.ByteWidth = count*stride;
        d.BindFlags = D3D11_BIND_SHADER_RESOURCE | (write ? D3D11_BIND_UNORDERED_ACCESS : 0u);
        d.MiscFlags = raw ? D3D11_RESOURCE_MISC_BUFFER_ALLOW_RAW_VIEWS | D3D11_RESOURCE_MISC_DRAWINDIRECT_ARGS
                          : D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
        d.StructureByteStride = raw ? 0 : stride;
        Buffer b;
        check(device_->CreateBuffer(&d,nullptr,&b.data));
        D3D11_SHADER_RESOURCE_VIEW_DESC s{};
        s.ViewDimension = D3D11_SRV_DIMENSION_BUFFEREX;
        s.Format = raw ? DXGI_FORMAT_R32_TYPELESS : DXGI_FORMAT_UNKNOWN;
        s.BufferEx.NumElements = raw ? d.ByteWidth/4 : count;
        s.BufferEx.Flags = raw ? D3D11_BUFFEREX_SRV_FLAG_RAW : 0;
        check(device_->CreateShaderResourceView(b.data.Get(),&s,&b.srv));
        if (write) {
            D3D11_UNORDERED_ACCESS_VIEW_DESC u{};
            u.ViewDimension = D3D11_UAV_DIMENSION_BUFFER;
            u.Format = s.Format;
            u.Buffer.NumElements = s.BufferEx.NumElements;
            u.Buffer.Flags = raw ? D3D11_BUFFER_UAV_FLAG_RAW : 0;
            check(device_->CreateUnorderedAccessView(b.data.Get(),&u,&b.uav));
        }
        return b;
    }
    template<class T> void upload(Buffer& b, const std::vector<T>& data) {
        if (data.empty()) return;
        D3D11_BOX box{0,0,0,static_cast<UINT>(data.size()*sizeof(T)),1,1};
        ctx_->UpdateSubresource(b.data.Get(),0,&box,data.data(),0,0);
    }
    void constants() {
        ctx_->UpdateSubresource(constants_.Get(),0,nullptr,&cb_,0,0);
    }
    void dispatch(ID3D11ComputeShader* cs, UINT n) {
        constants();
        ctx_->CSSetConstantBuffers(0,1,constants_.GetAddressOf());
        ctx_->CSSetShader(cs,nullptr,0);
        ctx_->Dispatch(n,1,1);
    }
    void unbind() {
        ID3D11ShaderResourceView* inputs[9]{};
        ID3D11UnorderedAccessView* outputs[4]{};
        ctx_->CSSetUnorderedAccessViews(0,4,outputs,nullptr);
        ctx_->CSSetShaderResources(0,9,inputs);
        ctx_->VSSetShaderResources(5,3,inputs);
    }
public:
    Pipeline(ID3D11Device* device, decltype(&D3DCompile) compile,
             std::vector<Mesh> meshes, uint32_t capacity=65536, uint32_t max_runs=4096)
        : device_(device), meshes_(std::move(meshes)), capacity_(capacity), max_runs_(max_runs) {
        if (!device || !compile || device->GetFeatureLevel()<D3D_FEATURE_LEVEL_11_0 ||
            !std::has_single_bit(capacity) || capacity<256 || capacity>1048576 ||
            !max_runs || max_runs>65535) throw std::invalid_argument("unsupported device or limits");
        device->GetImmediateContext(&ctx_);
        auto shader = [&](const char* entry, const char* profile) {
            ComPtr<ID3DBlob> blob, log;
            HRESULT hr = compile(source,sizeof(source)-1,nullptr,nullptr,nullptr,entry,profile,
                D3DCOMPILE_ENABLE_STRICTNESS | D3DCOMPILE_IEEE_STRICTNESS,0,&blob,&log);
            if (FAILED(hr) && log) throw std::runtime_error(static_cast<const char*>(log->GetBufferPointer()));
            check(hr);
            return blob;
        };
        auto compute = [&](const char* name, ComPtr<ID3D11ComputeShader>& cs) {
            auto b = shader(name,"cs_5_0");
            check(device->CreateComputeShader(b->GetBufferPointer(),b->GetBufferSize(),nullptr,&cs));
        };
        compute("Cull",cull_);
        compute("Advance",advance_);
        compute("Emit",emit_);
        compute("SeedSort",seed_);
        compute("Merge",merge_);
        auto b = shader("ShipVS","vs_5_0");
        check(device->CreateVertexShader(b->GetBufferPointer(),b->GetBufferSize(),nullptr,&ship_vs_));
        D3D11_INPUT_ELEMENT_DESC pos{"POSITION",0,DXGI_FORMAT_R32G32B32_FLOAT,0,0,D3D11_INPUT_PER_VERTEX_DATA,0};
        check(device->CreateInputLayout(&pos,1,b->GetBufferPointer(),b->GetBufferSize(),&layout_));
        b = shader("ParticleVS","vs_5_0");
        check(device->CreateVertexShader(b->GetBufferPointer(),b->GetBufferSize(),nullptr,&particle_vs_));
        b = shader("ColorPS","ps_5_0");
        check(device->CreatePixelShader(b->GetBufferPointer(),b->GetBufferSize(),nullptr,&color_));
        D3D11_BUFFER_DESC d{};
        d.ByteWidth = sizeof(Constants);
        d.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
        check(device->CreateBuffer(&d,nullptr,&constants_));
        const uint16_t quad[]{0,2,1,1,2,3};
        d.ByteWidth = sizeof(quad);
        d.BindFlags = D3D11_BIND_INDEX_BUFFER;
        D3D11_SUBRESOURCE_DATA init{quad,0,0};
        check(device->CreateBuffer(&d,&init,&quad_));
        D3D11_BLEND_DESC blend{};
        blend.RenderTarget[0] = {TRUE,D3D11_BLEND_SRC_ALPHA,D3D11_BLEND_INV_SRC_ALPHA,D3D11_BLEND_OP_ADD,
                                 D3D11_BLEND_ONE,D3D11_BLEND_INV_SRC_ALPHA,D3D11_BLEND_OP_ADD,0xf};
        check(device->CreateBlendState(&blend,&alpha_blend_));
        D3D11_DEPTH_STENCIL_DESC depth{};
        depth.DepthEnable = TRUE;
        depth.DepthFunc = D3D11_COMPARISON_LESS_EQUAL;
        depth.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ZERO;
        check(device->CreateDepthStencilState(&depth,&transparent_depth_));
        for (auto& a : args_) a = buffer(max_runs+1,sizeof(DrawArgs),true,true);
        for (auto& p : pool_) p = buffer(capacity,sizeof(Particle),true);
        const UINT zero[4]{};
        ctx_->ClearUnorderedAccessViewUint(args_[0].uav.Get(),zero);
        ships_ = buffer(capacity,sizeof(Ship),false);
        events_ = buffer(capacity,sizeof(Particle),false);
        bursts_ = buffer(capacity/32,sizeof(Spawn),false);
        poses_ = buffer(capacity,sizeof(Instance),true);
        keys_ = buffer(capacity,sizeof(Key),true);
        batches_ = buffer(max_runs,sizeof(Batch),false);
        runs_.reserve(max_runs);
        commands_.reserve(max_runs+1);
        cohorts_.reserve(capacity);
    }

    // Validate the whole packet before advancing either ping-pong buffer.
    // Each cohort reserves capacity until its longest-lived particle expires.
    // This bound can reject work early, but can never overwrite live slots.
    bool advance(const Frame& f) {
        if (f.sequence <= sequence_ || f.time_ms < cb_.time || f.ships.size()>capacity_ ||
            f.births.size()>capacity_ || f.batches.size()>max_runs_) return false;
        size_t end = 0;
        for (auto& b : f.batches) {
            if (b.first!=end || !b.count || b.mesh>=meshes_.size() || b.material!=0 ||
                !meshes_[b.mesh].vertices || !meshes_[b.mesh].indices || !meshes_[b.mesh].index_count)
                return false;
            end += b.count;
        }
        if (end!=f.ships.size()) return false;
        if (f.events.size()>capacity_/32 || (!f.events.empty() && f.time_ms>UINT32_MAX-1500))
            return false;
        for (auto& e : f.events)
            if (e.effect!=Effect::explosion && e.effect!=Effect::exhaust) return false;
        const uint32_t spawned = static_cast<uint32_t>(f.births.size()+f.events.size()*32);
        uint32_t latest = f.events.empty() ? 0u : f.time_ms+1500, retained = upper_;
        for (const auto& p : f.births) {
            if (p.death_ms<=f.time_ms) return false;
            latest = std::max(latest,p.death_ms);
        }
        for (auto c : cohorts_) if (c.last_death<=f.time_ms) retained -= c.count;
        if (spawned>capacity_-retained || spawned>UINT32_MAX-serial_) return false;
        std::erase_if(cohorts_,[&](auto c){ return c.last_death<=f.time_ms; });
        cb_.births = static_cast<uint32_t>(f.births.size());
        if (spawned) cohorts_.push_back({latest,spawned});
        cb_.serial_base = serial_;
        serial_ += spawned;
        cb_.dt = (f.time_ms-cb_.time)*.001f;
        cb_.time = f.time_ms;
        cb_.camera = f.camera;
        runs_ = f.batches;
        commands_.clear();
        commands_.push_back({6,0,0,0,0});
        for (const auto& b : runs_) commands_.push_back({meshes_[b.mesh].index_count,0,0,0,0});
        const auto dest = 1-current_;
        upload(args_[dest],commands_);
        upload(ships_,f.ships);
        upload(batches_,runs_);
        upload(events_,f.births);
        upload(bursts_,f.events);
        ID3D11ShaderResourceView* inputs[]{pool_[current_].srv.Get(),events_.srv.Get(),args_[current_].srv.Get()};
        ctx_->CSSetShaderResources(2,3,inputs);
        ID3D11UnorderedAccessView* outputs[]{args_[dest].uav.Get(),nullptr,pool_[dest].uav.Get()};
        ctx_->CSSetUnorderedAccessViews(0,3,outputs,nullptr);
        if (upper_+cb_.births) dispatch(advance_.Get(),(upper_+cb_.births+255)/256);
        if (!f.events.empty()) {
            ctx_->CSSetShaderResources(8,1,bursts_.srv.GetAddressOf());
            dispatch(emit_.Get(),static_cast<UINT>(f.events.size()));
        }
        unbind();
        upper_ = retained+spawned;
        current_ = dest;
        sequence_ = f.sequence;
        if (upper_) {
            const auto width = std::max(256u,std::bit_ceil(upper_));
            ID3D11ShaderResourceView* live[]{args_[current_].srv.Get(),pool_[current_].srv.Get()};
            ctx_->CSSetShaderResources(4,2,live);
            ctx_->CSSetUnorderedAccessViews(3,1,keys_.uav.GetAddressOf(),nullptr);
            dispatch(seed_.Get(),width/256);
            for (cb_.span=512;cb_.span<=width;cb_.span*=2)
                for (cb_.stride=cb_.span/2;cb_.stride>=128;cb_.stride/=2)
                    dispatch(merge_.Get(),width/256);
            unbind();
        }
        return true;
    }

    // Re-rendering never replays births or advances particle time. Caller
    // owns RT, depth target, rasterizer and viewport on the dedicated context.
    bool draw(float alpha) {
        if (!sequence_ || !(alpha>=0 && alpha<=1)) return false;
        cb_.alpha = alpha;
        if (!runs_.empty()) {
            ID3D11ShaderResourceView* src[]{ships_.srv.Get(),batches_.srv.Get()};
            ID3D11UnorderedAccessView* dst[]{args_[current_].uav.Get(),poses_.uav.Get()};
            ctx_->CSSetShaderResources(0,2,src);
            ctx_->CSSetUnorderedAccessViews(0,2,dst,nullptr);
            dispatch(cull_.Get(),static_cast<UINT>(runs_.size()));
            unbind();
        }
        ctx_->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ctx_->IASetInputLayout(layout_.Get());
        ctx_->PSSetShader(color_.Get(),nullptr,0);
        ctx_->VSSetShader(ship_vs_.Get(),nullptr,0);
        ctx_->VSSetConstantBuffers(0,1,constants_.GetAddressOf());
        ctx_->VSSetShaderResources(7,1,poses_.srv.GetAddressOf());
        ctx_->OMSetBlendState(nullptr,nullptr,UINT_MAX);
        ctx_->OMSetDepthStencilState(nullptr,0);
        UINT offset = 0, stride = 12;
        UINT arg = sizeof(DrawArgs);
        for (const auto& b : runs_) {
            cb_.base = b.first;
            constants();
            const auto& m = meshes_[b.mesh];
            ctx_->IASetVertexBuffers(0,1,m.vertices.GetAddressOf(),&stride,&offset);
            ctx_->IASetIndexBuffer(m.indices.Get(),DXGI_FORMAT_R32_UINT,0);
            ctx_->DrawIndexedInstancedIndirect(args_[current_].data.Get(),arg);
            arg += sizeof(DrawArgs);
        }
        if (upper_) {
            constants();
            ctx_->OMSetBlendState(alpha_blend_.Get(),nullptr,UINT_MAX);
            ctx_->OMSetDepthStencilState(transparent_depth_.Get(),0);
            ctx_->IASetInputLayout(nullptr);
            ctx_->IASetIndexBuffer(quad_.Get(),DXGI_FORMAT_R16_UINT,0);
            ctx_->VSSetShader(particle_vs_.Get(),nullptr,0);
            ID3D11ShaderResourceView* src[]{pool_[current_].srv.Get(),keys_.srv.Get()};
            ctx_->VSSetShaderResources(5,2,src);
            ctx_->DrawIndexedInstancedIndirect(args_[current_].data.Get(),0);
        }
        unbind();
        return true;
    }
    // Borrowed for offline validation. No staging copies in the render loop.
    ID3D11Buffer* arguments() const { return args_[current_].data.Get(); }
    ID3D11Buffer* particles() const { return pool_[current_].data.Get(); }
    ID3D11Buffer* keys() const { return keys_.data.Get(); }
    ID3D11Buffer* instances() const { return poses_.data.Get(); }
};
} // namespace mts::render_gpu
