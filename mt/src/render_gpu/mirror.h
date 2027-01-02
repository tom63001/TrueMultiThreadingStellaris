#pragma once
#include "frame.h"
#include "live.h"
#include <DirectXMath.h>
#include <algorithm>
#include <cmath>
#include <unordered_map>

namespace mts::render_gpu {

// Receiver-side conversion only. World transforms use row vectors in 9281.
// The test mesh has a conservative unit sphere and no skeleton.
class Mirror {
    struct Previous { uint64_t sequence; Vec4 p, q; };
    std::unordered_map<uint32_t,Previous> previous_;
    uint64_t last_ = 0;
    int32_t system_ = -1;
    live::Mapping* view_ = nullptr;
    HANDLE owner_ = nullptr;
public:
    Mirror() {
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,
                                      sizeof(live::Mapping),live::name);
        if (!h) return;
        if (GetLastError()!=ERROR_ALREADY_EXISTS)
            view_=static_cast<live::Mapping*>(MapViewOfFile(h,FILE_MAP_WRITE,0,0,sizeof(live::Mapping)));
        owner_ = h;
    }
    ~Mirror() {
        if (view_) UnmapViewOfFile(view_);
        if (owner_) CloseHandle(owner_);
    }
    Mirror(const Mirror&)=delete;
    Mirror& operator=(const Mirror&)=delete;
    bool ready() const { return view_!=nullptr; }

    static bool projection(const float* vp, Camera& out) {
        using namespace DirectX;
        XMFLOAT4X4 m;
        std::memcpy(&m,vp,sizeof(m));
        auto t=XMMatrixTranspose(XMLoadFloat4x4(&m));
        auto store=[](Vec4& dst,FXMVECTOR a) {
            XMFLOAT4 v;
            XMStoreFloat4(&v,a);
            dst={v.x,v.y,v.z,v.w};
        };
        for (int i=0;i<4;++i) store(out.clip[i],t.r[i]);
        // D3D clip range is -w..w for x/y and 0..w for z.
        XMVECTOR planes[]{t.r[3]+t.r[0],t.r[3]-t.r[0],t.r[3]+t.r[1],
                          t.r[3]-t.r[1],t.r[2],t.r[3]-t.r[2]};
        for (int i=0;i<6;++i) {
            const auto len=XMVectorGetX(XMVector3Length(planes[i]));
            if (!std::isfinite(len) || !std::isfinite(XMVectorGetW(planes[i]))) return false;
            if (len==0) {
                if (i!=5 || XMVectorGetW(planes[i])<0) return false;
                out.planes[i]={0,0,0,1}; // infinite far plane
            } else store(out.planes[i],planes[i]/len);
        }
        out.depth=out.clip[3];
        // For a centered perspective projection the first two rows give
        // camera right/up, whereas the side-plane normals point inward.
        store(out.right,XMVector3Normalize(XMVectorSetW(t.r[0],0)));
        store(out.up,XMVector3Normalize(XMVectorSetW(t.r[1],0)));
        return true;
    }
    bool receive(Frame& out) {
        if (!view_) return false;
        live::Slot* oldest=nullptr;
        for (auto& s:view_->slots) {
            if (InterlockedCompareExchange(&s.state,3,2)!=2) continue;
            if (!oldest || s.sequence<oldest->sequence) {
                if (oldest) InterlockedExchange(&oldest->state,2);
                oldest=&s;
            } else InterlockedExchange(&s.state,2);
        }
        if (!oldest) return false;
        struct Release {
            live::Slot* slot;
            ~Release(){ InterlockedExchange(&slot->state,0); }
        } release{oldest};
        const auto& packet=*oldest;
        const auto count=packet.count;
        if (packet.sequence<=last_ || count>live::limit || !count) return false;
        if (!projection(packet.vp,out.camera)) return false;
        if (system_!=packet.system || last_+1!=packet.sequence) previous_.clear();
        system_=packet.system;
        last_=packet.sequence;
        out.sequence=last_;
        out.time_ms=0;
        out.ships.clear();
        out.births.clear();
        out.events.clear();
        out.batches.clear();
        for (uint32_t i=0;i<count;++i) {
            using namespace DirectX;
            const auto& pose=packet.poses[i];
            XMFLOAT4X4 matrix;
            std::memcpy(&matrix,pose.matrix,sizeof(matrix));
            XMVECTOR scale,q,pos;
            if (!XMMatrixDecompose(&scale,&q,&pos,XMLoadFloat4x4(&matrix)) ||
                XMVector4IsNaN(q) || XMVector4IsInfinite(q) ||
                XMVector3IsNaN(pos) || XMVector3IsInfinite(pos)) continue;
            Vec4 p{matrix._41,matrix._42,matrix._43,1};
            Vec4 rotation{XMVectorGetX(q),XMVectorGetY(q),XMVectorGetZ(q),XMVectorGetW(q)};
            auto& old=previous_[pose.handle];
            bool adjacent=old.sequence && old.sequence+1==last_;
            out.ships.push_back({adjacent?old.p:p,p,adjacent?old.q:rotation,rotation,{1,1,1,1}});
            old={last_,p,rotation};
        }
        std::erase_if(previous_,[&](auto& pair){return pair.second.sequence!=last_;});
        if (out.ships.empty()) return false;
        out.batches.push_back({0,static_cast<uint32_t>(out.ships.size()),0,0});
        return true;
    }
};
} // namespace mts::render_gpu
