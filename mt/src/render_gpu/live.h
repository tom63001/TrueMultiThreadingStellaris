#pragma once
#include <windows.h>
#include <cstdint>
#include <cstring>

namespace mts::render_gpu::live {

// Optional observer diagnostic. Only matrices and value IDs cross processes.
// The renderer creates a fresh mapping, the game never waits for a reader.
inline constexpr wchar_t name[] = L"Local\\MTS_9281_RenderFrames_v1";
inline constexpr uint32_t limit = 65536;
struct Pose { uint32_t handle; float matrix[16]; };
struct Slot {
    volatile LONG state; // 0 free, 1 producer, 2 ready, 3 consumer
    uint32_t count;
    uint64_t sequence;
    int32_t system;
    float vp[16];
    Pose poses[limit];
};
struct Mapping {
    volatile LONG producer;
    Slot slots[3];
};
static_assert(sizeof(Pose)==68 && offsetof(Slot,poses)==84);

class Publisher {
    Mapping* mapping_ = nullptr;
    uint64_t sequence_ = 0;
    bool tried_ = false;
public:
    Slot* begin(int32_t system, const void* vp) noexcept {
        if (!tried_) {
            tried_ = true;
            HANDLE h = OpenFileMappingW(FILE_MAP_WRITE,FALSE,name);
            if (!h) return nullptr;
            auto* view = static_cast<Mapping*>(MapViewOfFile(h,FILE_MAP_WRITE,0,0,sizeof(Mapping)));
            CloseHandle(h);
            if (!view) return nullptr;
            if (InterlockedCompareExchange(&view->producer,static_cast<LONG>(GetCurrentProcessId()),0)!=0) {
                UnmapViewOfFile(view);
                return nullptr;
            }
            mapping_ = view;
        }
        if (!mapping_) return nullptr;
        ++sequence_;
        for (auto& s : mapping_->slots) {
            if (InterlockedCompareExchange(&s.state,1,0)!=0) continue;
            s.count=0;
            s.sequence=sequence_;
            s.system=system;
            std::memcpy(s.vp,vp,sizeof(s.vp));
            return &s;
        }
        return nullptr;
    }
    void close() noexcept {
        if (mapping_) UnmapViewOfFile(mapping_);
        mapping_=nullptr;
        tried_=false;
    }
};
} // namespace mts::render_gpu::live
