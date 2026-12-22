#pragma once

#include "../mt_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts::v314 {

// ============================================================================
// Stage 6 + Stage 6.5 Render Pipeline & Interactive Smoothness Module
// Ported to Stellaris Circinus v3.14.1592653 (b9c5)
// Target binary: ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000
//
// Strictly visual/UI/input pipeline optimizations — ZERO simulation state mutations:
//   S6R1 / S6R1v4 (MTS_OPT_S6_RENDER_GUI + MTS_OPT_S6_RENDER_GUITREE):
//     CGuiGraphics::CollectRenderObjects (0x01816f70) + 5 O(1) CGuiObject tree hooks
//     (0x018223b0, 0x01822460, 0x018224d0, 0x01822530, 0x01822580):
//     Adaptive Per-Parent Giant-Container Mirror (Subtree Flat-DFS + 8T parallel
//     visibility pre-scan + auto-downgrade to 1-level Direct-Sibling Mirror on
//     grandchild churn; devirtualized IsVisible/AreChildrenVisible/ShouldRender/
//     PreCollect; hoisted mouse transform; inline PushBack).
//   S6R2a (MTS_OPT_S6_RENDER_CULLICONS):
//     CMapIconManager::CullIcons (0x012b67f0) persistent scratch reuse, single-pass
//     4-group bucketing (v3.14 groups 0..3; fast-skips grp==4 GalacticObjMapIcons),
//     20B HotClusterBox L1-dense AABB overlap, singleton ApplyCluster (0x012b5590) elision.
//   S6R2b (MTS_OPT_S6_RENDER_MAPICONS):
//     CMapIconManager::Update (0x012b60e0, (void*, float) ABI) minimized skip +
//     stationary Galaxy-View fast-forward pacing when MTS_RENDER_FAST_HZ >= 0.
//   S6R3a + S6R3b (MTS_OPT_S6_RENDER_INPUT):
//     CGui::HandleInput (0x01819c20) minimized + idle-MidTickRender fast return,
//     instant event-driven native FPS wake on events->count(+0x10) > 0, and 8-thread
//     parallel read-only pre-filter in 0x0181a310..0x0181a37d (r12=mouse, r13=focus).
//   S6R4 (MTS_OPT_S6_RENDER_DBLCLICK):
//     IAT hook on USER32.dll!GetDoubleClickTime (0x01d7dca8) via iat_patch()
//     caching for 5s via 1-cycle user-mode GetTickCount64().
//   S6R5 + S6R5b (MTS_OPT_S6_RENDER_PACE):
//     CApplication::UpdateOneFrame (0x01669890) + CInGameIdler::Render (0x006f4bd0,
//     1-arg ABI) + zero-hook MidTick pre-gate via mts_set_midtick_pregate(), with
//     periodic D3D11/Gfx command-queue drain floor (4 Hz minimized / 2 Hz fast_hz==0).
//   S6R6 (MTS_OPT_S6_RENDER_GALICONS):
//     CMapIconManager::UpdateGalacticObjIcons (0x012b8580) + UpdateIconArray
//     (0x012ba250): instant Solar-System View empty skip, O(N) all_icons compaction
//     on solar-system entry, and off-screen viewport gating with frame-1 refresh.
//   S6R7 (MTS_RENDER_SMOOTH_INTERACT):
//     CInGameIdler::UpdateTickSpeed (0x006fd2f0): smooth interactive tick budget
//     (default 16ms / ~60 Hz) triggered ONLY on sys_diff or focused cam_diff (never on
//     generic user input events), preserving 100% determinism and 0 idle overhead.
// ============================================================================

namespace render_rva {

// Hooked / patched function RVAs (0 collisions with opt_v314_scheduler / fastmath)
inline constexpr uint32_t kCollectRenderObjects  = 0x01816f70u; // S6R1
inline constexpr uint32_t kGuiObjDtor            = 0x018223b0u; // S6R1t1
inline constexpr uint32_t kGuiObjUnlink          = 0x01822460u; // S6R1t2 (7B clean leaf)
inline constexpr uint32_t kGuiObjAttachBack      = 0x018224d0u; // S6R1t3
inline constexpr uint32_t kGuiObjAttachFront     = 0x01822530u; // S6R1t4
inline constexpr uint32_t kGuiObjInsertAfter     = 0x01822580u; // S6R1t5 (7B clean leaf)
inline constexpr uint32_t kMapIconCullIcons      = 0x012b67f0u; // S6R2a
inline constexpr uint32_t kMapIconMgrUpdate      = 0x012b60e0u; // S6R2b (void*, float)
inline constexpr uint32_t kGuiHandleInput        = 0x01819c20u; // S6R3a
inline constexpr uint32_t kGuiHandleInputLoop    = 0x0181a310u; // S6R3b (14B patch -> near stub)
inline constexpr uint32_t kGuiHandleInputResume  = 0x0181a37du; // S6R3b resume target (test r13, r13)
inline constexpr uint32_t kIatGetDoubleClickTime = 0x01d7dca8u; // S6R4 USER32.dll!GetDoubleClickTime IAT
inline constexpr uint32_t kAppUpdateOneFrame     = 0x01669890u; // S6R5a
inline constexpr uint32_t kInGameIdlerRender     = 0x006f4bd0u; // S6R5b (1-arg CInGameIdler*)
inline constexpr uint32_t kUpdateGalObjIcons     = 0x012b8580u; // S6R6a
inline constexpr uint32_t kUpdateGalIconArray    = 0x012ba250u; // S6R6b
inline constexpr uint32_t kUpdateTickSpeed       = 0x006fd2f0u; // S6R7

// Verified engine helper & devirtualized vtable target RVAs (called/read, NEVER hooked)
inline constexpr uint32_t kGuiObjIsVisible       = 0x00ba68b0u; // movzx eax, byte ptr [rcx+0xb4]; ret
inline constexpr uint32_t kGuiObjChildrenVis     = 0x00ba6640u; // movzx eax, byte ptr [rcx+0xf0]; ret
inline constexpr uint32_t kGuiRetTrue            = 0x000e54f0u; // mov al, 1; ret
inline constexpr uint32_t kGuiRetFalse           = 0x000e54a0u; // xor al, al; ret
inline constexpr uint32_t kGuiRetZero32          = 0x00099d10u; // xor eax, eax; ret
inline constexpr uint32_t kGuiRetVoid            = 0x00099cf0u; // ret 0
inline constexpr uint32_t kGuiShouldRenderPtr    = 0x01897fd0u; // cmp qword ptr [rcx+0x140], 0; setne al; ret
inline constexpr uint32_t kCArrayPushBack        = 0x0009cac0u; // CArray<void*>::PushBack
inline constexpr uint32_t kCArrayInsertAt        = 0x0009e280u; // CArray<void*>::InsertAt(arr, idx, &elem)
inline constexpr uint32_t kGuiVisibleCounter     = 0x02c180c0u; // uint32_t debug visible widget count
inline constexpr uint32_t kGuiHitConstA          = 0x02b0cc90u; // arg3 to vfn[+0x90]
inline constexpr uint32_t kGuiHitConstB          = 0x02b0ccd0u; // 12B template & arg5 to vfn[+0x90]

inline constexpr uint32_t kCullIconsDebugFlag    = 0x02c16ab3u; // uint8_t debug wireframe draw flag
inline constexpr uint32_t kCullIconsApply        = 0x012b5590u; // void __fastcall(SIconCluster*)
inline constexpr uint32_t kMapIconShouldCull     = 0x012d4dc0u; // movzx eax, byte ptr [rcx+0x10]; ret
inline constexpr uint32_t kGalObjGetCullGroup    = 0x001c3640u; // mov eax, 4; ret (v3.14 skip group)
inline constexpr uint32_t kGalObjMapIconVtable   = 0x01f8c700u; // CGalacticObjectMapIcon vtable
inline constexpr uint32_t kIsPosOnScreenGrid     = 0x012b9260u; // uint8_t __fastcall(CMapIconManager*, const float*)
inline constexpr uint32_t kGalIconParallelFor    = 0x012bbc10u; // void* __fastcall(void** out_ctx, const int32_t* range3, void** pp_array)
inline constexpr uint32_t kWaitGroupWait         = 0x017743f0u; // CTaskWaitGroup::Wait(wg)
inline constexpr uint32_t kWaitGroupVecDtor      = 0x000a0650u; // release WaitGroup vector
inline constexpr uint32_t kCrtFreeSized          = 0x01c57e68u; // void __fastcall(void* ptr, size_t sz)
inline constexpr uint32_t kNumTaskThreads        = 0x02c08268u; // int32_t g_NumTaskThreads

// Global engine state pointers & flags
inline constexpr uint32_t kGameStatePtr          = 0x02c11998u; // CGameState* (+0x24 int32 num_players)
inline constexpr uint32_t kGraphicsPtr           = 0x02c17c98u; // CGraphics* (+0x90 uint8_t is_window_active)
inline constexpr uint32_t kInGameIdlerPtr        = 0x02c11a28u; // CInGameIdler*
inline constexpr uint32_t kInMidTickRenderFlag   = 0x02284828u; // uint8_t set 1 in MidTickRender (0x00161a20)
inline constexpr uint32_t kInMidTickRenderFlag2  = 0x02284928u; // uint8_t set 1 in MidTickRender (0x00161a20)
inline constexpr uint32_t kSdlVideoDevicePtr     = 0x022c1d48u; // SDL_VideoDevice* (0x019cbe39)
inline constexpr uint32_t kSdlDevWindowsOff      = 0x308u;      // SDL_Window* head
inline constexpr uint32_t kSdlWinFlagsOff        = 0x40u;       // uint32_t SDL_WindowFlags (0x40 = SDL_WINDOW_MINIMIZED)
inline constexpr uint32_t kSdlWinDriverDataOff   = 0xd8u;       // SDL_WindowData*
inline constexpr uint32_t kSdlWinDataHwndOff     = 0x08u;       // HWND

// Verified CInGameIdler struct offsets
inline constexpr uint32_t kIdlerCamVpOff         = 0x268u;      // float[16] (CCamera+0x80 @ +0x1e8+0x80)
inline constexpr uint32_t kIdlerCamPosOff        = 0x368u;      // float[3]  (CCamera+0x180 @ +0x1e8+0x180)
inline constexpr uint32_t kIdlerViewedSysOff     = 0x45cu;      // int32_t (-1 = Galaxy View, >=0 = Solar System)
inline constexpr uint32_t kIdlerGameSpeedOff     = 0x560u;      // int32_t (0..4; 3=Fast, 4=Fastest)
inline constexpr uint32_t kIdlerGamePausedOff    = 0x564u;      // uint8_t (0=running, 1=paused)
inline constexpr uint32_t kIdlerInMidTickOff     = 0x58cu;      // uint8_t (1 inside AdvanceTick/MidTickRender)
inline constexpr uint32_t kIdlerExitingOff       = 0x948u;      // uint8_t (!=0 during exit/load)

// Verified CGraphics struct offsets
inline constexpr uint32_t kGraphicsActiveOff     = 0x90u;       // uint8_t (0=inactive/minimized, 1=active)

// Verified CGuiGraphics offsets (0x01816f70)
inline constexpr uint32_t kGuiGfxWidthOff        = 0x28u;
inline constexpr uint32_t kGuiGfxHeightOff       = 0x2cu;
inline constexpr uint32_t kGuiGfxScaleXOff       = 0x84u;
inline constexpr uint32_t kGuiGfxScaleYOff       = 0x88u;
inline constexpr uint32_t kGuiGfxVpYOff          = 0x2c0u;
inline constexpr uint32_t kGuiGfxVpXOff          = 0x2c4u;
inline constexpr uint32_t kGuiGfxOffXOff         = 0x2d0u;
inline constexpr uint32_t kGuiGfxOffYOff         = 0x2d4u;
inline constexpr uint32_t kGuiGfxMouseXOff       = 0x320u;
inline constexpr uint32_t kGuiGfxMouseYOff       = 0x324u;

// Verified CGuiObject offsets (0x01816f70, 0x018223b0..0x018225cf)
inline constexpr uint32_t kGuiObjAlwaysHoverOff  = 0x46u;
inline constexpr uint32_t kGuiObjLocalPosOff     = 0x54u;
inline constexpr uint32_t kGuiObjGlobalPosOff    = 0x5cu;
inline constexpr uint32_t kGuiObjPrevSiblingOff  = 0x68u;
inline constexpr uint32_t kGuiObjNextSiblingOff  = 0x70u;
inline constexpr uint32_t kGuiObjFirstChildOff   = 0x78u;
inline constexpr uint32_t kGuiObjLastChildOff    = 0x80u;
inline constexpr uint32_t kGuiObjParentOff       = 0x88u;
inline constexpr uint32_t kGuiObjHoverTagOff     = 0x90u;
inline constexpr uint32_t kGuiObjScissorOff      = 0xa0u;
inline constexpr uint32_t kGuiObjClipModeOff     = 0xb0u;
inline constexpr uint32_t kGuiObjVisibleOff      = 0xb4u;
inline constexpr uint32_t kGuiObjHasScissorOff   = 0xb6u;
inline constexpr uint32_t kGuiObjChildrenVisOff  = 0xf0u;
inline constexpr uint32_t kGuiObjRenderPtrOff    = 0x140u;
inline constexpr uint32_t kGuiObjVfnChildrenVis  = 0x2c0u;      // slot +0x2c0 in v3.14!

// Verified CGui offsets (0x01819c20)
inline constexpr uint32_t kGuiElemsDataOff       = 0x120u;
inline constexpr uint32_t kGuiElemsCountOff      = 0x12cu;
inline constexpr uint32_t kGuiClearQwordOff      = 0x138u;
inline constexpr uint32_t kGuiClearDwordOff      = 0x154u;
inline constexpr uint32_t kGuiClearFlagAOff      = 0x1a8u;
inline constexpr uint32_t kGuiFocusedElemOff     = 0x1b0u;
inline constexpr uint32_t kGuiClearFlagBOff      = 0x1e8u;
inline constexpr uint32_t kGuiEventsCountOff     = 0x10u;

// Verified CMapIconManager & CGalacticObjectMapIcon offsets
inline constexpr uint32_t kMgrAllIconsOff        = 0x28u;
inline constexpr uint32_t kMgrGalIconsOff        = 0xd0u;
inline constexpr uint32_t kMgrGalPoolOff         = 0xe8u;
inline constexpr uint32_t kMgrGridActiveOff      = 0x234u;
inline constexpr uint32_t kIconPosOff            = 0x48u;
inline constexpr uint32_t kIconClusteredOff      = 0x74u;
inline constexpr uint32_t kIconNeedsUpdateOff    = 0x7cu;
inline constexpr uint32_t kIconForceFullUpdOff   = 0x812u;
inline constexpr uint32_t kMapIconCullGroups     = 4u;

// Verified 12-byte / 14-byte prologue & patch signatures
inline constexpr uint8_t kSigCollectRenderObjects[12] = {
    0x4d, 0x85, 0xc0, 0x0f, 0x84, 0x0e, 0x04, 0x00, 0x00, 0x4c, 0x8b, 0xdc
};
inline constexpr uint8_t kSigGuiObjDtor[12] = {
    0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x48, 0x8d, 0x05
};
inline constexpr uint8_t kSigGuiObjUnlink[12] = {
    0x48, 0x8b, 0x51, 0x70, 0x48, 0x85, 0xd2, 0x74, 0x08, 0x48, 0x8b, 0x41
};
inline constexpr uint8_t kSigGuiObjAttachBack[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
inline constexpr uint8_t kSigGuiObjAttachFront[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
inline constexpr uint8_t kSigGuiObjInsertAfter[12] = {
    0x48, 0x8b, 0x82, 0x88, 0x00, 0x00, 0x00, 0x48, 0x89, 0x81, 0x88, 0x00
};
inline constexpr uint8_t kSigMapIconCullIcons[12] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41
};
inline constexpr uint8_t kSigMapIconMgrUpdate[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0xf3, 0x0f, 0x11, 0x4c, 0x24, 0x10, 0x55
};
inline constexpr uint8_t kSigGuiHandleInput[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
inline constexpr uint8_t kSigGuiHandleInputLoop[14] = {
    0x48, 0x8b, 0xbe, 0x20, 0x01, 0x00, 0x00, 0x48, 0x63, 0x86, 0x2c, 0x01, 0x00, 0x00
};
inline constexpr uint8_t kSigAppUpdateOneFrame[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
inline constexpr uint8_t kSigInGameIdlerRender[12] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57, 0x48
};
inline constexpr uint8_t kSigUpdateGalObjIcons[12] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41
};
inline constexpr uint8_t kSigUpdateGalIconArray[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x56, 0x41, 0x57
};
inline constexpr uint8_t kSigUpdateTickSpeed[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};

} // namespace render_rva

// ============================================================================
// Verification Descriptor Table (for static PE checks in test_v314_render)
// ============================================================================
struct RenderHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_render_verify_table(const RenderHookVerifyEntry** out_entries);

// ============================================================================
// Pure Data Structures & Testable Core Algorithms
// ============================================================================

inline constexpr int32_t kS6DefaultSmoothTickMs = 16; // ~60 Hz (Board #137 fix)

struct S6IconClusterEntry {
    void* icon;
    float x;
    float y;
    float w;
    float h;
};
static_assert(sizeof(S6IconClusterEntry) == 0x18, "S6IconClusterEntry must be 24 bytes");

struct S6IconCluster {
    int32_t            count;       // +0x000 (max 32)
    int32_t            pad;         // +0x004
    S6IconClusterEntry entries[32]; // +0x008..+0x307
    float              bx;          // +0x308
    float              by;          // +0x30c
    float              bw;          // +0x310
    float              bh;          // +0x314
};
static_assert(sizeof(S6IconCluster) == 0x318, "S6IconCluster must match vanilla 0x318 bytes");

struct S6HotClusterBox {
    float   x0;
    float   y0;
    float   x1;
    float   y1;
    int32_t count;
};

struct S6CullIconsScratch {
    std::vector<S6IconClusterEntry> buckets[render_rva::kMapIconCullGroups];
    std::vector<S6IconCluster>      clusters;
    std::vector<S6HotClusterBox>    boxes;
};

struct S6CullIconsCallbacks {
    uintptr_t fn_should_cull_fast = 0; // 0x012d4dc0 (movzx eax, [rcx+0x10])
    uintptr_t fn_gal_group_fast   = 0; // 0x001c3640 (mov eax, 4 -> skipped)
    void (__fastcall* apply_cluster)(S6IconCluster*) = nullptr;
};

struct S6CullIconsMetrics {
    uint64_t icons_scanned     = 0;
    uint64_t gal_icons_skipped = 0;
    uint64_t clusters_applied  = 0;
    uint64_t singletons_elided = 0;
};

// S6R2a core: bit-exact single-pass MapIcon clustering with persistent scratch
void s6_cull_icons_core(
    uint8_t* const*             icons,
    int32_t                     count,
    S6CullIconsScratch&         scratch,
    const S6CullIconsCallbacks& cb,
    S6CullIconsMetrics*         metrics);

// S6R1 callbacks & metrics
struct S6GuiCollectCallbacks {
    uintptr_t   fn_is_visible       = 0; // 0x00ba68b0 -> byte[0xb4]
    uintptr_t   fn_children_vis     = 0; // 0x00ba6640 -> byte[0xf0]
    uintptr_t   fn_ret_true         = 0; // 0x000e54f0 -> true
    uintptr_t   fn_ret_false        = 0; // 0x000e54a0 -> false
    uintptr_t   fn_ret_zero32       = 0; // 0x00099d10 -> no-op
    uintptr_t   fn_should_render_p  = 0; // 0x01897fd0 -> qword[0x140] != 0
    uint32_t*   visible_counter     = nullptr;
    const void* hit_const_a         = nullptr; // 0x02b0cc90
    const void* hit_const_b         = nullptr; // 0x02b0ccd0 (12B)
    void (__fastcall* push_back_slow)(void* arr, void** elem) = nullptr;
};

struct S6GuiCollectMetrics {
    uint64_t nodes_visited = 0;
    uint64_t nodes_skipped = 0;
    uint64_t nodes_emitted = 0;
};

// S6R1v4 Adaptive Per-Parent Giant-Container Mirror
inline constexpr size_t   kS6MaxSiblingMirrors  = 8u;
inline constexpr uint32_t kS6MirrorMinSiblings  = 256u;
inline constexpr uint32_t kS6MirrorMaxSiblings  = 200000u;
inline constexpr uint32_t kS6SubtreeMaxDepth    = 14u;
inline constexpr uint32_t kS6SubtreeMaxNodes    = 120000u;

struct S6FlatGuiNode {
    uint8_t* node;        // CGuiObject*
    uint32_t subtree_end; // index immediately after this node's entire subtree
    int32_t  parent_idx;  // -1 for direct children of the mirrored parent
};
static_assert(sizeof(S6FlatGuiNode) == 16, "S6FlatGuiNode must be 16 bytes");

struct S6SiblingMirror {
    uint8_t*                   parent                  = nullptr;
    uint8_t*                   head                    = nullptr;
    uint8_t*                   tail                    = nullptr;
    uint64_t                   built_epoch             = 0u;
    uint64_t                   built_sub_epoch         = 0u;
    bool                       valid                   = false;
    bool                       subtree_mode            = true;
    bool                       subtree_valid           = false;
    uint32_t                   last_count              = 0u;
    uint32_t                   consecutive_rebuilds    = 0u;
    uint32_t                   cooldown_frames         = 0u;
    uint32_t                   sub_hits_since_rebuild  = 0u;
    uint32_t                   sub_churn_strikes       = 0u;
    std::vector<uint8_t*>      siblings;
    std::vector<uint8_t>       vis_mask;
    std::vector<S6FlatGuiNode> sub_nodes;
    std::vector<uint8_t>       sub_vis_mask;
};

using S6PrescanDispatchFn = void (*)(
    uint8_t* const*              siblings,
    uint8_t*                     vis_mask,
    uint32_t                     count,
    const S6GuiCollectCallbacks& cb,
    void*                        user_ctx);

using S6SubtreePrescanDispatchFn = void (*)(
    const S6FlatGuiNode*         nodes,
    uint8_t*                     vis_mask,
    uint32_t                     count,
    const S6GuiCollectCallbacks& cb,
    void*                        user_ctx);

struct S6SiblingMirrorTable {
    alignas(64) uint8_t*       parents[kS6MaxSiblingMirrors]{};
    std::atomic<uint64_t>      dirty_epoch[kS6MaxSiblingMirrors]{};
    std::atomic<uint64_t>      subtree_dirty_epoch[kS6MaxSiblingMirrors]{};
    std::atomic<uint32_t>      active_count{ 0u };
    std::atomic<uint32_t>      subtree_active_count{ 0u };
    S6SiblingMirror            slots[kS6MaxSiblingMirrors];

    S6PrescanDispatchFn        prescan_dispatch         = nullptr;
    S6SubtreePrescanDispatchFn subtree_prescan_dispatch = nullptr;
    void*                      prescan_user_ctx         = nullptr;

    uint64_t hits                   = 0;
    uint64_t rebuilds               = 0;
    uint64_t par_scans              = 0;
    uint64_t nodes_prescanned       = 0;
    uint64_t subtree_hits           = 0;
    uint64_t subtree_rebuilds       = 0;
    uint64_t subtree_nodes_prescan  = 0;
    uint64_t subtree_downgrades     = 0;
    uint64_t reentrant_bails        = 0;
    uint32_t max_siblings_seen      = 0;
    uint32_t max_subtree_nodes_seen = 0;
};

void s6_mirror_invalidate_node(
    S6SiblingMirrorTable& tbl,
    void*                 node_ptr,
    bool                  is_direct_parent_arg,
    bool                  destroy_node) noexcept;

inline void s6_mirror_invalidate_parent(
    S6SiblingMirrorTable& tbl,
    void*                 parent_ptr,
    bool                  destroy_parent) noexcept
{
    s6_mirror_invalidate_node(tbl, parent_ptr, true, destroy_parent);
}

void s6_prescan_siblings_slice(
    uint8_t* const*              siblings,
    uint8_t*                     vis_mask,
    uint32_t                     begin,
    uint32_t                     end,
    const S6GuiCollectCallbacks& cb);

bool s6_build_subtree_snapshot(
    uint8_t*                    first_node,
    std::vector<S6FlatGuiNode>& out_nodes,
    uint32_t                    max_nodes = kS6SubtreeMaxNodes,
    uint32_t                    max_depth = kS6SubtreeMaxDepth);

void s6_prescan_subtree_slice(
    const S6FlatGuiNode*         nodes,
    uint8_t*                     vis_mask,
    uint32_t                     begin,
    uint32_t                     end,
    const S6GuiCollectCallbacks& cb);

void s6_collect_render_objects_core(
    uint8_t*                     gui_gfx,
    const float*                 parent_mat,
    uint8_t*                     first_node,
    const int32_t*               clip_rect,
    void*                        out_render,
    void*                        out_hover,
    void*                        out_extra,
    const S6GuiCollectCallbacks& cb,
    S6GuiCollectMetrics*         metrics,
    S6SiblingMirrorTable*        mirrors = nullptr);

// S6R3 core: bit-exact widget update/focus loop (0x0181a310..0x0181a37d)
void* s6_gui_update_elements_core(
    uint8_t* const* elems,
    int32_t         count,
    void*           mouse,
    uintptr_t       fn_noop_v38,
    uintptr_t       fn_false_vd0,
    uint64_t*       out_scanned,
    uint64_t*       out_devirt_v38,
    uint64_t*       out_devirt_vd0);

void* s6_gui_update_elements_filtered_core(
    uint8_t* const*             elems,
    int32_t                     total_count,
    const std::vector<int32_t>* active_buckets,
    uint32_t                    num_buckets,
    void*                       mouse,
    uintptr_t                   fn_noop_v38,
    uintptr_t                   fn_false_vd0,
    uint64_t*                   out_scanned,
    uint64_t*                   out_devirt_v38,
    uint64_t*                   out_devirt_vd0);

// S6R6 O(N) pointer array compaction helpers
int32_t s6_compact_ptrs_by_vtable(void** data, int32_t count, uintptr_t drop_vtable);
int32_t s6_compact_ptrs_by_sorted_set(
    void**             data,
    int32_t            count,
    const void* const* sorted_drops,
    size_t             num_drops);

// S6R5 pacing state machine
struct S6PaceInput {
    int64_t now_qpc           = 0;
    bool    window_active     = true;
    bool    has_idler         = false;
    bool    exiting           = false;
    bool    user_input_active = false;
    int32_t viewed_system_id  = -1;
    int32_t game_speed        = 0;
    uint8_t game_paused       = 0;
    float   cam_vp[16]        = {};
    float   cam_pos[3]        = {};
};

struct S6PaceState {
    bool    cam_initialized       = false;
    bool    was_minimized         = false;
    int32_t last_viewed_sys       = -1;
    float   last_vp[16]           = {};
    float   last_pos[3]           = {};
    int64_t grace_qpc             = 0;
    int64_t input_grace_until_qpc = 0;
    int64_t last_rendered_qpc     = 0;
    int64_t last_icon_update_qpc  = 0;
};

struct S6PaceDecision {
    bool is_minimized    = false;
    bool force_immediate = false;
    bool should_pace_ff  = false;
};

S6PaceDecision s6_eval_pace_state(const S6PaceInput& in, S6PaceState& st);

// S6R5b periodic D3D11/Gfx command-queue drain floor
bool s6_should_skip_outer_render(
    const S6PaceDecision& dec,
    int64_t               now_qpc,
    int64_t               last_rendered_qpc,
    int32_t               fast_hz,
    int64_t               pace_interval_qpc,
    int64_t               min_drain_interval_qpc,
    int64_t               ff_drain_interval_qpc,
    bool*                 out_is_min_skip) noexcept;

// Board #137 S6R7 smooth-interact burst trigger predicate:
// Trigger ONLY on sys_diff OR (cam_diff && focused_or_inside), NEVER on plain input!
inline bool s6_should_trigger_smooth_burst(
    bool  sys_diff,
    bool  cam_diff,
    bool  focused_or_inside,
    bool* out_is_sys_switch) noexcept
{
    if (sys_diff) {
        if (out_is_sys_switch) *out_is_sys_switch = true;
        return true;
    }
    if (cam_diff && focused_or_inside) {
        if (out_is_sys_switch) *out_is_sys_switch = false;
        return true;
    }
    if (out_is_sys_switch) *out_is_sys_switch = false;
    return false;
}

// S6R7 smooth interactive zoom/pan/system-entry tick budget predicate
struct S6SmoothTickInput {
    int64_t  now_qpc             = 0;
    int64_t  smooth_until_qpc    = 0;
    int64_t  last_tick_qpc       = 0;
    int64_t  min_tick_interval   = 0;
    uint32_t rendered_since_tick = 1u;
    bool     is_single_player    = true;
    bool     window_active       = true;
    uint8_t  game_paused         = 0u;
    int32_t  game_speed          = 0;
    uint8_t  in_midtick          = 0u;
};

bool s6_should_defer_tick_for_smooth_interact(const S6SmoothTickInput& in) noexcept;

// S6R4 GetDoubleClickTime cache TTL evaluator
struct S6DoubleClickCache {
    uint32_t cached_ms       = 500u;
    uint64_t last_refresh_ms = 0;
    bool     initialized     = false;
};

uint32_t s6_cached_dblclick_eval(
    uint64_t            now_ms,
    uint64_t            ttl_ms,
    S6DoubleClickCache& cache,
    uint32_t (*query_fn)());

// Zero-hook mid-tick render pre-gate (registered via mts_set_midtick_pregate)
bool s6_pregate_cache_hit(uint64_t now_tsc, uint64_t cache_tsc, uint64_t ttl_tsc) noexcept;
bool s6_should_allow_midtick_render() noexcept;

// ============================================================================
// Standard v3.14 Module Entry Points (namespace mts::v314)
// ============================================================================
OptModuleResult init_opt_s6_render(const MtContext& ctx);
void            shutdown_opt_s6_render(bool process_terminating);
void            append_opt_s6_render_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::v314
