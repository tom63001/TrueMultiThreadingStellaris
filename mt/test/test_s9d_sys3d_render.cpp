#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "config.h"
#include "hook.h"
#include "opt_s9d_sys3d_render.h"
#include "render_v2/schema/rv2_config.h"
#include "render_v2/schema/rv2_gpu_abi.h"

#include <immintrin.h>

#include <array>
#include <atomic>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <vector>
#include <windows.h>

#include "mts_sdk/combat_target_view.h"
#include "mts_sdk/particle_fx_view.h"
#include "mts_sdk/render_pacing_view.h"
#include "mts_sdk/ship_graphics_view.h"
#include "mts_sdk/galactic_object_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using V462RefDbHdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

namespace layout462 = ::mts::sdk::gen::win64_v462_9281;
// Pin the sizes independently of the generated offsets used by the fixtures.
static_assert(layout462::CShipSectionGraphicsLayout::kKnownExactSize == 88);
static_assert(layout462::CTurretGraphicsLayout::kKnownExactSize == 168);
static_assert(layout462::SBeamRenderInstanceLayout::kKnownExactSize == 72);
static_assert(layout462::CPdxParticleRenderSlotLayout::kKnownExactSize == 40);
static_assert(layout462::CPdxParticleSlotLayout::kKnownExactSize == 92);
static_assert(layout462::SWeaponSizeWeightEntryLayout::kKnownExactSize == 64);

using IdlerAccess = ::mts::sdk::InGameIdlerView<layout462::CInGameIdlerLayout>;
using BeamAccess = ::mts::sdk::BeamRenderArrayView<layout462::CBeamRenderArrayLayout>;
using EntityAccess = ::mts::sdk::PdxEntityRenderView<layout462::CPdxEntityLayout>;

template <class View>
concept CanSetMidtick = requires(View v) { v.set_in_midtick(1u); };
template <class View>
concept CanSetBeamCount = requires(View v) { v.set_count(1); };
template <class View>
concept CanStampFrame = requires(View v) { v.set_frame_stamp(1u); };
static_assert(CanSetMidtick<IdlerAccess> && !CanSetMidtick<decltype(IdlerAccess::from_const_raw(nullptr))>);
static_assert(CanSetBeamCount<BeamAccess> && !CanSetBeamCount<decltype(BeamAccess::from_const_raw(nullptr))>);
static_assert(CanStampFrame<EntityAccess> && !CanStampFrame<decltype(EntityAccess::from_const_raw(nullptr))>);


std::atomic<int> g_pass{ 0 };
std::atomic<int> g_fail{ 0 };

void check(bool cond, const char* msg) {
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        std::printf("[FAIL] %s\n", msg);
    }
}

using namespace mts;
using namespace mts::s9;

// ============================================================================
// 1. Optional Live PE64 Prologue, .pdata & Stolen-Byte Verification (v4.6.2)
// ============================================================================
constexpr uint32_t kV462TimeDateStamp = 0x6B12A621u;

std::wstring discover_v462_exe() {
    wchar_t env_buf[MAX_PATH * 2]{};
    for (const wchar_t* ev : { L"STELLARIS_V462_EXE", L"STELLARIS_EXE" }) {
        DWORD n = GetEnvironmentVariableW(ev, env_buf, static_cast<DWORD>(std::size(env_buf)));
        if (n > 0 && n < std::size(env_buf)) {
            if (GetFileAttributesW(env_buf) != INVALID_FILE_ATTRIBUTES) {
                return std::wstring(env_buf);
            }
        }
    }

    const wchar_t* drives[]  = { L"C", L"D", L"E", L"F", L"G" };
    const wchar_t* roots[]   = {
        L"SteamLibrary\\steamapps\\common",
        L"Program Files (x86)\\Steam\\steamapps\\common",
        L"Program Files\\Steam\\steamapps\\common",
        L"Games\\Steam\\steamapps\\common",
    };
    const wchar_t* folders[] = { L"Stellaris_4.6.2", L"Stellaris" };

    for (const wchar_t* d : drives) {
        for (const wchar_t* r : roots) {
            for (const wchar_t* fn : folders) {
                std::wstring cand = std::wstring(d) + L":\\" + r + L"\\" + fn + L"\\stellaris.exe";
                if (GetFileAttributesW(cand.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    return cand;
                }
            }
        }
    }
    return L"";
}

const uint8_t* rva_to_file_ptr(
    const uint8_t*              base,
    size_t                      file_sz,
    const IMAGE_SECTION_HEADER* secs,
    uint16_t                    num_secs,
    uint32_t                    rva,
    size_t                      need_len)
{
    for (uint16_t i = 0; i < num_secs; ++i) {
        const uint32_t va  = secs[i].VirtualAddress;
        const uint32_t raw = secs[i].SizeOfRawData;
        if (rva >= va && rva < va + raw) {
            const size_t off = static_cast<size_t>(secs[i].PointerToRawData) + (rva - va);
            if (off + need_len <= file_sz) {
                return base + off;
            }
        }
    }
    return nullptr;
}

void test_live_pe64_signatures() {
    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t num_entries = get_s9d_sys3d_render_verify_table(&entries);
    check(entries != nullptr && num_entries == 4u, "Verify table exposes 4 Stage 9D hook entries");

    // Check zero internal RVA overlap
    for (size_t i = 0; i < num_entries; ++i) {
        check(entries[i].expected_bytes != nullptr && entries[i].len == 12u,
              "VerifyEntry has mandatory 12-byte prologue signature");
        for (size_t j = i + 1; j < num_entries; ++j) {
            const uint32_t a0 = entries[i].rva;
            const uint32_t a1 = a0 + static_cast<uint32_t>(entries[i].len);
            const uint32_t b0 = entries[j].rva;
            const uint32_t b1 = b0 + static_cast<uint32_t>(entries[j].len);
            check(a1 <= b0 || b1 <= a0, "Zero byte-range overlap across Stage 9D hook entries");
        }
    }

    const std::wstring exe_path = discover_v462_exe();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local Stellaris v4.6.2 binary not present; skipping live PE64 image check\n");
        return;
    }

    HANDLE hf = CreateFileW(
        exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] Could not open %ls\n", exe_path.c_str());
        return;
    }

    LARGE_INTEGER fsz{};
    GetFileSizeEx(hf, &fsz);
    std::vector<uint8_t> raw(static_cast<size_t>(fsz.QuadPart));
    DWORD rd = 0;
    const BOOL ok_rd = ReadFile(hf, raw.data(), static_cast<DWORD>(raw.size()), &rd, nullptr);
    CloseHandle(hf);
    if (!ok_rd || rd < 0x1000u) {
        std::printf("  [SKIP] Incomplete read of %ls\n", exe_path.c_str());
        return;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.TimeDateStamp != kV462TimeDateStamp) {
        std::printf("  [SKIP] Local stellaris.exe is not v4.6.2 (ts=0x%08x)\n",
                    nt->FileHeader.TimeDateStamp);
        return;
    }

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const uint16_t nsecs = nt->FileHeader.NumberOfSections;

    // Parse .pdata RUNTIME_FUNCTION directory
    const auto& pdata_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const uint8_t* pdata_ptr = rva_to_file_ptr(
        raw.data(), raw.size(), secs, nsecs, pdata_dd.VirtualAddress, pdata_dd.Size);
    check(pdata_ptr != nullptr, "PE64 .pdata exception directory mapped");

    for (size_t i = 0; i < num_entries; ++i) {
        const auto& e = entries[i];
        const uint8_t* code = rva_to_file_ptr(raw.data(), raw.size(), secs, nsecs, e.rva, 32u);
        check(code != nullptr, e.name);
        if (!code) continue;

        const bool sig_ok = (std::memcmp(code, e.expected_bytes, e.len) == 0);
        check(sig_ok, e.name);

        // Confirm exact .pdata BeginAddress entry
        bool found_pdata = false;
        if (pdata_ptr) {
            const size_t n_rf = pdata_dd.Size / 12u;
            for (size_t k = 0; k < n_rf; ++k) {
                uint32_t begin_rva = 0;
                std::memcpy(&begin_rva, pdata_ptr + k * 12u, sizeof(uint32_t));
                if (begin_rva == e.rva) {
                    found_pdata = true;
                    break;
                }
            }
        }
        check(found_pdata, "Hook RVA is a top-level .pdata BeginAddress entry");

        // Confirm >= 5 stolen bytes with zero short branches and zero returns via hook.cpp decoder
        size_t stolen = 0;
        bool bad_insn = false;
        while (stolen < 5u) {
            const DecodedInsn d = decode_x64_insn(code + stolen, 32u - stolen);
            if (!d.valid || d.len == 0u || d.is_short_br || d.is_ret) {
                bad_insn = true;
                break;
            }
            stolen += d.len;
        }
        check(!bad_insn && stolen >= 5u, "Prologue stolen bytes >= 5B with 0 short-branches / 0 rets");
    }
    std::printf("  [PASS] Verified all %zu Stage 9D hook prologues & .pdata entries against v4.6.2 PE64\n",
                num_entries);
}

// ============================================================================
// 2. Part A Pure Sub-Tick MidTickRender Deduplicator State-Machine Tests
// ============================================================================
void test_subtick_dedup_state_machine() {
    constexpr int64_t kFreq  = 10000000LL; // 10 MHz QPC (10,000 ticks = 1 ms)
    constexpr int64_t kMs    = kFreq / 1000LL;
    constexpr int64_t kGrace = 250LL * kMs;
    constexpr int64_t kFloor = 250LL * kMs;

    S9DSubtickDedupState st{};
    S9DSubtickDedupInput in{};
    in.grace_qpc       = kGrace;
    in.max_dedup_qpc   = kFloor;
    in.enabled         = true;
    in.window_active   = true;
    in.has_game_state  = true;
    in.has_idler       = true;
    in.exiting         = false;
    in.paused          = false;
    in.viewed_sys      = 125;
    in.subtick         = 1000u;
    in.has_frame_stamp = true;
    in.frame_stamp_bits= 0x3FF0000000000000ULL; // 1.0
    in.cam_vp[0]       = 1.0f;
    in.cam_vp[5]       = 1.0f;
    in.cam_vp[10]      = 1.0f;
    in.cam_vp[15]      = 1.0f;
    in.now_qpc         = 1000LL * kMs;

    S9DDedupReason reason{};

    // 1. Initial camera initialization triggers 250ms grace window
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedRestoreOrSysSwitch,
          "Initial entry initializes camera and allows render with grace window");

    in.now_qpc += 100LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedInputGraceWindow,
          "Within initial 250ms grace window, duplicate subtick polls are unthrottled");

    // Advance past initial 250ms grace window into steady-state 3D battle simulation
    in.now_qpc += 200LL * kMs; // now = 1300 ms (> 1250 ms grace)
    in.subtick = 1001u;

    // 2. Frame-stamp confirmation test: early <16.6ms pre-render poll does NOT consume allowance!
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "Subtick 1001 poll #1 (before MidTickRender executes) returns true");

    in.now_qpc += 5LL * kMs; // 5 ms later, frame_stamp_bits unchanged (no render happened yet!)
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "Subtick 1001 poll #2 (still unrendered, same frame_stamp) keeps returning true");

    // Simulate MidTickRender #1 completing (takes 110 ms and updates [gfx_master + 0xd8])
    in.now_qpc += 110LL * kMs;
    in.frame_stamp_bits = 0x3FF1C28F5C28F5C3ULL; // 1.11

    // 3. Duplicate MidTickRender polls inside the SAME frozen-coordinate subtick 1001 are suppressed!
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "Subtick 1001 poll #3 (after MidTickRender #1 completed) is SUPPRESSED");

    in.now_qpc += 40LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "Subtick 1001 poll #4 (+40ms, still <250ms floor) is SUPPRESSED");

    // 4. 250 ms (4 Hz) safety floor inside a multi-second modded daily sub-tick
    in.now_qpc += 220LL * kMs; // elapsed >= 250 ms since last_render_qpc!
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedSafetyFloor250Ms,
          "250ms safety floor allows >= 4 Hz UI refresh during long single subtick");

    // Simulate that safety-floor frame rendering
    in.now_qpc += 90LL * kMs;
    in.frame_stamp_bits = 0x3FF4000000000000ULL;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "Post-safety-floor duplicate poll within next 250ms window is suppressed again");

    // 5. Sub-tick advance (1001 -> 1002) immediately allows 1 crisp frame for new coordinates!
    in.subtick = 1002u;
    in.now_qpc += 20LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "Advancing subtick 1001 -> 1002 immediately allows MidTickRender #1");

    in.frame_stamp_bits = 0x3FF6000000000000ULL;
    in.now_qpc += 80LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason),
          "Duplicate MidTickRender inside subtick 1002 is suppressed");

    // 6. Camera pan/zoom delta wakes 100% native FPS + 250ms grace window!
    in.cam_pos[2] += 15.0f; // user zoomed camera
    in.now_qpc += 10LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedCameraMoved,
          "Camera zoom/pan delta immediately wakes unthrottled MidTickRender");

    in.now_qpc += 120LL * kMs; // still inside 250ms camera grace, same subtick 1002!
    in.frame_stamp_bits = 0x3FF7000000000000ULL;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedInputGraceWindow,
          "250ms post-camera-move grace window allows full unthrottled FPS on same subtick");

    // After camera grace expires, subtick 1003 resumes deduplication
    in.now_qpc += 200LL * kMs;
    in.subtick = 1003u;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "After grace expires, subtick 1003 allows first render");
    in.frame_stamp_bits = 0x3FF8000000000000ULL;
    in.now_qpc += 50LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason),
          "After grace expires, subtick 1003 suppresses duplicate render");

    // 7. Live user mouse/keyboard input wake + grace
    in.user_input_active = true;
    in.now_qpc += 5LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedUserInput,
          "Live mouse/keyboard input wakes unthrottled FPS immediately");
    in.user_input_active = false;
    in.now_qpc += 100LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedInputGraceWindow,
          "Post-input 250ms grace keeps unthrottled FPS");

    // 8. Pause, Galaxy View (viewed_sys == -1), Exiting, Disabled
    in.now_qpc += 300LL * kMs;
    in.paused = true;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedPausedOrExiting,
          "Paused game always allows unthrottled rendering");
    in.paused = false;

    in.viewed_sys = -1;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedGalaxyView,
          "Galaxy View (viewed_sys == -1) always returns true from S9D");

    in.viewed_sys = 125;
    in.now_qpc += 300LL * kMs; // expire system-switch grace
    (void)s9d_eval_subtick_dedup_pure(in, st);
    in.now_qpc += 300LL * kMs;

    // 9. Mode without frame_stamp (has_frame_stamp == false)
    in.has_frame_stamp = false;
    in.subtick = 2000u;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "No-frame-stamp mode allows first call on subtick 2000");
    in.now_qpc += 20LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "No-frame-stamp mode suppresses second call on subtick 2000");
}

// ============================================================================
// 3. Live `s9d_should_allow_midtick_render()` Synthetic Arena & Lifecycle Test
// ============================================================================
void test_live_midtick_api_and_lifecycle() {
    // Reserve 56 MiB sparse region and commit ONLY the 4 KiB pages touched by S9D globals
    constexpr size_t kArenaSpan = 0x03400000u;
    auto* arena = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kArenaSpan, MEM_RESERVE, PAGE_READWRITE));
    check(arena != nullptr, "Reserved sparse synthetic exe_base arena");
    if (!arena) return;

    const uint32_t touch_rvas[] = {
        s9d_rva::kGameStatePtr,
        s9d_rva::kInGameIdlerPtr,
        s9d_rva::kGraphicsPtr,
        s9d_rva::kSdlVideoDevicePtr,
    };
    for (uint32_t r : touch_rvas) {
        void* p = VirtualAlloc(
            arena + (r & ~0xFFFu), 0x2000u, MEM_COMMIT, PAGE_READWRITE);
        check(p != nullptr, "Committed synthetic global page");
    }

    std::vector<uint8_t> fake_gs(0x400, 0u);
    std::vector<uint8_t> fake_idler(0xc00, 0u);
    std::vector<uint8_t> fake_gfx(0x100, 0u);
    std::vector<uint8_t> fake_gfx_master(0x100, 0u);

    fake_gfx[s9d_rva::kGraphicsActiveOff] = 1u;
    *reinterpret_cast<uint8_t**>(fake_idler.data() + s9d_rva::kIdlerGfxMasterCtxOff) =
        fake_gfx_master.data();
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = 125;
    fake_idler[s9d_rva::kIdlerGamePausedOff] = 0u;
    fake_idler[s9d_rva::kIdlerExitingOff]    = 0u;

    *reinterpret_cast<uint8_t**>(arena + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(arena + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(arena + s9d_rva::kGraphicsPtr)    = fake_gfx.data();

    // Test 1: MTS_OPT_S9D_SYS3D_RENDER=0 disabled contract
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"0");
    MtContext ctx{};
    ctx.exe_base = 0; // no binary detours needed for pure Part A + lifecycle test
    OptModuleResult r_off = init_s9d_sys3d_render(ctx);
    check(!r_off.enabled && !r_off.installed && r_off.hooks_ok == 0u,
          "MTS_OPT_S9D_SYS3D_RENDER=0 disables module cleanly");
    check(s9d_should_allow_midtick_render(),
          "Disabled S9D always returns true from s9d_should_allow_midtick_render()");

    char jbuf[4096]{};
    size_t jpos = 0;
    append_s9d_sys3d_render_json(jbuf, sizeof(jbuf), &jpos);
    check(std::string(jbuf, jpos) == "{\"enabled\": false}",
          "Disabled S9D JSON emits {\"enabled\": false}");

    // With the graphics hooks disabled, exercise both ways to leave Part A off.
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", L"0");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", L"0");
    ctx.exe_base = reinterpret_cast<uintptr_t>(arena);
    const wchar_t* const off_values[] = { nullptr, L"0" };
    for (const wchar_t* value : off_values) {
        SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", value);
        const auto result = init_s9d_sys3d_render(ctx);
        check(result.enabled && !get_s9d_sys3d_render_stats().subtick_dedup_enabled &&
              s9d_should_allow_midtick_render() && get_s9d_sys3d_render_stats().midtick_polls == 0u,
              value ? "Explicit zero bypasses subtick dedup" : "Subtick dedup defaults to off");
        shutdown_s9d_sys3d_render(false);
    }

    // Explicit opt-in with 0ms input grace so steady-state sub-tick dedup engages immediately.
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", L"1");
    SetEnvironmentVariableW(L"MTS_S9D_INPUT_GRACE_MS", L"0");
    SetEnvironmentVariableW(L"MTS_S9D_MAX_DEDUP_MS", L"250");

    OptModuleResult r_on = init_s9d_sys3d_render(ctx);
    check(r_on.enabled && r_on.installed && r_on.hooks_failed == 0u,
          "S9D initializes Part A cleanly against synthetic arena");

    *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 500u;
    *reinterpret_cast<uint64_t*>(fake_gfx_master.data() + s9d_rva::kGfxMasterLastRenderSecOff) = 100ULL;

    // 1st call initializes camera (grace=0ms -> no grace hold)
    check(s9d_should_allow_midtick_render(), "Call 1 initializes camera and allows render");
    // 2nd call on subtick 500 starts tracking subtick 500 (frame_stamp=100)
    check(s9d_should_allow_midtick_render(), "Call 2 allows first render of subtick 500");
    // Simulate MidTickRender updating frame_stamp 100 -> 101
    *reinterpret_cast<uint64_t*>(fake_gfx_master.data() + s9d_rva::kGfxMasterLastRenderSecOff) = 101ULL;
    // 3rd & 4th calls on same subtick 500 must be SUPPRESSED (4th hits 0.5ms RDTSC fast-path!)
    check(!s9d_should_allow_midtick_render(), "Call 3 suppresses duplicate MidTickRender on subtick 500");
    check(!s9d_should_allow_midtick_render(), "Call 4 hits RDTSC negative-decision cache and returns false");

    const S9DSys3dRenderStats st1 = get_s9d_sys3d_render_stats();
    check(st1.midtick_suppressed_dup == 2u && st1.midtick_rdtsc_fast_skips >= 1u,
          "RDTSC negative-decision fast path recorded skip telemetry");

    // Advance subtick 500 -> 501: immediately breaks RDTSC cache and allows!
    *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 501u;
    check(s9d_should_allow_midtick_render(), "Subtick 501 immediately bypasses RDTSC cache and allows");

    // Valid standalone JSON check
    jpos = 0;
    std::memset(jbuf, 0, sizeof(jbuf));
    append_s9d_sys3d_render_json(jbuf, sizeof(jbuf), &jpos);
    const std::string jstr(jbuf, jpos);
    int braces = 0;
    int quotes = 0;
    for (char c : jstr) {
        if (c == '{') ++braces;
        else if (c == '}') --braces;
        else if (c == '"') ++quotes;
    }
    check(!jstr.empty() && jstr.front() == '{' && jstr.back() == '}' &&
          braces == 0 && (quotes % 2) == 0 &&
          jstr.find("\"enabled\": true") != std::string::npos &&
          jstr.find("\"verify_mismatches\": 0") != std::string::npos,
          "append_s9d_sys3d_render_json emits valid balanced JSON object");

    shutdown_s9d_sys3d_render(false);
    check(s9d_should_allow_midtick_render(), "Post-shutdown s9d_should_allow_midtick_render returns true");

    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);
    SetEnvironmentVariableW(L"MTS_S9D_INPUT_GRACE_MS", nullptr);
    SetEnvironmentVariableW(L"MTS_S9D_MAX_DEDUP_MS", nullptr);

    VirtualFree(arena, 0, MEM_RELEASE);
}

// ============================================================================
// 4. Part B1: Dying CTrailEffect (0xe50 = 3,664 B) O(N) Compaction Parity Test
// ============================================================================
constexpr float kTestFadeThresh = 0.03333333507180214f;

uint8_t __fastcall mock_trail_update_0x0151bee0(void* trail_p, void* /*ship_gfx*/, float dt_real) {
    auto* t = static_cast<uint8_t*>(trail_p);
    const float next_fade = dt_real + *reinterpret_cast<const float*>(t + 0xe0cu);
    *reinterpret_cast<float*>(t + 0xe0cu) = next_fade;
    *reinterpret_cast<float*>(t + 0xe10u) = dt_real + *reinterpret_cast<const float*>(t + 0xe10u);
    if (kTestFadeThresh >= next_fade) {
        return 1u;
    }
    *reinterpret_cast<float*>(t + 0xe0cu) = 0.0f;
    // Simulate alpha decay across active ring segments [tail_e18 .. head_e14)
    uint32_t tail = *reinterpret_cast<const uint32_t*>(t + 0xe18u);
    const uint32_t head = *reinterpret_cast<const uint32_t*>(t + 0xe14u);
    bool all_dead = true;
    for (uint32_t idx = tail; idx < head; ++idx) {
        float& alpha = *reinterpret_cast<float*>(t + 0xc00u + (idx & 0x7Fu) * 4u);
        alpha -= 0.25f * next_fade;
        if (0.0f >= alpha) {
            alpha = 0.0f;
            if (idx == tail) {
                ++tail;
            }
        } else {
            all_dead = false;
        }
    }
    *reinterpret_cast<uint32_t*>(t + 0xe18u) = tail;
    if (all_dead) {
        *reinterpret_cast<uint64_t*>(t + 0xe14u) = 0ULL;
        return 0u;
    }
    return 1u;
}

std::atomic<uint64_t> g_ref_trail_copies{ 0 };

void* __fastcall mock_trail_assign_0x0151bd80(void* dst_p, const void* src_p) {
    // Exact 0x000..0xe33 copy matching 0x0151bd80 disassembly!
    std::memmove(dst_p, src_p, 0xe34u);
    return dst_p;
}

void* __fastcall ref_trail_assign_0x0151bd80(void* dst_p, const void* src_p) {
    g_ref_trail_copies.fetch_add(1u, std::memory_order_relaxed);
    std::memmove(dst_p, src_p, 0xe34u);
    return dst_p;
}

int32_t vanilla_dying_trails_loop(uint8_t* data, int32_t count, float dt_real) {
    int32_t edi = count;
    for (int32_t ebx = 0; ebx < edi; ++ebx) {
        uint8_t* el = data + static_cast<size_t>(ebx) * s9d_rva::kTrailEffectStride;
        if (mock_trail_update_0x0151bee0(el, nullptr, dt_real) == 0u) {
            // Exact 0x010b7ee0 RemoveAtSwap: copies data[edi - 1] into data[ebx]
            uint8_t* last = data + static_cast<size_t>(edi - 1) * s9d_rva::kTrailEffectStride;
            ref_trail_assign_0x0151bd80(el, last);
            --ebx;
            --edi;
        }
    }
    return edi;
}

void test_dying_trail_compaction_equivalence() {
    std::mt19937 rng(0x59D03664u);
    bool all_exact = true;
    uint64_t total_fast_copies = 0;
    uint64_t total_inline_hits = 0;
    g_ref_trail_copies.store(0u);

    for (int trial = 0; trial < 200; ++trial) {
        int32_t n = 0;
        if (trial == 0) n = 0;
        else if (trial == 1) n = 1;
        else if (trial == 2) n = 256; // 100% expire burst!
        else n = static_cast<int32_t>(rng() % 96u) + 1;

        const float dt_real = (trial % 4 == 0) ? 0.008f : ((trial % 4 == 1) ? 0.0f : 0.050f);

        std::vector<uint8_t> buf_ref(static_cast<size_t>(n > 0 ? n : 1) * s9d_rva::kTrailEffectStride, 0u);
        for (int32_t i = 0; i < n; ++i) {
            uint8_t* t = buf_ref.data() + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
            // Deterministic payload across all 3,664 bytes
            for (size_t b = 0; b < 0xc00u; b += 4u) {
                *reinterpret_cast<uint32_t*>(t + b) = static_cast<uint32_t>(i * 131u + b);
            }
            const bool expire_now = (trial == 2) || ((rng() % 3u) == 0u);
            *reinterpret_cast<float*>(t + 0xe0cu)    = expire_now ? 0.040f : ((rng() % 2u) ? 0.005f : 0.040f);
            *reinterpret_cast<float*>(t + 0xe10u)    = 0.012f * static_cast<float>(i + 1);
            *reinterpret_cast<uint32_t*>(t + 0xe18u) = 0u;
            *reinterpret_cast<uint32_t*>(t + 0xe14u) = 4u;
            for (uint32_t s = 0; s < 4u; ++s) {
                *reinterpret_cast<float*>(t + 0xc00u + s * 4u) = expire_now ? 0.001f : 0.90f;
            }
            *reinterpret_cast<uint32_t*>(t + 0xe30u) = static_cast<uint32_t>(100 + i);
        }
        std::vector<uint8_t> buf_fast = buf_ref;

        const int32_t cnt_ref = vanilla_dying_trails_loop(buf_ref.data(), n, dt_real);
        S9DDyingTrailMetrics m{};
        const int32_t cnt_fast = s9d_compact_dying_trails_pure(
            buf_fast.data(),
            n,
            dt_real,
            kTestFadeThresh,
            &mock_trail_update_0x0151bee0,
            &mock_trail_assign_0x0151bd80,
            &m);

        total_fast_copies += m.assign_copies;
        total_inline_hits += m.inline_timer_hits;

        if (cnt_ref != cnt_fast) {
            all_exact = false;
            break;
        }
        if (cnt_fast > 0) {
            const size_t active_bytes = static_cast<size_t>(cnt_fast) * s9d_rva::kTrailEffectStride;
            if (std::memcmp(buf_ref.data(), buf_fast.data(), active_bytes) != 0) {
                all_exact = false;
                break;
            }
        }
        if (trial == 2) {
            check(cnt_fast == 0 && m.assign_copies == 0u && m.copies_saved == 256u,
                  "256-trail simultaneous expiration burst executes 0 3.6KB copies (vs 256 in vanilla)");
        }
    }

    check(all_exact,
          "200/200 randomized 3,664-byte CTrailEffect compactions match vanilla bit-for-bit");
    check(total_fast_copies < g_ref_trail_copies.load() && total_inline_hits > 0u,
          "Dying-trail compactor saved redundant 3.6KB copies and hit 8-byte inline timer fast path");
}

// ============================================================================
// 5. Part B2: CShieldHitEffect (0xa0 = 160 B) O(N) Compaction & Ownership Test
// ============================================================================
std::atomic<int64_t> g_live_shield_subobjs{ 0 };
std::atomic<int64_t> g_shield_release_calls{ 0 };

struct MockShieldSubObj {
    void**   vtable = nullptr;
    uint32_t tag    = 0;
    bool     alive  = true;
};

void __fastcall mock_shield_subobj_vdelete(void* obj_p, uint32_t flags) {
    auto* sub = static_cast<MockShieldSubObj*>(obj_p);
    check(sub != nullptr && sub->alive && flags == 1u,
          "MockShieldSubObj virtual deleting destructor called once with flags==1");
    if (sub) {
        sub->alive = false;
        g_live_shield_subobjs.fetch_sub(1, std::memory_order_relaxed);
        delete sub;
    }
}

void* g_shield_subobj_vt[2] = {
    reinterpret_cast<void*>(&mock_shield_subobj_vdelete),
    nullptr
};

struct MockShieldHitArray {
    void*    vtable = nullptr; // +0x00
    uint8_t* data   = nullptr; // +0x08
    int32_t  cap    = 0;       // +0x10
    int32_t  size   = 0;       // +0x14
};
static_assert(sizeof(MockShieldHitArray) == 0x18, "CPdxArray header must be 0x18 bytes");

uint8_t __fastcall mock_shield_hit_update_0x0152ac10(
    void* hit_p,
    float dt_real,
    void* /*scene_gfx*/,
    void* /*ship_gfx*/)
{
    auto* h = static_cast<uint8_t*>(hit_p);
    if (h[0] == 0u) {
        return 0u;
    }
    float& age = *reinterpret_cast<float*>(h + 0x50u);
    age += dt_real;
    const float max_age = *reinterpret_cast<const float*>(h + 0x58u);
    return (age < max_age) ? 1u : 0u;
}

void __fastcall mock_shield_hit_release_0x0152a9d0(void* hit_p, void* /*scene_gfx*/) {
    auto* h = static_cast<uint8_t*>(hit_p);
    *reinterpret_cast<int32_t*>(h + 0x54u) = -1;
    g_shield_release_calls.fetch_add(1, std::memory_order_relaxed);
}

void* __fastcall mock_shield_hit_move_0x010b8010(void* dst_p, void* src_p) {
    auto* dst = static_cast<uint8_t*>(dst_p);
    auto* src = static_cast<uint8_t*>(src_p);
    dst[0] = src[0];
    // Exact +0x08 unique_ptr transfer semantics of 0x010b8010!
    void* stolen = *reinterpret_cast<void**>(src + 8u);
    *reinterpret_cast<void**>(src + 8u) = nullptr;
    void* old_dst = *reinterpret_cast<void**>(dst + 8u);
    if (old_dst != nullptr) {
        const auto* vt = *reinterpret_cast<const uintptr_t* const*>(old_dst);
        reinterpret_cast<void(__fastcall*)(void*, uint32_t)>(vt[0])(old_dst, 1u);
    }
    *reinterpret_cast<void**>(dst + 8u) = stolen;
    std::memmove(dst + 0x10u, src + 0x10u, s9d_rva::kShieldHitStride - 0x10u);
    return dst;
}

int32_t __fastcall mock_shield_hit_remove_range_0x010baab0(
    void*   arr_p,
    int32_t begin_idx,
    int32_t end_idx)
{
    auto* arr = static_cast<MockShieldHitArray*>(arr_p);
    const int32_t count = end_idx - begin_idx;
    if (count <= 0) return 0;
    const int32_t tail = arr->size - end_idx;
    for (int32_t k = 0; k < tail; ++k) {
        mock_shield_hit_move_0x010b8010(
            arr->data + static_cast<size_t>(begin_idx + k) * s9d_rva::kShieldHitStride,
            arr->data + static_cast<size_t>(end_idx + k) * s9d_rva::kShieldHitStride);
    }
    for (int32_t i = arr->size - count; i < arr->size; ++i) {
        void*& p = *reinterpret_cast<void**>(
            arr->data + static_cast<size_t>(i) * s9d_rva::kShieldHitStride + 8u);
        if (p != nullptr) {
            const auto* vt = *reinterpret_cast<const uintptr_t* const*>(p);
            reinterpret_cast<void(__fastcall*)(void*, uint32_t)>(vt[0])(p, 1u);
            p = nullptr;
        }
    }
    arr->size -= count;
    return count;
}

int32_t vanilla_shield_hits_loop(
    MockShieldHitArray& arr,
    bool                force_expire_all,
    float               dt_real,
    bool*               out_any_60)
{
    bool r15b = false;
    int32_t ecx = arr.size;
    for (int32_t ebx = 0; ebx < ecx; ++ebx) {
        uint8_t* r12 = arr.data + static_cast<size_t>(ebx) * s9d_rva::kShieldHitStride;
        if (r12[0x60u] != 0u) {
            r15b = true;
        }
        if (!force_expire_all &&
            mock_shield_hit_update_0x0152ac10(r12, dt_real, nullptr, nullptr) != 0u) {
            continue;
        }
        mock_shield_hit_release_0x0152a9d0(r12, nullptr);
        const int32_t last = arr.size - 1;
        mock_shield_hit_move_0x010b8010(
            arr.data + static_cast<size_t>(ebx) * s9d_rva::kShieldHitStride,
            arr.data + static_cast<size_t>(last) * s9d_rva::kShieldHitStride);
        if (arr.size > 0) {
            mock_shield_hit_remove_range_0x010baab0(&arr, arr.size - 1, arr.size);
        }
        --ebx;
        --ecx;
    }
    if (out_any_60) *out_any_60 = r15b;
    return arr.size;
}

void populate_shield_hit_vector(
    std::vector<uint8_t>& buf,
    int32_t               n,
    uint32_t              seed)
{
    std::mt19937 gen(seed);
    buf.assign(static_cast<size_t>(n > 0 ? n : 1) * s9d_rva::kShieldHitStride, 0u);
    for (int32_t i = 0; i < n; ++i) {
        uint8_t* h = buf.data() + static_cast<size_t>(i) * s9d_rva::kShieldHitStride;
        h[0] = ((gen() % 7u) == 0u) ? 0u : 1u;
        if ((gen() % 4u) != 0u) {
            auto* sub = new MockShieldSubObj{};
            sub->vtable = g_shield_subobj_vt;
            sub->tag    = static_cast<uint32_t>(0xA000 + i);
            *reinterpret_cast<void**>(h + 8u) = sub;
            g_live_shield_subobjs.fetch_add(1, std::memory_order_relaxed);
        }
        *reinterpret_cast<uint64_t*>(h + 0x10u) = 0x11110000ULL + static_cast<uint64_t>(i);
        *reinterpret_cast<float*>(h + 0x50u)    = static_cast<float>(gen() % 100u) * 0.01f;
        *reinterpret_cast<int32_t*>(h + 0x54u)  = i + 10;
        *reinterpret_cast<float*>(h + 0x58u)    = 0.55f;
        h[0x60u] = ((gen() % 5u) == 0u) ? 1u : 0u;
        *reinterpret_cast<uint64_t*>(h + 0x98u) = 0x99990000ULL + static_cast<uint64_t>(i);
    }
}

void cleanup_remaining_shield_hits(MockShieldHitArray& arr) {
    if (arr.size > 0) {
        mock_shield_hit_remove_range_0x010baab0(&arr, 0, arr.size);
    }
}

void test_shield_hit_compaction_equivalence() {
    g_live_shield_subobjs.store(0);
    bool all_ok = true;
    uint64_t total_moves_saved = 0;

    for (int trial = 0; trial < 200; ++trial) {
        const int32_t n = (trial == 0) ? 0 : ((trial == 1) ? 1 : ((trial % 64) + 1));
        const bool force_expire = (trial % 9 == 0);
        const float dt = 0.05f;
        const uint32_t seed = static_cast<uint32_t>(0xC0FFEE00u + trial);

        std::vector<uint8_t> buf_ref, buf_fast;
        populate_shield_hit_vector(buf_ref,  n, seed);
        populate_shield_hit_vector(buf_fast, n, seed);

        MockShieldHitArray arr_ref{ nullptr, buf_ref.data(),  n, n };
        MockShieldHitArray arr_fast{ nullptr, buf_fast.data(), n, n };

        g_shield_release_calls.store(0);
        bool ref_any60 = false;
        const int32_t sz_ref = vanilla_shield_hits_loop(arr_ref, force_expire, dt, &ref_any60);
        const int64_t ref_rel = g_shield_release_calls.load();

        g_shield_release_calls.store(0);
        bool fast_any60 = false;
        S9DShieldHitMetrics hm{};
        const int32_t sz_fast = s9d_compact_shield_hits_pure(
            &arr_fast,
            arr_fast.data,
            n,
            force_expire,
            dt,
            nullptr,
            nullptr,
            &mock_shield_hit_update_0x0152ac10,
            &mock_shield_hit_release_0x0152a9d0,
            &mock_shield_hit_move_0x010b8010,
            &mock_shield_hit_remove_range_0x010baab0,
            &fast_any60,
            &hm);
        const int64_t fast_rel = g_shield_release_calls.load();
        total_moves_saved += hm.moves_saved;

        if (sz_ref != sz_fast || arr_fast.size != sz_ref ||
            ref_any60 != fast_any60 || ref_rel != fast_rel ||
            hm.batch_shrinks > 1u) {
            all_ok = false;
        } else {
            for (int32_t i = 0; i < sz_fast; ++i) {
                const uint8_t* a = buf_ref.data()  + static_cast<size_t>(i) * s9d_rva::kShieldHitStride;
                const uint8_t* b = buf_fast.data() + static_cast<size_t>(i) * s9d_rva::kShieldHitStride;
                if (a[0] != b[0] ||
                    std::memcmp(a + 0x10u, b + 0x10u, s9d_rva::kShieldHitStride - 0x10u) != 0) {
                    all_ok = false;
                    break;
                }
                const auto* sub_a = *reinterpret_cast<const MockShieldSubObj* const*>(a + 8u);
                const auto* sub_b = *reinterpret_cast<const MockShieldSubObj* const*>(b + 8u);
                if ((sub_a == nullptr) != (sub_b == nullptr) ||
                    (sub_a && (sub_a->tag != sub_b->tag || !sub_a->alive || !sub_b->alive))) {
                    all_ok = false;
                    break;
                }
            }
        }

        cleanup_remaining_shield_hits(arr_ref);
        cleanup_remaining_shield_hits(arr_fast);
    }

    check(all_ok,
          "200/200 randomized 160-byte CShieldHitEffect compactions match vanilla bit-for-bit");
    check(g_live_shield_subobjs.load() == 0,
          "Zero leaked and zero double-freed +0x08 owned CShieldHitEffect sub-objects");
    check(total_moves_saved > 0u,
          "Two-pointer CShieldHitEffect compactor elided redundant move-assignments");
}

// ============================================================================
// 6. Timestamp Window O(N) Single-Memmove Compaction Parity Test
// ============================================================================
void test_timestamp_window_compaction() {
    std::mt19937 rng(0x10B7790u);
    bool ok = true;
    for (int trial = 0; trial < 100; ++trial) {
        const int32_t n = (trial == 0) ? 0 : static_cast<int32_t>(rng() % 128u);
        std::vector<float> ref_ts(static_cast<size_t>(n));
        float cur = 1.0f;
        for (int32_t i = 0; i < n; ++i) {
            cur += static_cast<float>(rng() % 10u) * 0.05f;
            ref_ts[static_cast<size_t>(i)] = cur;
        }
        std::vector<float> fast_ts = ref_ts;
        const float cutoff = (trial % 5 == 0)
            ? std::numeric_limits<float>::quiet_NaN()
            : (1.0f + static_cast<float>(trial % 25) * 0.2f);

        // Vanilla 0x010b5f30..0x010b5f60 repeated RemoveAt(0)
        int32_t ref_cnt = n;
        while (ref_cnt > 0 && (cutoff > ref_ts[0])) {
            for (int32_t k = 0; k + 1 < ref_cnt; ++k) {
                ref_ts[static_cast<size_t>(k)] = ref_ts[static_cast<size_t>(k + 1)];
            }
            --ref_cnt;
        }

        const int32_t fast_cnt = s9d_compact_timestamps_pure(
            fast_ts.empty() ? nullptr : fast_ts.data(), n, cutoff);
        if (ref_cnt != fast_cnt) {
            ok = false;
            break;
        }
        if (fast_cnt > 0 &&
            std::memcmp(ref_ts.data(), fast_ts.data(), static_cast<size_t>(fast_cnt) * sizeof(float)) != 0) {
            ok = false;
            break;
        }
    }
    check(ok, "100/100 timestamp window compactions (incl. NaN & ties) match vanilla RemoveAt(0) loop");
}

// ============================================================================
// 7. Live Win64 XMM Float + 5th Stack Argument Detour Round-Trip ABI Test
// ============================================================================
using TestShipGfxFn = uint8_t (__fastcall*)(void* self, float dt_sim, float dt_real, void* scene, void* view);
TestShipGfxFn g_orig_test_ship_gfx = nullptr;

struct XmmAbiCapture {
    void*    self    = nullptr;
    uint32_t sim_u32 = 0;
    uint32_t real_u32= 0;
    void*    scene   = nullptr;
    void*    view    = nullptr;
    uint32_t calls   = 0;
};
XmmAbiCapture g_abi_cap{};

uint8_t __fastcall detour_test_ship_gfx_abi(
    void* self,
    float dt_sim,
    float dt_real,
    void* scene,
    void* view)
{
    uint32_t s_bits = 0, r_bits = 0;
    std::memcpy(&s_bits, &dt_sim,  4);
    std::memcpy(&r_bits, &dt_real, 4);
    if (s_bits == 0xFFFFFFFFu) { // special fast-skip sentinel
        return 0u;
    }
    return g_orig_test_ship_gfx(self, dt_sim, dt_real, scene, view);
}

__declspec(noinline) uint8_t __fastcall target_ship_gfx_abi_body(
    void* self,
    float dt_sim,
    float dt_real,
    void* scene,
    void* view)
{
    g_abi_cap.self = self;
    std::memcpy(&g_abi_cap.sim_u32,  &dt_sim,  4);
    std::memcpy(&g_abi_cap.real_u32, &dt_real, 4);
    g_abi_cap.scene = scene;
    g_abi_cap.view  = view;
    ++g_abi_cap.calls;
    return 1u;
}

void test_win64_xmm_float_and_stack5_detour_abi() {
    // Emit a real 32-byte x64 stub matching 0x010afe00's prologue (`48 8b c4; 48 89 58 10; ...`)
    // that tail-jumps to `target_ship_gfx_abi_body`, then detour it with `mts_install_detour`!
    void* exec_mem = mts_alloc_near_exec(
        reinterpret_cast<uintptr_t>(&target_ship_gfx_abi_body), 64u);
    check(exec_mem != nullptr, "Allocated near-exec stub for Win64 XMM float ABI test");
    if (!exec_mem) return;

    auto* code = static_cast<uint8_t*>(exec_mem);
    // +0x00: 48 8B C4          mov rax, rsp          (3B)
    // +0x03: 48 89 58 10       mov [rax + 0x10], rbx (4B) -> 7B clean stolen window!
    // +0x07: 4C 89 48 20       mov [rax + 0x20], r9  (4B)
    // +0x0B: 90                nop                   (1B) -> 12B verified signature
    // +0x0C: FF 25 00 00 00 00 jmp qword ptr [rip+0] (6B + 8B target VA)
    const uint8_t prefix[12] = {
        0x48, 0x8b, 0xc4,
        0x48, 0x89, 0x58, 0x10,
        0x4c, 0x89, 0x48, 0x20,
        0x90
    };
    std::memcpy(code, prefix, sizeof(prefix));
    code[12] = 0xFF;
    code[13] = 0x25;
    *reinterpret_cast<uint32_t*>(code + 14) = 0u;
    *reinterpret_cast<uintptr_t*>(code + 18) =
        reinterpret_cast<uintptr_t>(&target_ship_gfx_abi_body);
    FlushInstructionCache(GetCurrentProcess(), code, 32u);

    const bool installed = mts_install_detour(
        "Test_S9D2_XmmFloatStack5Abi",
        reinterpret_cast<uintptr_t>(code),
        reinterpret_cast<void*>(&detour_test_ship_gfx_abi),
        reinterpret_cast<void**>(&g_orig_test_ship_gfx),
        prefix,
        sizeof(prefix));
    check(installed && g_orig_test_ship_gfx != nullptr && code[0] == 0xE9u,
          "Installed 5-byte near E9 detour on 0x010afe00-style XMM float + stack5 stub");

    auto fn = reinterpret_cast<TestShipGfxFn>(code);
    void* const p_self  = reinterpret_cast<void*>(0x1111222233334444ULL);
    void* const p_scene = reinterpret_cast<void*>(0x5555666677778888ULL);
    void* const p_view  = reinterpret_cast<void*>(0x9999AAAABBBBCCCCULL);
    const float f_sim   = 0.016666668f;
    const float f_real  = 0.110250004f;
    uint32_t exp_sim = 0, exp_real = 0;
    std::memcpy(&exp_sim,  &f_sim,  4);
    std::memcpy(&exp_real, &f_real, 4);

    g_abi_cap = {};
    const uint8_t ret = fn(p_self, f_sim, f_real, p_scene, p_view);
    check(ret == 1u &&
          g_abi_cap.calls == 1u &&
          g_abi_cap.self == p_self &&
          g_abi_cap.sim_u32 == exp_sim &&
          g_abi_cap.real_u32 == exp_real &&
          g_abi_cap.scene == p_scene &&
          g_abi_cap.view == p_view,
          "Win64 XMM1/XMM2 32-bit float + R9 + 5th stack arg [RSP+0x28] preserved bit-for-bit");

    mts_uninstall_all_detours();
    check(std::memcmp(code, prefix, sizeof(prefix)) == 0,
          "mts_uninstall_all_detours restored original 12-byte prologue cleanly");
}

// ============================================================================
// 8. End-to-End 4-Detour Synthetic Battle Simulation (S9D1 + S9D2 + S9D3 + S9D4)
// ============================================================================
std::atomic<uint64_t> g_mock_fleet_fx_calls{ 0 };
std::atomic<uint64_t> g_mock_pose_calls{ 0 };
std::atomic<uint64_t> g_mock_work_beam_calls{ 0 };
std::atomic<uint64_t> g_mock_aura_fx_calls{ 0 };
std::atomic<uint64_t> g_mock_release_handle_calls{ 0 };
std::atomic<uint64_t> g_mock_destroy_mesh_calls{ 0 };
std::atomic<uint64_t> g_mock_rem_range_u32_calls{ 0 };

uint8_t __fastcall mock_ret_true(const void*)  { return 1u; }
uint8_t __fastcall mock_ret_false(const void*) { return 0u; }

const void* __fastcall mock_ship_get_coord_sub20(const void* sub20) {
    return static_cast<const uint8_t*>(sub20) + 0xa88u;
}

void __fastcall mock_mgr_update_fleet_fx(void*, float) {
    g_mock_fleet_fx_calls.fetch_add(1u, std::memory_order_relaxed);
}

uint8_t __fastcall mock_mgr_should_show_ship(const void*, const void*) {
    return 1u;
}

void __fastcall mock_ensure_entities(void*, void*, void*, int32_t) {}

void __fastcall mock_update_pose(void*, void*, void*, int32_t, float, void*) {
    g_mock_pose_calls.fetch_add(1u, std::memory_order_relaxed);
}

int64_t* __fastcall mock_calc_hull_ratio(int64_t* out_fp, const void* cur_p, const void* max_p) {
    const int64_t cur = *reinterpret_cast<const int64_t*>(cur_p);
    const int64_t mx  = *reinterpret_cast<const int64_t*>(max_p);
    *out_fp = (mx > 0) ? ((cur * 100000LL) / mx) : 100000LL;
    return out_fp;
}

uint8_t g_dummy_color_src[0x300]{};
uint8_t* __fastcall mock_get_ship_color_src(void*) { return g_dummy_color_src; }
void __fastcall mock_copy_color_uniforms(void* dst, const void* src) { std::memcpy(dst, src, 16u); }
void __fastcall mock_apply_shader(void*, void*, void*) {}
void __fastcall mock_update_work_beam(void*, void*, void*) {
    g_mock_work_beam_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_update_mia_fx(void*, void*, void*) {}
void __fastcall mock_update_dmg_fx(void*, float, void*) {}
void __fastcall mock_update_aura_fx(void*, void*, void*) {
    g_mock_aura_fx_calls.fetch_add(1u, std::memory_order_relaxed);
}
uint8_t __fastcall mock_start_death_fade(void*, float, void*, void*, uint8_t) { return 1u; }
void __fastcall mock_destroy_meshes(void*, void*) {
    g_mock_destroy_mesh_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_gfx_release_handle(void*, void* slot_p) {
    *reinterpret_cast<void**>(slot_p) = nullptr;
    g_mock_release_handle_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_gfx_stop_handle(void*, void*) {}
void __fastcall mock_u32_remove_range(void*, int32_t, int32_t) {
    g_mock_rem_range_u32_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_mgr_remove_ship_gfx(void* mgr_p, int32_t idx) {
    auto* mgr = static_cast<uint8_t*>(mgr_p);
    int32_t& cnt = *reinterpret_cast<int32_t*>(mgr + 0x14u);
    if (idx >= 0 && idx < cnt) {
        uint8_t* ships_base = *reinterpret_cast<uint8_t**>(mgr + 0x08u);
        if (ships_base && idx + 1 < cnt) {
            std::memmove(
                ships_base + static_cast<size_t>(idx) * s9d_rva::kShipGraphicsStride,
                ships_base + static_cast<size_t>(idx + 1) * s9d_rva::kShipGraphicsStride,
                static_cast<size_t>(cnt - idx - 1) * s9d_rva::kShipGraphicsStride);
        }
        --cnt;
    }
    int32_t& tr_cnt = *reinterpret_cast<int32_t*>(mgr + 0x2cu);
    if (idx >= 0 && idx < tr_cnt) {
        --tr_cnt;
    }
}
void __fastcall mock_noop_2arg(void*, void*) {}
void __fastcall mock_noop_3arg_f(void*, float, void*) {}
uint8_t __fastcall mock_order_special_0(void*, void*, void*, void*, float) { return 0u; }

uint8_t g_mock_observer_country[0x40]{};
uint8_t* __fastcall mock_get_observer_country(void*) { return g_mock_observer_country; }

const void* __fastcall mock_ship_get_sys_sub40(const void* sub40) {
    // Store pointer to owning system object at ship + 0x60 (= sub40 + 0x20) in mock
    return *reinterpret_cast<const void* const*>(static_cast<const uint8_t*>(sub40) + 0x20u);
}

const void* __fastcall mock_ship_get_design_sub518(const void* sub518) {
    return *reinterpret_cast<const void* const*>(static_cast<const uint8_t*>(sub518) + 0x08u);
}

void write_abs_jmp_thunk(uint8_t* dst, void* target_fn) {
    dst[0] = 0xFF;
    dst[1] = 0x25;
    *reinterpret_cast<uint32_t*>(dst + 2) = 0u;
    *reinterpret_cast<uintptr_t*>(dst + 6) = reinterpret_cast<uintptr_t>(target_fn);
}

void commit_page_rwx(uint8_t* base, uint32_t rva, size_t span = 64u) {
    const uintptr_t p0 = reinterpret_cast<uintptr_t>(base + rva) & ~static_cast<uintptr_t>(0xFFFu);
    const uintptr_t p1 = (reinterpret_cast<uintptr_t>(base + rva + span) + 0xFFFu) & ~static_cast<uintptr_t>(0xFFFu);
    VirtualAlloc(reinterpret_cast<void*>(p0), p1 - p0, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
}

void test_live_4_detour_battle_simulation() {
    constexpr size_t kImageSpan = 0x03500000u;
    auto* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kImageSpan, MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(img != nullptr, "Reserved synthetic v4.6.2 image for 4-detour simulation");
    if (!img) return;

    // 1. Commit & populate exact 12-byte Stellaris v4.6.2 prologues at all 4 hooked RVAs
    //    with stack-balanced trailing bytes so fallback trampoline calls unwind cleanly.
    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t n_ent = get_s9d_sys3d_render_verify_table(&entries);
    for (size_t i = 0; i < n_ent; ++i) {
        commit_page_rwx(img, entries[i].rva, 64u);
        uint8_t* p = img + entries[i].rva;
        std::memcpy(p, entries[i].expected_bytes, entries[i].len);
        if (entries[i].expected_bytes[11] == 0x55u) {
            // Byte 11 is `push rbp` -> balance with `pop rbp; ret`
            p[12] = 0x5Du;
            p[13] = 0xC3u;
        } else if (entries[i].expected_bytes[10] == 0x48u && entries[i].expected_bytes[11] == 0x89u) {
            // Bytes 10..11 are `48 89` -> complete `mov [rsp+18h], rsi; ret`
            p[12] = 0x74u;
            p[13] = 0x24u;
            p[14] = 0x18u;
            p[15] = 0xC3u;
        } else if (entries[i].expected_bytes[11] == 0x48u) {
            // Byte 11 is `48` -> complete `mov [rax+20h], rsi; ret`
            p[12] = 0x89u;
            p[13] = 0x70u;
            p[14] = 0x20u;
            p[15] = 0xC3u;
        } else {
            p[12] = 0xC3u;
        }
    }

    // 2. Bind internal engine helper thunks inside synthetic image
    struct HelperBinding { uint32_t rva; void* fn; };
    const HelperBinding helpers[] = {
        { s9d_rva::kFnRetTrue,                  reinterpret_cast<void*>(&mock_ret_true) },
        { s9d_rva::kFnRetFalse,                 reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kFnShipGetCoordVt1,          reinterpret_cast<void*>(&mock_ship_get_coord_sub20) },
        { s9d_rva::kFnShipIsInSystemVt70,       reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kTrailEffectAssign,          reinterpret_cast<void*>(&mock_trail_assign_0x0151bd80) },
        { s9d_rva::kTrailEffectUpdate,          reinterpret_cast<void*>(&mock_trail_update_0x0151bee0) },
        { s9d_rva::kMgrRemoveShipGraphicsAt,    reinterpret_cast<void*>(&mock_mgr_remove_ship_gfx) },
        { s9d_rva::kMgrUpdateFleetEffects,      reinterpret_cast<void*>(&mock_mgr_update_fleet_fx) },
        { s9d_rva::kMgrShouldShowShipInSys,     reinterpret_cast<void*>(&mock_mgr_should_show_ship) },
        { s9d_rva::kShieldHitUpdateFx,          reinterpret_cast<void*>(&mock_shield_hit_update_0x0152ac10) },
        { s9d_rva::kShieldHitReleaseFx,         reinterpret_cast<void*>(&mock_shield_hit_release_0x0152a9d0) },
        { s9d_rva::kShieldHitMoveAssign,        reinterpret_cast<void*>(&mock_shield_hit_move_0x010b8010) },
        { s9d_rva::kShieldHitRemoveRange,       reinterpret_cast<void*>(&mock_shield_hit_remove_range_0x010baab0) },
        { s9d_rva::kShipGraphicsSyncOverride,   reinterpret_cast<void*>(&mock_noop_2arg) },
        { s9d_rva::kShipGraphicsOrderSpecial,   reinterpret_cast<void*>(&mock_order_special_0) },
        { s9d_rva::kShipGraphicsDeathKinematic, reinterpret_cast<void*>(&mock_noop_3arg_f) },
        { s9d_rva::kShipShouldRenderInSys,      reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kShipGraphicsEnsureEntities, reinterpret_cast<void*>(&mock_ensure_entities) },
        { s9d_rva::kShipGraphicsUpdatePose,     reinterpret_cast<void*>(&mock_update_pose) },
        { s9d_rva::kCalcHullRatioFixed,         reinterpret_cast<void*>(&mock_calc_hull_ratio) },
        { s9d_rva::kGetShipColorSource,         reinterpret_cast<void*>(&mock_get_ship_color_src) },
        { s9d_rva::kCopyShipColorUniforms,      reinterpret_cast<void*>(&mock_copy_color_uniforms) },
        { s9d_rva::kShipGraphicsApplyShader,    reinterpret_cast<void*>(&mock_apply_shader) },
        { s9d_rva::kShipGraphicsUpdateJumpFx,   reinterpret_cast<void*>(&mock_update_work_beam) },
        { s9d_rva::kShipGraphicsUpdateMiaFx,    reinterpret_cast<void*>(&mock_update_mia_fx) },
        { s9d_rva::kShipGraphicsUpdateDmgFx,    reinterpret_cast<void*>(&mock_update_dmg_fx) },
        { s9d_rva::kShipGraphicsUpdateAuraFx,   reinterpret_cast<void*>(&mock_update_aura_fx) },
        { s9d_rva::kShipGraphicsStartDeathFade, reinterpret_cast<void*>(&mock_start_death_fade) },
        { s9d_rva::kShipGraphicsDestroyMeshes,  reinterpret_cast<void*>(&mock_destroy_meshes) },
        { s9d_rva::kGfxReleaseEffectHandle,     reinterpret_cast<void*>(&mock_gfx_release_handle) },
        { s9d_rva::kGfxStopEffectHandle,        reinterpret_cast<void*>(&mock_gfx_stop_handle) },
        { s9d_rva::kCArrayU32RemoveRange,       reinterpret_cast<void*>(&mock_u32_remove_range) },
        { s9d_rva::kGetObserverOrLocalCountry,  reinterpret_cast<void*>(&mock_get_observer_country) },
    };
    for (const auto& hb : helpers) {
        commit_page_rwx(img, hb.rva, 32u);
        write_abs_jmp_thunk(img + hb.rva, hb.fn);
    }

    // 3. Commit & populate global pointers and .rdata float constants
    const uint32_t data_rvas[] = {
        s9d_rva::kVtableShipGraphics,
        s9d_rva::kTrailFadeStepFloat,
        s9d_rva::kFixedDivisorFloat,
        s9d_rva::kInMidTickRenderFlag,
        s9d_rva::kInMidTickRenderFlag2,
        s9d_rva::kSdlVideoDevicePtr,
        s9d_rva::kFleetPoolPtr,
        s9d_rva::kNullCountryPtr,
        s9d_rva::kNullFleetPtr,
        s9d_rva::kNullShipPtr,
        s9d_rva::kNullGalObjPtr,
        s9d_rva::kGameStatePtr,
        s9d_rva::kShipPoolPtr,
        s9d_rva::kGalObjPoolPtr,
        s9d_rva::kMgrSpawnGuardByte,
        s9d_rva::kAppRootForDestroyPtr,
        s9d_rva::kInGameIdlerPtr,
        s9d_rva::kMgrTimestampWindowFloat,
        s9d_rva::kDebugSpawnDmgFxByte,
        s9d_rva::kDebugRaycastDrawByte,
        s9d_rva::kDebugDissolveOverrideByte,
        s9d_rva::kGraphicsPtr,
    };
    for (uint32_t r : data_rvas) {
        commit_page_rwx(img, r, 64u);
    }
    *reinterpret_cast<float*>(img + s9d_rva::kTrailFadeStepFloat)      = kTestFadeThresh;
    *reinterpret_cast<float*>(img + s9d_rva::kFixedDivisorFloat)       = 100000.0f;
    *reinterpret_cast<float*>(img + s9d_rva::kMgrTimestampWindowFloat) = 2.0f;
    FlushInstructionCache(GetCurrentProcess(), img, kImageSpan);

    // 4. Install all 4 real Stage 9D detours via init_s9d_sys3d_render!
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", L"1");

    MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(img);
    ctx.physical_cores     = 8u;
    ctx.logical_processors = 16u;
    OptModuleResult init_res = init_s9d_sys3d_render(ctx);
    check(init_res.enabled && init_res.installed &&
          init_res.hooks_ok == 4u && init_res.hooks_failed == 0u,
          "init_s9d_sys3d_render installed all 4/4 binary detours cleanly");

    // 5. Build mock galaxy (200 total ships across galaxy, 16 active ships in viewed_sys=125)
    void* vt_true_16[32]{};
    void* vt_false_16[32]{};
    for (int i = 0; i < 32; ++i) {
        vt_true_16[i]  = img + s9d_rva::kFnRetTrue;
        vt_false_16[i] = img + s9d_rva::kFnRetFalse;
    }
    void* vt_ship_sub20[32]{};
    vt_ship_sub20[0x08 / 8] = img + s9d_rva::kFnShipGetCoordVt1;
    vt_ship_sub20[0x70 / 8] = reinterpret_cast<void*>(&mock_ret_true);

    void* vt_ship_sub40[32]{};
    vt_ship_sub40[0x80 / 8] = reinterpret_cast<void*>(&mock_ship_get_sys_sub40);

    void* vt_ship_sub518[8]{};
    vt_ship_sub518[0x10 / 8] = reinterpret_cast<void*>(&mock_ship_get_design_sub518);

    // Observer country: (obs + 0x18)->vt[1]() == false -> observer mode!
    *reinterpret_cast<void***>(g_mock_observer_country + 0x18u) = vt_false_16;

    // Viewed solar system CGalacticObject (handle = 125) + other system (handle = 77)
    std::vector<uint8_t> sys_125(0x80, 0u), sys_77(0x80, 0u), null_gal(0x80, 0u);
    *reinterpret_cast<void***>(sys_125.data())  = vt_true_16;
    *reinterpret_cast<uint32_t*>(sys_125.data() + 0x08u) = 125u;
    *reinterpret_cast<void***>(sys_77.data())   = vt_true_16;
    *reinterpret_cast<uint32_t*>(sys_77.data() + 0x08u)  = 77u;
    *reinterpret_cast<void***>(null_gal.data()) = vt_false_16;

    std::vector<uint8_t> gal_slots(256u * 16u, 0u);
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 125u * 16u + 8u) = sys_125.data();
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 77u  * 16u + 8u) = sys_77.data();
    std::vector<uint8_t> gal_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(gal_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = gal_slots.data();
    *reinterpret_cast<uint32_t*>(gal_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 256u;
    *reinterpret_cast<int32_t*>(gal_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 125;

    // 2 Fleets: Fleet 1 (combat order 0x1111 -> work-beam skipped!), Fleet 2 (survey order 0x2ee2 -> work-beam called!)
    std::vector<uint8_t> ord_combat(0x40, 0u), ord_survey(0x40, 0u), ord_null(0x40, 0u);
    void* vt_ord_inactive[40]{};
    void* vt_ord_active[40]{};
    for (int i = 0; i < 40; ++i) {
        vt_ord_inactive[i] = reinterpret_cast<void*>(&mock_ret_false);
        vt_ord_active[i]   = reinterpret_cast<void*>(&mock_ret_false);
    }
    vt_ord_active[0x38 / 8] = reinterpret_cast<void*>(&mock_ret_true);

    *reinterpret_cast<void***>(ord_null.data())          = vt_ord_inactive;
    *reinterpret_cast<void***>(ord_combat.data())        = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_combat.data() + 8u) = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_combat.data() + 0x18u) = 0x1111u;

    *reinterpret_cast<void***>(ord_survey.data())        = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_survey.data() + 8u) = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_survey.data() + 0x18u) = 0x2ee2u; // civilian survey work beam!

    std::vector<uint8_t> fleet_1(0x1300, 0u), fleet_2(0x1300, 0u), null_fleet(0x1300, 0u);
    const uint32_t fh1 = (1u << 24) | 1u;
    const uint32_t fh2 = (1u << 24) | 2u;
    *reinterpret_cast<void***>(fleet_1.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x30u)  = fh1;
    *reinterpret_cast<uint8_t**>(fleet_1.data() + 0x2c8u) = ord_combat.data();
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x690u) = 5u; // > 1 -> no MIA fx

    *reinterpret_cast<void***>(fleet_2.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_2.data() + 0x30u)  = fh2;
    *reinterpret_cast<uint8_t**>(fleet_2.data() + 0x2c8u) = ord_survey.data();
    *reinterpret_cast<uint32_t*>(fleet_2.data() + 0x690u) = 5u;

    *reinterpret_cast<void***>(null_fleet.data() + 0x18u) = vt_false_16;

    std::vector<uint8_t> fleet_slots(16u * 16u, 0u);
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 1u * 16u + 8u) = fleet_1.data();
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 2u * 16u + 8u) = fleet_2.data();
    std::vector<uint8_t> fleet_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(fleet_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = fleet_slots.data();
    *reinterpret_cast<uint32_t*>(fleet_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 16u;
    *reinterpret_cast<int32_t*>(fleet_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 2;

    // Ship design & ship_size
    std::vector<uint8_t> ship_size_obj(0x140, 0u), design_sec0(0x20, 0u), design_obj(0x40, 0u);
    *reinterpret_cast<void***>(ship_size_obj.data())        = vt_true_16;
    ship_size_obj[0x100u]                                   = 0u; // trails enabled
    *reinterpret_cast<uint8_t**>(design_sec0.data() + 8u)   = ship_size_obj.data();
    *reinterpret_cast<uint8_t**>(design_obj.data() + 0x20u) = design_sec0.data();

    // 200 ships: 0..15 in sys 125 (already registered 0..15), 16..199 in sys 77 (unregistered -1)
    constexpr int32_t kTotalShips  = 200;
    constexpr int32_t kActiveShips = 16;
    std::vector<std::vector<uint8_t>> ships(kTotalShips, std::vector<uint8_t>(0x1340, 0u));
    std::vector<uint8_t> null_ship(0x1340, 0u);
    *reinterpret_cast<void***>(null_ship.data())          = vt_false_16;
    *reinterpret_cast<uint32_t*>(null_ship.data() + 0x18u)= 0xFFFFFFFFu;
    *reinterpret_cast<void***>(null_ship.data() + 0x20u)  = vt_ship_sub20;
    *reinterpret_cast<void***>(null_ship.data() + 0x40u)  = vt_ship_sub40;
    *reinterpret_cast<uint8_t**>(null_ship.data() + 0x60u)= null_gal.data();
    *reinterpret_cast<void***>(null_ship.data() + 0x518u) = vt_ship_sub518;
    *reinterpret_cast<uint8_t**>(null_ship.data() + 0x520u) = design_obj.data();

    std::vector<uint8_t> ship_slots(256u * 16u, 0u);
    std::vector<uint32_t> all_ship_handles(kTotalShips);
    for (int32_t i = 0; i < kTotalShips; ++i) {
        const uint32_t sh = (2u << 24) | static_cast<uint32_t>(i);
        all_ship_handles[static_cast<size_t>(i)] = sh;
        uint8_t* s = ships[static_cast<size_t>(i)].data();
        *reinterpret_cast<void***>(s)               = vt_true_16;
        *reinterpret_cast<uint32_t*>(s + 0x18u)     = sh;
        *reinterpret_cast<void***>(s + 0x20u)       = vt_ship_sub20;
        *reinterpret_cast<void***>(s + 0x40u)       = vt_ship_sub40;
        const bool in_125 = (i < kActiveShips);
        *reinterpret_cast<uint8_t**>(s + 0x60u)     = in_125 ? sys_125.data() : sys_77.data();
        *reinterpret_cast<uint32_t*>(s + 0x510u)    = (1u << 11u); // visible bit 11 set, bit 8 clear
        *reinterpret_cast<void***>(s + 0x518u)      = vt_ship_sub518;
        *reinterpret_cast<uint8_t**>(s + 0x520u)    = design_obj.data();
        *reinterpret_cast<uint32_t*>(s + 0xa58u)    = (i == 15) ? fh2 : fh1; // ship 15 is survey ship!
        *reinterpret_cast<uint32_t*>(s + 0xac8u)    = in_125 ? 125u : 77u;   // coord->sys_handle
        *reinterpret_cast<int64_t*>(s + 0xb00u)     = 80000LL;               // cur hull
        *reinterpret_cast<int64_t*>(s + 0xfb8u)     = 100000LL;              // max hull
        *reinterpret_cast<int32_t*>(s + 0xde4u)     = (i == 14) ? 1 : 0;     // ship 14 has aura!
        *reinterpret_cast<int32_t*>(s + 0x100cu)    = in_125 ? i : -1;
        *reinterpret_cast<uint8_t**>(ship_slots.data() + static_cast<size_t>(i) * 16u + 8u) = s;
    }

    std::vector<uint8_t> ship_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = ship_slots.data();
    *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 256u;
    *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 199;

    // Active CShipGraphics[16] + CTrailEffect[16] + DyingTrails[8] + Timestamps[6]
    std::vector<uint8_t> dummy_pdx_entity(0x180, 0u);
    dummy_pdx_entity[0x158u] = 1u;
    std::vector<uint8_t> entity_slots(kActiveShips * s9d_rva::kShipEntitySlotStride, 0u);
    std::vector<uint8_t> active_ship_gfx(kActiveShips * s9d_rva::kShipGraphicsStride, 0u);
    std::vector<uint8_t> active_trails(kActiveShips * s9d_rva::kTrailEffectStride, 0u);
    std::vector<uint8_t> dying_trails(8u * s9d_rva::kTrailEffectStride, 0u);
    std::vector<float>   timestamps = { 0.1f, 0.2f, 0.5f, 4.5f, 4.8f, 4.9f };

    for (int32_t i = 0; i < kActiveShips; ++i) {
        uint8_t* slot = entity_slots.data() + static_cast<size_t>(i) * s9d_rva::kShipEntitySlotStride;
        *reinterpret_cast<uint8_t**>(slot + 8u) = dummy_pdx_entity.data();

        uint8_t* sg = active_ship_gfx.data() + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        *reinterpret_cast<uintptr_t*>(sg)        = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
        *reinterpret_cast<uint32_t*>(sg + 0x1cu) = all_ship_handles[static_cast<size_t>(i)];
        *reinterpret_cast<int32_t*>(sg + 0x38u)  = 0;
        *reinterpret_cast<uint8_t**>(sg + 0x48u) = slot;
        *reinterpret_cast<int32_t*>(sg + 0x54u)  = 1;
        *reinterpret_cast<uint32_t*>(sg + 0x2d8u)= 0xFFFFFFFFu;

        uint8_t* tr = active_trails.data() + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        *reinterpret_cast<float*>(tr + 0xe0cu)   = 0.005f;
    }

    // 4 of 8 dying trails expire on this frame, 4 survive via inline timer
    for (int32_t i = 0; i < 8; ++i) {
        uint8_t* dt = dying_trails.data() + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        const bool exp = (i >= 4); // tail 4 expire simultaneously -> 0 3.6KB copies needed!
        *reinterpret_cast<float*>(dt + 0xe0cu)    = exp ? 0.050f : 0.002f;
        *reinterpret_cast<uint32_t*>(dt + 0xe14u) = 2u;
        *reinterpret_cast<float*>(dt + 0xc00u)    = exp ? 0.001f : 0.9f;
        *reinterpret_cast<float*>(dt + 0xc04u)    = exp ? 0.001f : 0.9f;
    }

    std::vector<uint8_t> mgr(0x100, 0u);
    *reinterpret_cast<uint8_t**>(mgr.data() + 0x08u) = active_ship_gfx.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x10u)  = kActiveShips;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x14u)  = kActiveShips;
    *reinterpret_cast<uint8_t**>(mgr.data() + 0x20u) = active_trails.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x28u)  = kActiveShips;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x2cu)  = kActiveShips;
    *reinterpret_cast<uint8_t**>(mgr.data() + 0x38u) = dying_trails.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x40u)  = 8;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x44u)  = 8;
    *reinterpret_cast<float*>(mgr.data() + 0x80u)    = 5.0f; // cur_time = 5.016 -> cutoff = 3.016 (drops 3!)
    *reinterpret_cast<float**>(mgr.data() + 0x90u)   = timestamps.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x98u)  = 6;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x9cu)  = 6;

    std::vector<uint8_t> fake_gs(0x400, 0u);
    *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff)       = 777u;
    *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff) = all_ship_handles.data();
    *reinterpret_cast<int32_t*>(fake_gs.data() + s9d_rva::kGameStateAllShipsSizeOff)   = kTotalShips;

    std::vector<uint8_t> fake_idler(0xc00, 0u);
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = 125;

    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGalObjPoolPtr)  = gal_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr)  = null_gal.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kShipPoolPtr)    = ship_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullShipPtr)    = null_ship.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kFleetPoolPtr)   = fleet_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullFleetPtr)   = null_fleet.data();

    void* view_ctx_obj = nullptr;
    void** view_ctx_vt_holder = vt_true_16;
    view_ctx_obj = &view_ctx_vt_holder;

    g_mock_fleet_fx_calls.store(0);
    g_mock_pose_calls.store(0);
    g_mock_work_beam_calls.store(0);
    g_mock_aura_fx_calls.store(0);
    g_mock_release_handle_calls.store(0);
    g_mock_destroy_mesh_calls.store(0);
    g_mock_rem_range_u32_calls.store(0);

    // 6. Invoke S9D1 + S9D2 + S9D3 directly through the detoured entry point at 0x010b5e80!
    auto fn_mgr_entry = reinterpret_cast<void(__fastcall*)(void*, float, float, void*)>(
        img + s9d_rva::kShipGraphicsMgrUpdate);
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);

    check(*reinterpret_cast<int32_t*>(mgr.data() + 0x44u) == 4,
          "Live S9D1 detour compacted 8 dying trails -> 4 survivors");
    check(*reinterpret_cast<int32_t*>(mgr.data() + 0x9cu) == 3,
          "Live S9D1 detour compacted 6 timestamps -> 3 survivors");
    check(g_mock_pose_calls.load() == static_cast<uint64_t>(kActiveShips),
          "Live S9D2+S9D3 fast path updated 3D pose on all 16 active ships in viewed_sys=125");
    check(g_mock_work_beam_calls.load() == 1u,
          "Work-beam updater ran ONLY on the 1 survey ship (skipped 15 combat ships in O(1))");
    check(g_mock_aura_fx_calls.load() == 1u,
          "Ship-aura updater ran ONLY on the 1 aura-equipped ship (skipped 15 non-aura ships in O(1))");

    // 7. Also invoke S9D3 (0x010ae7f0) and S9D4 (0x010ae420) standalone detoured entry points!
    auto fn_tf_entry = reinterpret_cast<void(__fastcall*)(void*, float, void*)>(
        img + s9d_rva::kShipGraphicsTransform);
    fn_tf_entry(active_ship_gfx.data(), 0.016f, mgr.data() + 0x60u);
    check(g_mock_pose_calls.load() == static_cast<uint64_t>(kActiveShips + 1),
          "Standalone S9D3 0x010ae7f0 detour executed fast transform cleanly");

    // Give ship 0 one non-null aux handle (+0x128) and three null aux handles (+0x148, +0x130, +0x138)
    *reinterpret_cast<void**>(active_ship_gfx.data() + 0x128u) = reinterpret_cast<void*>(0xCAFEULL);
    auto fn_destroy_entry = reinterpret_cast<void(__fastcall*)(void*, void*)>(
        img + s9d_rva::kShipGraphicsDestroy);
    fn_destroy_entry(active_ship_gfx.data(), mgr.data() + 0x60u);

    const S9DSys3dRenderStats st = get_s9d_sys3d_render_stats();
    check(g_mock_destroy_mesh_calls.load() == 1u &&
          g_mock_release_handle_calls.load() == 1u &&
          st.destroy_null_releases_elided == 3u,
          "Live S9D4 0x010ae420 detour released non-null +0x128 and elided 3/4 null std::function releases");
    check(st.galaxy_ships_prefiltered == static_cast<uint64_t>(kTotalShips) &&
          st.dying_trails_copies_saved == 4u &&
          st.sub_fx_noop_skips >= 60u,
          "Telemetry recorded 200 prefiltered galaxy ships, 4 saved 3.6KB copies, and 60+ elided sub-fx calls");

    // 8. Phase 2D-1b Sparse Slot-Table Prefetch & Slot Reuse Verification on hk_ShipGraphicsMgrUpdate / S9D3:
    //    Build a 512-slot sparse ship pool with only 3 active ships at high slots {19, 211, 487} (>> 3 active ships!),
    //    interior nullptr holes, null_ship sentinel hole @ slot 90, and 20 m_AllShips handles (exercising i + 12 slot prefetch!),
    //    plus slot reuse invalidation & empty-pool (cap == 0, max_id == -1) safety!
    {
        std::vector<uint8_t> sp_slots(512u * 16u, 0u);
        *reinterpret_cast<uint8_t**>(sp_slots.data() + 90u  * 16u + 8u) = null_ship.data(); // interior sentinel hole
        *reinterpret_cast<uint8_t**>(sp_slots.data() + 19u  * 16u + 8u) = ships[0].data();
        *reinterpret_cast<uint8_t**>(sp_slots.data() + 211u * 16u + 8u) = ships[1].data();
        *reinterpret_cast<uint8_t**>(sp_slots.data() + 487u * 16u + 8u) = ships[2].data();

        *reinterpret_cast<uint32_t*>(ships[0].data() + 0x18u) = 0x05000013u; // slot 19, gen 5
        *reinterpret_cast<uint32_t*>(ships[1].data() + 0x18u) = 0x060000D3u; // slot 211, gen 6
        *reinterpret_cast<uint32_t*>(ships[2].data() + 0x18u) = 0x070001E7u; // slot 487, gen 7

        std::vector<uint32_t> sp_all_ships = {
            0x01000003u, 0x0100005Au /* sentinel 90 */, 0x05000013u /* slot 19 */, 0x01000080u,
            0x010000A0u, 0x060000D3u /* slot 211 */,    0x010000FEu, 0x01000120u,
            0x01000140u, 0x01000160u, 0x01000180u,      0x010001A0u,
            0x010001C0u, 0x010001D0u, 0x070001E7u /* slot 487 @ i=14 -> prefetched at i=2! */, 0x01000999u /* OOB >= 512 */,
            0x020001E7u /* stale gen for slot 487! */,  0xFFFFFFFFu, 0x01000010u, 0x01000020u
        };

        *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = sp_slots.data();
        *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 512u;
        *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 487;
        *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff) = sp_all_ships.data();
        *reinterpret_cast<int32_t*>(fake_gs.data()   + s9d_rva::kGameStateAllShipsSizeOff) = static_cast<int32_t>(sp_all_ships.size());
        *reinterpret_cast<int32_t*>(mgr.data()  + 0x14u) = 3; // 3 active CShipGraphics slots

        // Restore active_ship_gfx[0] entity_slots binding after Test 7's fn_destroy_entry zeroed it!
        *reinterpret_cast<uintptr_t*>(active_ship_gfx.data())        = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
        *reinterpret_cast<int32_t*>(active_ship_gfx.data() + 0x38u)  = 0;
        *reinterpret_cast<uint8_t**>(active_ship_gfx.data() + 0x48u) = entity_slots.data();
        *reinterpret_cast<int32_t*>(active_ship_gfx.data() + 0x54u)  = 1;
        *reinterpret_cast<uint32_t*>(active_ship_gfx.data() + 0u * s9d_rva::kShipGraphicsStride + 0x1cu) = 0x05000013u;
        *reinterpret_cast<uint32_t*>(active_ship_gfx.data() + 1u * s9d_rva::kShipGraphicsStride + 0x1cu) = 0x060000D3u;
        *reinterpret_cast<uint32_t*>(active_ship_gfx.data() + 2u * s9d_rva::kShipGraphicsStride + 0x1cu) = 0x070001E7u;

        // Bump subtick so subtick dedup allows fresh frame update
        *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 77u;
        const uint64_t pose_before = g_mock_pose_calls.load();
        const uint64_t pre_before  = get_s9d_sys3d_render_stats().galaxy_ships_prefiltered;
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        check(g_mock_pose_calls.load() == pose_before + 3u &&
              get_s9d_sys3d_render_stats().galaxy_ships_prefiltered == pre_before + sp_all_ships.size(),
              "Phase 2D-1b S9D1: hoisted PdxRefDatabaseSlotsView prefetches & resolves sparse ships @ {19, 211, 487} while skipping holes/sentinel/OOB/stale handles");

        // Slot reuse on slot 487 (gen 7 -> gen 8): active_ship_gfx[2] still holds stale 0x070001E7u!
        // Mark active_ship_gfx[2] as death-fading (so alive==0 skips fn_mgr_remove_ship_gfx) and run fn_mgr_entry:
        // ONLY ships 0 & 1 (+2 pose updates, NOT +3!) update pose because stale 0x070001E7u resolves to invalid null_ship!
        uint8_t* const sg2 = active_ship_gfx.data() + 2u * s9d_rva::kShipGraphicsStride;
        sg2[0x21u] = 1u;
        *reinterpret_cast<float*>(sg2 + 0x234u) = 1.0f;
        *reinterpret_cast<float*>(sg2 + 0x238u) = 0.1f;
        *reinterpret_cast<uint32_t*>(ships[2].data() + 0x18u) = 0x080001E7u;
        *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 78u;
        const uint64_t pose_before_stale = g_mock_pose_calls.load();
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        check(g_mock_pose_calls.load() == pose_before_stale + 2u,
              "Phase 2D-1b S9D1/S9D2: CShip slot 487 reuse invalidates stale 0x070001E7u handle cleanly (only 2/3 live ships updated)");

        // Empty pool (cap == 0, max_id == -1, slots == nullptr): 0 crashes, all 20 handles safely prefiltered!
        *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = nullptr;
        *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 0u;
        *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = -1;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x14u) = 0;
        *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 79u;
        const uint64_t pre_before_empty = get_s9d_sys3d_render_stats().galaxy_ships_prefiltered;
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        check(get_s9d_sys3d_render_stats().galaxy_ships_prefiltered == pre_before_empty + sp_all_ships.size(),
              "Phase 2D-1b S9D1: empty CShip pool (cap==0, max_id==-1) safely prefilters all handles without dereferencing nullptr slots");
    }

    shutdown_s9d_sys3d_render(false);
    mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);

    VirtualFree(img, 0, MEM_RELEASE);
}

// ============================================================================
// 9. Phase 3H (3H-079..080): CGalacticObject.handle View Migration & Edge Cases
// ============================================================================
std::atomic<uint64_t> g_p3h_get_sys_calls{ 0 };
std::atomic<uint64_t> g_p3h_should_show_calls{ 0 };

const void* __fastcall p3h_spy_ship_get_sys_sub40(const void* sub40) {
    g_p3h_get_sys_calls.fetch_add(1u, std::memory_order_relaxed);
    return *reinterpret_cast<const void* const*>(static_cast<const uint8_t*>(sub40) + 0x20u);
}

uint8_t __fastcall p3h_spy_mgr_should_show_ship(const void*, const void*) {
    g_p3h_should_show_calls.fetch_add(1u, std::memory_order_relaxed);
    return 0u;
}

void test_phase3h_galobj_handle_views() {
    using GalView = ::mts::sdk::GalacticObjectConstView<
        ::mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout>;

    // 1. Direct GalacticObjectConstView nullptr + neighbor poison (+0x04 / +0x0c) around +0x08
    alignas(8) uint8_t raw_gal_msb[0x20]{};
    alignas(8) uint8_t raw_gal_sent[0x20]{};
    *reinterpret_cast<uint32_t*>(raw_gal_msb  + 0x04u) = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(raw_gal_msb  + 0x08u) = 0x80000000u;
    *reinterpret_cast<uint32_t*>(raw_gal_msb  + 0x0cu) = 0xCAFEBABEu;
    *reinterpret_cast<uint32_t*>(raw_gal_sent + 0x04u) = 0xBAADF00Du;
    *reinterpret_cast<uint32_t*>(raw_gal_sent + 0x08u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(raw_gal_sent + 0x0cu) = 0x80000000u;
    check(GalView::from_raw(nullptr).is_null() &&
          GalView::from_raw(raw_gal_msb).handle().raw() == 0x80000000u &&
          static_cast<int32_t>(GalView::from_raw(raw_gal_msb).handle().raw()) == static_cast<int32_t>(0x80000000u) &&
          GalView::from_raw(raw_gal_sent).handle().raw() == 0xFFFFFFFFu &&
          static_cast<int32_t>(GalView::from_raw(raw_gal_sent).handle().raw()) == -1,
          "Phase 3H: GalacticObjectConstView preserves 0x80000000/0xffffffff bit patterns under +0x04/+0x0c poison and handles nullptr");

    constexpr size_t kImageSpan = 0x03500000u;
    auto* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kImageSpan, MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(img != nullptr, "Phase 3H: reserved synthetic image");
    if (!img) return;

    // High-VA vtable page so +0x04 of live CGalacticObject (vt @ +0x00..+0x07) carries non-zero high-32-bit poison
    uint8_t* hi_vt_page = nullptr;
    for (uintptr_t hint : { 0x00000BEE00000000ULL, 0x00000BAD00000000ULL, 0x0000135700000000ULL, 0x0000246800000000ULL }) {
        hi_vt_page = static_cast<uint8_t*>(
            VirtualAlloc(reinterpret_cast<void*>(hint), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (hi_vt_page) break;
    }
    if (!hi_vt_page) {
        hi_vt_page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    }
    check(hi_vt_page != nullptr, "Phase 3H: allocated high-VA vtable page for live +0x04 neighbor poison");
    if (!hi_vt_page) {
        VirtualFree(img, 0, MEM_RELEASE);
        return;
    }

    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t n_ent = get_s9d_sys3d_render_verify_table(&entries);
    for (size_t i = 0; i < n_ent; ++i) {
        commit_page_rwx(img, entries[i].rva, 64u);
        uint8_t* p = img + entries[i].rva;
        std::memcpy(p, entries[i].expected_bytes, entries[i].len);
        if (entries[i].expected_bytes[11] == 0x55u) {
            p[12] = 0x5Du; p[13] = 0xC3u;
        } else if (entries[i].expected_bytes[10] == 0x48u && entries[i].expected_bytes[11] == 0x89u) {
            p[12] = 0x74u; p[13] = 0x24u; p[14] = 0x18u; p[15] = 0xC3u;
        } else if (entries[i].expected_bytes[11] == 0x48u) {
            p[12] = 0x89u; p[13] = 0x70u; p[14] = 0x20u; p[15] = 0xC3u;
        } else {
            p[12] = 0xC3u;
        }
    }

    struct HelperBinding { uint32_t rva; void* fn; };
    const HelperBinding helpers[] = {
        { s9d_rva::kFnRetTrue,                  reinterpret_cast<void*>(&mock_ret_true) },
        { s9d_rva::kFnRetFalse,                 reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kFnShipGetCoordVt1,          reinterpret_cast<void*>(&mock_ship_get_coord_sub20) },
        { s9d_rva::kFnShipIsInSystemVt70,       reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kTrailEffectAssign,          reinterpret_cast<void*>(&mock_trail_assign_0x0151bd80) },
        { s9d_rva::kTrailEffectUpdate,          reinterpret_cast<void*>(&mock_trail_update_0x0151bee0) },
        { s9d_rva::kMgrRemoveShipGraphicsAt,    reinterpret_cast<void*>(&mock_mgr_remove_ship_gfx) },
        { s9d_rva::kMgrUpdateFleetEffects,      reinterpret_cast<void*>(&mock_mgr_update_fleet_fx) },
        { s9d_rva::kMgrShouldShowShipInSys,     reinterpret_cast<void*>(&p3h_spy_mgr_should_show_ship) },
        { s9d_rva::kShieldHitUpdateFx,          reinterpret_cast<void*>(&mock_shield_hit_update_0x0152ac10) },
        { s9d_rva::kShieldHitReleaseFx,         reinterpret_cast<void*>(&mock_shield_hit_release_0x0152a9d0) },
        { s9d_rva::kShieldHitMoveAssign,        reinterpret_cast<void*>(&mock_shield_hit_move_0x010b8010) },
        { s9d_rva::kShieldHitRemoveRange,       reinterpret_cast<void*>(&mock_shield_hit_remove_range_0x010baab0) },
        { s9d_rva::kShipGraphicsSyncOverride,   reinterpret_cast<void*>(&mock_noop_2arg) },
        { s9d_rva::kShipGraphicsOrderSpecial,   reinterpret_cast<void*>(&mock_order_special_0) },
        { s9d_rva::kShipGraphicsDeathKinematic, reinterpret_cast<void*>(&mock_noop_3arg_f) },
        { s9d_rva::kShipShouldRenderInSys,      reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kShipGraphicsEnsureEntities, reinterpret_cast<void*>(&mock_ensure_entities) },
        { s9d_rva::kShipGraphicsUpdatePose,     reinterpret_cast<void*>(&mock_update_pose) },
        { s9d_rva::kCalcHullRatioFixed,         reinterpret_cast<void*>(&mock_calc_hull_ratio) },
        { s9d_rva::kGetShipColorSource,         reinterpret_cast<void*>(&mock_get_ship_color_src) },
        { s9d_rva::kCopyShipColorUniforms,      reinterpret_cast<void*>(&mock_copy_color_uniforms) },
        { s9d_rva::kShipGraphicsApplyShader,    reinterpret_cast<void*>(&mock_apply_shader) },
        { s9d_rva::kShipGraphicsUpdateJumpFx,   reinterpret_cast<void*>(&mock_update_work_beam) },
        { s9d_rva::kShipGraphicsUpdateMiaFx,    reinterpret_cast<void*>(&mock_update_mia_fx) },
        { s9d_rva::kShipGraphicsUpdateDmgFx,    reinterpret_cast<void*>(&mock_update_dmg_fx) },
        { s9d_rva::kShipGraphicsUpdateAuraFx,   reinterpret_cast<void*>(&mock_update_aura_fx) },
        { s9d_rva::kShipGraphicsStartDeathFade, reinterpret_cast<void*>(&mock_start_death_fade) },
        { s9d_rva::kShipGraphicsDestroyMeshes,  reinterpret_cast<void*>(&mock_destroy_meshes) },
        { s9d_rva::kGfxReleaseEffectHandle,     reinterpret_cast<void*>(&mock_gfx_release_handle) },
        { s9d_rva::kGfxStopEffectHandle,        reinterpret_cast<void*>(&mock_gfx_stop_handle) },
        { s9d_rva::kCArrayU32RemoveRange,       reinterpret_cast<void*>(&mock_u32_remove_range) },
        { s9d_rva::kGetObserverOrLocalCountry,  reinterpret_cast<void*>(&mock_get_observer_country) },
    };
    for (const auto& hb : helpers) {
        commit_page_rwx(img, hb.rva, 32u);
        write_abs_jmp_thunk(img + hb.rva, hb.fn);
    }

    const uint32_t data_rvas[] = {
        s9d_rva::kVtableShipGraphics, s9d_rva::kTrailFadeStepFloat, s9d_rva::kFixedDivisorFloat,
        s9d_rva::kInMidTickRenderFlag, s9d_rva::kInMidTickRenderFlag2, s9d_rva::kSdlVideoDevicePtr,
        s9d_rva::kFleetPoolPtr, s9d_rva::kNullCountryPtr, s9d_rva::kNullFleetPtr, s9d_rva::kNullShipPtr,
        s9d_rva::kNullGalObjPtr, s9d_rva::kGameStatePtr, s9d_rva::kShipPoolPtr, s9d_rva::kGalObjPoolPtr,
        s9d_rva::kMgrSpawnGuardByte, s9d_rva::kAppRootForDestroyPtr, s9d_rva::kInGameIdlerPtr,
        s9d_rva::kMgrTimestampWindowFloat, s9d_rva::kDebugSpawnDmgFxByte, s9d_rva::kDebugRaycastDrawByte,
        s9d_rva::kDebugDissolveOverrideByte, s9d_rva::kGraphicsPtr,
    };
    for (uint32_t r : data_rvas) commit_page_rwx(img, r, 64u);
    *reinterpret_cast<float*>(img + s9d_rva::kTrailFadeStepFloat)      = kTestFadeThresh;
    *reinterpret_cast<float*>(img + s9d_rva::kFixedDivisorFloat)       = 100000.0f;
    *reinterpret_cast<float*>(img + s9d_rva::kMgrTimestampWindowFloat) = 2.0f;
    FlushInstructionCache(GetCurrentProcess(), img, kImageSpan);

    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);

    MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(img);
    ctx.physical_cores     = 8u;
    ctx.logical_processors = 16u;
    const OptModuleResult init_res = init_s9d_sys3d_render(ctx);
    check(init_res.installed && init_res.hooks_ok == 4u, "Phase 3H: installed 4/4 S9D detours");
    check(!get_s9d_sys3d_render_stats().subtick_dedup_enabled,
          "Phase 3H: default S9D keeps all graphics hooks without subtick dedup");

    auto** vt_hi_true  = reinterpret_cast<void**>(hi_vt_page + 0x100u);
    auto** vt_hi_false = reinterpret_cast<void**>(hi_vt_page + 0x200u);
    for (int i = 0; i < 32; ++i) {
        vt_hi_true[i]  = img + s9d_rva::kFnRetTrue;
        vt_hi_false[i] = img + s9d_rva::kFnRetFalse;
    }
    void* vt_ship_sub20[32]{};
    vt_ship_sub20[0x08 / 8] = img + s9d_rva::kFnShipGetCoordVt1;
    vt_ship_sub20[0x70 / 8] = reinterpret_cast<void*>(&mock_ret_true);
    void* vt_ship_sub40[32]{};
    vt_ship_sub40[0x80 / 8] = reinterpret_cast<void*>(&p3h_spy_ship_get_sys_sub40);
    void* vt_ship_sub518[8]{};
    vt_ship_sub518[0x10 / 8] = reinterpret_cast<void*>(&mock_ship_get_design_sub518);
    *reinterpret_cast<void***>(g_mock_observer_country + 0x18u) = vt_hi_false;

    // CGalacticObject instances with live +0x04 high-VA vtable poison and +0x0c cross-handle poison
    std::vector<uint8_t> sys_msb(0x40, 0u), sys_low0(0x40, 0u), sys_neg2(0x40, 0u), null_gal(0x40, 0u);
    *reinterpret_cast<void***>(sys_msb.data())            = vt_hi_true;
    *reinterpret_cast<uint32_t*>(sys_msb.data()  + 0x08u) = 0x80000000u; // INT32_MIN (gen 0x80, slot 0)
    *reinterpret_cast<uint32_t*>(sys_msb.data()  + 0x0cu) = 0xFFFFFFFFu; // +0x0c poison
    *reinterpret_cast<void***>(sys_low0.data())           = vt_hi_true;
    *reinterpret_cast<uint32_t*>(sys_low0.data() + 0x08u) = 0x00000000u; // same slot 0, gen 0x00
    *reinterpret_cast<uint32_t*>(sys_low0.data() + 0x0cu) = 0x80000000u; // +0x0c poison carries 0x80000000!
    *reinterpret_cast<void***>(sys_neg2.data())           = vt_hi_true;
    *reinterpret_cast<uint32_t*>(sys_neg2.data() + 0x08u) = 0xFF000005u; // negative signed handle (gen 0xFF, slot 5)
    *reinterpret_cast<uint32_t*>(sys_neg2.data() + 0x0cu) = 0x80000000u; // +0x0c poison
    *reinterpret_cast<void***>(null_gal.data())           = vt_hi_false; // IsValid() == false!
    *reinterpret_cast<uint32_t*>(null_gal.data() + 0x08u) = 0xFFFFFFFFu; // -1 sentinel handle
    *reinterpret_cast<uint32_t*>(null_gal.data() + 0x0cu) = 0x80000000u; // +0x0c poison carries 0x80000000!

    std::vector<uint8_t> gal_slots(16u * 16u, 0u);
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 0u * 16u + 8u) = sys_msb.data();
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 5u * 16u + 8u) = sys_neg2.data();
    std::vector<uint8_t> gal_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(gal_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = gal_slots.data();
    *reinterpret_cast<uint32_t*>(gal_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 16u;
    *reinterpret_cast<int32_t*>(gal_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 15;

    std::vector<uint8_t> ord_null(0x40, 0u), fleet_1(0x1300, 0u), null_fleet(0x1300, 0u);
    *reinterpret_cast<void***>(ord_null.data())           = vt_hi_false;
    const uint32_t fh1 = 0x01000001u;
    *reinterpret_cast<void***>(fleet_1.data() + 0x18u)    = vt_hi_true;
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x30u)  = fh1;
    *reinterpret_cast<uint8_t**>(fleet_1.data() + 0x2c8u) = ord_null.data();
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x690u) = 5u;
    *reinterpret_cast<void***>(null_fleet.data() + 0x18u) = vt_hi_false;
    std::vector<uint8_t> fleet_slots(4u * 16u, 0u), fleet_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 1u * 16u + 8u) = fleet_1.data();
    *reinterpret_cast<uint8_t**>(fleet_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = fleet_slots.data();
    *reinterpret_cast<uint32_t*>(fleet_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 4u;
    *reinterpret_cast<int32_t*>(fleet_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 1;

    std::vector<uint8_t> ship_size_obj(0x140, 0u), design_sec0(0x20, 0u), design_obj(0x40, 0u);
    *reinterpret_cast<void***>(ship_size_obj.data())        = vt_hi_true;
    *reinterpret_cast<uint8_t**>(design_sec0.data() + 8u)   = ship_size_obj.data();
    *reinterpret_cast<uint8_t**>(design_obj.data() + 0x20u) = design_sec0.data();

    auto init_ship = [&](std::vector<uint8_t>& s, uint32_t sh, uint8_t* sys_ptr, uint32_t coord_sys, int32_t reg_idx) {
        s.assign(0x1340, 0u);
        *reinterpret_cast<void***>(s.data())            = vt_hi_true;
        *reinterpret_cast<uint32_t*>(s.data() + 0x18u)  = sh;
        *reinterpret_cast<void***>(s.data() + 0x20u)    = vt_ship_sub20;
        *reinterpret_cast<void***>(s.data() + 0x40u)    = vt_ship_sub40;
        *reinterpret_cast<uint8_t**>(s.data() + 0x60u)  = sys_ptr;
        *reinterpret_cast<uint32_t*>(s.data() + 0x510u) = (1u << 11u);
        *reinterpret_cast<void***>(s.data() + 0x518u)   = vt_ship_sub518;
        *reinterpret_cast<uint8_t**>(s.data() + 0x520u) = design_obj.data();
        *reinterpret_cast<uint32_t*>(s.data() + 0xa58u) = fh1;
        *reinterpret_cast<uint32_t*>(s.data() + 0xac8u) = coord_sys;
        *reinterpret_cast<int64_t*>(s.data() + 0xb00u)  = 100000LL;
        *reinterpret_cast<int64_t*>(s.data() + 0xfb8u)  = 100000LL;
        *reinterpret_cast<int32_t*>(s.data() + 0x100cu) = reg_idx;
    };

    // Ships: 0=active in 0x80000000, 1=active in 0xFF000005, 2=unregistered probe in 0x80000000, 3=unregistered probe in 0x00000000
    std::vector<uint8_t> sh0, sh1, sh_probe_msb, sh_probe_low0, null_ship;
    init_ship(sh0,           0x01000000u, sys_msb.data(),  0x80000000u,  0);
    init_ship(sh1,           0x01000001u, sys_neg2.data(), 0xFF000005u,  1);
    init_ship(sh_probe_msb,  0x01000002u, sys_msb.data(),  0x80000000u, -1);
    init_ship(sh_probe_low0, 0x01000003u, sys_low0.data(), 0x00000000u, -1);
    init_ship(null_ship,     0xFFFFFFFFu, null_gal.data(), 0xFFFFFFFFu, -1);
    *reinterpret_cast<void***>(null_ship.data()) = vt_hi_false;

    std::vector<uint8_t> ship_slots(8u * 16u, 0u), ship_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(ship_slots.data() + 0u * 16u + 8u) = sh0.data();
    *reinterpret_cast<uint8_t**>(ship_slots.data() + 1u * 16u + 8u) = sh1.data();
    *reinterpret_cast<uint8_t**>(ship_slots.data() + 2u * 16u + 8u) = sh_probe_msb.data();
    *reinterpret_cast<uint8_t**>(ship_slots.data() + 3u * 16u + 8u) = sh_probe_low0.data();
    *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = ship_slots.data();
    *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 8u;
    *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 3;

    std::vector<uint32_t> all_ships = { 0x01000000u, 0x01000001u, 0x01000002u, 0x01000003u };
    std::vector<uint8_t> fake_gs(0x400, 0u), fake_idler(0xc00, 0u);
    *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff) = all_ships.data();
    *reinterpret_cast<int32_t*>(fake_gs.data()   + s9d_rva::kGameStateAllShipsSizeOff) = 4;

    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGalObjPoolPtr)  = gal_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr)  = null_gal.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kShipPoolPtr)    = ship_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullShipPtr)    = null_ship.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kFleetPoolPtr)   = fleet_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullFleetPtr)   = null_fleet.data();

    std::vector<uint8_t> dummy_ent(0x180, 0u), ent_slots(2u * s9d_rva::kShipEntitySlotStride, 0u);
    dummy_ent[0x158u] = 1u;
    std::vector<uint8_t> base_sg(2u * s9d_rva::kShipGraphicsStride, 0u), active_trails(2u * s9d_rva::kTrailEffectStride, 0u);
    for (size_t i = 0; i < 2u; ++i) {
        uint8_t* sl = ent_slots.data() + i * s9d_rva::kShipEntitySlotStride;
        *reinterpret_cast<uint8_t**>(sl + 8u) = dummy_ent.data();
        uint8_t* sg = base_sg.data() + i * s9d_rva::kShipGraphicsStride;
        *reinterpret_cast<uintptr_t*>(sg)         = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
        *reinterpret_cast<uint32_t*>(sg + 0x1cu)  = static_cast<uint32_t>(0x01000000u + i);
        *reinterpret_cast<uint8_t**>(sg + 0x48u)  = sl;
        *reinterpret_cast<int32_t*>(sg + 0x54u)   = 1;
        *reinterpret_cast<uint32_t*>(sg + 0x2d8u) = 0xFFFFFFFFu;
    }

    auto fn_tf  = reinterpret_cast<void(__fastcall*)(void*, float, void*)>(img + s9d_rva::kShipGraphicsTransform);
    auto fn_mgr = reinterpret_cast<void(__fastcall*)(void*, float, float, void*)>(img + s9d_rva::kShipGraphicsMgrUpdate);
    std::vector<uint8_t> mgr(0x100, 0u);

    // 2. 3H-079 (s9d_ship_should_render_in_sys via S9D3): flag early-exit, -1/0xffffffff early-exit,
    //    and 0x80000000 signed 32-bit equality under +0x04=0xDEADBEEF / +0x0c=0x80000000 raw neighbor poison!
    reset_s9d_sys3d_render_stats_for_test();
    g_p3h_get_sys_calls.store(0u);
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = static_cast<int32_t>(0x80000000u);

    // Flag early-exit (bit 11 clear, and bit 11+bit 8 both set) + viewed_sys == -1 (0xFFFFFFFFu):
    // bind ship+0x60 to nullptr so any non-short-circuited vt[0x80] read would crash or bump g_p3h_get_sys_calls!
    *reinterpret_cast<uint8_t**>(sh0.data() + 0x60u)  = nullptr;
    *reinterpret_cast<uint32_t*>(sh0.data() + 0x510u) = 0u; // bit 11 clear -> early exit
    fn_tf(base_sg.data(), 0.016f, mgr.data() + 0x60u);
    *reinterpret_cast<uint32_t*>(sh0.data() + 0x510u) = (1u << 11u) | (1u << 8u); // bit 8 set -> early exit
    fn_tf(base_sg.data(), 0.016f, mgr.data() + 0x60u);
    *reinterpret_cast<uint32_t*>(sh0.data() + 0x510u) = (1u << 11u);
    *reinterpret_cast<uint8_t**>(sh0.data() + 0x60u)  = raw_gal_sent; // +0x08 == 0xFFFFFFFF (-1)
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = static_cast<int32_t>(0xFFFFFFFFu); // -1
    fn_tf(base_sg.data(), 0.016f, mgr.data() + 0x60u);
    check(g_p3h_get_sys_calls.load() == 0u && get_s9d_sys3d_render_stats().transform_fast_calls == 0u,
          "Phase 3H (3H-079): flag early-exit (+0x510 bit11==0 / bit8==1) and viewed_sys==-1 (0xffffffff) skip vt[0x80] and return false");

    // Exact signed 32-bit comparison at viewed_sys == 0x80000000 (INT32_MIN) with raw +0x04/+0x0c poison
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = static_cast<int32_t>(0x80000000u);
    *reinterpret_cast<uint8_t**>(sh0.data() + 0x60u) = raw_gal_msb; // +0x04=0xDEADBEEF, +0x08=0x80000000, +0x0c=0xCAFEBABE
    fn_tf(base_sg.data(), 0.016f, mgr.data() + 0x60u);
    const uint64_t tf_after_match = get_s9d_sys3d_render_stats().transform_fast_calls;

    alignas(8) uint8_t raw_gal_low0_poison[0x20]{};
    *reinterpret_cast<uint32_t*>(raw_gal_low0_poison + 0x04u) = 0x80000000u;
    *reinterpret_cast<uint32_t*>(raw_gal_low0_poison + 0x08u) = 0x00000000u; // low-24 matches, bit 31 differs!
    *reinterpret_cast<uint32_t*>(raw_gal_low0_poison + 0x0cu) = 0x80000000u;
    *reinterpret_cast<uint8_t**>(sh0.data() + 0x60u) = raw_gal_low0_poison;
    fn_tf(base_sg.data(), 0.016f, mgr.data() + 0x60u);
    *reinterpret_cast<uint8_t**>(sh0.data() + 0x60u) = null_gal.data(); // null object (+0x08=0xFFFFFFFF, +0x0c=0x80000000)
    fn_tf(base_sg.data(), 0.016f, mgr.data() + 0x60u);
    check(tf_after_match == 1u && g_p3h_get_sys_calls.load() == 3u &&
          get_s9d_sys3d_render_stats().transform_fast_calls == 1u,
          "Phase 3H (3H-079): 0x80000000 signed equality matches exact handle and rejects 0x00000000 / null_gal (0xffffffff) despite +0x04/+0x0c poison");

    *reinterpret_cast<uint8_t**>(sh0.data() + 0x60u) = sys_msb.data();

    // 3. 3H-080 + 3H-079 (hk_ShipGraphicsMgrUpdate): view switching across 0x80000000 <-> 0xFF000005 <-> null_gal/nullptr/-1
    void** view_vt_holder = vt_hi_true;
    void*  view_ctx_obj   = &view_vt_holder;
    std::vector<uint8_t> work_sg;
    auto run_mgr_for_view = [&](int32_t vsys) -> uint64_t {
        work_sg = base_sg;
        *reinterpret_cast<uint8_t**>(mgr.data() + 0x08u) = work_sg.data();
        *reinterpret_cast<int32_t*>(mgr.data() + 0x10u)  = 2;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x14u)  = 2;
        *reinterpret_cast<uint8_t**>(mgr.data() + 0x20u) = active_trails.data();
        *reinterpret_cast<int32_t*>(mgr.data() + 0x28u)  = 2;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x2cu)  = 2;
        *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = vsys;
        const uint64_t p0 = g_mock_pose_calls.load();
        fn_mgr(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        return g_mock_pose_calls.load() - p0;
    };

    g_p3h_should_show_calls.store(0u);
    const uint64_t pose_msb = run_mgr_for_view(static_cast<int32_t>(0x80000000u));
    const int32_t  rem_msb  = *reinterpret_cast<const int32_t*>(mgr.data() + 0x14u);
    const uint32_t surv_msb = *reinterpret_cast<const uint32_t*>(work_sg.data() + 0x1cu);
    const uint64_t show_msb = g_p3h_should_show_calls.load(); // only sh_probe_msb (0x80000000), NOT sh_probe_low0 (0x00000000)!

    const uint64_t pose_neg2 = run_mgr_for_view(static_cast<int32_t>(0xFF000005u));
    const int32_t  rem_neg2  = *reinterpret_cast<const int32_t*>(mgr.data() + 0x14u);
    const uint32_t surv_neg2 = *reinterpret_cast<const uint32_t*>(work_sg.data() + 0x1cu);
    const uint64_t show_neg2 = g_p3h_should_show_calls.load() - show_msb;

    // Unmapped handle 0x80000009 -> resolves to null_gal (+0x08=0xFFFFFFFF, IsValid()==false, +0x0c=0x80000000 poison!)
    const uint64_t pose_null_obj = run_mgr_for_view(static_cast<int32_t>(0x80000009u));
    const int32_t  rem_null_obj  = *reinterpret_cast<const int32_t*>(mgr.data() + 0x14u);
    const uint64_t show_null_obj = g_p3h_should_show_calls.load() - show_msb - show_neg2;

    // Also test gal_obj == nullptr (when kNullGalObjPtr == nullptr) and Galaxy View (-1 / 0xFFFFFFFF), then switch back to 0x80000000
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr) = nullptr;
    const uint64_t pose_null_ptr = run_mgr_for_view(static_cast<int32_t>(0x80000009u));
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr) = null_gal.data();
    const uint64_t pose_gal_view = run_mgr_for_view(static_cast<int32_t>(0xFFFFFFFFu));
    const uint64_t pose_back_msb = run_mgr_for_view(static_cast<int32_t>(0x80000000u));

    check(pose_msb == 1u && rem_msb == 1 && surv_msb == 0x01000000u && show_msb == 1u &&
          pose_neg2 == 1u && rem_neg2 == 1 && surv_neg2 == 0x01000001u && show_neg2 == 0u &&
          pose_null_obj == 0u && rem_null_obj == 0 && show_null_obj == 0u &&
          pose_null_ptr == 0u && pose_gal_view == 0u && pose_back_msb == 1u,
          "Phase 3H (3H-080): hk_ShipGraphicsMgrUpdate switches cleanly across 0x80000000, 0xFF000005, null_gal (IsValid=false), nullptr, and -1 under +0x04/+0x0c poison");

    shutdown_s9d_sys3d_render(false);
    mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);

    VirtualFree(hi_vt_page, 0, MEM_RELEASE);
    VirtualFree(img, 0, MEM_RELEASE);
}

// ============================================================================
// 10. V2.2 16-Core Deterministic Ship Parallelism, AddBeam FIFO Merge & VERIFY=1
// ============================================================================
struct V22MockSceneState {
    uint8_t*                          exe_img             = nullptr;
    std::vector<mts::rv2::Rv2GpuPoseInput> pose_nodes{};
    std::vector<S9dEmitterVerifyItem> emitters{};
    std::vector<uint8_t*>             stamped_roots{};
    std::vector<uint8_t*>             ship_roots_by_idx{};
    uint32_t                          overflow_cursor     = 0u;
    uint32_t                          world_stamp         = 100u;
    std::atomic<uint32_t>             saw_in_par_block{0u};
    std::atomic<uint32_t>             saw_post_par_block_bad{0u};
    bool                              inject_1byte_fault  = false;
    bool                              in_ref_pass         = false;
    std::vector<std::string>          logs{};

    void reset(uint8_t* img) {
        exe_img = img;
        pose_nodes.clear();
        emitters.clear();
        stamped_roots.clear();
        ship_roots_by_idx.clear();
        overflow_cursor = 0u;
        world_stamp = 100u;
        saw_in_par_block.store(0u, std::memory_order_relaxed);
        saw_post_par_block_bad.store(0u, std::memory_order_relaxed);
        inject_1byte_fault = false;
        in_ref_pass = false;
        logs.clear();
    }
};

V22MockSceneState g_v22_mock{};

void v22_test_log(const char* fmt, ...) {
    char buf[512]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_v22_mock.logs.emplace_back(buf);
}

void v22_on_begin_frame(void*, float, float, const void*, const void*, int32_t, bool) noexcept {
    g_v22_mock.pose_nodes.clear();
    g_v22_mock.stamped_roots.clear();
    g_v22_mock.overflow_cursor = 0u;
}

void v22_par_begin_prepass(int32_t active_cnt) noexcept {
    g_v22_mock.ship_roots_by_idx.assign(static_cast<size_t>(active_cnt > 0 ? active_cnt : 0), nullptr);
}

bool v22_par_prewarm_ship(
    int32_t ship_idx, void*, void*, void*, void* root_pdx_ent,
    int32_t, bool is_death_fading, S9dRv2PrewarmInfo* out_info) noexcept
{
    if (!root_pdx_ent || is_death_fading) return false;
    if (out_info) {
        out_info->predicted_nodes = 4u; // root + 2 sections + 1 turret
        out_info->topo_slot       = static_cast<uint16_t>(ship_idx >= 0 ? ship_idx : 0);
        out_info->par_cutover_ok  = (ship_idx >= 0);
    }
    if (ship_idx >= 0 && static_cast<size_t>(ship_idx) < g_v22_mock.ship_roots_by_idx.size()) {
        g_v22_mock.ship_roots_by_idx[static_cast<size_t>(ship_idx)] = static_cast<uint8_t*>(root_pdx_ent);
    }
    return true;
}

void v22_par_commit_slices(const uint32_t*, const uint32_t*, int32_t, uint32_t total_pred) noexcept {
    g_v22_mock.pose_nodes.assign(total_pred, mts::rv2::Rv2GpuPoseInput{});
    g_v22_mock.overflow_cursor = total_pred;
}

void v22_write_ship_4_nodes(
    mts::rv2::Rv2GpuPoseInput* dst,
    uint32_t                   base_idx,
    const uint8_t*             ship_gfx,
    const uint8_t*             ship,
    uint8_t*                   root_ent,
    float                      dt_real) noexcept
{
    // Advance entity clocks & sync emitters (up to 14 emitters per battleship!)
    auto adv_tree = [&](auto& self_ref, uint8_t* e) noexcept -> void {
        if (!e) return;
        const double spd = *reinterpret_cast<const double*>(e + 0xb8u);
        *reinterpret_cast<double*>(e + 0xa8u) += static_cast<double>(dt_real) * spd;
        if (e[0x158u] != 0u) {
            *reinterpret_cast<double*>(e + 0xb0u) += static_cast<double>(dt_real) * spd;
        }
        if (*reinterpret_cast<const int32_t*>(e + 0xd4u) > 0) {
            const float* wm = reinterpret_cast<const float*>(e + 0x24u);
            if (const uint8_t* mo = *reinterpret_cast<const uint8_t* const*>(e + 0x10u)) {
                wm = reinterpret_cast<const float*>(mo + 0x08u);
            }
            s9d_sync_entity_emitters_world_mat(e, wm);
        }
        const int32_t cc = *reinterpret_cast<const int32_t*>(e + 0xfcu);
        auto* const* ca  = *reinterpret_cast<uint8_t* const* const*>(e + 0xf0u);
        for (int32_t ci = 0; ci < cc && ca != nullptr; ++ci) {
            self_ref(self_ref, ca[ci]);
        }
    };
    adv_tree(adv_tree, root_ent);

    const float* rmat = reinterpret_cast<const float*>(root_ent + 0x24u);
    const float dissolve = *reinterpret_cast<const float*>(ship_gfx + 0x264u);
    const uint32_t sh = *reinterpret_cast<const uint32_t*>(ship + 0x18u);
    for (uint32_t k = 0u; k < 4u; ++k) {
        mts::rv2::Rv2GpuPoseInput& n = dst[k];
        n = {};
        n.prev_pos_radius = {rmat[12], rmat[13], rmat[14], 45.0f};
        n.curr_pos_scale  = {rmat[12] + static_cast<float>(k), rmat[13], rmat[14], 1.0f};
        n.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.curr_quat       = {0.0f, rmat[2], 0.0f, rmat[0]};
        n.obj_vars        = {0.0f, 0.0f, dissolve, 0.0f};
        n.parent_index    = (k == 0u) ? mts::rv2::kRv2InvalidParent : base_idx;
        n.bucket_id       = k;
        n.empire_id       = sh & 7u;
        n.flags           = ((k == 0u) ? mts::rv2::kRv2NodeFlagRoot : mts::rv2::kRv2NodeFlagTurret) | mts::rv2::kRv2NodeFlagVisible;
    }
}

bool v22_try_ship_cutover_serial(
    void* ship_gfx, void* ship, void*, void* root_pdx_ent, float, float dt_real, bool is_death_fading) noexcept
{
    if (!root_pdx_ent || is_death_fading) return false;
    if (g_v22_mock.exe_img &&
        *reinterpret_cast<const uint8_t*>(g_v22_mock.exe_img + s9d_rva::kInParallelBlockByte) != 0u) {
        g_v22_mock.saw_post_par_block_bad.fetch_add(1u, std::memory_order_relaxed);
    }
    const uint32_t base = static_cast<uint32_t>(g_v22_mock.pose_nodes.size());
    g_v22_mock.pose_nodes.resize(base + 4u);
    v22_write_ship_4_nodes(
        g_v22_mock.pose_nodes.data() + base, base,
        static_cast<const uint8_t*>(ship_gfx), static_cast<const uint8_t*>(ship),
        static_cast<uint8_t*>(root_pdx_ent), dt_real);
    g_v22_mock.stamped_roots.push_back(static_cast<uint8_t*>(root_pdx_ent));
    return true;
}

bool v22_par_cutover_worker(
    int32_t ship_idx, uint16_t, uint32_t node_base, uint32_t node_cnt,
    void* ship_gfx, void* ship, void*, void* root_pdx_ent, float dt_real) noexcept
{
    if (node_cnt != 4u || node_base + 4u > g_v22_mock.pose_nodes.size()) return false;
    if (g_v22_mock.exe_img &&
        *reinterpret_cast<const uint8_t*>(g_v22_mock.exe_img + s9d_rva::kInParallelBlockByte) != 0u) {
        g_v22_mock.saw_in_par_block.fetch_add(1u, std::memory_order_relaxed);
    }
    v22_write_ship_4_nodes(
        g_v22_mock.pose_nodes.data() + node_base, node_base,
        static_cast<const uint8_t*>(ship_gfx), static_cast<const uint8_t*>(ship),
        static_cast<uint8_t*>(root_pdx_ent), dt_real);
    if (g_v22_mock.inject_1byte_fault && !g_v22_mock.in_ref_pass && ship_idx == 73) {
        reinterpret_cast<uint8_t*>(&g_v22_mock.pose_nodes[node_base + 1u])[4] ^= 0x01u;
    }
    return true;
}

void v22_par_postpass_merge_ship(int32_t, uint16_t, void* root_pdx_ent) noexcept {
    if (g_v22_mock.exe_img &&
        *reinterpret_cast<const uint8_t*>(g_v22_mock.exe_img + s9d_rva::kInParallelBlockByte) != 0u) {
        g_v22_mock.saw_post_par_block_bad.fetch_add(1u, std::memory_order_relaxed);
    }
    g_v22_mock.stamped_roots.push_back(static_cast<uint8_t*>(root_pdx_ent));
}

uint32_t v22_par_begin_serial_ship(int32_t) noexcept {
    return static_cast<uint32_t>(g_v22_mock.pose_nodes.size());
}

uint32_t v22_par_end_serial_ship(uint32_t start_base) noexcept {
    const uint32_t cur = static_cast<uint32_t>(g_v22_mock.pose_nodes.size());
    return (cur >= start_base) ? (cur - start_base) : 0u;
}

void v22_par_end_postpass(
    const uint8_t*, const uint32_t* actual_bases, const uint32_t* actual_cnts,
    int32_t final_cnt, bool any_changed) noexcept
{
    if (!any_changed) return;
    std::vector<mts::rv2::Rv2GpuPoseInput> compact{};
    for (int32_t i = 0; i < final_cnt; ++i) {
        const uint32_t cnt = actual_cnts[i];
        const uint32_t sb  = actual_bases[i];
        const uint32_t db  = static_cast<uint32_t>(compact.size());
        for (uint32_t k = 0u; k < cnt; ++k) {
            auto p = g_v22_mock.pose_nodes[sb + k];
            if (p.parent_index != mts::rv2::kRv2InvalidParent) {
                p.parent_index = db + (p.parent_index - sb);
            }
            compact.push_back(p);
        }
    }
    g_v22_mock.pose_nodes.swap(compact);
}

void v22_on_end_frame() noexcept {
    const uint32_t stamp = g_v22_mock.world_stamp + 1u;
    for (uint8_t* r : g_v22_mock.stamped_roots) {
        if (r) *reinterpret_cast<uint32_t*>(r + 0x160u) = stamp;
    }
}

void v22_verify_save_pre() noexcept {
    g_v22_mock.in_ref_pass = true;
}

void v22_verify_capture(
    bool,
    std::vector<uint8_t>* out_nodes,
    std::vector<S9dEmitterVerifyItem>* out_ems) noexcept
{
    if (out_nodes) {
        const size_t nb = g_v22_mock.pose_nodes.size() * sizeof(mts::rv2::Rv2GpuPoseInput);
        out_nodes->resize(nb);
        if (nb > 0u) std::memcpy(out_nodes->data(), g_v22_mock.pose_nodes.data(), nb);
    }
    if (out_ems) {
        out_ems->clear();
        auto walk_em = [&](auto& self_ref, uint8_t* e) noexcept -> void {
            if (!e || e[0x15cu] != 0u) return;
            const int32_t ec = *reinterpret_cast<const int32_t*>(e + 0xd4u);
            auto* const* ea  = *reinterpret_cast<uint8_t* const* const*>(e + 0xc8u);
            for (int32_t ei = 0; ei < ec && ea != nullptr; ++ei) {
                uint8_t* wrap = ea[ei];
                if (!wrap) continue;
                void* em_obj = *reinterpret_cast<void* const*>(wrap);
                if (!em_obj) continue;
                S9dEmitterVerifyItem it{};
                it.em_obj = em_obj;
                s9d_read_emitter_world_mat(em_obj, it.world_mat);
                out_ems->push_back(it);
            }
            const int32_t cc = *reinterpret_cast<const int32_t*>(e + 0xfcu);
            auto* const* ca  = *reinterpret_cast<uint8_t* const* const*>(e + 0xf0u);
            for (int32_t ci = 0; ci < cc && ca != nullptr; ++ci) {
                self_ref(self_ref, ca[ci]);
            }
        };
        for (uint8_t* r : g_v22_mock.stamped_roots) {
            walk_em(walk_em, r);
        }
    }
}

void v22_verify_restore_pre() noexcept {
    g_v22_mock.in_ref_pass = false;
    g_v22_mock.pose_nodes.clear();
    g_v22_mock.stamped_roots.clear();
}

// Mock Beam Manager (CPdxArray<SBeam72> at beam_mgr + 0x08) & Turret / Pose Updaters
struct V22BeamArray {
    uint8_t hdr[24]{};
    std::vector<uint8_t> storage{};

    void init(int32_t cap) {
        storage.assign(static_cast<size_t>(cap) * layout462::SBeamRenderInstanceLayout::kKnownExactSize, 0u);
        *reinterpret_cast<uint8_t**>(hdr + 0x08u) = storage.data();
        *reinterpret_cast<int32_t*>(hdr + 0x10u)  = cap;
        *reinterpret_cast<int32_t*>(hdr + 0x14u)  = 0;
    }
    int32_t size() const noexcept { return *reinterpret_cast<const int32_t*>(hdr + 0x14u); }
};

V22BeamArray g_v22_beam_arr{};
std::vector<float> g_v22_old_hull_x{};
std::vector<std::array<uint8_t, 0xd0>> g_v22_mock_weaps{};
bool g_v22_bench_no_beams = false;

void* __fastcall v22_mock_sec_get_ship_sec(const void* sec_p) {
    return const_cast<void*>(sec_p);
}
void* __fastcall v22_mock_ship_sec_get_weap(const void* sec_p, int32_t) {
    const auto* sec = static_cast<const uint8_t*>(sec_p);
    const uint8_t* tur = *reinterpret_cast<const uint8_t* const*>(sec + 0x28u);
    if (!tur) return nullptr;
    const int32_t sidx = *reinterpret_cast<const int32_t*>(tur + 0x00u);
    if (sidx < 0 || static_cast<size_t>(sidx) >= g_v22_mock_weaps.size()) return nullptr;
    return g_v22_mock_weaps[static_cast<size_t>(sidx)].data();
}
void* __fastcall v22_mock_weap_resolve_target(const void* weap_ref_p) {
    // weap + 0x08 holds pointer to target CShip + 0x20!
    return *reinterpret_cast<void* const*>(weap_ref_p);
}

void __fastcall v22_orig_beam_add(void* arr_rcx, int32_t idx_edx, const void* beam72_r8) {
    auto* hdr = static_cast<uint8_t*>(arr_rcx);
    uint8_t* data = *reinterpret_cast<uint8_t**>(hdr + 0x08u);
    const int32_t cap = *reinterpret_cast<const int32_t*>(hdr + 0x10u);
    int32_t& sz       = *reinterpret_cast<int32_t*>(hdr + 0x14u);
    if (sz >= cap || idx_edx < 0 || idx_edx > sz) return;
    if (idx_edx < sz) {
        std::memmove(
            data + static_cast<size_t>(idx_edx + 1) * layout462::SBeamRenderInstanceLayout::kKnownExactSize,
            data + static_cast<size_t>(idx_edx) * layout462::SBeamRenderInstanceLayout::kKnownExactSize,
            static_cast<size_t>(sz - idx_edx) * layout462::SBeamRenderInstanceLayout::kKnownExactSize);
    }
    std::memcpy(data + static_cast<size_t>(idx_edx) * layout462::SBeamRenderInstanceLayout::kKnownExactSize, beam72_r8, layout462::SBeamRenderInstanceLayout::kKnownExactSize);
    ++sz;
}

void __fastcall v22_detoured_beam_add(void* arr_rcx, int32_t idx_edx, const void* beam72_r8) {
    if (s9d_try_buffer_parallel_beam(arr_rcx, idx_edx, beam72_r8)) {
        return;
    }
    v22_orig_beam_add(arr_rcx, idx_edx, beam72_r8);
}

void __fastcall v22_mock_update_sec_turrets(void* sec_p, float dt_eff, float hull_yaw, void*) {
    auto* sec = static_cast<uint8_t*>(sec_p);
    const int32_t tur_cnt = *reinterpret_cast<const int32_t*>(sec + 0x34u);
    uint8_t* tur_base     = *reinterpret_cast<uint8_t**>(sec + 0x28u);
    if (tur_cnt <= 0 || !tur_base || dt_eff == 0.0f) return;

    const int32_t par_idx = s9d_current_parallel_ship_index();
    const int32_t ord_idx = s9d_current_ship_order_index();
    // Deliberately jitter low ship indices on parallel workers so higher ship indices buffer beams FIRST!
    if (par_idx >= 0 && (par_idx < 64)) {
        for (int spin = 0; spin < 120; ++spin) _mm_pause();
    }

    for (int32_t ti = 0; ti < tur_cnt; ++ti) {
        uint8_t* tur = tur_base + static_cast<size_t>(ti) * layout462::CTurretGraphicsLayout::kKnownExactSize;
        const int32_t self_idx = *reinterpret_cast<const int32_t*>(tur + 0x00u);
        const int32_t tgt_idx  = *reinterpret_cast<const int32_t*>(tur + 0x04u);
        uint8_t* tgt_ent       = *reinterpret_cast<uint8_t**>(tur + 0x98u);

        // Read target WorldMat: if parallel/Post-Pass & tgt_idx > ord_idx, use pre-frame WorldMat_OLD (matching hk_GetLocatorWorldMat!)
        float tgt_x = 0.0f;
        if (tgt_ent != nullptr) {
            if (ord_idx >= 0 && tgt_idx > ord_idx && static_cast<size_t>(tgt_idx) < g_v22_old_hull_x.size()) {
                tgt_x = g_v22_old_hull_x[static_cast<size_t>(tgt_idx)];
            } else {
                const uint8_t* tmo = *reinterpret_cast<const uint8_t* const*>(tgt_ent + 0x10u);
                tgt_x = *reinterpret_cast<const float*>(tmo + 0x08u + 12u * 4u);
            }
        }

        float& yaw = *reinterpret_cast<float*>(tur + 0x90u);
        yaw += dt_eff * (0.5f + 0.001f * tgt_x) + 0.01f * hull_yaw;
        *reinterpret_cast<int32_t*>(tur + 0x34u) = (yaw >= 0.0f) ? 0 : 1;

        if (uint8_t* tent = *reinterpret_cast<uint8_t**>(tur + 0x38u)) {
            float* tlm = reinterpret_cast<float*>(tent + 0x24u);
            tlm[0] = std::cos(yaw);
            tlm[2] = std::sin(yaw);
            tlm[5] = 1.0f;
            tlm[8] = -tlm[2];
            tlm[10] = tlm[0];
            tlm[15] = 1.0f;
        }

        // Every 3rd ship fires 2 beams per turret -> tests multi-beam FIFO order per ship & ascending merge across ships!
        if (!g_v22_bench_no_beams && (self_idx % 3) == 0) {
            for (int b = 0; b < 2; ++b) {
                alignas(8) uint8_t beam72[72]{};
                *reinterpret_cast<int32_t*>(beam72 + 0u)  = self_idx;
                *reinterpret_cast<int32_t*>(beam72 + 4u)  = ti * 2 + b;
                *reinterpret_cast<float*>(beam72 + 8u)    = yaw;
                *reinterpret_cast<float*>(beam72 + 12u)   = tgt_x;
                const int32_t cur_sz = g_v22_beam_arr.size();
                v22_detoured_beam_add(g_v22_beam_arr.hdr, cur_sz, beam72);
            }
        }
    }
}

void __fastcall v22_mock_update_pose(void* self_p, void* ship_p, void*, int32_t, float dt_eff, void* scene_gfx) {
    auto* self = static_cast<uint8_t*>(self_p);
    auto* ship = static_cast<uint8_t*>(ship_p);
    const uint32_t sh = *reinterpret_cast<const uint32_t*>(ship + 0x18u) & 0xFFFFu;

    float& heading = *reinterpret_cast<float*>(self + 0x110u);
    heading += dt_eff * (0.25f + 0.002f * static_cast<float>(sh));

    uint8_t* slot = *reinterpret_cast<uint8_t**>(self + 0x48u);
    uint8_t* root = slot ? *reinterpret_cast<uint8_t**>(slot + 8u) : nullptr;
    if (root != nullptr) {
        float* lm = reinterpret_cast<float*>(root + 0x24u);
        lm[0]  = std::cos(heading);
        lm[2]  = std::sin(heading);
        lm[5]  = 1.0f;
        lm[8]  = -lm[2];
        lm[10] = lm[0];
        lm[12] += dt_eff * (10.0f + 0.1f * static_cast<float>(sh));
        lm[13] += dt_eff * 1.5f;
        lm[14] -= dt_eff * 2.25f;
        lm[15] = 1.0f;
        if (uint8_t* mo = *reinterpret_cast<uint8_t**>(root + 0x10u)) {
            std::memcpy(mo + 0x08u, lm, 16u * sizeof(float));
        }
        // Refresh section children mesh_obj->WorldMat (matching hk_SetLocalTransform!)
        const int32_t ccnt = *reinterpret_cast<const int32_t*>(root + 0xfcu);
        auto* const* carr  = *reinterpret_cast<uint8_t* const* const*>(root + 0xf0u);
        for (int32_t ci = 0; ci < ccnt && carr != nullptr; ++ci) {
            if (uint8_t* smo = *reinterpret_cast<uint8_t**>(carr[ci] + 0x10u)) {
                float* swm = reinterpret_cast<float*>(smo + 0x08u);
                std::memcpy(swm, lm, 16u * sizeof(float));
                swm[12] += static_cast<float>(ci + 1) * 3.0f;
            }
        }
    }

    // In serial baseline (`s9d_current_parallel_ship_index() < 0`), UpdatePose invokes UpdateSectionTurrets inline;
    // in Parallel Stage A (`s9d_current_parallel_ship_index() >= 0`), Stage A defers turrets to Stage B!
    if (s9d_current_parallel_ship_index() < 0 && slot != nullptr) {
        const int32_t sec_cnt = *reinterpret_cast<const int32_t*>(slot + 0x24u);
        uint8_t* sec_base     = *reinterpret_cast<uint8_t**>(slot + 0x18u);
        for (int32_t si = 0; si < sec_cnt && sec_base != nullptr; ++si) {
            v22_mock_update_sec_turrets(
                sec_base + static_cast<size_t>(si) * layout462::CShipSectionGraphicsLayout::kKnownExactSize,
                dt_eff, heading, scene_gfx);
        }
    }
}

uint8_t __fastcall v22_mock_trail_update(void* trail_p, void* ship_gfx_p, float dt_real) {
    auto* tr = static_cast<uint8_t*>(trail_p);
    *reinterpret_cast<float*>(tr + 0xe0cu) += dt_real;
    *reinterpret_cast<float*>(tr + 0xe10u) += dt_real * 0.5f;
    if (ship_gfx_p != nullptr) {
        const auto* sg = static_cast<const uint8_t*>(ship_gfx_p);
        const uint8_t* slot = *reinterpret_cast<const uint8_t* const*>(sg + 0x48u);
        const uint8_t* root = slot ? *reinterpret_cast<const uint8_t* const*>(slot + 8u) : nullptr;
        if (root != nullptr) {
            const float* lm = reinterpret_cast<const float*>(root + 0x24u);
            *reinterpret_cast<float*>(tr + 0x00u) = lm[12];
            *reinterpret_cast<float*>(tr + 0x04u) = lm[13];
            *reinterpret_cast<float*>(tr + 0x08u) = lm[14];
        }
    }
    return 1u;
}

// Exact swap-remove matching Stellaris 0x010b5ad0 (swaps active_cnt - 1 into idx!)
void __fastcall v22_mock_swap_remove_ship_gfx(void* mgr_p, int32_t idx) {
    auto* mgr = static_cast<uint8_t*>(mgr_p);
    int32_t& cnt = *reinterpret_cast<int32_t*>(mgr + 0x14u);
    if (idx >= 0 && idx < cnt) {
        uint8_t* ships_base  = *reinterpret_cast<uint8_t**>(mgr + 0x08u);
        uint8_t* trails_base = *reinterpret_cast<uint8_t**>(mgr + 0x20u);
        const int32_t last = cnt - 1;
        if (idx < last) {
            std::memcpy(
                ships_base + static_cast<size_t>(idx) * s9d_rva::kShipGraphicsStride,
                ships_base + static_cast<size_t>(last) * s9d_rva::kShipGraphicsStride,
                s9d_rva::kShipGraphicsStride);
            std::memcpy(
                trails_base + static_cast<size_t>(idx) * s9d_rva::kTrailEffectStride,
                trails_base + static_cast<size_t>(last) * s9d_rva::kTrailEffectStride,
                s9d_rva::kTrailEffectStride);
        }
        --cnt;
    }
    int32_t& tr_cnt = *reinterpret_cast<int32_t*>(mgr + 0x2cu);
    if (idx >= 0 && idx < tr_cnt) --tr_cnt;
}

void test_v22_ship_par_16core_lockstep_and_beam_order() {
    // 1. Verify Arm B0 default config invariants (all MTS_RV2_* default false / 0!)
    {
        SetEnvironmentVariableA("MTS_RV2_ENABLE", nullptr);
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR", nullptr);
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR_THREADS", nullptr);
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR_VERIFY", nullptr);

        const mts::rv2::Rv2Config def_cfg{};
        check(!def_cfg.enable && !def_cfg.ship_par &&
              def_cfg.ship_par_threads == 0u && def_cfg.ship_par_verify == 0u &&
              !def_cfg.any_active(),
              "V2.2 Arm B0: Rv2Config default-constructs ship_par=false, threads=0, verify=0");

        const mts::rv2::Rv2Config env_off = mts::rv2::load_rv2_config(true, false);
        check(!env_off.enable && !env_off.ship_par &&
              env_off.ship_par_threads == 0u && env_off.ship_par_verify == 0u,
              "V2.2 Arm B0: load_rv2_config with unset env leaves ship_par=false, threads=0, verify=0");

        // Even if MTS_RV2_SHIP_PAR=1 is set, MTS_RV2_ENABLE=0 MUST gate all flags OFF!
        SetEnvironmentVariableA("MTS_RV2_ENABLE", "0");
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR", "1");
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR_THREADS", "16");
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR_VERIFY", "1");
        const mts::rv2::Rv2Config gated_off = mts::rv2::load_rv2_config(true, false);
        check(!gated_off.enable && !gated_off.ship_par &&
              gated_off.ship_par_threads == 0u && gated_off.ship_par_verify == 0u,
              "V2.2 Arm B0: MTS_RV2_ENABLE=0 strictly forces ship_par=false, threads=0, verify=0");

        SetEnvironmentVariableA("MTS_RV2_ENABLE", "1");
        const mts::rv2::Rv2Config enabled_cfg = mts::rv2::load_rv2_config(true, false);
        check(enabled_cfg.enable && enabled_cfg.ship_par &&
              enabled_cfg.ship_par_threads == 16u && enabled_cfg.ship_par_verify == 1u &&
              enabled_cfg.any_active(),
              "V2.2 Config: load_rv2_config parses MTS_RV2_SHIP_PAR=1, THREADS=16, VERIFY=1 on v4.6.2 SP");
        const mts::rv2::Rv2Config mp_off = mts::rv2::load_rv2_config(true, true);
        check(!mp_off.enable && !mp_off.ship_par,
              "V2.2 Config: multiplayer strictly forces all RV2 & ship_par flags OFF");

        SetEnvironmentVariableA("MTS_RV2_ENABLE", nullptr);
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR", nullptr);
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR_THREADS", nullptr);
        SetEnvironmentVariableA("MTS_RV2_SHIP_PAR_VERIFY", nullptr);
    }

    // 2. Verify 12-byte signatures for 0x0150a0f0 (AddBeam) & 0x010caca0 (GetLocatorWorldMatrix) on live v4.6.2 PE64 if installed
    {
        const std::wstring exe_path = discover_v462_exe();
        if (!exe_path.empty()) {
            HANDLE hf = CreateFileW(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hf != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER fsz{};
                if (GetFileSizeEx(hf, &fsz) && fsz.QuadPart > 0x1000) {
                    HANDLE hmap = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
                    if (hmap) {
                        const auto* base = static_cast<const uint8_t*>(MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0));
                        if (base) {
                            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                            const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
                            if (nt->FileHeader.TimeDateStamp == kV462TimeDateStamp) {
                                const auto* secs = IMAGE_FIRST_SECTION(nt);
                                constexpr uint8_t kExpBeam[12] = {0x48,0x89,0x5c,0x24,0x18,0x55,0x41,0x56,0x41,0x57,0x48,0x83};
                                constexpr uint8_t kExpLoc[12]  = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48};
                                const uint8_t* p_beam = rva_to_file_ptr(base, static_cast<size_t>(fsz.QuadPart), secs, nt->FileHeader.NumberOfSections, s9d_rva::kBeamMgrAddBeam, 12u);
                                const uint8_t* p_loc  = rva_to_file_ptr(base, static_cast<size_t>(fsz.QuadPart), secs, nt->FileHeader.NumberOfSections, s9d_rva::kEntityGetLocatorWorldMat, 12u);
                                check(p_beam != nullptr && std::memcmp(p_beam, kExpBeam, 12u) == 0,
                                      "V2.2 PE64: 0x0150a0f0 (CBeamGraphicsMgr::AddBeam) matches audited 12-byte prologue");
                                check(p_loc != nullptr && std::memcmp(p_loc, kExpLoc, 12u) == 0,
                                      "V2.2 PE64: 0x010caca0 (CPdxEntity::GetLocatorWorldMatrix) matches audited 12-byte prologue");
                            }
                            UnmapViewOfFile(base);
                        }
                        CloseHandle(hmap);
                    }
                }
                CloseHandle(hf);
            }
        }
    }

    // 3. Build 256-ship (8 x 32-ship chunks) synthetic battle harness with 16 persistent worker threads!
    constexpr size_t kImageSpan = 0x03500000u;
    auto* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kImageSpan, MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(img != nullptr, "V2.2: reserved synthetic v4.6.2 image");
    if (!img) return;

    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t n_ent = get_s9d_sys3d_render_verify_table(&entries);
    for (size_t i = 0; i < n_ent; ++i) {
        commit_page_rwx(img, entries[i].rva, 64u);
        uint8_t* p = img + entries[i].rva;
        std::memcpy(p, entries[i].expected_bytes, entries[i].len);
        if (entries[i].expected_bytes[11] == 0x55u) {
            p[12] = 0x5Du; p[13] = 0xC3u;
        } else if (entries[i].expected_bytes[10] == 0x48u && entries[i].expected_bytes[11] == 0x89u) {
            p[12] = 0x74u; p[13] = 0x24u; p[14] = 0x18u; p[15] = 0xC3u;
        } else if (entries[i].expected_bytes[11] == 0x48u) {
            p[12] = 0x89u; p[13] = 0x70u; p[14] = 0x20u; p[15] = 0xC3u;
        } else {
            p[12] = 0xC3u;
        }
    }

    struct HelperBinding { uint32_t rva; void* fn; };
    const HelperBinding helpers[] = {
        { s9d_rva::kFnRetTrue,                  reinterpret_cast<void*>(&mock_ret_true) },
        { s9d_rva::kFnRetFalse,                 reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kFnShipGetCoordVt1,          reinterpret_cast<void*>(&mock_ship_get_coord_sub20) },
        { s9d_rva::kFnShipIsInSystemVt70,       reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kTrailEffectAssign,          reinterpret_cast<void*>(&mock_trail_assign_0x0151bd80) },
        { s9d_rva::kTrailEffectUpdate,          reinterpret_cast<void*>(&v22_mock_trail_update) },
        { s9d_rva::kMgrRemoveShipGraphicsAt,    reinterpret_cast<void*>(&v22_mock_swap_remove_ship_gfx) },
        { s9d_rva::kMgrUpdateFleetEffects,      reinterpret_cast<void*>(&mock_mgr_update_fleet_fx) },
        { s9d_rva::kMgrShouldShowShipInSys,     reinterpret_cast<void*>(&mock_mgr_should_show_ship) },
        { s9d_rva::kShieldHitUpdateFx,          reinterpret_cast<void*>(&mock_shield_hit_update_0x0152ac10) },
        { s9d_rva::kShieldHitReleaseFx,         reinterpret_cast<void*>(&mock_shield_hit_release_0x0152a9d0) },
        { s9d_rva::kShieldHitMoveAssign,        reinterpret_cast<void*>(&mock_shield_hit_move_0x010b8010) },
        { s9d_rva::kShieldHitRemoveRange,       reinterpret_cast<void*>(&mock_shield_hit_remove_range_0x010baab0) },
        { s9d_rva::kShipGraphicsSyncOverride,   reinterpret_cast<void*>(&mock_noop_2arg) },
        { s9d_rva::kShipGraphicsOrderSpecial,   reinterpret_cast<void*>(&mock_order_special_0) },
        { s9d_rva::kShipGraphicsDeathKinematic, reinterpret_cast<void*>(&mock_noop_3arg_f) },
        { s9d_rva::kShipShouldRenderInSys,      reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kShipGraphicsEnsureEntities, reinterpret_cast<void*>(&mock_ensure_entities) },
        { s9d_rva::kShipGraphicsUpdatePose,     reinterpret_cast<void*>(&v22_mock_update_pose) },
        { s9d_rva::kCalcHullRatioFixed,         reinterpret_cast<void*>(&mock_calc_hull_ratio) },
        { s9d_rva::kGetShipColorSource,         reinterpret_cast<void*>(&mock_get_ship_color_src) },
        { s9d_rva::kCopyShipColorUniforms,      reinterpret_cast<void*>(&mock_copy_color_uniforms) },
        { s9d_rva::kShipGraphicsApplyShader,    reinterpret_cast<void*>(&mock_apply_shader) },
        { s9d_rva::kShipGraphicsUpdateJumpFx,   reinterpret_cast<void*>(&mock_update_work_beam) },
        { s9d_rva::kShipGraphicsUpdateMiaFx,    reinterpret_cast<void*>(&mock_update_mia_fx) },
        { s9d_rva::kShipGraphicsUpdateDmgFx,    reinterpret_cast<void*>(&mock_update_dmg_fx) },
        { s9d_rva::kShipGraphicsUpdateAuraFx,   reinterpret_cast<void*>(&mock_update_aura_fx) },
        { s9d_rva::kShipGraphicsStartDeathFade, reinterpret_cast<void*>(&mock_start_death_fade) },
        { s9d_rva::kShipGraphicsDestroyMeshes,  reinterpret_cast<void*>(&mock_destroy_meshes) },
        { s9d_rva::kGfxReleaseEffectHandle,     reinterpret_cast<void*>(&mock_gfx_release_handle) },
        { s9d_rva::kGfxStopEffectHandle,        reinterpret_cast<void*>(&mock_gfx_stop_handle) },
        { s9d_rva::kCArrayU32RemoveRange,       reinterpret_cast<void*>(&mock_u32_remove_range) },
        { s9d_rva::kGetObserverOrLocalCountry,  reinterpret_cast<void*>(&mock_get_observer_country) },
        { s9d_rva::kBeamMgrAddBeam,             reinterpret_cast<void*>(&v22_orig_beam_add) },
        { s9d_rva::kUpdateSectionTurrets,       reinterpret_cast<void*>(&v22_mock_update_sec_turrets) },
        { s9d_rva::kSectionGetShipSection,      reinterpret_cast<void*>(&v22_mock_sec_get_ship_sec) },
        { s9d_rva::kShipSectionGetWeapon,       reinterpret_cast<void*>(&v22_mock_ship_sec_get_weap) },
        { s9d_rva::kWeaponResolveTarget,        reinterpret_cast<void*>(&v22_mock_weap_resolve_target) },
    };
    for (const auto& hb : helpers) {
        commit_page_rwx(img, hb.rva, 32u);
        write_abs_jmp_thunk(img + hb.rva, hb.fn);
    }

    const uint32_t data_rvas[] = {
        s9d_rva::kVtableShipGraphics, s9d_rva::kTrailFadeStepFloat, s9d_rva::kFixedDivisorFloat,
        s9d_rva::kInMidTickRenderFlag, s9d_rva::kInMidTickRenderFlag2, s9d_rva::kInParallelBlockByte,
        s9d_rva::kVisualPrngSeedGlobal, s9d_rva::kSdlVideoDevicePtr, s9d_rva::kFleetPoolPtr,
        s9d_rva::kNullCountryPtr, s9d_rva::kNullFleetPtr, s9d_rva::kNullShipPtr, s9d_rva::kNullGalObjPtr,
        s9d_rva::kGameStatePtr, s9d_rva::kShipPoolPtr, s9d_rva::kGalObjPoolPtr, s9d_rva::kMgrSpawnGuardByte,
        s9d_rva::kAppRootForDestroyPtr, s9d_rva::kInGameIdlerPtr, s9d_rva::kMgrTimestampWindowFloat,
        s9d_rva::kDebugSpawnDmgFxByte, s9d_rva::kDebugRaycastDrawByte, s9d_rva::kDebugDissolveOverrideByte,
        s9d_rva::kGraphicsPtr,
    };
    for (uint32_t r : data_rvas) commit_page_rwx(img, r, 64u);
    *reinterpret_cast<float*>(img + s9d_rva::kTrailFadeStepFloat)      = kTestFadeThresh;
    *reinterpret_cast<float*>(img + s9d_rva::kFixedDivisorFloat)       = 100000.0f;
    *reinterpret_cast<float*>(img + s9d_rva::kMgrTimestampWindowFloat) = 2.0f;
    FlushInstructionCache(GetCurrentProcess(), img, kImageSpan);

    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", L"1");

    MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(img);
    ctx.physical_cores     = 16u;
    ctx.logical_processors = 32u;
    ctx.log_fn             = &v22_test_log;
    const OptModuleResult init_res = init_s9d_sys3d_render(ctx);
    check(init_res.installed && init_res.hooks_ok == 4u, "V2.2: init_s9d_sys3d_render installed 4/4 detours");
    check(!get_s9d_ship_par_stats().enabled && !get_s9d_ship_par_stats().pool_initialized,
          "V2.2 Arm B0: worker pool remains unspawned (0 threads) when ship_par is disabled");

    g_v22_mock.reset(img);
    const S9dRv2SceneHooks v22_hooks{
        &v22_on_begin_frame,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &v22_try_ship_cutover_serial,
        &v22_on_end_frame,
        &v22_par_begin_prepass,
        &v22_par_prewarm_ship,
        &v22_par_commit_slices,
        nullptr,
        nullptr,
        nullptr,
        &v22_par_cutover_worker,
        &v22_par_postpass_merge_ship,
        &v22_par_begin_serial_ship,
        &v22_par_end_serial_ship,
        &v22_par_end_postpass,
        &v22_verify_save_pre,
        &v22_verify_capture,
        &v22_verify_restore_pre,
    };
    set_s9d_rv2_scene_hooks(&v22_hooks);
    set_s9d_beam_add_trampoline(&v22_orig_beam_add);

    void* vt_true_16[32]{};
    void* vt_false_16[32]{};
    for (int i = 0; i < 32; ++i) {
        vt_true_16[i]  = img + s9d_rva::kFnRetTrue;
        vt_false_16[i] = img + s9d_rva::kFnRetFalse;
    }
    void* vt_ship_sub20[32]{};
    vt_ship_sub20[0x08 / 8] = img + s9d_rva::kFnShipGetCoordVt1;
    vt_ship_sub20[0x70 / 8] = reinterpret_cast<void*>(&mock_ret_true);
    void* vt_ship_sub40[32]{};
    vt_ship_sub40[0x80 / 8] = reinterpret_cast<void*>(&mock_ship_get_sys_sub40);
    void* vt_ship_sub518[8]{};
    vt_ship_sub518[0x10 / 8] = reinterpret_cast<void*>(&mock_ship_get_design_sub518);
    *reinterpret_cast<void***>(g_mock_observer_country + 0x18u) = vt_false_16;

    std::vector<uint8_t> sys_125(0x80, 0u), null_gal(0x80, 0u);
    *reinterpret_cast<void***>(sys_125.data())           = vt_true_16;
    *reinterpret_cast<uint32_t*>(sys_125.data() + 0x08u) = 125u;
    *reinterpret_cast<void***>(null_gal.data())          = vt_false_16;
    std::vector<uint8_t> gal_slots(256u * 16u, 0u), gal_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 125u * 16u + 8u) = sys_125.data();
    *reinterpret_cast<uint8_t**>(gal_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = gal_slots.data();
    *reinterpret_cast<uint32_t*>(gal_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 256u;
    *reinterpret_cast<int32_t*>(gal_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 125;

    void* vt_ord_inactive[40]{};
    void* vt_ord_active[40]{};
    for (int i = 0; i < 40; ++i) {
        vt_ord_inactive[i] = reinterpret_cast<void*>(&mock_ret_false);
        vt_ord_active[i]   = reinterpret_cast<void*>(&mock_ret_false);
    }
    vt_ord_active[0x38 / 8] = reinterpret_cast<void*>(&mock_ret_true);

    std::vector<uint8_t> ord_combat(0x40, 0u), ord_survey(0x40, 0u), ord_null(0x40, 0u);
    *reinterpret_cast<void***>(ord_null.data())             = vt_ord_inactive;
    *reinterpret_cast<void***>(ord_combat.data())           = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_combat.data() + 8u)    = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_combat.data() + 0x18u) = 0x1111u;
    *reinterpret_cast<void***>(ord_survey.data())           = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_survey.data() + 8u)    = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_survey.data() + 0x18u) = 0x2ee2u;

    std::vector<uint8_t> fleet_1(0x1300, 0u), fleet_2(0x1300, 0u), null_fleet(0x1300, 0u);
    const uint32_t fh1 = (1u << 24) | 1u;
    const uint32_t fh2 = (1u << 24) | 2u;
    *reinterpret_cast<void***>(fleet_1.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x30u)  = fh1;
    *reinterpret_cast<uint8_t**>(fleet_1.data() + 0x2c8u) = ord_combat.data();
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x690u) = 5u;
    *reinterpret_cast<void***>(fleet_2.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_2.data() + 0x30u)  = fh2;
    *reinterpret_cast<uint8_t**>(fleet_2.data() + 0x2c8u) = ord_survey.data();
    *reinterpret_cast<uint32_t*>(fleet_2.data() + 0x690u) = 5u;
    *reinterpret_cast<void***>(null_fleet.data() + 0x18u) = vt_false_16;

    std::vector<uint8_t> fleet_slots(8u * 16u, 0u), fleet_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 1u * 16u + 8u) = fleet_1.data();
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 2u * 16u + 8u) = fleet_2.data();
    *reinterpret_cast<uint8_t**>(fleet_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = fleet_slots.data();
    *reinterpret_cast<uint32_t*>(fleet_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 8u;
    *reinterpret_cast<int32_t*>(fleet_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 2;

    std::vector<uint8_t> ship_size_obj(0x140, 0u), design_sec0(0x20, 0u), design_obj(0x40, 0u);
    *reinterpret_cast<void***>(ship_size_obj.data())        = vt_true_16;
    *reinterpret_cast<uint8_t**>(design_sec0.data() + 8u)   = ship_size_obj.data();
    *reinterpret_cast<uint8_t**>(design_obj.data() + 0x20u) = design_sec0.data();

    constexpr int32_t kNumShips = 256;
    std::vector<std::vector<uint8_t>> ships(kNumShips, std::vector<uint8_t>(0x1340, 0u));
    std::vector<uint8_t> null_ship(0x1340, 0u);
    *reinterpret_cast<void***>(null_ship.data())           = vt_false_16;
    *reinterpret_cast<uint32_t*>(null_ship.data() + 0x18u) = 0xFFFFFFFFu;
    *reinterpret_cast<void***>(null_ship.data() + 0x20u)   = vt_ship_sub20;
    *reinterpret_cast<void***>(null_ship.data() + 0x40u)   = vt_ship_sub40;
    *reinterpret_cast<uint8_t**>(null_ship.data() + 0x60u) = null_gal.data();
    *reinterpret_cast<void***>(null_ship.data() + 0x518u)  = vt_ship_sub518;
    *reinterpret_cast<uint8_t**>(null_ship.data() + 0x520u)= design_obj.data();

    std::vector<uint8_t> ship_slots(512u * 16u, 0u), ship_pool(0x38, 0u);
    std::vector<uint32_t> all_ship_handles(kNumShips);

    // Per-ship entities: root + 2 sections + 1 turret + 10 emitter objects on battleships (i % 8 == 0 -> >4 emitters!)
    std::vector<std::vector<uint8_t>> root_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> sec0_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> sec1_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> tur_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> root_meshes(kNumShips, std::vector<uint8_t>(0x80, 0u));
    std::vector<std::vector<uint8_t>> sec0_meshes(kNumShips, std::vector<uint8_t>(0x80, 0u));
    std::vector<std::vector<uint8_t>> sec1_meshes(kNumShips, std::vector<uint8_t>(0x80, 0u));
    std::vector<std::array<void*, 2>> root_children_ptrs(kNumShips);
    std::vector<std::array<void*, 1>> sec0_children_ptrs(kNumShips);

    // 10 emitters per battleship (5 on sec0, 5 on sec1 -> 10 > 4!)
    std::vector<std::array<std::array<uint8_t, 0x90>, 10>> em_objs(kNumShips);
    std::vector<std::array<std::array<uint8_t, 0x40>, 10>> em_wraps(kNumShips);
    std::vector<std::array<void*, 5>> sec0_em_ptrs(kNumShips);
    std::vector<std::array<void*, 5>> sec1_em_ptrs(kNumShips);

    std::vector<uint8_t> entity_slots(kNumShips * s9d_rva::kShipEntitySlotStride, 0u);
    std::vector<uint8_t> sec_gfx_arr(kNumShips * layout462::CShipSectionGraphicsLayout::kKnownExactSize, 0u);
    std::vector<uint8_t> tur_gfx_arr(kNumShips * layout462::CTurretGraphicsLayout::kKnownExactSize, 0u);
    std::vector<uint8_t> active_ship_gfx(kNumShips * s9d_rva::kShipGraphicsStride, 0u);
    std::vector<uint8_t> active_trails(kNumShips * s9d_rva::kTrailEffectStride, 0u);

    auto reset_battle_world = [&]() {
        g_v22_old_hull_x.assign(kNumShips, 0.0f);
        for (int32_t i = 0; i < kNumShips; ++i) {
            const size_t idx = static_cast<size_t>(i);
            const uint32_t sh = (2u << 24) | static_cast<uint32_t>(i);
            all_ship_handles[idx] = sh;

            uint8_t* s = ships[idx].data();
            std::memset(s, 0, 0x1340u);
            *reinterpret_cast<void***>(s)               = vt_true_16;
            *reinterpret_cast<uint32_t*>(s + 0x18u)     = sh;
            *reinterpret_cast<void***>(s + 0x20u)       = vt_ship_sub20;
            *reinterpret_cast<void***>(s + 0x40u)       = vt_ship_sub40;
            *reinterpret_cast<uint8_t**>(s + 0x60u)     = sys_125.data();
            *reinterpret_cast<uint32_t*>(s + 0x510u)    = (1u << 11u);
            *reinterpret_cast<void***>(s + 0x518u)      = vt_ship_sub518;
            *reinterpret_cast<uint8_t**>(s + 0x520u)    = design_obj.data();
            *reinterpret_cast<int32_t*>(s + 0xa44u)     = i & 7; // design_idx
            // Mix 2 SERIAL_ONLY ships inside the 256-ship battle: ship 17 (survey work-beam) & ship 145 (aura)!
            *reinterpret_cast<uint32_t*>(s + 0xa58u)    = (i == 17) ? fh2 : fh1;
            *reinterpret_cast<uint32_t*>(s + 0xaa0u)    = 125u;
            *reinterpret_cast<uint32_t*>(s + 0xac8u)    = 125u;
            *reinterpret_cast<int64_t*>(s + 0xb00u)     = 75000LL + (i % 20) * 1000LL;
            *reinterpret_cast<int64_t*>(s + 0xb30u)     = -1LL; // no FTL tether
            *reinterpret_cast<int64_t*>(s + 0xfb8u)     = 100000LL;
            *reinterpret_cast<int32_t*>(s + 0xde4u)     = (i == 145) ? 1 : 0;
            *reinterpret_cast<int32_t*>(s + 0x100cu)    = i;
            *reinterpret_cast<uint8_t**>(ship_slots.data() + idx * 16u + 8u) = s;

            auto init_ident_ent = [](uint8_t* ent, uint8_t* mo, float x, float y, float z, double spd) {
                std::memset(ent, 0, 0x180u);
                ent[0x158u] = 1u; // visible
                *reinterpret_cast<double*>(ent + 0xa8u) = 0.25;
                *reinterpret_cast<double*>(ent + 0xb0u) = 1.50;
                *reinterpret_cast<double*>(ent + 0xb8u) = spd;
                float* lm = reinterpret_cast<float*>(ent + 0x24u);
                lm[0] = 1.0f; lm[5] = 1.0f; lm[10] = 1.0f; lm[15] = 1.0f;
                lm[12] = x; lm[13] = y; lm[14] = z;
                if (mo != nullptr) {
                    std::memset(mo, 0, 0x80u);
                    mo[0x68u] = 1u;
                    std::memcpy(mo + 0x08u, lm, 16u * sizeof(float));
                    *reinterpret_cast<uint8_t**>(ent + 0x10u) = mo;
                }
            };

            const float hx = static_cast<float>(i) * 5.0f - 300.0f;
            const float hy = static_cast<float>(i % 7) * 2.0f;
            const float hz = static_cast<float>(i / 16) * 8.0f;
            g_v22_old_hull_x[idx] = hx;

            init_ident_ent(root_ents[idx].data(), root_meshes[idx].data(), hx, hy, hz, 1.0);
            init_ident_ent(sec0_ents[idx].data(), sec0_meshes[idx].data(), hx + 3.0f, hy, hz, 1.25);
            init_ident_ent(sec1_ents[idx].data(), sec1_meshes[idx].data(), hx + 6.0f, hy, hz, 1.50);
            init_ident_ent(tur_ents[idx].data(),  nullptr,                 0.0f, 1.0f, 0.0f, 1.0);

            root_children_ptrs[idx][0] = sec0_ents[idx].data();
            root_children_ptrs[idx][1] = sec1_ents[idx].data();
            *reinterpret_cast<void***>(root_ents[idx].data() + 0xf0u)  = root_children_ptrs[idx].data();
            *reinterpret_cast<int32_t*>(root_ents[idx].data() + 0xfcu) = 2;

            sec0_children_ptrs[idx][0] = tur_ents[idx].data();
            *reinterpret_cast<void***>(sec0_ents[idx].data() + 0xf0u)  = sec0_children_ptrs[idx].data();
            *reinterpret_cast<int32_t*>(sec0_ents[idx].data() + 0xfcu) = 1;

            if ((i % 8) == 0) {
                for (size_t e = 0u; e < 10u; ++e) {
                    em_objs[idx][e].fill(0u);
                    em_wraps[idx][e].fill(0u);
                    float* ewm = reinterpret_cast<float*>(em_objs[idx][e].data() + 0x08u);
                    ewm[0] = 1.0f; ewm[5] = 1.0f; ewm[10] = 1.0f; ewm[15] = 1.0f;
                    *reinterpret_cast<uint8_t**>(em_wraps[idx][e].data()) = em_objs[idx][e].data();
                    em_wraps[idx][e][0x31u] = 1u; // active emitter attachment
                    uint8_t* attach_mo = (e < 5u) ? sec0_meshes[idx].data() : sec1_meshes[idx].data();
                    *reinterpret_cast<uint8_t**>(em_wraps[idx][e].data() + 0x20u) = attach_mo;
                    *reinterpret_cast<int32_t*>(em_wraps[idx][e].data() + 0x2cu)  = 0; // direct mesh WorldMat copy
                    if (e < 5u) sec0_em_ptrs[idx][e] = em_wraps[idx][e].data();
                    else        sec1_em_ptrs[idx][e - 5u] = em_wraps[idx][e].data();
                }
                *reinterpret_cast<void***>(sec0_ents[idx].data() + 0xc8u)  = sec0_em_ptrs[idx].data();
                *reinterpret_cast<int32_t*>(sec0_ents[idx].data() + 0xd4u) = 5;
                *reinterpret_cast<void***>(sec1_ents[idx].data() + 0xc8u)  = sec1_em_ptrs[idx].data();
                *reinterpret_cast<int32_t*>(sec1_ents[idx].data() + 0xd4u) = 5;
            }

            // Turret aiming across BOTH j < i and j > i!
            const int32_t tgt_idx = (i * 37 + 53) % kNumShips;
            uint8_t* tur = tur_gfx_arr.data() + idx * layout462::CTurretGraphicsLayout::kKnownExactSize;
            std::memset(tur, 0, layout462::CTurretGraphicsLayout::kKnownExactSize);
            *reinterpret_cast<int32_t*>(tur + 0x00u) = i;
            *reinterpret_cast<int32_t*>(tur + 0x04u) = tgt_idx;
            *reinterpret_cast<int32_t*>(tur + 0x2cu) = 0;
            *reinterpret_cast<uint8_t**>(tur + 0x38u)= tur_ents[idx].data();
            *reinterpret_cast<float*>(tur + 0x90u)   = 0.1f * static_cast<float>(i % 11);

            uint8_t* sec = sec_gfx_arr.data() + idx * layout462::CShipSectionGraphicsLayout::kKnownExactSize;
            std::memset(sec, 0, layout462::CShipSectionGraphicsLayout::kKnownExactSize);
            *reinterpret_cast<uint8_t**>(sec + 0x28u) = tur;
            *reinterpret_cast<int32_t*>(sec + 0x34u)  = 1;
            *reinterpret_cast<int32_t*>(sec + 0x4cu)  = 2;

            uint8_t* slot = entity_slots.data() + idx * s9d_rva::kShipEntitySlotStride;
            std::memset(slot, 0, s9d_rva::kShipEntitySlotStride);
            *reinterpret_cast<uint8_t**>(slot + 0x08u) = root_ents[idx].data();
            *reinterpret_cast<uint8_t**>(slot + 0x18u) = sec;
            *reinterpret_cast<int32_t*>(slot + 0x24u)  = 1;

            uint8_t* sg = active_ship_gfx.data() + idx * s9d_rva::kShipGraphicsStride;
            std::memset(sg, 0, s9d_rva::kShipGraphicsStride);
            *reinterpret_cast<uintptr_t*>(sg)         = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
            sg[0x18u]                                 = 1u; // stationary steady-state anim byte
            sg[0x19u]                                 = 0u;
            *reinterpret_cast<uint32_t*>(sg + 0x1cu)  = sh;
            *reinterpret_cast<int32_t*>(sg + 0x24u)   = 7;
            *reinterpret_cast<int32_t*>(sg + 0x28u)   = 7; // steady-state 0x010af600 early return!
            *reinterpret_cast<uint8_t**>(sg + 0x48u)  = slot;
            *reinterpret_cast<int32_t*>(sg + 0x54u)   = 1;
            *reinterpret_cast<float*>(sg + 0x110u)    = 0.05f * static_cast<float>(i % 13);
            *reinterpret_cast<uint32_t*>(sg + 0x2d8u) = 0xFFFFFFFFu;

            uint8_t* tr = active_trails.data() + idx * s9d_rva::kTrailEffectStride;
            std::memset(tr, 0, s9d_rva::kTrailEffectStride);
            *reinterpret_cast<float*>(tr + 0xe0cu) = 0.004f;
        }
        for (int32_t i = 0; i < kNumShips; ++i) {
            uint8_t* tur = tur_gfx_arr.data() + static_cast<size_t>(i) * layout462::CTurretGraphicsLayout::kKnownExactSize;
            const int32_t tgt_idx = *reinterpret_cast<const int32_t*>(tur + 0x04u);
            uint8_t* tgt_root = root_ents[static_cast<size_t>(tgt_idx)].data();
            *reinterpret_cast<uint8_t**>(tur + 0x18u) = tgt_root; // cached target root entity (steady-state!)
            *reinterpret_cast<int32_t*>(tur + 0x20u)  = 5;        // matches weap->shot_cnt (+0x4c) == 5
            *reinterpret_cast<int32_t*>(tur + 0x24u)  = 0;        // section 0
            *reinterpret_cast<uint8_t**>(tur + 0x48u) = tur_ents[static_cast<size_t>(i)].data();
            *reinterpret_cast<uint8_t**>(tur + 0x98u) = tgt_root;
        }
        g_v22_mock_weaps.assign(kNumShips, std::array<uint8_t, 0xd0>{});
        for (int32_t i = 0; i < kNumShips; ++i) {
            auto& w = g_v22_mock_weaps[static_cast<size_t>(i)];
            w.fill(0u);
            const uint8_t* tur = tur_gfx_arr.data() + static_cast<size_t>(i) * layout462::CTurretGraphicsLayout::kKnownExactSize;
            const int32_t tgt_idx = *reinterpret_cast<const int32_t*>(tur + 0x04u);
            // weap + 0x08 points to target CShip + 0x20 (where vt[0x70/0x78] return true and +0xfec == ship+0x100c == tgt_idx!)
            uint8_t* tgt_sub20 = ships[static_cast<size_t>(tgt_idx)].data() + 0x20u;
            *reinterpret_cast<uint8_t**>(w.data() + 0x08u) = tgt_sub20;
            *reinterpret_cast<int32_t*>(w.data() + 0x4cu)  = 5; // steady shot_cnt
            w[0xc0u] = 0u; // active target
        }
        vt_ship_sub20[0x78 / 8] = reinterpret_cast<void*>(&mock_ret_true);
        g_v22_beam_arr.init(1024);
    };

    *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = ship_slots.data();
    *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 512u;
    *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = kNumShips - 1;

    std::vector<uint8_t> fake_gs(0x400, 0u), fake_idler(0xc00, 0u), idler_sub198(0x100, 0u);
    *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff) = all_ship_handles.data();
    *reinterpret_cast<int32_t*>(fake_gs.data()   + s9d_rva::kGameStateAllShipsSizeOff) = kNumShips;
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = 125;
    // Wire idler -> [+0x198] -> [+0x80] = beam_mgr (so beam_mgr + 0x08 == g_v22_beam_arr.hdr!)
    *reinterpret_cast<uint8_t**>(idler_sub198.data() + 0x80u) = g_v22_beam_arr.hdr - 0x08u;
    *reinterpret_cast<uint8_t**>(fake_idler.data() + 0x198u)  = idler_sub198.data();

    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGalObjPoolPtr)  = gal_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr)  = null_gal.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kShipPoolPtr)    = ship_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullShipPtr)    = null_ship.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kFleetPoolPtr)   = fleet_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullFleetPtr)   = null_fleet.data();

    std::vector<uint8_t> mgr(0x100, 0u);
    void** view_vt_holder = vt_true_16;
    void*  view_ctx_obj   = &view_vt_holder;
    auto fn_mgr_entry = reinterpret_cast<void(__fastcall*)(void*, float, float, void*)>(
        img + s9d_rva::kShipGraphicsMgrUpdate);

    auto bind_mgr = [&]() {
        std::memset(mgr.data(), 0, mgr.size());
        *reinterpret_cast<uint8_t**>(mgr.data() + 0x08u) = active_ship_gfx.data();
        *reinterpret_cast<int32_t*>(mgr.data() + 0x10u)  = kNumShips;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x14u)  = kNumShips;
        *reinterpret_cast<uint8_t**>(mgr.data() + 0x20u) = active_trails.data();
        *reinterpret_cast<int32_t*>(mgr.data() + 0x28u)  = kNumShips;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x2cu)  = kNumShips;
    };

    // 4. Test A: In-process Lockstep Shadow Verifier (VERIFY=1, 16 threads) across 6 consecutive battle frames!
    reset_battle_world();
    bind_mgr();
    reset_s9d_ship_par_stats_for_test();
    set_s9d_ship_par_config({true, 16u, 1u, 0ULL, 0ULL});

    check(get_s9d_ship_par_stats().pool_initialized && get_s9d_ship_par_stats().total_threads == 16u,
          "V2.2 Pool: spawned persistent 16-thread Fork-Join pool (TR_0_MAIN + 15 workers)");

    for (int f = 0; f < 6; ++f) {
        // Refresh g_v22_old_hull_x snapshot before each frame (matching rv2_par_prewarm_ship pre-frame WorldMat_OLD!)
        for (int32_t i = 0; i < kNumShips; ++i) {
            g_v22_old_hull_x[static_cast<size_t>(i)] =
                *reinterpret_cast<const float*>(root_meshes[static_cast<size_t>(i)].data() + 0x08u + 12u * 4u);
        }
        g_v22_beam_arr.init(1024);
        ++g_v22_mock.world_stamp;
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    }

    const S9dShipParStats pst = get_s9d_ship_par_stats();
    check(pst.verify_frames == 6u && pst.verify_ships == static_cast<uint64_t>(6 * kNumShips) &&
          pst.verify_mismatches == 0u,
          "V2.2 Lockstep VERIFY=1: 6 consecutive 256-ship frames (1,536 ships) passed all 6 domains with 0 mismatches (0 ULP / memcmp == 0)");
    check(pst.par_ships_eligible >= static_cast<uint64_t>(6 * (kNumShips - 8)) &&
          pst.par_ships_serial >= 12u,
          "V2.2 Pre-Pass: routed >97% steady ships to 16-core Parallel Pass and survey/aura/dependent ships to SERIAL_ONLY");
    check(g_v22_mock.saw_in_par_block.load() > 0u &&
          g_v22_mock.saw_post_par_block_bad.load() == 0u &&
          *reinterpret_cast<const uint8_t*>(img + s9d_rva::kInParallelBlockByte) == 0u,
          "V2.2 RAII Guard: [0x02a42688] g_bInParallelBlock == 1 on workers and cleanly restored to 0 before Post-Pass & exit");

    // Verify strict ascending FIFO order of merged 72B beams in CBeamGraphicsMgr!
    const int32_t merged_beams = g_v22_beam_arr.size();
    bool beam_order_exact = (merged_beams > 150);
    int32_t prev_key = -1;
    for (int32_t bi = 0; bi < merged_beams; ++bi) {
        const uint8_t* bp = g_v22_beam_arr.storage.data() + static_cast<size_t>(bi) * layout462::SBeamRenderInstanceLayout::kKnownExactSize;
        const int32_t sidx = *reinterpret_cast<const int32_t*>(bp + 0u);
        const int32_t lidx = *reinterpret_cast<const int32_t*>(bp + 4u);
        const int32_t key  = sidx * 16 + lidx;
        if (key <= prev_key) {
            beam_order_exact = false;
            break;
        }
        prev_key = key;
    }
    check(beam_order_exact && pst.par_beams_merged > 0u,
          "V2.2 AddBeam (0x0150a0f0): out-of-order 16-core worker beams merged in strict ascending (ship_idx, beam_idx) FIFO order");

    // Verify all 256 ship roots (including >4 [10-emitter] battleships!) received frame_stamp == world_stamp + 1!
    bool all_stamped = true;
    for (int32_t i = 0; i < kNumShips; ++i) {
        if (*reinterpret_cast<const uint32_t*>(root_ents[static_cast<size_t>(i)].data() + 0x160u) != g_v22_mock.world_stamp + 1u) {
            all_stamped = false;
            break;
        }
    }
    check(all_stamped, "V2.2 Stamping: all 256 ship roots (including 10-emitter battleships) stamped with next world frame_stamp");

    // 5. Test B: Independent Twin-Universe THREADS=1 vs THREADS=16 byte-exact comparison
    reset_battle_world();
    bind_mgr();
    set_s9d_ship_par_config({true, 1u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const std::vector<uint8_t> sg_1t  = active_ship_gfx;
    const std::vector<uint8_t> tr_1t  = active_trails;
    const std::vector<uint8_t> tur_1t = tur_gfx_arr;
    const std::vector<uint8_t> bm_1t(g_v22_beam_arr.storage.begin(),
                                     g_v22_beam_arr.storage.begin() + static_cast<size_t>(g_v22_beam_arr.size()) * layout462::SBeamRenderInstanceLayout::kKnownExactSize);
    const auto nodes_1t = g_v22_mock.pose_nodes;

    reset_battle_world();
    bind_mgr();
    set_s9d_ship_par_config({true, 16u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const std::vector<uint8_t> bm_16t(g_v22_beam_arr.storage.begin(),
                                      g_v22_beam_arr.storage.begin() + static_cast<size_t>(g_v22_beam_arr.size()) * layout462::SBeamRenderInstanceLayout::kKnownExactSize);

    check(sg_1t == active_ship_gfx &&
          tr_1t == active_trails &&
          tur_1t == tur_gfx_arr &&
          bm_1t == bm_16t &&
          nodes_1t.size() == g_v22_mock.pose_nodes.size() &&
          std::memcmp(nodes_1t.data(), g_v22_mock.pose_nodes.data(), nodes_1t.size() * sizeof(mts::rv2::Rv2GpuPoseInput)) == 0,
          "V2.2 Twin-Universe THREADS=1 vs THREADS=16: 100% byte-for-byte identical (memcmp == 0) across all outputs");

    // 6. Test C: Swap-Remove (`RemoveShipGraphicsAt`) Tail Guard Equivalence (serial baseline vs 16-core parallel)
    auto setup_with_two_dead_ships = [&]() {
        reset_battle_world();
        bind_mgr();
        // Move ships 5 and 90 out of viewed_sys=125 (coord->sys_handle = 77) so hide_ship==true triggers swap-remove twice!
        *reinterpret_cast<uint32_t*>(ships[5].data()  + 0xac8u) = 77u;
        *reinterpret_cast<uint32_t*>(ships[90].data() + 0xac8u) = 77u;
    };
    setup_with_two_dead_ships();
    set_s9d_ship_par_config({false, 0u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const int32_t cnt_ser_rem = *reinterpret_cast<const int32_t*>(mgr.data() + 0x14u);
    const std::vector<uint8_t> sg_ser_rem(active_ship_gfx.begin(),
                                          active_ship_gfx.begin() + static_cast<size_t>(cnt_ser_rem) * s9d_rva::kShipGraphicsStride);
    const auto nodes_ser_rem = g_v22_mock.pose_nodes;

    setup_with_two_dead_ships();
    set_s9d_ship_par_config({true, 16u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const int32_t cnt_par_rem = *reinterpret_cast<const int32_t*>(mgr.data() + 0x14u);
    const std::vector<uint8_t> sg_par_rem(active_ship_gfx.begin(),
                                          active_ship_gfx.begin() + static_cast<size_t>(cnt_par_rem) * s9d_rva::kShipGraphicsStride);

    check(cnt_ser_rem == kNumShips - 2 && cnt_par_rem == cnt_ser_rem &&
          sg_ser_rem == sg_par_rem &&
          nodes_ser_rem.size() == g_v22_mock.pose_nodes.size() &&
          std::memcmp(nodes_ser_rem.data(), g_v22_mock.pose_nodes.data(),
                      nodes_ser_rem.size() * sizeof(mts::rv2::Rv2GpuPoseInput)) == 0,
          "V2.2 Swap-Remove Guard: mid-array ship destruction produces 100% identical compacted array order & pose slices vs serial");

    // 6b. Test E: 6,302-Ship Battle Scale Microbenchmark (1T Serial vs 16-Core Fork-Join + memcmp == 0)
    {
        constexpr int32_t kBenchShips = 6302;
        std::vector<std::vector<uint8_t>> b_ships(kBenchShips, std::vector<uint8_t>(0x1340, 0u));
        std::vector<uint8_t> b_ship_slots(8192u * 16u, 0u);
        std::vector<uint32_t> b_handles(kBenchShips);
        std::vector<std::vector<uint8_t>> b_roots(kBenchShips, std::vector<uint8_t>(0x180, 0u));
        std::vector<std::vector<uint8_t>> b_sec0(kBenchShips, std::vector<uint8_t>(0x180, 0u));
        std::vector<std::vector<uint8_t>> b_sec1(kBenchShips, std::vector<uint8_t>(0x180, 0u));
        std::vector<std::vector<uint8_t>> b_turs(kBenchShips, std::vector<uint8_t>(0x180, 0u));
        std::vector<std::vector<uint8_t>> b_rmo(kBenchShips, std::vector<uint8_t>(0x80, 0u));
        std::vector<std::vector<uint8_t>> b_s0mo(kBenchShips, std::vector<uint8_t>(0x80, 0u));
        std::vector<std::vector<uint8_t>> b_s1mo(kBenchShips, std::vector<uint8_t>(0x80, 0u));
        std::vector<std::array<void*, 2>> b_rchild(kBenchShips);
        std::vector<std::array<void*, 1>> b_s0child(kBenchShips);
        std::vector<uint8_t> b_eslots(kBenchShips * s9d_rva::kShipEntitySlotStride, 0u);
        std::vector<uint8_t> b_secs(kBenchShips * layout462::CShipSectionGraphicsLayout::kKnownExactSize, 0u);
        std::vector<uint8_t> b_turgfx(kBenchShips * layout462::CTurretGraphicsLayout::kKnownExactSize, 0u);
        std::vector<uint8_t> b_sg(kBenchShips * s9d_rva::kShipGraphicsStride, 0u);
        std::vector<uint8_t> b_tr(kBenchShips * s9d_rva::kTrailEffectStride, 0u);

        auto init_bench = [&]() {
            g_v22_old_hull_x.assign(kBenchShips, 0.0f);
            g_v22_mock_weaps.assign(kBenchShips, std::array<uint8_t, 0xd0>{});
            for (int32_t i = 0; i < kBenchShips; ++i) {
                const size_t idx = static_cast<size_t>(i);
                const uint32_t sh = (2u << 24) | static_cast<uint32_t>(i);
                b_handles[idx] = sh;
                uint8_t* s = b_ships[idx].data();
                std::memset(s, 0, 0x1340u);
                *reinterpret_cast<void***>(s)               = vt_true_16;
                *reinterpret_cast<uint32_t*>(s + 0x18u)     = sh;
                *reinterpret_cast<void***>(s + 0x20u)       = vt_ship_sub20;
                *reinterpret_cast<void***>(s + 0x40u)       = vt_ship_sub40;
                *reinterpret_cast<uint8_t**>(s + 0x60u)     = sys_125.data();
                *reinterpret_cast<uint32_t*>(s + 0x510u)    = (1u << 11u);
                *reinterpret_cast<void***>(s + 0x518u)      = vt_ship_sub518;
                *reinterpret_cast<uint8_t**>(s + 0x520u)    = design_obj.data();
                *reinterpret_cast<int32_t*>(s + 0xa44u)     = i & 7;
                *reinterpret_cast<uint32_t*>(s + 0xa58u)    = fh1;
                *reinterpret_cast<uint32_t*>(s + 0xaa0u)    = 125u;
                *reinterpret_cast<uint32_t*>(s + 0xac8u)    = 125u;
                *reinterpret_cast<int64_t*>(s + 0xb00u)     = 85000LL;
                *reinterpret_cast<int64_t*>(s + 0xb30u)     = -1LL;
                *reinterpret_cast<int64_t*>(s + 0xfb8u)     = 100000LL;
                *reinterpret_cast<int32_t*>(s + 0x100cu)    = i;
                *reinterpret_cast<uint8_t**>(b_ship_slots.data() + idx * 16u + 8u) = s;

                auto init_e = [](uint8_t* ent, uint8_t* mo, float x) {
                    std::memset(ent, 0, 0x180u);
                    ent[0x158u] = 1u;
                    *reinterpret_cast<double*>(ent + 0xb8u) = 1.0;
                    float* lm = reinterpret_cast<float*>(ent + 0x24u);
                    lm[0] = 1.0f; lm[5] = 1.0f; lm[10] = 1.0f; lm[15] = 1.0f; lm[12] = x;
                    if (mo) {
                        std::memset(mo, 0, 0x80u);
                        mo[0x68u] = 1u;
                        std::memcpy(mo + 0x08u, lm, 16u * sizeof(float));
                        *reinterpret_cast<uint8_t**>(ent + 0x10u) = mo;
                    }
                };
                const float hx = static_cast<float>(i) * 0.5f;
                g_v22_old_hull_x[idx] = hx;
                init_e(b_roots[idx].data(), b_rmo[idx].data(), hx);
                init_e(b_sec0[idx].data(),  b_s0mo[idx].data(), hx + 1.0f);
                init_e(b_sec1[idx].data(),  b_s1mo[idx].data(), hx + 2.0f);
                init_e(b_turs[idx].data(),  nullptr, 0.0f);
                b_rchild[idx][0] = b_sec0[idx].data();
                b_rchild[idx][1] = b_sec1[idx].data();
                *reinterpret_cast<void***>(b_roots[idx].data() + 0xf0u)  = b_rchild[idx].data();
                *reinterpret_cast<int32_t*>(b_roots[idx].data() + 0xfcu) = 2;
                b_s0child[idx][0] = b_turs[idx].data();
                *reinterpret_cast<void***>(b_sec0[idx].data() + 0xf0u)  = b_s0child[idx].data();
                *reinterpret_cast<int32_t*>(b_sec0[idx].data() + 0xfcu) = 1;

                const int32_t tgt_idx = (i * 73 + 19) % kBenchShips;
                uint8_t* tur = b_turgfx.data() + idx * layout462::CTurretGraphicsLayout::kKnownExactSize;
                std::memset(tur, 0, layout462::CTurretGraphicsLayout::kKnownExactSize);
                *reinterpret_cast<int32_t*>(tur + 0x00u) = i;
                *reinterpret_cast<int32_t*>(tur + 0x04u) = tgt_idx;
                *reinterpret_cast<int32_t*>(tur + 0x20u) = 5;
                *reinterpret_cast<int32_t*>(tur + 0x24u) = 0;
                *reinterpret_cast<int32_t*>(tur + 0x2cu) = 0;
                *reinterpret_cast<uint8_t**>(tur + 0x38u)= b_turs[idx].data();
                *reinterpret_cast<uint8_t**>(tur + 0x48u)= b_turs[idx].data();

                uint8_t* sec = b_secs.data() + idx * layout462::CShipSectionGraphicsLayout::kKnownExactSize;
                std::memset(sec, 0, layout462::CShipSectionGraphicsLayout::kKnownExactSize);
                *reinterpret_cast<uint8_t**>(sec + 0x28u) = tur;
                *reinterpret_cast<int32_t*>(sec + 0x34u)  = 1;
                *reinterpret_cast<int32_t*>(sec + 0x4cu)  = 2;

                uint8_t* sl = b_eslots.data() + idx * s9d_rva::kShipEntitySlotStride;
                std::memset(sl, 0, s9d_rva::kShipEntitySlotStride);
                *reinterpret_cast<uint8_t**>(sl + 0x08u) = b_roots[idx].data();
                *reinterpret_cast<uint8_t**>(sl + 0x18u) = sec;
                *reinterpret_cast<int32_t*>(sl + 0x24u)  = 1;

                uint8_t* sg = b_sg.data() + idx * s9d_rva::kShipGraphicsStride;
                std::memset(sg, 0, s9d_rva::kShipGraphicsStride);
                *reinterpret_cast<uintptr_t*>(sg)         = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
                sg[0x18u]                                 = 1u;
                *reinterpret_cast<uint32_t*>(sg + 0x1cu)  = sh;
                *reinterpret_cast<int32_t*>(sg + 0x24u)   = 7;
                *reinterpret_cast<int32_t*>(sg + 0x28u)   = 7;
                *reinterpret_cast<uint8_t**>(sg + 0x48u)  = sl;
                *reinterpret_cast<int32_t*>(sg + 0x54u)   = 1;
                *reinterpret_cast<uint32_t*>(sg + 0x2d8u) = 0xFFFFFFFFu;
            }
            for (int32_t i = 0; i < kBenchShips; ++i) {
                uint8_t* tur = b_turgfx.data() + static_cast<size_t>(i) * layout462::CTurretGraphicsLayout::kKnownExactSize;
                const int32_t tgt_idx = *reinterpret_cast<const int32_t*>(tur + 0x04u);
                *reinterpret_cast<uint8_t**>(tur + 0x18u) = b_roots[static_cast<size_t>(tgt_idx)].data();
                *reinterpret_cast<uint8_t**>(tur + 0x98u) = b_roots[static_cast<size_t>(tgt_idx)].data();
                auto& w = g_v22_mock_weaps[static_cast<size_t>(i)];
                w.fill(0u);
                *reinterpret_cast<uint8_t**>(w.data() + 0x08u) = b_ships[static_cast<size_t>(tgt_idx)].data() + 0x20u;
                *reinterpret_cast<int32_t*>(w.data() + 0x4cu)  = 5;
            }
        };

        *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = b_ship_slots.data();
        *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 8192u;
        *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = kBenchShips - 1;
        *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff)     = b_handles.data();
        *reinterpret_cast<int32_t*>(fake_gs.data()   + s9d_rva::kGameStateAllShipsSizeOff)     = kBenchShips;

        auto bind_bench_mgr = [&]() {
            std::memset(mgr.data(), 0, mgr.size());
            *reinterpret_cast<uint8_t**>(mgr.data() + 0x08u) = b_sg.data();
            *reinterpret_cast<int32_t*>(mgr.data() + 0x10u)  = kBenchShips;
            *reinterpret_cast<int32_t*>(mgr.data() + 0x14u)  = kBenchShips;
            *reinterpret_cast<uint8_t**>(mgr.data() + 0x20u) = b_tr.data();
            *reinterpret_cast<int32_t*>(mgr.data() + 0x28u)  = kBenchShips;
            *reinterpret_cast<int32_t*>(mgr.data() + 0x2cu)  = kBenchShips;
        };

        LARGE_INTEGER qfreq{};
        QueryPerformanceFrequency(&qfreq);
        const double inv_ms = 1000.0 / static_cast<double>(qfreq.QuadPart);

        g_v22_bench_no_beams = true;
        init_bench();
        bind_bench_mgr();
        set_s9d_ship_par_config({true, 1u, 0u, 0ULL, 0ULL});
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj); // warmup
        reset_s9d_ship_par_stats_for_test();
        LARGE_INTEGER t0{}, t1{};
        QueryPerformanceCounter(&t0);
        for (int it = 0; it < 12; ++it) {
            for (int32_t i = 0; i < kBenchShips; ++i) {
                g_v22_old_hull_x[static_cast<size_t>(i)] =
                    *reinterpret_cast<const float*>(b_rmo[static_cast<size_t>(i)].data() + 0x08u + 12u * 4u);
            }
            fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        }
        QueryPerformanceCounter(&t1);
        const double avg_1t_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * inv_ms / 12.0;
        const auto b_nodes_1t = g_v22_mock.pose_nodes;

        init_bench();
        bind_bench_mgr();
        set_s9d_ship_par_config({true, 16u, 0u, 0ULL, 0ULL});
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj); // warmup
        reset_s9d_ship_par_stats_for_test();
        QueryPerformanceCounter(&t0);
        for (int it = 0; it < 12; ++it) {
            for (int32_t i = 0; i < kBenchShips; ++i) {
                g_v22_old_hull_x[static_cast<size_t>(i)] =
                    *reinterpret_cast<const float*>(b_rmo[static_cast<size_t>(i)].data() + 0x08u + 12u * 4u);
            }
            fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        }
        QueryPerformanceCounter(&t1);
        const double avg_16t_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * inv_ms / 12.0;
        const S9dShipParStats bst = get_s9d_ship_par_stats();
        const double pre_ms  = static_cast<double>(bst.pre_pass_qpc_sum)  * inv_ms / 12.0;
        const double par_ms  = static_cast<double>(bst.par_pass_qpc_sum)  * inv_ms / 12.0;
        const double post_ms = static_cast<double>(bst.post_pass_qpc_sum) * inv_ms / 12.0;

        std::printf(
            "  [BENCH V2.2 6,302 ships] 1T=%.3f ms vs 16T=%.3f ms (pre=%.3f ms, par=%.3f ms, post=%.3f ms, speedup=%.2fx)\n",
            avg_1t_ms, avg_16t_ms, pre_ms, par_ms, post_ms, (avg_16t_ms > 0.0) ? (avg_1t_ms / avg_16t_ms) : 0.0);

        check(bst.par_ships_eligible == static_cast<uint64_t>(12 * kBenchShips) && bst.par_ships_serial == 0u &&
              b_nodes_1t.size() == static_cast<size_t>(kBenchShips * 4) &&
              b_nodes_1t.size() == g_v22_mock.pose_nodes.size() &&
              std::memcmp(b_nodes_1t.data(), g_v22_mock.pose_nodes.data(),
                          b_nodes_1t.size() * sizeof(mts::rv2::Rv2GpuPoseInput)) == 0,
              "V2.2 6,302-Ship Scale Benchmark: 100% (6,302/6,302) parallel eligible & 1T vs 16T output 100% bit-identical (memcmp == 0)");
        g_v22_bench_no_beams = false;

        // Restore 256-ship pool bindings for Test D
        *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = ship_slots.data();
        *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 512u;
        *reinterpret_cast<int32_t*>(ship_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = kNumShips - 1;
        *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff)     = all_ship_handles.data();
        *reinterpret_cast<int32_t*>(fake_gs.data()   + s9d_rva::kGameStateAllShipsSizeOff)     = kNumShips;
    }

    // 7. Test D: Negative Fault-Injection Proof on VERIFY=1 + Shutdown Summary Log Check
    reset_battle_world();
    bind_mgr();
    g_v22_mock.logs.clear();
    g_v22_mock.inject_1byte_fault = true;
    reset_s9d_ship_par_stats_for_test();
    set_s9d_ship_par_config({true, 16u, 1u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    g_v22_mock.inject_1byte_fault = false;

    check(get_s9d_ship_par_stats().verify_mismatches == 1u,
          "V2.2 VERIFY=1 Negative Self-Test: injected 1-byte worker perturbation immediately detected (mismatches == 1)");

    shutdown_s9d_sys3d_render(false);
    bool found_shutdown_summary = false;
    for (const std::string& line : g_v22_mock.logs) {
        if (line.find("RV2 SHIP_PAR_VERIFY frames=1 ships=256 mismatches=1") != std::string::npos) {
            found_shutdown_summary = true;
            break;
        }
    }
    check(found_shutdown_summary,
          "V2.2 Shutdown Log: emitted exact 'RV2 SHIP_PAR_VERIFY frames=1 ships=256 mismatches=1' summary");

    set_s9d_rv2_scene_hooks(nullptr);
    set_s9d_beam_add_trampoline(nullptr);
    mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);
    VirtualFree(img, 0, MEM_RELEASE);
}

// ============================================================================
// 11. Iteration 2 Task T4: Single-Barrier Stage-A Hull-Pose Split Domino Breaker
//     (3-Hop lower_targets + VERIFY=1 6-Domain 0-ULP + hit_cnt>0 + Fixed Mounts
//      + num_par==0 && num_hull_only>0 Edge Case)
// ============================================================================
struct T4OldWmRecord {
    int32_t ship_idx = -1;
    float   wm_x     = 0.0f;
};

struct T4MockState {
    uint8_t*                                    exe_img             = nullptr;
    uint8_t*                                    active_sg_base      = nullptr;
    int32_t                                     active_ship_cnt     = 0;
    std::vector<mts::rv2::Rv2GpuPoseInput>      pose_nodes{};
    std::vector<uint8_t*>                       stamped_roots{};
    std::vector<uint8_t*>                       par_stamped_roots{};
    uint32_t                                    overflow_cursor     = 0u;
    uint32_t                                    world_stamp         = 500u;
    uint64_t                                    ensure_skips        = 0u;
    uint64_t                                    saved_ensure_skips  = 0u;
    std::array<uint8_t, 256>                    has_prewarmed_old_wm{};
    std::array<float, 256>                      prewarmed_old_wm_x{};
    std::vector<T4OldWmRecord>                  last_prewarm_old_wms{};
    std::vector<T4OldWmRecord>                  saved_mid_old_wms{};
    std::array<std::atomic<uint32_t>, 256>      pose_calls{};
    std::atomic<uint32_t>                       stage_a_par_block_hits{0u};
    uint32_t                                    muzzle_spawns       = 0u;
    std::vector<int32_t>                        muzzle_spawn_order{};
    std::vector<std::array<uint8_t, 0xd0>>      weaps{};
    float                                       expected_hit_old_x  = 0.0f;
    bool                                        shield_hit_called   = false;
    bool                                        shield_hit_saw_exact_old_pose = false;
    std::vector<std::string>                    logs{};

    void reset_frame_counters() {
        for (auto& c : pose_calls) c.store(0u, std::memory_order_relaxed);
        stage_a_par_block_hits.store(0u, std::memory_order_relaxed);
        muzzle_spawns = 0u;
        muzzle_spawn_order.clear();
        ensure_skips = 0u;
        saved_ensure_skips = 0u;
        shield_hit_called = false;
        shield_hit_saw_exact_old_pose = false;
    }
};

T4MockState g_t4{};
thread_local uint8_t t_t4_skip_turrets = 0u;

void t4_test_log(const char* fmt, ...) {
    char buf[512]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_t4.logs.emplace_back(buf);
}

void t4_on_begin_frame(void*, float, float, const void*, const void*, int32_t, bool) noexcept {
    g_t4.pose_nodes.clear();
    g_t4.stamped_roots.clear();
    g_t4.par_stamped_roots.clear();
    g_t4.overflow_cursor = 0u;
    t_t4_skip_turrets = 0u;
}

bool t4_try_skip_ensure_entities(
    void*, void*, void* hull_ent, int32_t, float, bool* out_skip_pose) noexcept
{
    if (out_skip_pose) *out_skip_pose = false;
    if (!hull_ent) return false;
    static_cast<uint8_t*>(hull_ent)[0x15bu] = 0u;
    ++g_t4.ensure_skips;
    return true;
}

void t4_on_pose_scope(void*) noexcept {
    t_t4_skip_turrets = 0u;
}

void t4_par_begin_prepass(int32_t) noexcept {
    g_t4.has_prewarmed_old_wm.fill(0u);
    g_t4.prewarmed_old_wm_x.fill(0.0f);
    g_t4.last_prewarm_old_wms.clear();
    g_t4.par_stamped_roots.clear();
}

bool t4_par_prewarm_ship(
    int32_t ship_idx, void*, void*, void*, void* root_pdx_ent,
    int32_t, bool is_death_fading, S9dRv2PrewarmInfo* out_info) noexcept
{
    if (out_info) *out_info = {};
    if (!root_pdx_ent || is_death_fading) return false;
    auto* root = static_cast<uint8_t*>(root_pdx_ent);
    const uint8_t* rmo = *reinterpret_cast<const uint8_t* const*>(root + 0x10u);
    const float old_x = rmo ? *reinterpret_cast<const float*>(rmo + 0x08u + 12u * 4u) : 0.0f;

    if (ship_idx < 0) {
        if (ship_idx <= -2) {
            const int32_t snap_idx = -(ship_idx + 2);
            if (snap_idx >= 0 && snap_idx < 256) {
                g_t4.has_prewarmed_old_wm[static_cast<size_t>(snap_idx)] = 1u;
                g_t4.prewarmed_old_wm_x[static_cast<size_t>(snap_idx)]   = old_x;
                g_t4.last_prewarm_old_wms.push_back({snap_idx, old_x});
            }
        }
        if (out_info) {
            out_info->predicted_nodes = 4u;
            out_info->topo_slot       = static_cast<uint16_t>(ship_idx <= -2 ? -(ship_idx + 2) : 0);
            out_info->par_cutover_ok  = false;
        }
        return true;
    }

    if (ship_idx < 256) {
        g_t4.has_prewarmed_old_wm[static_cast<size_t>(ship_idx)] = 1u;
        g_t4.prewarmed_old_wm_x[static_cast<size_t>(ship_idx)]   = old_x;
        g_t4.last_prewarm_old_wms.push_back({ship_idx, old_x});
    }
    ++g_t4.ensure_skips;
    if (out_info) {
        out_info->predicted_nodes = 4u;
        out_info->topo_slot       = static_cast<uint16_t>(ship_idx);
        out_info->par_cutover_ok  = true;
    }
    return true;
}

void t4_par_commit_slices(const uint32_t*, const uint32_t*, int32_t, uint32_t total_pred) noexcept {
    g_t4.pose_nodes.assign(total_pred, mts::rv2::Rv2GpuPoseInput{});
    g_t4.overflow_cursor = total_pred;
}

void t4_par_enter_worker_ship(int32_t, uint8_t stage, void*, uint16_t, int32_t) noexcept {
    t_t4_skip_turrets = (stage == 1u) ? 1u : 0u;
    if (stage == 1u && g_t4.exe_img &&
        *reinterpret_cast<const uint8_t*>(g_t4.exe_img + s9d_rva::kInParallelBlockByte) != 0u) {
        g_t4.stage_a_par_block_hits.fetch_add(1u, std::memory_order_relaxed);
    }
}

void t4_par_leave_worker_ship() noexcept {
    t_t4_skip_turrets = 0u;
}

bool t4_try_ship_cutover_serial(
    void* ship_gfx, void* ship, void*, void* root_pdx_ent, float, float dt_real, bool is_death_fading) noexcept
{
    if (!root_pdx_ent || is_death_fading) return false;
    const uint32_t base = g_t4.overflow_cursor;
    if (g_t4.pose_nodes.size() < base + 4u) {
        g_t4.pose_nodes.resize(base + 4u);
    }
    v22_write_ship_4_nodes(
        g_t4.pose_nodes.data() + base, base,
        static_cast<const uint8_t*>(ship_gfx), static_cast<const uint8_t*>(ship),
        static_cast<uint8_t*>(root_pdx_ent), dt_real);
    g_t4.overflow_cursor = base + 4u;
    g_t4.stamped_roots.push_back(static_cast<uint8_t*>(root_pdx_ent));
    return true;
}

bool t4_par_cutover_worker(
    int32_t, uint16_t, uint32_t node_base, uint32_t node_cnt,
    void* ship_gfx, void* ship, void*, void* root_pdx_ent, float dt_real) noexcept
{
    if (node_cnt != 4u || node_base + 4u > g_t4.pose_nodes.size()) return false;
    v22_write_ship_4_nodes(
        g_t4.pose_nodes.data() + node_base, node_base,
        static_cast<const uint8_t*>(ship_gfx), static_cast<const uint8_t*>(ship),
        static_cast<uint8_t*>(root_pdx_ent), dt_real);
    return true;
}

void t4_par_postpass_merge_ship(int32_t, uint16_t, void* root_pdx_ent) noexcept {
    auto* r = static_cast<uint8_t*>(root_pdx_ent);
    g_t4.stamped_roots.push_back(r);
    g_t4.par_stamped_roots.push_back(r);
}

uint32_t t4_par_begin_serial_ship(int32_t) noexcept {
    return g_t4.overflow_cursor;
}

uint32_t t4_par_end_serial_ship(uint32_t start_base) noexcept {
    return (g_t4.overflow_cursor >= start_base) ? (g_t4.overflow_cursor - start_base) : 0u;
}

void t4_par_end_postpass(
    const uint8_t*, const uint32_t* actual_bases, const uint32_t* actual_cnts,
    int32_t final_cnt, bool any_changed) noexcept
{
    if (!any_changed) {
        g_t4.pose_nodes.resize(g_t4.overflow_cursor);
        return;
    }
    std::vector<mts::rv2::Rv2GpuPoseInput> compact{};
    for (int32_t i = 0; i < final_cnt; ++i) {
        const uint32_t cnt = actual_cnts[i];
        const uint32_t sb  = actual_bases[i];
        const uint32_t db  = static_cast<uint32_t>(compact.size());
        for (uint32_t k = 0u; k < cnt; ++k) {
            auto p = g_t4.pose_nodes[sb + k];
            if (p.parent_index != mts::rv2::kRv2InvalidParent) {
                p.parent_index = db + (p.parent_index - sb);
            }
            compact.push_back(p);
        }
    }
    g_t4.pose_nodes.swap(compact);
    g_t4.overflow_cursor = static_cast<uint32_t>(g_t4.pose_nodes.size());
}

void t4_on_end_frame() noexcept {
    const uint32_t stamp = g_t4.world_stamp + 1u;
    for (uint8_t* r : g_t4.stamped_roots) {
        if (r) *reinterpret_cast<uint32_t*>(r + 0x160u) = stamp;
    }
}

void t4_collect_root_emitters(uint8_t* e, std::vector<S9dEmitterVerifyItem>* out_ems) noexcept {
    if (!e || e[0x15cu] != 0u) return;
    const int32_t ec = *reinterpret_cast<const int32_t*>(e + 0xd4u);
    auto* const* ea  = *reinterpret_cast<uint8_t* const* const*>(e + 0xc8u);
    for (int32_t ei = 0; ei < ec && ea != nullptr; ++ei) {
        uint8_t* wrap = ea[ei];
        if (!wrap) continue;
        void* em_obj = *reinterpret_cast<void* const*>(wrap);
        if (!em_obj) continue;
        S9dEmitterVerifyItem it{};
        it.em_obj = em_obj;
        s9d_read_emitter_world_mat(em_obj, it.world_mat);
        out_ems->push_back(it);
    }
    const int32_t cc = *reinterpret_cast<const int32_t*>(e + 0xfcu);
    auto* const* ca  = *reinterpret_cast<uint8_t* const* const*>(e + 0xf0u);
    for (int32_t ci = 0; ci < cc && ca != nullptr; ++ci) {
        t4_collect_root_emitters(ca[ci], out_ems);
    }
}

void t4_verify_save_pre() noexcept {
    g_t4.saved_ensure_skips = g_t4.ensure_skips;
}

void t4_verify_capture(
    bool,
    std::vector<uint8_t>* out_nodes,
    std::vector<S9dEmitterVerifyItem>* out_ems) noexcept
{
    if (out_nodes) {
        const size_t nb = g_t4.pose_nodes.size() * sizeof(mts::rv2::Rv2GpuPoseInput);
        out_nodes->resize(nb);
        if (nb > 0u) std::memcpy(out_nodes->data(), g_t4.pose_nodes.data(), nb);
    }
    if (out_ems) {
        out_ems->clear();
        for (uint8_t* r : g_t4.stamped_roots) {
            t4_collect_root_emitters(r, out_ems);
        }
    }
}

void t4_verify_restore_pre() noexcept {
    g_t4.ensure_skips = g_t4.saved_ensure_skips;
    g_t4.pose_nodes.clear();
    g_t4.stamped_roots.clear();
    g_t4.par_stamped_roots.clear();
    g_t4.overflow_cursor = 0u;
    t_t4_skip_turrets = 0u;
}

void t4_verify_capture_par_subset(
    uint32_t par_slice_nodes,
    std::vector<uint8_t>* out_nodes,
    std::vector<S9dEmitterVerifyItem>* out_ems) noexcept
{
    if (out_nodes) {
        const size_t cnt = (static_cast<size_t>(par_slice_nodes) < g_t4.pose_nodes.size())
            ? static_cast<size_t>(par_slice_nodes)
            : g_t4.pose_nodes.size();
        const size_t nb = cnt * sizeof(mts::rv2::Rv2GpuPoseInput);
        out_nodes->resize(nb);
        if (nb > 0u) std::memcpy(out_nodes->data(), g_t4.pose_nodes.data(), nb);
    }
    if (out_ems) {
        out_ems->clear();
        for (uint8_t* r : g_t4.par_stamped_roots) {
            t4_collect_root_emitters(r, out_ems);
        }
    }
}

uint32_t t4_verify_get_cursors(size_t* out_stamped_cnt) noexcept {
    if (out_stamped_cnt) *out_stamped_cnt = g_t4.stamped_roots.size();
    return g_t4.overflow_cursor;
}

void t4_verify_ref_record_ship_slice(
    bool is_par_ship,
    int32_t,
    uint32_t par_pred_base,
    uint32_t node_before,
    size_t stamped_before,
    std::vector<uint8_t>* io_ref_par_pose_bytes,
    std::vector<void*>* io_ref_par_stamped_roots) noexcept
{
    if (!is_par_ship) return;
    const uint32_t node_after    = g_t4.overflow_cursor;
    const size_t   stamped_after = g_t4.stamped_roots.size();
    if (io_ref_par_pose_bytes && node_after > node_before && node_after <= g_t4.pose_nodes.size()) {
        const uint32_t cnt = node_after - node_before;
        const size_t old_sz = io_ref_par_pose_bytes->size();
        io_ref_par_pose_bytes->resize(old_sz + static_cast<size_t>(cnt) * sizeof(mts::rv2::Rv2GpuPoseInput));
        auto* dst = reinterpret_cast<mts::rv2::Rv2GpuPoseInput*>(io_ref_par_pose_bytes->data() + old_sz);
        for (uint32_t k = 0u; k < cnt; ++k) {
            auto p = g_t4.pose_nodes[node_before + k];
            if (p.parent_index != mts::rv2::kRv2InvalidParent) {
                p.parent_index = par_pred_base + (p.parent_index - node_before);
            }
            dst[k] = p;
        }
    }
    if (io_ref_par_stamped_roots && stamped_after > stamped_before) {
        for (size_t s = stamped_before; s < stamped_after; ++s) {
            io_ref_par_stamped_roots->push_back(g_t4.stamped_roots[s]);
        }
    }
}

void t4_verify_collect_unstamped_for_roots(
    const std::vector<void*>& roots,
    std::vector<S9dEmitterVerifyItem>* out_ems) noexcept
{
    if (!out_ems) return;
    out_ems->clear();
    for (void* r : roots) {
        t4_collect_root_emitters(static_cast<uint8_t*>(r), out_ems);
    }
}

void t4_verify_save_mid_old_wms(const uint8_t* mask, int32_t active_cnt) noexcept {
    g_t4.saved_mid_old_wms.clear();
    if (!mask || active_cnt <= 0) return;
    for (const auto& rec : g_t4.last_prewarm_old_wms) {
        if (rec.ship_idx >= 0 && rec.ship_idx < active_cnt && mask[rec.ship_idx] != 0u) {
            g_t4.saved_mid_old_wms.push_back(rec);
        }
    }
}

void t4_verify_replay_mid_old_wms() noexcept {
    for (const auto& rec : g_t4.saved_mid_old_wms) {
        if (rec.ship_idx >= 0 && rec.ship_idx < 256) {
            g_t4.has_prewarmed_old_wm[static_cast<size_t>(rec.ship_idx)] = 1u;
            g_t4.prewarmed_old_wm_x[static_cast<size_t>(rec.ship_idx)]   = rec.wm_x;
        }
    }
}

void* __fastcall t4_mock_ship_sec_get_weap(const void* sec_p, int32_t weap_slot) {
    const auto* sec = static_cast<const uint8_t*>(sec_p);
    const uint8_t* tur0 = *reinterpret_cast<const uint8_t* const*>(sec + 0x28u);
    if (!tur0 || weap_slot < 0 || weap_slot >= 2) return nullptr;
    const int32_t sidx = *reinterpret_cast<const int32_t*>(tur0 + 0x00u);
    const size_t widx  = static_cast<size_t>(sidx) * 2u + static_cast<size_t>(weap_slot);
    if (sidx < 0 || widx >= g_t4.weaps.size()) return nullptr;
    return g_t4.weaps[widx].data();
}

uint8_t __fastcall t4_mock_shield_hit_update(void* hit_p, float dt_real, void*, void* ship_gfx_p) {
    g_t4.shield_hit_called = true;
    if (ship_gfx_p != nullptr) {
        const auto* sg   = static_cast<const uint8_t*>(ship_gfx_p);
        const float pos_x = *reinterpret_cast<const float*>(sg + 0x118u);
        const uint8_t* sl = *reinterpret_cast<const uint8_t* const*>(sg + 0x48u);
        const uint8_t* rt = sl ? *reinterpret_cast<const uint8_t* const*>(sl + 0x08u) : nullptr;
        const uint8_t* mo = rt ? *reinterpret_cast<const uint8_t* const*>(rt + 0x10u) : nullptr;
        const float wm_x  = mo ? *reinterpret_cast<const float*>(mo + 0x08u + 12u * 4u) : -999999.0f;
        if (pos_x == g_t4.expected_hit_old_x && wm_x == g_t4.expected_hit_old_x) {
            g_t4.shield_hit_saw_exact_old_pose = true;
        }
    }
    return mock_shield_hit_update_0x0152ac10(hit_p, dt_real, nullptr, ship_gfx_p);
}

void __fastcall t4_mock_update_sec_turrets(void* sec_p, float dt_eff, float hull_yaw, void*) noexcept {
    auto* sec = static_cast<uint8_t*>(sec_p);
    const int32_t tur_cnt = *reinterpret_cast<const int32_t*>(sec + 0x34u);
    uint8_t* tur_base     = *reinterpret_cast<uint8_t**>(sec + 0x28u);
    if (tur_cnt <= 0 || !tur_base || dt_eff == 0.0f) return;

    const int32_t par_idx = s9d_current_parallel_ship_index();
    const int32_t ord_idx = s9d_current_ship_order_index();
    if (par_idx >= 0 && (par_idx < 64)) {
        for (int spin = 0; spin < 80; ++spin) _mm_pause();
    }

    for (int32_t ti = 0; ti < tur_cnt; ++ti) {
        uint8_t* tur = tur_base + static_cast<size_t>(ti) * layout462::CTurretGraphicsLayout::kKnownExactSize;
        const int32_t self_idx  = *reinterpret_cast<const int32_t*>(tur + 0x00u);
        const int32_t tgt_idx   = *reinterpret_cast<const int32_t*>(tur + 0x04u);
        const int32_t weap_slot = *reinterpret_cast<const int32_t*>(tur + 0x28u);
        uint8_t* tgt_ent        = *reinterpret_cast<uint8_t**>(tur + 0x98u);

        const int32_t mslot = *reinterpret_cast<const int32_t*>(tur + 0x34u);
        void* muzzle_ent = nullptr;
        if (mslot == 0 || mslot == 1) {
            muzzle_ent = *reinterpret_cast<void* const*>(tur + 0x38u + static_cast<size_t>(mslot) * 8u);
        }

        // Matches 0x0152c76b..0x0152c7bc: fixed mounts with [tur + 0x38 + mslot*8] == nullptr
        // skip target coordinate lookup and never touch [tur + 0x18] or global visual PRNG!
        float tgt_wm_x  = 0.0f;
        float tgt_pos_x = 0.0f;
        if (muzzle_ent != nullptr && tgt_ent != nullptr &&
            tgt_idx >= 0 && tgt_idx < g_t4.active_ship_cnt && g_t4.active_sg_base != nullptr) {
            const uint8_t* tgt_sg = g_t4.active_sg_base + static_cast<size_t>(tgt_idx) * s9d_rva::kShipGraphicsStride;
            float hit_pos3[3]{};
            if (s9d_try_get_old_ship_target_hit_pos(tgt_sg, hit_pos3, nullptr)) {
                tgt_pos_x = hit_pos3[0];
            } else {
                tgt_pos_x = *reinterpret_cast<const float*>(tgt_sg + 0x118u);
            }

            if (ord_idx >= 0 && tgt_idx > ord_idx &&
                tgt_idx < 256 && g_t4.has_prewarmed_old_wm[static_cast<size_t>(tgt_idx)] != 0u) {
                tgt_wm_x = g_t4.prewarmed_old_wm_x[static_cast<size_t>(tgt_idx)];
            } else {
                const uint8_t* tmo = *reinterpret_cast<const uint8_t* const*>(tgt_ent + 0x10u);
                tgt_wm_x = tmo ? *reinterpret_cast<const float*>(tmo + 0x08u + 12u * 4u) : 0.0f;
            }
        }

        float& yaw = *reinterpret_cast<float*>(tur + 0x90u);
        yaw += dt_eff * (0.4f + 0.001f * tgt_wm_x + 0.0005f * tgt_pos_x) + 0.01f * hull_yaw;

        if (auto* tent = static_cast<uint8_t*>(muzzle_ent)) {
            float* tlm = reinterpret_cast<float*>(tent + 0x24u);
            tlm[0]  = std::cos(yaw);
            tlm[2]  = std::sin(yaw);
            tlm[5]  = 1.0f;
            tlm[8]  = -tlm[2];
            tlm[10] = tlm[0];
            tlm[15] = 1.0f;
        }

        // Destructive shot side effect on main thread when tur_shots != weap_shots
        bool fired_new_shot = false;
        const size_t widx = static_cast<size_t>(self_idx) * 2u + static_cast<size_t>(weap_slot);
        if (self_idx >= 0 && weap_slot >= 0 && weap_slot < 2 && widx < g_t4.weaps.size()) {
            const uint8_t* weap = g_t4.weaps[widx].data();
            int32_t& tur_shots = *reinterpret_cast<int32_t*>(tur + 0x20u);
            const int32_t weap_shots = *reinterpret_cast<const int32_t*>(weap + 0x4cu);
            if (tur_shots != weap_shots) {
                tur_shots = weap_shots;
                fired_new_shot = true;
                ++g_t4.muzzle_spawns;
                g_t4.muzzle_spawn_order.push_back(self_idx);
                if (g_t4.exe_img != nullptr) {
                    uint64_t& prng = *reinterpret_cast<uint64_t*>(g_t4.exe_img + s9d_rva::kVisualPrngSeedGlobal);
                    prng = prng * 6364136223846793005ULL + 1442695040888963407ULL + static_cast<uint64_t>(self_idx);
                }
            }
        }

        // Notice self_idx >= 3: ship 3 (hull_only!) is the VERY FIRST beam-emitting ship in [0..255],
        // directly exercising pre-Post-Pass beam_arr_init_sizes capture before ship 6 replays Stage-B beams!
        if (fired_new_shot || (self_idx >= 3 && (self_idx % 3) == 0)) {
            alignas(8) uint8_t beam72[72]{};
            *reinterpret_cast<int32_t*>(beam72 + 0u)  = self_idx;
            *reinterpret_cast<int32_t*>(beam72 + 4u)  = ti;
            *reinterpret_cast<float*>(beam72 + 8u)    = yaw;
            *reinterpret_cast<float*>(beam72 + 12u)   = tgt_wm_x + tgt_pos_x;
            const int32_t cur_sz = g_v22_beam_arr.size();
            v22_detoured_beam_add(g_v22_beam_arr.hdr, cur_sz, beam72);
        }
    }
}

void __fastcall t4_mock_update_pose(void* self_p, void* ship_p, void*, int32_t, float dt_eff, void* scene_gfx) {
    auto* self = static_cast<uint8_t*>(self_p);
    auto* ship = static_cast<uint8_t*>(ship_p);
    const uint32_t sh_idx = *reinterpret_cast<const uint32_t*>(ship + 0x18u) & 0xFFFFu;
    if (sh_idx < 256u) {
        g_t4.pose_calls[sh_idx].fetch_add(1u, std::memory_order_relaxed);
    }

    float& heading = *reinterpret_cast<float*>(self + 0x110u);
    heading += dt_eff * (0.25f + 0.002f * static_cast<float>(sh_idx));

    uint8_t* slot = *reinterpret_cast<uint8_t**>(self + 0x48u);
    uint8_t* root = slot ? *reinterpret_cast<uint8_t**>(slot + 8u) : nullptr;
    if (root != nullptr) {
        float* lm = reinterpret_cast<float*>(root + 0x24u);
        lm[0]  = std::cos(heading);
        lm[2]  = std::sin(heading);
        lm[5]  = 1.0f;
        lm[8]  = -lm[2];
        lm[10] = lm[0];
        lm[12] += dt_eff * (12.0f + 0.125f * static_cast<float>(sh_idx));
        lm[13] += dt_eff * 1.5f;
        lm[14] -= dt_eff * 2.25f;
        lm[15] = 1.0f;

        // Sync CShipGraphics::m_vPos (+0x118..0x123) to new hull position (read by GetShipTargetHitPos!)
        *reinterpret_cast<float*>(self + 0x118u) = lm[12];
        *reinterpret_cast<float*>(self + 0x11cu) = lm[13];
        *reinterpret_cast<float*>(self + 0x120u) = lm[14];

        if (uint8_t* mo = *reinterpret_cast<uint8_t**>(root + 0x10u)) {
            std::memcpy(mo + 0x08u, lm, 16u * sizeof(float));
        }
        const int32_t ccnt = *reinterpret_cast<const int32_t*>(root + 0xfcu);
        auto* const* carr  = *reinterpret_cast<uint8_t* const* const*>(root + 0xf0u);
        for (int32_t ci = 0; ci < ccnt && carr != nullptr; ++ci) {
            if (uint8_t* smo = *reinterpret_cast<uint8_t**>(carr[ci] + 0x10u)) {
                float* swm = reinterpret_cast<float*>(smo + 0x08u);
                std::memcpy(swm, lm, 16u * sizeof(float));
                swm[12] += static_cast<float>(ci + 1) * 3.0f;
            }
        }
    }

    if (t_t4_skip_turrets == 0u && s9d_current_parallel_ship_index() < 0 && slot != nullptr) {
        const int32_t sec_cnt = *reinterpret_cast<const int32_t*>(slot + 0x24u);
        uint8_t* sec_base     = *reinterpret_cast<uint8_t**>(slot + 0x18u);
        for (int32_t si = 0; si < sec_cnt && sec_base != nullptr; ++si) {
            t4_mock_update_sec_turrets(
                sec_base + static_cast<size_t>(si) * layout462::CShipSectionGraphicsLayout::kKnownExactSize,
                dt_eff, heading, scene_gfx);
        }
    }
}

void test_t4_stage_a_hull_split_domino_breaker() {
    constexpr size_t kImageSpan = 0x03500000u;
    auto* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kImageSpan, MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(img != nullptr, "T4: reserved synthetic v4.6.2 image");
    if (!img) return;

    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t n_ent = get_s9d_sys3d_render_verify_table(&entries);
    for (size_t i = 0; i < n_ent; ++i) {
        commit_page_rwx(img, entries[i].rva, 64u);
        uint8_t* p = img + entries[i].rva;
        std::memcpy(p, entries[i].expected_bytes, entries[i].len);
        if (entries[i].expected_bytes[11] == 0x55u) {
            p[12] = 0x5Du; p[13] = 0xC3u;
        } else if (entries[i].expected_bytes[10] == 0x48u && entries[i].expected_bytes[11] == 0x89u) {
            p[12] = 0x74u; p[13] = 0x24u; p[14] = 0x18u; p[15] = 0xC3u;
        } else if (entries[i].expected_bytes[11] == 0x48u) {
            p[12] = 0x89u; p[13] = 0x70u; p[14] = 0x20u; p[15] = 0xC3u;
        } else {
            p[12] = 0xC3u;
        }
    }

    struct HelperBinding { uint32_t rva; void* fn; };
    const HelperBinding helpers[] = {
        { s9d_rva::kFnRetTrue,                  reinterpret_cast<void*>(&mock_ret_true) },
        { s9d_rva::kFnRetFalse,                 reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kFnShipGetCoordVt1,          reinterpret_cast<void*>(&mock_ship_get_coord_sub20) },
        { s9d_rva::kFnShipIsInSystemVt70,       reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kTrailEffectAssign,          reinterpret_cast<void*>(&mock_trail_assign_0x0151bd80) },
        { s9d_rva::kTrailEffectUpdate,          reinterpret_cast<void*>(&v22_mock_trail_update) },
        { s9d_rva::kMgrRemoveShipGraphicsAt,    reinterpret_cast<void*>(&v22_mock_swap_remove_ship_gfx) },
        { s9d_rva::kMgrUpdateFleetEffects,      reinterpret_cast<void*>(&mock_mgr_update_fleet_fx) },
        { s9d_rva::kMgrShouldShowShipInSys,     reinterpret_cast<void*>(&mock_mgr_should_show_ship) },
        { s9d_rva::kShieldHitUpdateFx,          reinterpret_cast<void*>(&t4_mock_shield_hit_update) },
        { s9d_rva::kShieldHitReleaseFx,         reinterpret_cast<void*>(&mock_shield_hit_release_0x0152a9d0) },
        { s9d_rva::kShieldHitMoveAssign,        reinterpret_cast<void*>(&mock_shield_hit_move_0x010b8010) },
        { s9d_rva::kShieldHitRemoveRange,       reinterpret_cast<void*>(&mock_shield_hit_remove_range_0x010baab0) },
        { s9d_rva::kShipGraphicsSyncOverride,   reinterpret_cast<void*>(&mock_noop_2arg) },
        { s9d_rva::kShipGraphicsOrderSpecial,   reinterpret_cast<void*>(&mock_order_special_0) },
        { s9d_rva::kShipGraphicsDeathKinematic, reinterpret_cast<void*>(&mock_noop_3arg_f) },
        { s9d_rva::kShipShouldRenderInSys,      reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kShipGraphicsEnsureEntities, reinterpret_cast<void*>(&mock_ensure_entities) },
        { s9d_rva::kShipGraphicsUpdatePose,     reinterpret_cast<void*>(&t4_mock_update_pose) },
        { s9d_rva::kCalcHullRatioFixed,         reinterpret_cast<void*>(&mock_calc_hull_ratio) },
        { s9d_rva::kGetShipColorSource,         reinterpret_cast<void*>(&mock_get_ship_color_src) },
        { s9d_rva::kCopyShipColorUniforms,      reinterpret_cast<void*>(&mock_copy_color_uniforms) },
        { s9d_rva::kShipGraphicsApplyShader,    reinterpret_cast<void*>(&mock_apply_shader) },
        { s9d_rva::kShipGraphicsUpdateJumpFx,   reinterpret_cast<void*>(&mock_update_work_beam) },
        { s9d_rva::kShipGraphicsUpdateMiaFx,    reinterpret_cast<void*>(&mock_update_mia_fx) },
        { s9d_rva::kShipGraphicsUpdateDmgFx,    reinterpret_cast<void*>(&mock_update_dmg_fx) },
        { s9d_rva::kShipGraphicsUpdateAuraFx,   reinterpret_cast<void*>(&mock_update_aura_fx) },
        { s9d_rva::kShipGraphicsStartDeathFade, reinterpret_cast<void*>(&mock_start_death_fade) },
        { s9d_rva::kShipGraphicsDestroyMeshes,  reinterpret_cast<void*>(&mock_destroy_meshes) },
        { s9d_rva::kGfxReleaseEffectHandle,     reinterpret_cast<void*>(&mock_gfx_release_handle) },
        { s9d_rva::kGfxStopEffectHandle,        reinterpret_cast<void*>(&mock_gfx_stop_handle) },
        { s9d_rva::kCArrayU32RemoveRange,       reinterpret_cast<void*>(&mock_u32_remove_range) },
        { s9d_rva::kGetObserverOrLocalCountry,  reinterpret_cast<void*>(&mock_get_observer_country) },
        { s9d_rva::kBeamMgrAddBeam,             reinterpret_cast<void*>(&v22_orig_beam_add) },
        { s9d_rva::kUpdateSectionTurrets,       reinterpret_cast<void*>(&t4_mock_update_sec_turrets) },
        { s9d_rva::kSectionGetShipSection,      reinterpret_cast<void*>(&v22_mock_sec_get_ship_sec) },
        { s9d_rva::kShipSectionGetWeapon,       reinterpret_cast<void*>(&t4_mock_ship_sec_get_weap) },
        { s9d_rva::kWeaponResolveTarget,        reinterpret_cast<void*>(&v22_mock_weap_resolve_target) },
    };
    for (const auto& hb : helpers) {
        commit_page_rwx(img, hb.rva, 32u);
        write_abs_jmp_thunk(img + hb.rva, hb.fn);
    }

    const uint32_t data_rvas[] = {
        s9d_rva::kVtableShipGraphics, s9d_rva::kTrailFadeStepFloat, s9d_rva::kFixedDivisorFloat,
        s9d_rva::kInMidTickRenderFlag, s9d_rva::kInMidTickRenderFlag2, s9d_rva::kInParallelBlockByte,
        s9d_rva::kVisualPrngSeedGlobal, s9d_rva::kSdlVideoDevicePtr, s9d_rva::kFleetPoolPtr,
        s9d_rva::kNullCountryPtr, s9d_rva::kNullFleetPtr, s9d_rva::kNullShipPtr, s9d_rva::kNullGalObjPtr,
        s9d_rva::kGameStatePtr, s9d_rva::kShipPoolPtr, s9d_rva::kGalObjPoolPtr, s9d_rva::kMgrSpawnGuardByte,
        s9d_rva::kAppRootForDestroyPtr, s9d_rva::kInGameIdlerPtr, s9d_rva::kMgrTimestampWindowFloat,
        s9d_rva::kDebugSpawnDmgFxByte, s9d_rva::kDebugRaycastDrawByte, s9d_rva::kDebugDissolveOverrideByte,
        s9d_rva::kGraphicsPtr,
    };
    for (uint32_t r : data_rvas) commit_page_rwx(img, r, 64u);
    *reinterpret_cast<float*>(img + s9d_rva::kTrailFadeStepFloat)      = kTestFadeThresh;
    *reinterpret_cast<float*>(img + s9d_rva::kFixedDivisorFloat)       = 100000.0f;
    *reinterpret_cast<float*>(img + s9d_rva::kMgrTimestampWindowFloat) = 2.0f;
    FlushInstructionCache(GetCurrentProcess(), img, kImageSpan);

    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", L"1");

    MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(img);
    ctx.physical_cores     = 16u;
    ctx.logical_processors = 32u;
    ctx.log_fn             = &t4_test_log;
    const OptModuleResult init_res = init_s9d_sys3d_render(ctx);
    check(init_res.installed && init_res.hooks_ok == 4u, "T4: init_s9d_sys3d_render installed 4/4 detours");

    g_t4.exe_img = img;
    g_t4.logs.clear();

    const S9dRv2SceneHooks t4_hooks{
        &t4_on_begin_frame,
        nullptr,
        nullptr,
        &t4_try_skip_ensure_entities,
        &t4_on_pose_scope,
        &t4_try_ship_cutover_serial,
        &t4_on_end_frame,
        &t4_par_begin_prepass,
        &t4_par_prewarm_ship,
        &t4_par_commit_slices,
        &t4_par_enter_worker_ship,
        &t4_par_leave_worker_ship,
        &t4_mock_update_sec_turrets,
        &t4_par_cutover_worker,
        &t4_par_postpass_merge_ship,
        &t4_par_begin_serial_ship,
        &t4_par_end_serial_ship,
        &t4_par_end_postpass,
        &t4_verify_save_pre,
        &t4_verify_capture,
        &t4_verify_restore_pre,
        &t4_verify_capture_par_subset,
        &t4_verify_get_cursors,
        &t4_verify_ref_record_ship_slice,
        &t4_verify_collect_unstamped_for_roots,
        &t4_verify_save_mid_old_wms,
        &t4_verify_replay_mid_old_wms,
        nullptr,
    };
    set_s9d_rv2_scene_hooks(&t4_hooks);
    set_s9d_beam_add_trampoline(&v22_orig_beam_add);

    void* vt_true_16[32]{};
    void* vt_false_16[32]{};
    for (int i = 0; i < 32; ++i) {
        vt_true_16[i]  = img + s9d_rva::kFnRetTrue;
        vt_false_16[i] = img + s9d_rva::kFnRetFalse;
    }
    void* vt_ship_sub20[32]{};
    vt_ship_sub20[0x08 / 8] = img + s9d_rva::kFnShipGetCoordVt1;
    vt_ship_sub20[0x70 / 8] = reinterpret_cast<void*>(&mock_ret_true);
    vt_ship_sub20[0x78 / 8] = reinterpret_cast<void*>(&mock_ret_true);
    void* vt_ship_sub40[32]{};
    vt_ship_sub40[0x80 / 8] = reinterpret_cast<void*>(&mock_ship_get_sys_sub40);
    void* vt_ship_sub518[8]{};
    vt_ship_sub518[0x10 / 8] = reinterpret_cast<void*>(&mock_ship_get_design_sub518);
    *reinterpret_cast<void***>(g_mock_observer_country + 0x18u) = vt_false_16;

    std::vector<uint8_t> sys_125(0x80, 0u), null_gal(0x80, 0u);
    *reinterpret_cast<void***>(sys_125.data())           = vt_true_16;
    *reinterpret_cast<uint32_t*>(sys_125.data() + 0x08u) = 125u;
    *reinterpret_cast<void***>(null_gal.data())          = vt_false_16;
    std::vector<uint8_t> gal_slots(256u * 16u, 0u), gal_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 125u * 16u + 8u) = sys_125.data();
    *reinterpret_cast<uint8_t**>(gal_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = gal_slots.data();
    *reinterpret_cast<uint32_t*>(gal_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 256u;
    *reinterpret_cast<int32_t*>(gal_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 125;

    void* vt_ord_inactive[40]{};
    void* vt_ord_active[40]{};
    for (int i = 0; i < 40; ++i) {
        vt_ord_inactive[i] = reinterpret_cast<void*>(&mock_ret_false);
        vt_ord_active[i]   = reinterpret_cast<void*>(&mock_ret_false);
    }
    vt_ord_active[0x38 / 8] = reinterpret_cast<void*>(&mock_ret_true);

    std::vector<uint8_t> ord_combat(0x40, 0u), ord_null(0x40, 0u);
    *reinterpret_cast<void***>(ord_null.data())             = vt_ord_inactive;
    *reinterpret_cast<void***>(ord_combat.data())           = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_combat.data() + 8u)    = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_combat.data() + 0x18u) = 0x1111u;

    std::vector<uint8_t> fleet_1(0x1300, 0u), null_fleet(0x1300, 0u);
    const uint32_t fh1 = (1u << 24) | 1u;
    *reinterpret_cast<void***>(fleet_1.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x30u)  = fh1;
    *reinterpret_cast<uint8_t**>(fleet_1.data() + 0x2c8u) = ord_combat.data();
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x690u) = 5u;
    *reinterpret_cast<void***>(null_fleet.data() + 0x18u) = vt_false_16;

    std::vector<uint8_t> fleet_slots(8u * 16u, 0u), fleet_pool(0x38, 0u);
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 1u * 16u + 8u) = fleet_1.data();
    *reinterpret_cast<uint8_t**>(fleet_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = fleet_slots.data();
    *reinterpret_cast<uint32_t*>(fleet_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 8u;
    *reinterpret_cast<int32_t*>(fleet_pool.data()  + V462RefDbHdr::kMaxIdOffset.bytes())    = 1;

    std::vector<uint8_t> ship_size_obj(0x140, 0u), design_sec0(0x20, 0u), design_obj(0x40, 0u);
    *reinterpret_cast<void***>(ship_size_obj.data())        = vt_true_16;
    *reinterpret_cast<uint8_t**>(design_sec0.data() + 8u)   = ship_size_obj.data();
    *reinterpret_cast<uint8_t**>(design_obj.data() + 0x20u) = design_sec0.data();

    constexpr int32_t kNumShips = 256;
    std::vector<std::vector<uint8_t>> ships(kNumShips, std::vector<uint8_t>(0x1340, 0u));
    std::vector<uint8_t> null_ship(0x1340, 0u);
    *reinterpret_cast<void***>(null_ship.data())           = vt_false_16;
    *reinterpret_cast<uint32_t*>(null_ship.data() + 0x18u) = 0xFFFFFFFFu;
    *reinterpret_cast<void***>(null_ship.data() + 0x20u)   = vt_ship_sub20;
    *reinterpret_cast<void***>(null_ship.data() + 0x40u)   = vt_ship_sub40;
    *reinterpret_cast<uint8_t**>(null_ship.data() + 0x60u) = null_gal.data();
    *reinterpret_cast<void***>(null_ship.data() + 0x518u)  = vt_ship_sub518;
    *reinterpret_cast<uint8_t**>(null_ship.data() + 0x520u)= design_obj.data();

    std::vector<uint8_t> ship_slots(512u * 16u, 0u), ship_pool(0x38, 0u);
    std::vector<uint32_t> all_ship_handles(kNumShips);

    std::vector<std::vector<uint8_t>> root_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> sec0_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> sec1_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> tur0_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> tur1_ents(kNumShips, std::vector<uint8_t>(0x180, 0u));
    std::vector<std::vector<uint8_t>> root_meshes(kNumShips, std::vector<uint8_t>(0x80, 0u));
    std::vector<std::vector<uint8_t>> sec0_meshes(kNumShips, std::vector<uint8_t>(0x80, 0u));
    std::vector<std::vector<uint8_t>> sec1_meshes(kNumShips, std::vector<uint8_t>(0x80, 0u));
    std::vector<std::array<void*, 2>> root_children_ptrs(kNumShips);
    std::vector<std::array<void*, 2>> sec0_children_ptrs(kNumShips);

    std::vector<std::array<std::array<uint8_t, 0x90>, 4>> em_objs(kNumShips);
    std::vector<std::array<std::array<uint8_t, 0x40>, 4>> em_wraps(kNumShips);
    std::vector<std::array<void*, 4>> sec1_em_ptrs(kNumShips);

    std::vector<uint8_t> entity_slots(kNumShips * s9d_rva::kShipEntitySlotStride, 0u);
    std::vector<uint8_t> sec_gfx_arr(kNumShips * layout462::CShipSectionGraphicsLayout::kKnownExactSize, 0u);
    std::vector<uint8_t> tur_gfx_arr(kNumShips * 2u * layout462::CTurretGraphicsLayout::kKnownExactSize, 0u);
    std::vector<uint8_t> active_ship_gfx(kNumShips * s9d_rva::kShipGraphicsStride, 0u);
    std::vector<uint8_t> active_trails(kNumShips * s9d_rva::kTrailEffectStride, 0u);

    auto is_domino_firing_ship = [](int32_t idx) noexcept {
        return idx == 3 || idx == 19 || idx == 41 || idx == 73;
    };

    // Build 3-hop cross-faction lower_targets graph (>230 steady ships on 1..3-hop chains from {3,19,41,73})
    // PLUS upward ht > i aiming at hull_only ships {3,19,41,73}!
    auto pick_targets = [&](int32_t i, int32_t active_n, int32_t* out_t0, int32_t* out_t1) {
        if (active_n < kNumShips) {
            *out_t0 = (i + 1) % active_n;
            *out_t1 = (i > 0) ? (i - 1) : ((active_n > 2) ? (active_n - 1) : 0);
            return;
        }
        if (i == 3) {
            *out_t0 = 41;  // ht > 3 (hull_only)
            *out_t1 = 200; // ht > 3 (is_par)
        } else if (i == 19) {
            *out_t0 = 3;   // lt < 19 (hull_only)
            *out_t1 = 73;  // ht > 19 (hull_only)
        } else if (i == 41) {
            *out_t0 = 19;  // lt < 41 (hull_only)
            *out_t1 = 73;  // ht > 41 (hull_only)
        } else if (i == 73) {
            *out_t0 = 41;  // lt < 73 (hull_only)
            *out_t1 = 150; // ht > 73 (is_par)
        } else if (i < 20) {
            // Early steady ships aim upward (ht > i) at hull_only ships 3, 19, 41, 73!
            *out_t0 = (i < 3) ? 3 : 19;
            *out_t1 = (i & 1) ? 41 : 73;
        } else if (i < 80) {
            // Hop-1 steady ships (58 ships): aim at hull_only lt_0 in {3, 19}, AND upward at hull_only {41, 73}!
            *out_t0 = (i & 1) ? 3 : 19;
            *out_t1 = (i < 41) ? 41 : ((i < 73) ? 73 : 180);
        } else if (i < 160) {
            // Hop-2 steady ships (80 ships): aim at Hop-1 ship lt_1 in [20..39] (lt_0 < lt_1 < i) & hull_only 73!
            *out_t0 = 20 + ((i - 80) % 20);
            *out_t1 = 73;
        } else {
            // Hop-3 steady ships (96 ships): aim at Hop-2 ship lt_2 in [80..159] (lt_0 < lt_1 < lt_2 < i)!
            *out_t0 = 80 + ((i - 160) % 80);
            *out_t1 = (i + 13 < kNumShips) ? (i + 13) : 41;
        }
    };

    auto setup_t4_world = [&](int32_t active_n, bool arm_4_firers, bool arm_all_firers) {
        g_t4.reset_frame_counters();
        g_t4.active_sg_base  = active_ship_gfx.data();
        g_t4.active_ship_cnt = active_n;
        g_t4.weaps.assign(static_cast<size_t>(active_n) * 2u, std::array<uint8_t, 0xd0>{});
        *reinterpret_cast<uint64_t*>(img + s9d_rva::kVisualPrngSeedGlobal) = 0x59D4000012345678ULL;

        for (int32_t i = 0; i < active_n; ++i) {
            const size_t idx = static_cast<size_t>(i);
            const uint32_t sh = (2u << 24) | static_cast<uint32_t>(i);
            all_ship_handles[idx] = sh;

            uint8_t* s = ships[idx].data();
            std::memset(s, 0, 0x1340u);
            *reinterpret_cast<void***>(s)               = vt_true_16;
            *reinterpret_cast<uint32_t*>(s + 0x18u)     = sh;
            *reinterpret_cast<void***>(s + 0x20u)       = vt_ship_sub20;
            *reinterpret_cast<void***>(s + 0x40u)       = vt_ship_sub40;
            *reinterpret_cast<uint8_t**>(s + 0x60u)     = sys_125.data();
            *reinterpret_cast<uint32_t*>(s + 0x510u)    = (1u << 11u);
            *reinterpret_cast<void***>(s + 0x518u)      = vt_ship_sub518;
            *reinterpret_cast<uint8_t**>(s + 0x520u)    = design_obj.data();
            *reinterpret_cast<int32_t*>(s + 0xa44u)     = i & 7;
            *reinterpret_cast<uint32_t*>(s + 0xa58u)    = fh1;
            *reinterpret_cast<uint32_t*>(s + 0xaa0u)    = 125u;
            *reinterpret_cast<uint32_t*>(s + 0xac8u)    = 125u;
            *reinterpret_cast<int64_t*>(s + 0xb00u)     = 80000LL + (i % 15) * 1000LL;
            *reinterpret_cast<int64_t*>(s + 0xb30u)     = -1LL;
            *reinterpret_cast<int64_t*>(s + 0xfb8u)     = 100000LL;
            *reinterpret_cast<int32_t*>(s + 0x100cu)    = i;
            *reinterpret_cast<uint8_t**>(ship_slots.data() + idx * 16u + 8u) = s;

            auto init_ent = [](uint8_t* ent, uint8_t* mo, float x, float y, float z, double spd) {
                std::memset(ent, 0, 0x180u);
                ent[0x158u] = 1u;
                *reinterpret_cast<double*>(ent + 0xa8u) = 0.25;
                *reinterpret_cast<double*>(ent + 0xb0u) = 1.50;
                *reinterpret_cast<double*>(ent + 0xb8u) = spd;
                float* lm = reinterpret_cast<float*>(ent + 0x24u);
                lm[0] = 1.0f; lm[5] = 1.0f; lm[10] = 1.0f; lm[15] = 1.0f;
                lm[12] = x; lm[13] = y; lm[14] = z;
                if (mo != nullptr) {
                    std::memset(mo, 0, 0x80u);
                    mo[0x68u] = 1u;
                    std::memcpy(mo + 0x08u, lm, 16u * sizeof(float));
                    *reinterpret_cast<uint8_t**>(ent + 0x10u) = mo;
                }
            };

            const float hx = static_cast<float>(i) * 6.0f - 250.0f;
            const float hy = static_cast<float>(i % 5) * 2.0f;
            const float hz = static_cast<float>(i / 16) * 7.0f;

            init_ent(root_ents[idx].data(), root_meshes[idx].data(), hx, hy, hz, 1.0);
            init_ent(sec0_ents[idx].data(), sec0_meshes[idx].data(), hx + 3.0f, hy, hz, 1.25);
            init_ent(sec1_ents[idx].data(), sec1_meshes[idx].data(), hx + 6.0f, hy, hz, 1.50);
            init_ent(tur0_ents[idx].data(), nullptr, 0.0f, 1.0f, 0.0f, 1.0);
            init_ent(tur1_ents[idx].data(), nullptr, 0.0f, 1.5f, 0.0f, 1.0);

            root_children_ptrs[idx][0] = sec0_ents[idx].data();
            root_children_ptrs[idx][1] = sec1_ents[idx].data();
            *reinterpret_cast<void***>(root_ents[idx].data() + 0xf0u)  = root_children_ptrs[idx].data();
            *reinterpret_cast<int32_t*>(root_ents[idx].data() + 0xfcu) = 2;

            sec0_children_ptrs[idx][0] = tur0_ents[idx].data();
            sec0_children_ptrs[idx][1] = tur1_ents[idx].data();
            *reinterpret_cast<void***>(sec0_ents[idx].data() + 0xf0u)  = sec0_children_ptrs[idx].data();
            *reinterpret_cast<int32_t*>(sec0_ents[idx].data() + 0xfcu) = 2;

            if ((i % 4) == 0) {
                for (size_t e = 0u; e < 4u; ++e) {
                    em_objs[idx][e].fill(0u);
                    em_wraps[idx][e].fill(0u);
                    float* ewm = reinterpret_cast<float*>(em_objs[idx][e].data() + 0x08u);
                    ewm[0] = 1.0f; ewm[5] = 1.0f; ewm[10] = 1.0f; ewm[15] = 1.0f;
                    *reinterpret_cast<uint8_t**>(em_wraps[idx][e].data()) = em_objs[idx][e].data();
                    em_wraps[idx][e][0x31u] = 1u;
                    *reinterpret_cast<uint8_t**>(em_wraps[idx][e].data() + 0x20u) = sec1_meshes[idx].data();
                    *reinterpret_cast<int32_t*>(em_wraps[idx][e].data() + 0x2cu)  = 0;
                    sec1_em_ptrs[idx][e] = em_wraps[idx][e].data();
                }
                *reinterpret_cast<void***>(sec1_ents[idx].data() + 0xc8u)  = sec1_em_ptrs[idx].data();
                *reinterpret_cast<int32_t*>(sec1_ents[idx].data() + 0xd4u) = 4;
            }

            uint8_t* sec = sec_gfx_arr.data() + idx * layout462::CShipSectionGraphicsLayout::kKnownExactSize;
            std::memset(sec, 0, layout462::CShipSectionGraphicsLayout::kKnownExactSize);
            *reinterpret_cast<uint8_t**>(sec + 0x28u) = tur_gfx_arr.data() + idx * 2u * layout462::CTurretGraphicsLayout::kKnownExactSize;
            *reinterpret_cast<int32_t*>(sec + 0x34u)  = 2;
            *reinterpret_cast<int32_t*>(sec + 0x4cu)  = 2;

            uint8_t* slot = entity_slots.data() + idx * s9d_rva::kShipEntitySlotStride;
            std::memset(slot, 0, s9d_rva::kShipEntitySlotStride);
            *reinterpret_cast<uint8_t**>(slot + 0x08u) = root_ents[idx].data();
            *reinterpret_cast<uint8_t**>(slot + 0x18u) = sec;
            *reinterpret_cast<int32_t*>(slot + 0x24u)  = 1;

            uint8_t* sg = active_ship_gfx.data() + idx * s9d_rva::kShipGraphicsStride;
            std::memset(sg, 0, s9d_rva::kShipGraphicsStride);
            *reinterpret_cast<uintptr_t*>(sg)         = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
            sg[0x18u]                                 = 1u;
            sg[0x19u]                                 = 0u;
            *reinterpret_cast<uint32_t*>(sg + 0x1cu)  = sh;
            *reinterpret_cast<int32_t*>(sg + 0x24u)   = 7;
            *reinterpret_cast<int32_t*>(sg + 0x28u)   = 7;
            *reinterpret_cast<uint8_t**>(sg + 0x48u)  = slot;
            *reinterpret_cast<int32_t*>(sg + 0x54u)   = 1;
            *reinterpret_cast<float*>(sg + 0x110u)    = 0.05f * static_cast<float>(i % 13);
            *reinterpret_cast<float*>(sg + 0x118u)    = hx;
            *reinterpret_cast<float*>(sg + 0x11cu)    = hy;
            *reinterpret_cast<float*>(sg + 0x120u)    = hz;
            *reinterpret_cast<uint32_t*>(sg + 0x2d8u) = 0xFFFFFFFFu;

            uint8_t* tr = active_trails.data() + idx * s9d_rva::kTrailEffectStride;
            std::memset(tr, 0, s9d_rva::kTrailEffectStride);
            *reinterpret_cast<float*>(tr + 0xe0cu) = 0.004f;
        }

        for (int32_t i = 0; i < active_n; ++i) {
            int32_t tgt[2]{};
            pick_targets(i, active_n, &tgt[0], &tgt[1]);
            const bool fires = arm_all_firers || (arm_4_firers && is_domino_firing_ship(i));

            for (int32_t ti = 0; ti < 2; ++ti) {
                uint8_t* tur = tur_gfx_arr.data() + (static_cast<size_t>(i) * 2u + static_cast<size_t>(ti)) * layout462::CTurretGraphicsLayout::kKnownExactSize;
                std::memset(tur, 0, layout462::CTurretGraphicsLayout::kKnownExactSize);
                uint8_t* tgt_root = root_ents[static_cast<size_t>(tgt[ti])].data();
                uint8_t* tent     = (ti == 0) ? tur0_ents[static_cast<size_t>(i)].data() : tur1_ents[static_cast<size_t>(i)].data();

                *reinterpret_cast<int32_t*>(tur + 0x00u)  = i;
                *reinterpret_cast<int32_t*>(tur + 0x04u)  = tgt[ti];
                *reinterpret_cast<uint8_t**>(tur + 0x18u) = tgt_root;
                *reinterpret_cast<int32_t*>(tur + 0x20u)  = 5;
                *reinterpret_cast<int32_t*>(tur + 0x24u)  = 0;
                *reinterpret_cast<int32_t*>(tur + 0x28u)  = ti;
                *reinterpret_cast<int32_t*>(tur + 0x2cu)  = ti;
                *reinterpret_cast<int32_t*>(tur + 0x34u)  = 0;
                *reinterpret_cast<uint8_t**>(tur + 0x38u) = tent;
                *reinterpret_cast<uint8_t**>(tur + 0x40u) = tent;
                *reinterpret_cast<uint8_t**>(tur + 0x48u) = tent;
                *reinterpret_cast<float*>(tur + 0x90u)    = 0.08f * static_cast<float>((i + ti) % 9);
                *reinterpret_cast<uint8_t**>(tur + 0x98u) = tgt_root;

                auto& w = g_t4.weaps[static_cast<size_t>(i) * 2u + static_cast<size_t>(ti)];
                w.fill(0u);
                *reinterpret_cast<uint8_t**>(w.data() + 0x08u) = ships[static_cast<size_t>(tgt[ti])].data() + 0x20u;
                // Turret 0 fires new shot (weap_shots == 6 != tur_shots == 5) when armed
                *reinterpret_cast<int32_t*>(w.data() + 0x4cu)  = (fires && ti == 0) ? 6 : 5;
                w[0xc0u] = 0u;
            }
        }
        g_v22_beam_arr.init(1024);
    };

    *reinterpret_cast<uint8_t**>(ship_pool.data() + V462RefDbHdr::kSlotsOffset.bytes())    = ship_slots.data();
    *reinterpret_cast<uint32_t*>(ship_pool.data() + V462RefDbHdr::kCapacityOffset.bytes()) = 512u;
    std::vector<uint8_t> fake_gs(0x400, 0u), fake_idler(0xc00, 0u), idler_sub198(0x100, 0u);
    *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff) = all_ship_handles.data();
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff)       = 125;
    *reinterpret_cast<uint8_t**>(idler_sub198.data() + 0x80u) = g_v22_beam_arr.hdr - 0x08u;
    *reinterpret_cast<uint8_t**>(fake_idler.data() + 0x198u)  = idler_sub198.data();

    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGalObjPoolPtr)  = gal_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr)  = null_gal.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kShipPoolPtr)    = ship_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullShipPtr)    = null_ship.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kFleetPoolPtr)   = fleet_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullFleetPtr)   = null_fleet.data();

    std::vector<uint8_t> mgr(0x100, 0u);
    void** view_vt_holder = vt_true_16;
    void*  view_ctx_obj   = &view_vt_holder;
    auto fn_mgr_entry = reinterpret_cast<void(__fastcall*)(void*, float, float, void*)>(
        img + s9d_rva::kShipGraphicsMgrUpdate);

    auto bind_t4_mgr = [&](int32_t active_n) {
        *reinterpret_cast<int32_t*>(ship_pool.data() + V462RefDbHdr::kMaxIdOffset.bytes()) = active_n - 1;
        *reinterpret_cast<int32_t*>(fake_gs.data() + s9d_rva::kGameStateAllShipsSizeOff)   = active_n;
        std::memset(mgr.data(), 0, mgr.size());
        *reinterpret_cast<uint8_t**>(mgr.data() + 0x08u) = active_ship_gfx.data();
        *reinterpret_cast<int32_t*>(mgr.data() + 0x10u)  = active_n;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x14u)  = active_n;
        *reinterpret_cast<uint8_t**>(mgr.data() + 0x20u) = active_trails.data();
        *reinterpret_cast<int32_t*>(mgr.data() + 0x28u)  = active_n;
        *reinterpret_cast<int32_t*>(mgr.data() + 0x2cu)  = active_n;
    };

    // ------------------------------------------------------------------------
    // Subtest 1: 256-Ship 3-Hop lower_targets Domino Breaker + VERIFY=1 0-ULP
    //            + Twin-Universe Pure Serial vs 16-Core memcmp == 0
    // ------------------------------------------------------------------------
    setup_t4_world(kNumShips, /*arm_4_firers=*/true, /*arm_all_firers=*/false);
    bind_t4_mgr(kNumShips);
    reset_s9d_ship_par_stats_for_test();
    set_s9d_ship_par_config({true, 16u, 1u, 0ULL, 0ULL});

    for (int f = 0; f < 4; ++f) {
        for (int32_t fi : {3, 19, 41, 73}) {
            *reinterpret_cast<int32_t*>(g_t4.weaps[static_cast<size_t>(fi) * 2u].data() + 0x4cu) = 6 + f;
        }
        g_v22_beam_arr.init(1024);
        ++g_t4.world_stamp;
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    }

    const S9dShipParStats st_dom = get_s9d_ship_par_stats();
    check(st_dom.rej_turret_direct == 4u * 4u && st_dom.rej_turret_domino == 0u &&
          st_dom.par_ships_hull_only == 4u * 4u &&
          st_dom.par_ships_eligible == 4u * 252u &&
          st_dom.par_ships_serial == 4u * 4u,
          "T4 Domino Breaker: 4 firing low-index ships {3,19,41,73} routed to Stage-A hull_only (rej_turret_domino == 0, 252/252 steady 3-hop chain ships in Stage B)");
    check(st_dom.verify_frames == 4u && st_dom.verify_ships == 4u * 252u &&
          st_dom.verify_mismatches == 0u,
          "T4 Lockstep VERIFY=1: 4 consecutive 256-ship 3-hop domino battle frames passed all 6 domains with 0 mismatches (0 ULP)");
    bool exact_spawn_order = (g_t4.muzzle_spawns == 4u * 4u && g_t4.muzzle_spawn_order.size() == 16u);
    for (size_t f = 0u; exact_spawn_order && f < 4u; ++f) {
        exact_spawn_order =
            (g_t4.muzzle_spawn_order[f * 4u + 0u] == 3) &&
            (g_t4.muzzle_spawn_order[f * 4u + 1u] == 19) &&
            (g_t4.muzzle_spawn_order[f * 4u + 2u] == 41) &&
            (g_t4.muzzle_spawn_order[f * 4u + 3u] == 73);
    }
    check(exact_spawn_order,
          "T4 Lockstep VERIFY=1 Non-Destructive Ref: firing hull_only turrets executed once per frame in strict ascending order {3,19,41,73} (0 double-spawns)");

    // Twin-Universe Pure Serial (ship_par=false) vs 16-Core Parallel (ship_par=true, verify=0)
    setup_t4_world(kNumShips, /*arm_4_firers=*/true, /*arm_all_firers=*/false);
    bind_t4_mgr(kNumShips);
    set_s9d_ship_par_config({false, 0u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const std::vector<uint8_t> ser_sg  = active_ship_gfx;
    const std::vector<uint8_t> ser_tr  = active_trails;
    const std::vector<uint8_t> ser_tur = tur_gfx_arr;
    const std::vector<uint8_t> ser_bm(
        g_v22_beam_arr.storage.begin(),
        g_v22_beam_arr.storage.begin() + static_cast<size_t>(g_v22_beam_arr.size()) * layout462::SBeamRenderInstanceLayout::kKnownExactSize);
    const auto     ser_nodes   = g_t4.pose_nodes;
    const uint64_t ser_prng    = *reinterpret_cast<const uint64_t*>(img + s9d_rva::kVisualPrngSeedGlobal);
    const uint64_t ser_ens_sk  = g_t4.ensure_skips;

    setup_t4_world(kNumShips, /*arm_4_firers=*/true, /*arm_all_firers=*/false);
    bind_t4_mgr(kNumShips);
    reset_s9d_ship_par_stats_for_test();
    set_s9d_ship_par_config({true, 16u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const std::vector<uint8_t> par_bm(
        g_v22_beam_arr.storage.begin(),
        g_v22_beam_arr.storage.begin() + static_cast<size_t>(g_v22_beam_arr.size()) * layout462::SBeamRenderInstanceLayout::kKnownExactSize);
    const uint64_t par_prng   = *reinterpret_cast<const uint64_t*>(img + s9d_rva::kVisualPrngSeedGlobal);
    const uint64_t par_ens_sk = g_t4.ensure_skips;

    bool single_pose_each = true;
    for (int32_t i = 0; i < kNumShips; ++i) {
        if (g_t4.pose_calls[static_cast<size_t>(i)].load(std::memory_order_relaxed) != 1u) {
            single_pose_each = false;
            break;
        }
    }
    check(single_pose_each && par_ens_sk == ser_ens_sk && par_ens_sk == static_cast<uint64_t>(kNumShips),
          "T4 Post-Pass Hull-Only Invariant: fn_update_pose called exactly 1x per ship and ensure_skips incremented 1x per ship (0 double-increments)");
    check(ser_sg == active_ship_gfx &&
          ser_tr == active_trails &&
          ser_tur == tur_gfx_arr &&
          ser_bm == par_bm &&
          ser_prng == par_prng &&
          ser_nodes.size() == static_cast<size_t>(kNumShips * 4) &&
          ser_nodes.size() == g_t4.pose_nodes.size() &&
          std::memcmp(ser_nodes.data(), g_t4.pose_nodes.data(),
                      ser_nodes.size() * sizeof(mts::rv2::Rv2GpuPoseInput)) == 0,
          "T4 Twin-Universe Pure Serial vs 16-Core Stage-A Split: 100% byte-identical (memcmp == 0) across all 256 ships, beams, poses & visual PRNG");

    // ------------------------------------------------------------------------
    // Subtest 2: Shield-Hit Victim (hit_cnt > 0) Protection & True Domino Guard
    // ------------------------------------------------------------------------
    std::vector<uint8_t> hit_buf(s9d_rva::kShieldHitStride, 0u);
    auto arm_shield_hit_on_ship_11 = [&]() {
        setup_t4_world(kNumShips, /*arm_4_firers=*/false, /*arm_all_firers=*/false);
        bind_t4_mgr(kNumShips);
        std::memset(hit_buf.data(), 0, hit_buf.size());
        hit_buf[0] = 1u;
        *reinterpret_cast<float*>(hit_buf.data() + 0x50u) = 0.05f;
        *reinterpret_cast<float*>(hit_buf.data() + 0x58u) = 0.50f;
        uint8_t* sg11 = active_ship_gfx.data() + 11u * s9d_rva::kShipGraphicsStride;
        *reinterpret_cast<uint8_t**>(sg11 + 0x1a8u) = hit_buf.data();
        *reinterpret_cast<int32_t*>(sg11 + 0x1b0u)  = 1;
        *reinterpret_cast<int32_t*>(sg11 + 0x1b4u)  = 1; // hit_cnt == 1 -> force_serial!
        g_t4.expected_hit_old_x = *reinterpret_cast<const float*>(sg11 + 0x118u);

        // Make ship 80 aim at victim ship 11 (lt = 11 < 80), and ship 140 aim at ship 80 (lt = 80 < 140)
        uint8_t* tur80 = tur_gfx_arr.data() + (80u * 2u) * layout462::CTurretGraphicsLayout::kKnownExactSize;
        *reinterpret_cast<int32_t*>(tur80 + 0x04u)  = 11;
        *reinterpret_cast<uint8_t**>(tur80 + 0x18u) = root_ents[11].data();
        *reinterpret_cast<uint8_t**>(tur80 + 0x98u) = root_ents[11].data();
        *reinterpret_cast<uint8_t**>(g_t4.weaps[80u * 2u].data() + 0x08u) = ships[11].data() + 0x20u;

        uint8_t* tur140 = tur_gfx_arr.data() + (140u * 2u) * layout462::CTurretGraphicsLayout::kKnownExactSize;
        *reinterpret_cast<int32_t*>(tur140 + 0x04u)  = 80;
        *reinterpret_cast<uint8_t**>(tur140 + 0x18u) = root_ents[80].data();
        *reinterpret_cast<uint8_t**>(tur140 + 0x98u) = root_ents[80].data();
        *reinterpret_cast<uint8_t**>(g_t4.weaps[140u * 2u].data() + 0x08u) = ships[80].data() + 0x20u;
    };

    arm_shield_hit_on_ship_11();
    set_s9d_ship_par_config({false, 0u, 0u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const std::vector<uint8_t> hit_ser_sg = active_ship_gfx;
    const auto hit_ser_nodes = g_t4.pose_nodes;

    arm_shield_hit_on_ship_11();
    reset_s9d_ship_par_stats_for_test();
    set_s9d_ship_par_config({true, 16u, 1u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const S9dShipParStats st_hit = get_s9d_ship_par_stats();
    check(g_t4.shield_hit_called && g_t4.shield_hit_saw_exact_old_pose &&
          st_hit.par_ships_hull_only == 1u &&
          st_hit.rej_turret_direct == 0u &&
          st_hit.rej_turret_domino == 1u &&
          st_hit.par_ships_eligible == 254u &&
          st_hit.verify_mismatches == 0u &&
          hit_ser_sg == active_ship_gfx &&
          hit_ser_nodes.size() == g_t4.pose_nodes.size() &&
          std::memcmp(hit_ser_nodes.data(), g_t4.pose_nodes.data(),
                      hit_ser_nodes.size() * sizeof(mts::rv2::Rv2GpuPoseInput)) == 0,
          "T4 hit_cnt>0 Protection: victim ship 11 excluded from Stage A (shield hit read exact OLD pose), 1-hop ship 80 became hull_only (rej_turret_domino==1, breaking 2nd hop to 140!) with VERIFY=1 0 ULP");

    // ------------------------------------------------------------------------
    // Subtest 3: Turretless Fixed Weapon Mount ([tur+0x38]==nullptr, [tur+0x48]!=nullptr, [tur+0x18]==nullptr)
    // ------------------------------------------------------------------------
    setup_t4_world(kNumShips, /*arm_4_firers=*/false, /*arm_all_firers=*/false);
    bind_t4_mgr(kNumShips);
    for (int32_t i = 0; i < 32; ++i) {
        uint8_t* tur = tur_gfx_arr.data() + (static_cast<size_t>(i) * 2u) * layout462::CTurretGraphicsLayout::kKnownExactSize;
        *reinterpret_cast<int32_t*>(tur + 0x34u)  = 0;
        *reinterpret_cast<uint8_t**>(tur + 0x38u) = nullptr; // no muzzle entity!
        *reinterpret_cast<uint8_t**>(tur + 0x40u) = nullptr;
        *reinterpret_cast<uint8_t**>(tur + 0x48u) = root_ents[static_cast<size_t>(i)].data(); // non-null +0x48 fallback
        *reinterpret_cast<uint8_t**>(tur + 0x18u) = nullptr; // [tur+0x18] remains nullptr on fixed mounts (0x0152c7bc)
    }
    reset_s9d_ship_par_stats_for_test();
    set_s9d_ship_par_config({true, 16u, 1u, 0ULL, 0ULL});
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
    const S9dShipParStats st_fixed = get_s9d_ship_par_stats();
    check(st_fixed.rej_turret_direct == 0u &&
          st_fixed.rej_turret_domino == 0u &&
          st_fixed.par_ships_eligible == static_cast<uint64_t>(kNumShips) &&
          st_fixed.verify_mismatches == 0u,
          "T4 Fixed Mount Precheck (0x0152c76b..0x0152c7bc): [tur+0x38]==nullptr with [tur+0x48]!=nullptr & [tur+0x18]==nullptr stays 100% parallel eligible");

    // ------------------------------------------------------------------------
    // Subtest 4: Edge Case num_par == 0 && num_hull_only > 0 (64-ship multi-chunk & 6-ship small skirmish)
    //            + S9D SHIP_PAR SHUTDOWN Log Token Check
    // ------------------------------------------------------------------------
    for (int32_t edge_cnt : {64, 6}) {
        setup_t4_world(edge_cnt, /*arm_4_firers=*/false, /*arm_all_firers=*/true);
        bind_t4_mgr(edge_cnt);
        set_s9d_ship_par_config({false, 0u, 0u, 0ULL, 0ULL});
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        const std::vector<uint8_t> e_ser_sg(
            active_ship_gfx.begin(),
            active_ship_gfx.begin() + static_cast<size_t>(edge_cnt) * s9d_rva::kShipGraphicsStride);
        const auto e_ser_nodes = g_t4.pose_nodes;

        setup_t4_world(edge_cnt, /*arm_4_firers=*/false, /*arm_all_firers=*/true);
        bind_t4_mgr(edge_cnt);
        reset_s9d_ship_par_stats_for_test();
        set_s9d_ship_par_config({true, 16u, 1u, 0ULL, 0ULL});
        fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);
        const S9dShipParStats st_edge = get_s9d_ship_par_stats();
        const std::vector<uint8_t> e_par_sg(
            active_ship_gfx.begin(),
            active_ship_gfx.begin() + static_cast<size_t>(edge_cnt) * s9d_rva::kShipGraphicsStride);

        bool all_posed_once = true;
        for (int32_t i = 0; i < edge_cnt; ++i) {
            if (g_t4.pose_calls[static_cast<size_t>(i)].load(std::memory_order_relaxed) != 1u) {
                all_posed_once = false;
                break;
            }
        }
        check(st_edge.par_ships_eligible == 0u &&
              st_edge.par_ships_hull_only == static_cast<uint64_t>(edge_cnt) &&
              st_edge.rej_turret_direct == static_cast<uint64_t>(edge_cnt) &&
              st_edge.rej_turret_domino == 0u &&
              g_t4.stage_a_par_block_hits.load() == static_cast<uint32_t>(edge_cnt) &&
              g_t4.muzzle_spawns == static_cast<uint32_t>(edge_cnt) &&
              all_posed_once &&
              e_ser_sg == e_par_sg &&
              e_ser_nodes.size() == g_t4.pose_nodes.size() &&
              std::memcmp(e_ser_nodes.data(), g_t4.pose_nodes.data(),
                          e_ser_nodes.size() * sizeof(mts::rv2::Rv2GpuPoseInput)) == 0,
              (edge_cnt == 64)
                  ? "T4 Edge Case (num_par==0, num_hull_only==64 multi-chunk): Stage A dispatched on 16 cores with fn_b==nullptr & 0-ULP parity"
                  : "T4 Edge Case (num_par==0, num_hull_only==6 single-chunk): Stage A dispatched cleanly & 0-ULP parity");
    }

    g_t4.logs.clear();
    shutdown_s9d_sys3d_render(false);
    bool found_t4_shutdown_tokens = false;
    for (const std::string& line : g_t4.logs) {
        if (line.find("S9D SHIP_PAR SHUTDOWN") != std::string::npos &&
            line.find("hull_par_ships=6") != std::string::npos &&
            line.find("tur_dir=6 tur_dom=0") != std::string::npos) {
            found_t4_shutdown_tokens = true;
            break;
        }
    }
    check(found_t4_shutdown_tokens,
          "T4 Shutdown Log: emitted S9D SHIP_PAR SHUTDOWN with exact hull_par_ships=%llu and tur_dir=%llu tur_dom=%llu");

    set_s9d_rv2_scene_hooks(nullptr);
    set_s9d_beam_add_trampoline(nullptr);
    mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);
    VirtualFree(img, 0, MEM_RELEASE);
}

static void test_rc11g_s9d_ship_graphics_sdk_views() {
    namespace v462 = ::mts::sdk::gen::win64_v462_9281;
    using ShipGfxV  = ::mts::sdk::ShipGraphicsView<v462::CShipGraphicsLayout>;
    using MgrV      = ::mts::sdk::ShipGraphicsManagerView<v462::CShipGraphicsManagerLayout>;
    using SlotV     = ::mts::sdk::ShipGfxSlotConstView<v462::CShipGfxSlotLayout>;
    using SecV      = ::mts::sdk::ShipSectionGraphicsConstView<v462::CShipSectionGraphicsLayout>;
    using TurretV   = ::mts::sdk::TurretGraphicsConstView<v462::CTurretGraphicsLayout>;
    using WpnV      = ::mts::sdk::ShipWeaponComponentConstView<v462::CShipWeaponComponentLayout>;
    using ProjV     = ::mts::sdk::ProjectileGfxConstView<v462::CProjectileGfxLayout>;
    using AttachV   = ::mts::sdk::PdxEntityEmitterAttachmentConstView<v462::CPdxEntityEmitterAttachmentLayout>;
    using MeshV     = ::mts::sdk::PdxMeshObjectRenderView<v462::CPdxMeshObjectLayout>;
    using ShipRV    = ::mts::sdk::ShipRenderConstView<v462::CShipLayout>;
    using OrderV    = ::mts::sdk::FleetOrderConstView<v462::CFleetOrderLayout>;
    using SpatialV  = ::mts::sdk::ShipSpatialSubobjectConstView<v462::CShipSpatialSubobjectLayout>;
    using HitLocV   = ::mts::sdk::ShipHitLocatorConstView<v462::CShipHitLocatorLayout>;

    static_assert(v462::CShipGraphicsLayout::kKnownExactSize == 0x2e0u);
    static_assert(v462::CTrailEffectLayout::kKnownExactSize == 0xe50u);
    static_assert(v462::CShipGfxSlotLayout::kKnownExactSize == 40u);
    static_assert(v462::CShipSectionGraphicsLayout::kKnownExactSize == 88u);
    static_assert(v462::CTurretGraphicsLayout::kKnownExactSize == 168u);
    static_assert(v462::SBeamRenderInstanceLayout::kKnownExactSize == 72u);

    alignas(16) std::uint8_t sg_buf[v462::CShipGraphicsLayout::kKnownExactSize]{};
    const auto sg = ShipGfxV::from_raw(sg_buf);
    sg.set_cloak_alpha(0.75f);
    sg.set_dissolve_ratio(0.25f);
    sg.set_dissolve_aux(0.50f);
    const float clock_init = 1.5f;
    std::memcpy(sg_buf + v462::CShipGraphicsLayout::kAnimClockOffset.bytes(), &clock_init, sizeof(float));
    sg.add_anim_clock(0.25f);
    check(sg.anim_clock() == 1.75f && sg.dissolve_ratio() == 0.25f && !sg.has_any_aux_effect_handle(),
          "RC11-G SDK: ShipGraphicsView anim_clock/dissolve_ratio/aux_effect_handle round-trip");

    alignas(16) std::uint8_t mgr_buf[v462::CShipGraphicsManagerLayout::kMinReadableSize]{};
    const auto mgr = MgrV::from_raw(mgr_buf);
    mgr.set_timestamps_count(19);
    check(mgr.timestamps_count() == 19,
          "RC11-G SDK: ShipGraphicsManagerView timestamps_count (+0x84) round-trip");

    alignas(16) std::uint8_t slot_buf[v462::CShipGfxSlotLayout::kKnownExactSize]{};
    alignas(16) std::uint8_t sec_buf[v462::CShipSectionGraphicsLayout::kKnownExactSize]{};
    alignas(16) std::uint8_t tur_buf[v462::CTurretGraphicsLayout::kKnownExactSize]{};
    std::uint8_t* const sec_ptr = sec_buf;
    std::uint8_t* const tur_ptr = tur_buf;
    const std::int32_t one = 1, mslot = 1, wsec = 2, widx = 3;
    std::memcpy(slot_buf + v462::CShipGfxSlotLayout::kSectionsPtrOffset.bytes(), &sec_ptr, sizeof(sec_ptr));
    std::memcpy(slot_buf + v462::CShipGfxSlotLayout::kSectionsCountOffset.bytes(), &one, sizeof(one));
    std::memcpy(sec_buf + v462::CShipSectionGraphicsLayout::kTurretsPtrOffset.bytes(), &tur_ptr, sizeof(tur_ptr));
    std::memcpy(sec_buf + v462::CShipSectionGraphicsLayout::kTurretsCountOffset.bytes(), &one, sizeof(one));
    std::memcpy(tur_buf + v462::CTurretGraphicsLayout::kWeaponSecIdxOffset.bytes(), &wsec, sizeof(wsec));
    std::memcpy(tur_buf + v462::CTurretGraphicsLayout::kWeaponIdxOffset.bytes(), &widx, sizeof(widx));
    std::memcpy(tur_buf + v462::CTurretGraphicsLayout::kMuzzleSlotOffset.bytes(), &mslot, sizeof(mslot));
    void* const fake_muzzle1 = sec_buf;
    std::memcpy(tur_buf + v462::CTurretGraphicsLayout::kMuzzleEnt1Offset.bytes(), &fake_muzzle1, sizeof(fake_muzzle1));
    const auto slv = SlotV::from_raw(slot_buf);
    const auto scv = SecV::from_raw(slv.sections_ptr());
    const auto tv  = TurretV::from_raw(scv.turrets_ptr());
    check(slv.sections_count() == 1 && scv.turrets_count() == 1 &&
          tv.weapon_sec_idx() == 2 && tv.weapon_idx() == 3 &&
          tv.muzzle_slot() == 1 && tv.muzzle_entity_by_slot(1) == fake_muzzle1,
          "RC11-G SDK: ShipGfxSlotConstView -> ShipSectionGraphicsConstView -> TurretGraphicsConstView hierarchy");

    alignas(16) std::uint8_t wpn_buf[v462::CShipWeaponComponentLayout::kMinReadableSize]{};
    const std::int64_t neg_cd = -250LL;
    const std::int32_t shots = 7;
    std::memcpy(wpn_buf + v462::CShipWeaponComponentLayout::kCooldownFpOffset.bytes(), &neg_cd, sizeof(neg_cd));
    std::memcpy(wpn_buf + v462::CShipWeaponComponentLayout::kShotsFiredOffset.bytes(), &shots, sizeof(shots));
    wpn_buf[v462::CShipWeaponComponentLayout::kDisabledFlagOffset.bytes()] = 0u;
    const auto wv = WpnV::from_raw(wpn_buf);
    check(wv.cooldown_fp() == -250LL && wv.shots_fired() == 7 && wv.disabled_flag() == 0u,
          "RC11-G SDK: ShipWeaponComponentConstView signed cooldown_fp & shots_fired");

    alignas(16) std::uint8_t proj_buf[v462::CProjectileGfxLayout::kMinReadableSize]{};
    const std::int32_t ccnt = 2;
    std::memcpy(proj_buf + v462::CProjectileGfxLayout::kChargeEntityCountOffset.bytes(), &ccnt, sizeof(ccnt));
    const auto pv = ProjV::from_raw(proj_buf);
    check(pv.charge_entity_count() == 2 && !pv.has_cooldown_anim(),
          "RC11-G SDK: ProjectileGfxConstView charge_entity_count & has_cooldown_anim");

    alignas(16) std::uint8_t att_buf[v462::CPdxEntityEmitterAttachmentLayout::kMinReadableSize]{};
    const std::int32_t aidx = 4, atype = 1;
    std::memcpy(att_buf + v462::CPdxEntityEmitterAttachmentLayout::kAttachIdxOffset.bytes(), &aidx, sizeof(aidx));
    std::memcpy(att_buf + v462::CPdxEntityEmitterAttachmentLayout::kAttachTypeOffset.bytes(), &atype, sizeof(atype));
    att_buf[v462::CPdxEntityEmitterAttachmentLayout::kActiveFlagOffset.bytes()] = 1u;
    const auto atv = AttachV::from_raw(att_buf);
    check(atv.attach_idx() == 4 && atv.attach_type() == 1 && atv.active_flag() == 1u,
          "RC11-G SDK: PdxEntityEmitterAttachmentConstView (+0x00..+0x30)");

    alignas(16) std::uint8_t mesh_buf[v462::CPdxMeshObjectLayout::kMinReadableSize]{};
    const auto mv = MeshV::from_raw(mesh_buf);
    float wmat_in[16]{};
    for (int i = 0; i < 16; ++i) wmat_in[i] = static_cast<float>(i + 1);
    mv.write_world_mat16(wmat_in);
    mv.set_dirty_flags(0x03u);
    float wmat_out[16]{};
    mv.read_world_mat16(wmat_out);
    check(wmat_out[15] == 16.0f && mv.dirty_flags() == 0x03u,
          "RC11-G SDK: PdxMeshObjectRenderView world_mat (+0xc0) & dirty_flags (+0x160) round-trip");

    alignas(16) std::uint8_t ship_buf[v462::CShipLayout::kMinReadableSize]{};
    const std::int64_t tractor_neg = -1LL, cloak_val = 5000LL;
    std::memcpy(ship_buf + v462::CShipLayout::kTractorBeamSourceFpOffset.bytes(), &tractor_neg, sizeof(tractor_neg));
    std::memcpy(ship_buf + v462::CShipLayout::kCloakFpOffset.bytes(), &cloak_val, sizeof(cloak_val));
    const auto srv = ShipRV::from_raw(ship_buf);
    check(srv.tractor_beam_source_fp() == -1LL && srv.cloak_fp() == 5000LL &&
          srv.spatial_subobj_ptr() == ship_buf + v462::CShipLayout::kSpatialSubobjOffset.bytes(),
          "RC11-G SDK: ShipRenderConstView signed fixed-point tractor_beam_source_fp (+0x390) & cloak_fp (+0xa48)");

    alignas(16) std::uint8_t ord_buf[v462::CFleetOrderLayout::kMinReadableSize]{};
    const std::uint32_t otype = 0x395du;
    std::memcpy(ord_buf + v462::CFleetOrderLayout::kOrderTypeOffset.bytes(), &otype, sizeof(otype));
    const auto ov = OrderV::from_raw(ord_buf);
    check(ov.order_type() == 0x395du && ov.sub_order() == nullptr,
          "RC11-G SDK: FleetOrderConstView order_type (+0x1c) & sub_order (+0x10)");

    alignas(16) std::uint8_t sp_buf[v462::CShipSpatialSubobjectLayout::kMinReadableSize]{};
    alignas(16) std::uint8_t hl_buf[v462::CShipHitLocatorLayout::kMinReadableSize]{};
    const std::int32_t tkind = 2, sgidx = 55, ltype = 1;
    std::memcpy(sp_buf + v462::CShipSpatialSubobjectLayout::kTargetKindOffset.bytes(), &tkind, sizeof(tkind));
    std::memcpy(sp_buf + v462::CShipSpatialSubobjectLayout::kShipGfxIdxOffset.bytes(), &sgidx, sizeof(sgidx));
    std::memcpy(hl_buf + v462::CShipHitLocatorLayout::kLocTypeOffset.bytes(), &ltype, sizeof(ltype));
    const auto spv = SpatialV::from_raw(sp_buf);
    const auto hlv = HitLocV::from_raw(hl_buf);
    check(spv.target_kind() == 2 && spv.ship_gfx_idx() == 55 && hlv.loc_type() == 1,
          "RC11-G SDK: ShipSpatialSubobjectConstView & ShipHitLocatorConstView");
}

void test_rc11_sdk_view_boundaries() {
    std::array<uint8_t, 0x600> idler{};
    idler.fill(0xa5u);
    IdlerAccess::from_raw(idler.data()).set_in_midtick(1u);
    auto expected = decltype(idler){};
    expected.fill(0xa5u);
    expected[0x5d0] = 1u;
    check(idler == expected && IdlerAccess::from_const_raw(idler.data()).in_midtick() == 1u,
          "RC11: idler write touches only the midtick byte");

    std::array<uint8_t, 32> beams{};
    beams.fill(0xbau);
    BeamAccess::from_raw(beams.data()).set_count(0x1020304);
    auto want = decltype(beams){};
    want.fill(0xbau);
    const int32_t count = 0x1020304;
    std::memcpy(want.data() + 0x14, &count, sizeof(count));
    check(beams == want && BeamAccess::from_const_raw(beams.data()).count() == count,
          "RC11: beam array preserves the adjacent fields");

    using Attr = ::mts::sdk::TargetAttrConstView<layout462::STargetAttrLayout>;
    std::array<uint8_t, 64> left{};
    std::array<uint8_t, 64> right{};
    const auto attr = Attr::from_raw(left.data());
    bool ok = attr.same_damage_fields(right.data());
    for (size_t i = 0; i < right.size(); ++i) {
        right[i] = 0x80u;
        const bool in_damage_key = (i >= 0x10 && i < 0x28) || (i >= 0x38 && i < 0x3c);
        ok = ok && (attr.same_damage_fields(right.data()) == !in_damage_key);
        right[i] = 0;
    }
    check(ok, "RC11: score cache compares exactly the original 24+4 damage bytes");
}


} // namespace

int main() {
    std::printf("================================================================\n");
    std::printf("  Stage 9D Unit & PE64 Verification Suite (opt_s9d_sys3d_render)\n");
    std::printf("================================================================\n");

    test_rc11g_s9d_ship_graphics_sdk_views();
    test_rc11_sdk_view_boundaries();
    test_live_pe64_signatures();
    test_subtick_dedup_state_machine();
    test_live_midtick_api_and_lifecycle();
    test_dying_trail_compaction_equivalence();
    test_shield_hit_compaction_equivalence();
    test_timestamp_window_compaction();
    test_win64_xmm_float_and_stack5_detour_abi();
    test_live_4_detour_battle_simulation();
    test_phase3h_galobj_handle_views();
    test_v22_ship_par_16core_lockstep_and_beam_order();
    test_t4_stage_a_hull_split_domino_breaker();

    const int passed = g_pass.load();
    const int failed = g_fail.load();
    std::printf("================================================================\n");
    std::printf("  Result: %d passed, %d failed\n", passed, failed);
    std::printf("================================================================\n");
    return (failed == 0) ? 0 : 1;
}
