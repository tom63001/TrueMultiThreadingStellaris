#pragma once

#include "../mt_module.h"
#include "../probe.h"

#include <cstddef>

#ifdef MTS_ENABLE_V314_MODULES
#  ifndef MTS_ENABLE_V314_ALLOCATOR
#    define MTS_ENABLE_V314_ALLOCATOR 1
#  endif
#  ifndef MTS_ENABLE_V314_FASTMATH
#    define MTS_ENABLE_V314_FASTMATH 1
#  endif
#  ifndef MTS_ENABLE_V314_DISTMATRIX
#    define MTS_ENABLE_V314_DISTMATRIX 1
#  endif
#  ifndef MTS_ENABLE_V314_SCHEDULER
#    define MTS_ENABLE_V314_SCHEDULER 1
#  endif
#  ifndef MTS_ENABLE_V314_AI
#    define MTS_ENABLE_V314_AI 1
#  endif
#  ifndef MTS_ENABLE_V314_DAILY
#    define MTS_ENABLE_V314_DAILY 1
#  endif
#  ifndef MTS_ENABLE_V314_MICRO
#    define MTS_ENABLE_V314_MICRO 1
#  endif
#  ifndef MTS_ENABLE_V314_POPS_TRADE
#    define MTS_ENABLE_V314_POPS_TRADE 1
#  endif
#  ifndef MTS_ENABLE_V314_S6_RENDER
#    define MTS_ENABLE_V314_S6_RENDER 1
#  endif
#  ifndef MTS_ENABLE_V314_E11_DYNFLAG_SHORTSTR
#    define MTS_ENABLE_V314_E11_DYNFLAG_SHORTSTR 1
#  endif
#endif

#if defined(MTS_ENABLE_V314_RENDER) && !defined(MTS_ENABLE_V314_S6_RENDER)
#  define MTS_ENABLE_V314_S6_RENDER 1
#endif

namespace mts::v314 {

// ============================================================================
// Stellaris Circinus v3.14.1592653 (b9c5) Optimization Module Entry Points
// ============================================================================

OptModuleResult init_opt_allocator(const MtContext& ctx);
void            shutdown_opt_allocator(bool process_terminating);
void            append_opt_allocator_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_fastmath(const MtContext& ctx);
void            shutdown_opt_fastmath(bool process_terminating);
void            append_opt_fastmath_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_distmatrix(const MtContext& ctx);
void            shutdown_opt_distmatrix(bool process_terminating);
void            append_opt_distmatrix_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_scheduler(const MtContext& ctx);
void            shutdown_opt_scheduler(bool process_terminating);
void            append_opt_scheduler_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_ai(const MtContext& ctx);
void            shutdown_opt_ai(bool process_terminating);
void            append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_daily(const MtContext& ctx);
void            shutdown_opt_daily(bool process_terminating);
void            append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_micro(const MtContext& ctx);
void            shutdown_opt_micro(bool process_terminating);
void            append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_pops_trade(const MtContext& ctx);
void            shutdown_opt_pops_trade(bool process_terminating);
void            append_opt_pops_trade_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_s6_render(const MtContext& ctx);
void            shutdown_opt_s6_render(bool process_terminating);
void            append_opt_s6_render_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_opt_v314_e11_dynflag_shortstr(const MtContext& ctx) noexcept;
void            shutdown_opt_v314_e11_dynflag_shortstr(bool process_terminating) noexcept;
void            append_opt_v314_e11_dynflag_shortstr_json(char* buf, size_t buf_cap, size_t* pos) noexcept;

// ============================================================================
// Runtime Dispatch & Probe Table Accessors
// ============================================================================

void init_all(const MtContext& ctx, const ProbeConfig& cfg);
void shutdown_all(bool process_terminating);
const HookSpec* get_probe_hooks(size_t* out_count) noexcept;

} // namespace mts::v314
