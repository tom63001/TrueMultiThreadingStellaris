// Standalone C++20 Clang LibTooling + clang::CFG semantic extractor for Phase 1.5.
// Compiled with -fno-rtti -fno-exceptions (/GR- /EHs-c- _HAS_EXCEPTIONS=0).

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/DeclTemplate.h"
#include "clang/AST/Expr.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/ParentMapContext.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/AST/Stmt.h"
#include "clang/AST/Type.h"
#include "clang/Analysis/Analyses/ExprMutationAnalyzer.h"
#include "clang/Analysis/CFG.h"
#include "clang/Basic/Diagnostic.h"
#include "clang/Basic/SourceLocation.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Basic/TargetInfo.h"
#include "clang/Basic/Version.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Lex/Lexer.h"
#include "clang/Tooling/CompilationDatabase.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Process.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#if defined(_MSC_VER)
// Official LLVM 22.1.8 Windows release archives are built with MSVC 14.42+,
// referencing vectorized STL helpers in newer libcpmt.lib. Provide COFF weak
// /alternatename fallbacks so both newer MSVC (uses native libcpmt strong
// symbols) and older VS 2022 toolsets (14.30-14.41) link cleanly.
extern "C" __declspec(dllimport) void __stdcall Sleep(unsigned long dwMilliseconds);

extern "C" {

uint8_t *_mts_fb_std_remove_1(uint8_t *First, uint8_t *Last, uint8_t Val) noexcept {
  uint8_t *Out = First;
  for (uint8_t *It = First; It != Last; ++It) {
    if (*It != Val)
      *Out++ = *It;
  }
  return Out;
}
#pragma comment(linker, "/alternatename:__std_remove_1=_mts_fb_std_remove_1")

uint64_t *_mts_fb_std_remove_8(uint64_t *First, uint64_t *Last, uint64_t Val) noexcept {
  uint64_t *Out = First;
  for (uint64_t *It = First; It != Last; ++It) {
    if (*It != Val)
      *Out++ = *It;
  }
  return Out;
}
#pragma comment(linker, "/alternatename:__std_remove_8=_mts_fb_std_remove_8")

const uint8_t *_mts_fb_std_search_1(const uint8_t *First1, const uint8_t *Last1,
                                    const uint8_t *First2, size_t Count2) noexcept {
  if (Count2 == 0)
    return First1;
  const size_t Len1 = static_cast<size_t>(Last1 - First1);
  if (Len1 < Count2)
    return Last1;
  const uint8_t *Limit = First1 + (Len1 - Count2);
  for (const uint8_t *P = First1; P <= Limit; ++P) {
    if (*P == *First2 && std::memcmp(P, First2, Count2) == 0)
      return P;
  }
  return Last1;
}
#pragma comment(linker, "/alternatename:__std_search_1=_mts_fb_std_search_1")

const uint8_t *_mts_fb_std_find_end_1(const uint8_t *First1, const uint8_t *Last1,
                                      const uint8_t *First2, size_t Count2) noexcept {
  if (Count2 == 0)
    return Last1;
  const size_t Len1 = static_cast<size_t>(Last1 - First1);
  if (Len1 < Count2)
    return Last1;
  for (const uint8_t *P = First1 + (Len1 - Count2);; --P) {
    if (*P == *First2 && std::memcmp(P, First2, Count2) == 0)
      return P;
    if (P == First1)
      break;
  }
  return Last1;
}
#pragma comment(linker, "/alternatename:__std_find_end_1=_mts_fb_std_find_end_1")

const uint8_t *_mts_fb_std_find_last_trivial_1(const uint8_t *First,
                                               const uint8_t *Last,
                                               uint8_t Val) noexcept {
  const uint8_t *Cur = Last;
  while (Cur != First) {
    --Cur;
    if (*Cur == Val)
      return Cur;
  }
  return Last;
}
#pragma comment(linker, "/alternatename:__std_find_last_trivial_1=_mts_fb_std_find_last_trivial_1")

int32_t _mts_fb_std_max_4i(const int32_t *First, const int32_t *Last) noexcept {
  int32_t Best = *First;
  for (const int32_t *P = First + 1; P < Last; ++P) {
    if (*P > Best)
      Best = *P;
  }
  return Best;
}
#pragma comment(linker, "/alternatename:__std_max_4i=_mts_fb_std_max_4i")

uint32_t _mts_fb_std_max_4u(const uint32_t *First, const uint32_t *Last) noexcept {
  uint32_t Best = *First;
  for (const uint32_t *P = First + 1; P < Last; ++P) {
    if (*P > Best)
      Best = *P;
  }
  return Best;
}
#pragma comment(linker, "/alternatename:__std_max_4u=_mts_fb_std_max_4u")

const void *_mts_fb_std_max_element_1(const void *First, const void *Last,
                                      bool IsSigned) noexcept {
  if (First == Last)
    return Last;
  if (IsSigned) {
    const auto *B = static_cast<const int8_t *>(First);
    const auto *E = static_cast<const int8_t *>(Last);
    const int8_t *Best = B;
    for (const int8_t *P = B + 1; P < E; ++P)
      if (*P > *Best)
        Best = P;
    return Best;
  }
  const auto *B = static_cast<const uint8_t *>(First);
  const auto *E = static_cast<const uint8_t *>(Last);
  const uint8_t *Best = B;
  for (const uint8_t *P = B + 1; P < E; ++P)
    if (*P > *Best)
      Best = P;
  return Best;
}
#pragma comment(linker, "/alternatename:__std_max_element_1=_mts_fb_std_max_element_1")

const void *_mts_fb_std_max_element_8(const void *First, const void *Last,
                                      bool IsSigned) noexcept {
  if (First == Last)
    return Last;
  if (IsSigned) {
    const auto *B = static_cast<const int64_t *>(First);
    const auto *E = static_cast<const int64_t *>(Last);
    const int64_t *Best = B;
    for (const int64_t *P = B + 1; P < E; ++P)
      if (*P > *Best)
        Best = P;
    return Best;
  }
  const auto *B = static_cast<const uint64_t *>(First);
  const auto *E = static_cast<const uint64_t *>(Last);
  const uint64_t *Best = B;
  for (const uint64_t *P = B + 1; P < E; ++P)
    if (*P > *Best)
      Best = P;
  return Best;
}
#pragma comment(linker, "/alternatename:__std_max_element_8=_mts_fb_std_max_element_8")

size_t _mts_fb_std_mismatch_1(const uint8_t *First1, const uint8_t *First2,
                              size_t Count) noexcept {
  for (size_t I = 0; I < Count; ++I) {
    if (First1[I] != First2[I])
      return I;
  }
  return Count;
}
#pragma comment(linker, "/alternatename:__std_mismatch_1=_mts_fb_std_mismatch_1")

size_t _mts_fb_std_mismatch_8(const uint64_t *First1, const uint64_t *First2,
                              size_t Count) noexcept {
  for (size_t I = 0; I < Count; ++I) {
    if (First1[I] != First2[I])
      return I;
  }
  return Count;
}
#pragma comment(linker, "/alternatename:__std_mismatch_8=_mts_fb_std_mismatch_8")

void _mts_fb_std_replace_8(uint64_t *First, uint64_t *Last, uint64_t OldVal,
                           uint64_t NewVal) noexcept {
  for (uint64_t *P = First; P < Last; ++P) {
    if (*P == OldVal)
      *P = NewVal;
  }
}
#pragma comment(linker, "/alternatename:__std_replace_8=_mts_fb_std_replace_8")

size_t _mts_fb_std_find_first_of_trivial_pos_1(const uint8_t *Haystack,
                                               size_t HaystackLen,
                                               const uint8_t *Needle,
                                               size_t NeedleLen) noexcept {
  if (NeedleLen == 0)
    return static_cast<size_t>(-1);
  for (size_t I = 0; I < HaystackLen; ++I) {
    const uint8_t C = Haystack[I];
    if (std::memchr(Needle, C, NeedleLen) != nullptr)
      return I;
  }
  return static_cast<size_t>(-1);
}
#pragma comment(linker, "/alternatename:__std_find_first_of_trivial_pos_1=_mts_fb_std_find_first_of_trivial_pos_1")

void _mts_fb_Thrd_sleep_for(unsigned long Ms) noexcept { ::Sleep(Ms); }
#pragma comment(linker, "/alternatename:_Thrd_sleep_for=_mts_fb_Thrd_sleep_for")

} // extern "C"

#if _MSC_VER < 1938
// VS 2022 17.8+ (_MSC_VER >= 1938, used to build official LLVM 22.1.8 binaries)
// switched std::mutex and std::condition_variable to zero-initialized constexpr
// Win32 SRWLOCK / CONDITION_VARIABLE at offset +8, whereas older libcpmt.lib
// (< 1938) dereferences a vtable pointer at offset +8. Provide the VS 17.8+
// SRWLOCK/CONDITION_VARIABLE ABI when linking with toolsets older than 1938.
#include <xthreads.h>
#include <xtimec.h>

struct _MtsRtlSrwLock {
  void *Ptr;
};
struct _MtsRtlCondVar {
  void *Ptr;
};

struct _MtsMtxImp {
  int Type;
  int Pad;
  _MtsRtlSrwLock Srw;
  void *Reserved[7];
  long ThreadId;
  int Count;
};
static_assert(sizeof(_MtsMtxImp) == 80, "MSVC x64 _Mtx_internal_imp_t is 80B");

struct _MtsCndImp {
  uintptr_t Pad0;
  _MtsRtlCondVar Cv;
  void *Reserved[7];
};
static_assert(sizeof(_MtsCndImp) == 72, "MSVC x64 _Cnd_internal_imp_t is 72B");

extern "C" {
__declspec(dllimport) unsigned long __stdcall GetCurrentThreadId(void);
__declspec(dllimport) void __stdcall AcquireSRWLockExclusive(_MtsRtlSrwLock *);
__declspec(dllimport) unsigned char __stdcall TryAcquireSRWLockExclusive(
    _MtsRtlSrwLock *);
__declspec(dllimport) void __stdcall ReleaseSRWLockExclusive(_MtsRtlSrwLock *);
__declspec(dllimport) void __stdcall WakeConditionVariable(_MtsRtlCondVar *);
__declspec(dllimport) void __stdcall WakeAllConditionVariable(_MtsRtlCondVar *);
__declspec(dllimport) int __stdcall SleepConditionVariableSRW(
    _MtsRtlCondVar *, _MtsRtlSrwLock *, unsigned long, unsigned long);

void __cdecl _Thrd_abort(const char *Msg) {
  if (Msg)
    std::fputs(Msg, stderr);
  std::abort();
}

void __cdecl _Mtx_init_in_situ(_Mtx_t Raw, int Type) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  std::memset(Mtx, 0, sizeof(_MtsMtxImp));
  Mtx->Type = Type;
  Mtx->ThreadId = -1;
  Mtx->Count = 0;
}

void __cdecl _Mtx_destroy_in_situ(_Mtx_t) {}

int __cdecl _Mtx_init(_Mtx_t *OutMtx, int Type) {
  if (!OutMtx)
    return _Thrd_error;
  auto *M = reinterpret_cast<_Mtx_t>(std::calloc(1, sizeof(_MtsMtxImp)));
  if (!M)
    return _Thrd_nomem;
  _Mtx_init_in_situ(M, Type);
  *OutMtx = M;
  return _Thrd_success;
}

void __cdecl _Mtx_destroy(_Mtx_t Raw) { std::free(Raw); }

int __cdecl _Mtx_current_owns(_Mtx_t Raw) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  return (Mtx->Count != 0) &&
         (Mtx->ThreadId == static_cast<long>(::GetCurrentThreadId()));
}

int __cdecl _Mtx_lock(_Mtx_t Raw) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  const long Tid = static_cast<long>(::GetCurrentThreadId());
  if ((Mtx->Type & ~_Mtx_recursive) == _Mtx_plain) {
    if (Mtx->ThreadId != Tid) {
      ::AcquireSRWLockExclusive(&Mtx->Srw);
      Mtx->ThreadId = Tid;
    }
    ++Mtx->Count;
    return _Thrd_success;
  }
  if (Mtx->ThreadId == Tid && Mtx->Count > 0) {
    if ((Mtx->Type & _Mtx_recursive) == 0)
      return _Thrd_busy;
    ++Mtx->Count;
    return _Thrd_success;
  }
  ::AcquireSRWLockExclusive(&Mtx->Srw);
  Mtx->ThreadId = Tid;
  Mtx->Count = 1;
  return _Thrd_success;
}

int __cdecl _Mtx_trylock(_Mtx_t Raw) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  const long Tid = static_cast<long>(::GetCurrentThreadId());
  if (Mtx->ThreadId == Tid && Mtx->Count > 0) {
    if ((Mtx->Type & _Mtx_recursive) == 0)
      return _Thrd_busy;
    ++Mtx->Count;
    return _Thrd_success;
  }
  if (::TryAcquireSRWLockExclusive(&Mtx->Srw) == 0)
    return _Thrd_busy;
  Mtx->ThreadId = Tid;
  Mtx->Count = 1;
  return _Thrd_success;
}

int __cdecl _Mtx_timedlock(_Mtx_t Raw, const xtime *Target) {
  if (!Target)
    return _Mtx_lock(Raw);
  for (;;) {
    if (_Mtx_trylock(Raw) == _Thrd_success)
      return _Thrd_success;
    xtime Now{};
    xtime_get(&Now, TIME_UTC);
    const long DiffMs = _Xtime_diff_to_millis2(Target, &Now);
    if (DiffMs <= 0)
      return _Thrd_timedout;
    ::Sleep(1);
  }
}

int __cdecl _Mtx_unlock(_Mtx_t Raw) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  if (--Mtx->Count == 0) {
    Mtx->ThreadId = -1;
    ::ReleaseSRWLockExclusive(&Mtx->Srw);
  }
  return _Thrd_success;
}

void __cdecl _Mtx_clear_owner(_Mtx_t Raw) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  Mtx->ThreadId = -1;
  --Mtx->Count;
}

void __cdecl _Mtx_reset_owner(_Mtx_t Raw) {
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(Raw);
  Mtx->ThreadId = static_cast<long>(::GetCurrentThreadId());
  ++Mtx->Count;
}

void *__cdecl _Mtx_getconcrtcs(_Mtx_t Raw) {
  return &reinterpret_cast<_MtsMtxImp *>(Raw)->Srw;
}

void __cdecl _Cnd_init_in_situ(_Cnd_t Raw) {
  std::memset(Raw, 0, sizeof(_MtsCndImp));
}

void __cdecl _Cnd_destroy_in_situ(_Cnd_t) {}

int __cdecl _Cnd_init(_Cnd_t *OutCnd) {
  if (!OutCnd)
    return _Thrd_error;
  auto *C = reinterpret_cast<_Cnd_t>(std::calloc(1, sizeof(_MtsCndImp)));
  if (!C)
    return _Thrd_nomem;
  *OutCnd = C;
  return _Thrd_success;
}

void __cdecl _Cnd_destroy(_Cnd_t Raw) { std::free(Raw); }

int __cdecl _Cnd_signal(_Cnd_t Raw) {
  ::WakeConditionVariable(&reinterpret_cast<_MtsCndImp *>(Raw)->Cv);
  return _Thrd_success;
}

int __cdecl _Cnd_broadcast(_Cnd_t Raw) {
  ::WakeAllConditionVariable(&reinterpret_cast<_MtsCndImp *>(Raw)->Cv);
  return _Thrd_success;
}

int __cdecl _Cnd_wait(_Cnd_t RawCnd, _Mtx_t RawMtx) {
  auto *Cnd = reinterpret_cast<_MtsCndImp *>(RawCnd);
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(RawMtx);
  _Mtx_clear_owner(RawMtx);
  ::SleepConditionVariableSRW(&Cnd->Cv, &Mtx->Srw, 0xFFFFFFFFUL, 0);
  _Mtx_reset_owner(RawMtx);
  return _Thrd_success;
}

int __cdecl _Cnd_timedwait(_Cnd_t RawCnd, _Mtx_t RawMtx, const xtime *Target) {
  if (!Target)
    return _Cnd_wait(RawCnd, RawMtx);
  auto *Cnd = reinterpret_cast<_MtsCndImp *>(RawCnd);
  auto *Mtx = reinterpret_cast<_MtsMtxImp *>(RawMtx);
  xtime Now{};
  xtime_get(&Now, TIME_UTC);
  const long Ms = _Xtime_diff_to_millis2(Target, &Now);
  const unsigned long Timeout = Ms > 0 ? static_cast<unsigned long>(Ms) : 0UL;
  _Mtx_clear_owner(RawMtx);
  const int Ok = ::SleepConditionVariableSRW(&Cnd->Cv, &Mtx->Srw, Timeout, 0);
  _Mtx_reset_owner(RawMtx);
  return Ok != 0 ? _Thrd_success : _Thrd_timedout;
}
} // extern "C"
#endif // _MSC_VER < 1938
#endif

namespace {

constexpr uint64_t kMachoTextVmAddr = 0x100000000ULL;
constexpr uint64_t kMaxValidRva = 0x04000000ULL;
constexpr uint64_t kMinValidCodeRva = 0x00001000ULL;

struct CliOptions {
  std::string CompileCommandsPath;
  std::string RepoRoot;
  std::string JsonOutPath;
  std::string ResourceDir;
  std::string TargetFilter;
  std::string InterfaceModule;
  std::vector<std::string> SourceFilters;
  bool PrintVersion = false;
};

std::string toLowerAscii(llvm::StringRef S) {
  std::string Out = S.str();
  for (char &C : Out)
    C = static_cast<char>(std::tolower(static_cast<unsigned char>(C)));
  return Out;
}

std::string normalizePosixPath(llvm::StringRef Raw) {
  llvm::SmallString<256> Buf(Raw);
  llvm::sys::path::remove_dots(Buf, true, llvm::sys::path::Style::posix);
  std::string S(Buf.str());
  std::replace(S.begin(), S.end(), '\\', '/');
  while (S.size() > 1 && S.back() == '/') {
    if (S.size() == 3 && S[1] == ':')
      break;
    S.pop_back();
  }
  return S;
}

std::string makeAbsNormalized(llvm::StringRef PathStr,
                              llvm::StringRef BaseDir = "") {
  llvm::SmallString<256> P(PathStr);
  if (!llvm::sys::path::is_absolute(P)) {
    if (!BaseDir.empty()) {
      llvm::SmallString<256> B(BaseDir);
      llvm::sys::path::append(B, PathStr);
      P = B;
    } else {
      llvm::sys::fs::make_absolute(P);
    }
  }
  return normalizePosixPath(P);
}

bool pathStartsWithPrefix(llvm::StringRef Full, llvm::StringRef Prefix) {
  if (Prefix.empty() || Full.size() < Prefix.size())
    return false;
#if defined(_WIN32)
  if (!Full.take_front(Prefix.size()).equals_insensitive(Prefix))
    return false;
#else
  if (!Full.starts_with(Prefix))
    return false;
#endif
  return Full.size() == Prefix.size() || Full[Prefix.size()] == '/';
}

// Guarantee zero personal/machine absolute paths ever appear in JSON output.
std::string sanitizeToRepoRel(llvm::StringRef RawPath,
                              llvm::StringRef NormRepoRoot,
                              llvm::StringRef NormCdbRoot) {
  if (RawPath.empty())
    return "";
  std::string Norm = normalizePosixPath(RawPath);
  if (!NormRepoRoot.empty() && pathStartsWithPrefix(Norm, NormRepoRoot)) {
    if (Norm.size() == NormRepoRoot.size())
      return ".";
    return Norm.substr(NormRepoRoot.size() + 1);
  }
  if (!NormCdbRoot.empty() && pathStartsWithPrefix(Norm, NormCdbRoot)) {
    if (Norm.size() == NormCdbRoot.size())
      return ".";
    return Norm.substr(NormCdbRoot.size() + 1);
  }
  for (const char *Anchor : {"/mt/", "/build/", "/third_party/", "/.github/"}) {
    size_t Pos = toLowerAscii(Norm).find(Anchor);
    if (Pos != std::string::npos)
      return Norm.substr(Pos + 1);
  }
  if (!llvm::sys::path::is_absolute(Norm) &&
      !(Norm.size() >= 2 && Norm[1] == ':')) {
    while (Norm.rfind("./", 0) == 0)
      Norm.erase(0, 2);
    return Norm;
  }
  return std::string("<external>/") +
         llvm::sys::path::filename(Norm, llvm::sys::path::Style::posix).str();
}

std::string canonicalizeTargetFilter(llvm::StringRef Raw) {
  std::string L = toLowerAscii(Raw.trim());
  if (L == "4.6.2" || L == "v462" || L == "win64_v462_9281")
    return "win64_v462_9281";
  if (L == "3.14" || L == "v314" || L == "win64_v314_b9c5")
    return "win64_v314_b9c5";
  if (L == "macos" || L == "macos-arm64" || L == "macos_arm64" ||
      L == "macos_arm64_v462_9281")
    return "macos_arm64_v462_9281";
  return Raw.str();
}

std::string formatHex(int64_t Val) {
  if (Val < 0) {
    std::string H = llvm::utohexstr(static_cast<uint64_t>(-Val), /*LowerCase=*/true);
    return std::string("-0x") + H;
  }
  return std::string("0x") +
         llvm::utohexstr(static_cast<uint64_t>(Val), /*LowerCase=*/true);
}

std::string formatRvaHex(uint64_t Val) {
  std::string H = llvm::utohexstr(Val, /*LowerCase=*/true);
  if (H.size() < 8)
    H.insert(0, 8 - H.size(), '0');
  return std::string("0x") + H;
}

std::string bytesToHex(const std::vector<uint8_t> &Bytes) {
  static const char Hex[] = "0123456789abcdef";
  std::string Out;
  Out.reserve(Bytes.size() * 2);
  for (uint8_t B : Bytes) {
    Out.push_back(Hex[(B >> 4) & 0xF]);
    Out.push_back(Hex[B & 0xF]);
  }
  return Out;
}

std::string discoverResourceDir(const CliOptions &Opts, const char *Argv0) {
  auto hasBuiltinHeaders = [](llvm::StringRef Dir) -> bool {
    if (Dir.empty())
      return false;
    llvm::SmallString<256> Probe(Dir);
    llvm::sys::path::append(Probe, "include", "stddef.h");
    return llvm::sys::fs::exists(Probe);
  };

  if (!Opts.ResourceDir.empty())
    return normalizePosixPath(Opts.ResourceDir);

  if (auto EnvRes = llvm::sys::Process::GetEnv("MTS_CLANG_RESOURCE_DIR")) {
    if (hasBuiltinHeaders(*EnvRes))
      return normalizePosixPath(*EnvRes);
  }
  if (auto EnvLlvm = llvm::sys::Process::GetEnv("MTS_LLVM_DIR")) {
    llvm::SmallString<256> Cand(*EnvLlvm);
    llvm::sys::path::append(Cand, "lib", "clang", CLANG_VERSION_MAJOR_STRING);
    if (hasBuiltinHeaders(Cand))
      return normalizePosixPath(Cand);
  }

  std::string MainExe = llvm::sys::fs::getMainExecutable(
      Argv0, reinterpret_cast<void *>(&discoverResourceDir));
  if (!MainExe.empty()) {
    llvm::SmallString<256> ExeDir(MainExe);
    llvm::sys::path::remove_filename(ExeDir);

    llvm::SmallString<256> LocalRes(ExeDir);
    llvm::sys::path::append(LocalRes, "clang-resource");
    if (hasBuiltinHeaders(LocalRes))
      return normalizePosixPath(LocalRes);

    llvm::SmallString<256> PrefixRes(ExeDir);
    llvm::sys::path::append(PrefixRes, "..", "lib", "clang",
                            CLANG_VERSION_MAJOR_STRING);
    if (hasBuiltinHeaders(PrefixRes))
      return normalizePosixPath(PrefixRes);
  }
  return "";
}

struct RawCdbEntry {
  std::string Directory;
  std::string File;
  std::vector<std::string> Args;
  std::string Output;
};

void tokenizeCommandString(llvm::StringRef Cmd, bool WindowsSyntax,
                           std::vector<std::string> &OutArgs) {
  llvm::BumpPtrAllocator Alloc;
  llvm::StringSaver Saver(Alloc);
  llvm::SmallVector<const char *, 32> Tokens;
  if (WindowsSyntax)
    llvm::cl::TokenizeWindowsCommandLine(Cmd, Saver, Tokens);
  else
    llvm::cl::TokenizeGNUCommandLine(Cmd, Saver, Tokens);
  OutArgs.clear();
  OutArgs.reserve(Tokens.size());
  for (const char *T : Tokens)
    if (T)
      OutArgs.emplace_back(T);
}

bool isClDriverExe(llvm::StringRef Arg0) {
  std::string Base = toLowerAscii(
      llvm::sys::path::filename(Arg0, llvm::sys::path::Style::posix));
  size_t Slash = Base.find_last_of("\\/");
  if (Slash != std::string::npos)
    Base = Base.substr(Slash + 1);
  return Base == "cl" || Base == "cl.exe" || Base == "clang-cl" ||
         Base == "clang-cl.exe";
}

bool isAssemblerExe(llvm::StringRef Arg0) {
  std::string Base = toLowerAscii(
      llvm::sys::path::filename(Arg0, llvm::sys::path::Style::posix));
  size_t Slash = Base.find_last_of("\\/");
  if (Slash != std::string::npos)
    Base = Base.substr(Slash + 1);
  return Base == "ml64" || Base == "ml64.exe" || Base == "ml" ||
         Base == "ml.exe" || Base == "armasm64.exe";
}

std::vector<std::string>
adaptCompileArgs(const std::vector<std::string> &OrigArgs,
                 llvm::StringRef ResourceDir, llvm::StringRef RemapFromRoot,
                 llvm::StringRef RemapToRoot, llvm::StringRef ActualSourceFile) {
  auto remapToken = [&](const std::string &Tok) -> std::string {
    if (RemapFromRoot.empty() || RemapToRoot.empty() ||
        RemapFromRoot == RemapToRoot)
      return Tok;
    std::string NormTok = Tok;
    std::replace(NormTok.begin(), NormTok.end(), '\\', '/');
    auto tryPrefix = [&](llvm::StringRef FlagPrefix) -> std::optional<std::string> {
      if (!llvm::StringRef(NormTok).starts_with(FlagPrefix))
        return std::nullopt;
      std::string Rest = NormTok.substr(FlagPrefix.size());
      std::string CleanRest = normalizePosixPath(Rest);
      if (pathStartsWithPrefix(CleanRest, RemapFromRoot)) {
        std::string Candidate =
            std::string(RemapToRoot) + CleanRest.substr(RemapFromRoot.size());
        if (llvm::sys::fs::exists(Candidate))
          return std::string(FlagPrefix) + Candidate;
      }
      return std::nullopt;
    };
    if (auto R = tryPrefix("-I"))
      return *R;
    if (auto R = tryPrefix("/I"))
      return *R;
    if (auto R = tryPrefix("-isystem"))
      return *R;
    std::string CleanTok = normalizePosixPath(NormTok);
    if (pathStartsWithPrefix(CleanTok, RemapFromRoot)) {
      std::string Candidate =
          std::string(RemapToRoot) + CleanTok.substr(RemapFromRoot.size());
      if (llvm::sys::fs::exists(Candidate))
        return Candidate;
    }
    return Tok;
  };

  if (OrigArgs.empty())
    return {};

  const bool IsCl = isClDriverExe(OrigArgs[0]);
  std::vector<std::string> Adapted;
  Adapted.reserve(OrigArgs.size() + 8);
  Adapted.push_back(OrigArgs[0]);
  if (IsCl) {
    Adapted.push_back("--driver-mode=cl");
    Adapted.push_back("-Wno-c++11-narrowing");
    Adapted.push_back("/FI__mts_clang_msvc_compat.h");
  }
  if (!ResourceDir.empty())
    Adapted.push_back(std::string("-resource-dir=") + ResourceDir.str());
  Adapted.push_back("-Wno-unused-command-line-argument");
  Adapted.push_back("-w");

  for (size_t I = 1; I < OrigArgs.size(); ++I) {
    const std::string &A = OrigArgs[I];
    llvm::StringRef Ref(A);
    if (IsCl) {
      if (Ref == "/Fo" || Ref == "-Fo" || Ref == "/Fd" || Ref == "-Fd" ||
          Ref == "/Fe" || Ref == "-Fe" || Ref == "/Fp" || Ref == "-Fp") {
        if (I + 1 < OrigArgs.size())
          ++I;
        continue;
      }
      if (Ref.starts_with("/Fo") || Ref.starts_with("-Fo") ||
          Ref.starts_with("/Fd") || Ref.starts_with("-Fd") ||
          Ref.starts_with("/Fe") || Ref.starts_with("-Fe") ||
          Ref.starts_with("/Fp") || Ref.starts_with("-Fp") ||
          Ref.starts_with("/Yc") || Ref.starts_with("/Yu") ||
          Ref == "/FS" || Ref == "-FS" || Ref == "/MP" ||
          Ref.starts_with("/MP") || Ref == "/ZI" || Ref == "/Zi" ||
          Ref == "/Z7" || Ref == "/GL" || Ref == "/WX" || Ref == "-WX") {
        continue;
      }
    } else {
      if (Ref == "-o" || Ref == "-MF" || Ref == "-MT" || Ref == "-MQ") {
        if (I + 1 < OrigArgs.size())
          ++I;
        continue;
      }
      if (Ref.starts_with("-o") && Ref.size() > 2 && Ref != "-O0" &&
          Ref != "-O1" && Ref != "-O2" && Ref != "-O3" && Ref != "-Os" &&
          Ref != "-Oz") {
        continue;
      }
      if (Ref == "-MD" || Ref == "-MMD" || Ref == "-MP" || Ref == "-Werror" ||
          Ref.starts_with("-Werror=")) {
        continue;
      }
    }
    Adapted.push_back(remapToken(A));
  }

  // Ensure the final compiled file path matches ActualSourceFile if remapped.
  if (!ActualSourceFile.empty()) {
    for (size_t I = 1; I < Adapted.size(); ++I) {
      std::string NormI = normalizePosixPath(Adapted[I]);
      if (llvm::sys::path::filename(NormI) ==
              llvm::sys::path::filename(ActualSourceFile) &&
          (NormI.ends_with(".cpp") || NormI.ends_with(".cc") ||
           NormI.ends_with(".cxx") || NormI.ends_with(".c"))) {
        Adapted[I] = ActualSourceFile.str();
      }
    }
  }

  Adapted.push_back("-fsyntax-only");
  return Adapted;
}

class SingleTuCompDb : public clang::tooling::CompilationDatabase {
public:
  explicit SingleTuCompDb(clang::tooling::CompileCommand Cmd)
      : Cmd_(std::move(Cmd)) {}

  std::vector<clang::tooling::CompileCommand>
  getCompileCommands(llvm::StringRef) const override {
    return {Cmd_};
  }

  std::vector<std::string> getAllFiles() const override {
    return {Cmd_.Filename};
  }

  std::vector<clang::tooling::CompileCommand>
  getAllCompileCommands() const override {
    return {Cmd_};
  }

private:
  clang::tooling::CompileCommand Cmd_;
};

// ============================================================================
// Output Record Types
// ============================================================================

struct ExcludedEntry {
  std::string File;
  std::string Reason;
};

struct TuResult {
  std::string File;
  std::string Module;
  std::string TargetId;
  std::string Role;
  std::string Status = "ok";
  int ErrorCount = 0;
  int RecoveryExprCount = 0;
  std::vector<std::string> Diagnostics;
};

struct HookPatchSiteRecord {
  std::string TargetId;
  std::string Module;
  std::string File;
  int Line = 0;
  int Col = 0;
  int CallLine = 0;
  int DiagnosticLine = 0;
  std::string Function;
  std::string TopLevelFunction;
  std::string SiteName;
  std::string Kind; // "detour" | "patch"
  std::optional<uint64_t> Rva;
  std::optional<std::string> ExpectedSigHex;
  std::optional<int64_t> ExpectedSigLen;
  std::optional<int64_t> PassedLen;
  std::optional<int64_t> PatchBufLen;
  std::optional<std::string> TableName;
  std::optional<int> TableRowIndex;
  std::optional<int> TableRowLine;
  std::string BindingMode;
  std::string Status; // "verified" | "failed" | "needs_review"
  std::string Diagnostic;
};

struct TableRowRecord {
  int RowIndex = 0;
  std::string SiteName;
  std::string File;
  int Line = 0;
  std::optional<uint64_t> Rva;
  std::optional<std::string> ExpectedSigHex;
  std::optional<int64_t> ExpectedSigLen;
  std::optional<int64_t> DeclaredLen;
  std::optional<int64_t> PatchBufLen;
  std::string Kind; // "detour" | "patch" | "table"
  bool Covered = false;
  std::string Status = "verified";
  std::string Diagnostic;
};

struct TableDeclarationRecord {
  std::string TargetId;
  std::string Module;
  std::string File;
  int Line = 0;
  std::string TableName;
  std::string StructType;
  int RowCount = 0;
  bool IsConst = true;
  bool TouchedByUnprovenLoop = false;
  std::vector<int> CoveredRows;
  std::vector<int> UncoveredRows;
  std::vector<TableRowRecord> Rows;
  std::string Status = "verified";
  std::string Diagnostic;
};

struct SdkLayoutUsageRecord {
  std::string TargetId;
  std::string LayoutTargetId;
  std::string Module;
  std::string File;
  int Line = 0;
  int Col = 0;
  std::string Function;
  std::string LayoutStruct;
  std::string LayoutCppName;
  std::string SemanticId;
  std::string MemberName;
  std::string FieldName;
  std::optional<int64_t> IntValue;
  std::string Via;
};

struct HandwrittenSdkOffsetRecord {
  std::string TargetId;
  std::string Module;
  std::string File;
  int Line = 0;
  int Col = 0;
  std::string Function;
  std::string Name;
  std::string Form;
  std::string UnitType;
  std::optional<int64_t> IntValue;
  std::string Status;
  std::string Fingerprint;
};

struct RawOffsetAccessRecord {
  std::string TargetId;
  std::string Module;
  std::string File;
  int Line = 0;
  int UseLine = 0;
  int DeclLine = 0;
  int Col = 0;
  std::string Function;
  std::string BaseExpr;
  std::string OffsetSymbol;
  std::string QualifiedSymbol;
  std::optional<int64_t> IntValue;
  std::string ViaPointerVar;
  std::string Access; // "read" | "write" | "address_escape_unknown"
  std::string Status; // "verified" | "needs_review"
  std::string Diagnostic;
  // Distinguish arguments even if a macro expands them at the same location.
  unsigned ArgumentIndex = 0;
};

struct EmaMutationHintRecord {
  std::string TargetId;
  std::string Module;
  std::string File;
  std::string Function;
  std::string Symbol;
  std::string Kind; // "var_mutation" | "pointee_mutation" | "base_member_mutation"
  int DeclLine = 0;
  int MutationLine = 0;
  std::string MutationStmtClass;
};

struct GlobalReport {
  std::string InterfaceModule;
  llvm::json::Array InterfaceFacts, InterfaceErrors;
  std::vector<HookPatchSiteRecord> HookPatchSites;
  std::vector<TableDeclarationRecord> TableDeclarations;
  std::vector<SdkLayoutUsageRecord> SdkLayoutUsages;
  std::vector<HandwrittenSdkOffsetRecord> HandwrittenSdkOffsets;
  std::vector<RawOffsetAccessRecord> RawOffsetAccesses;
  int EmaAnalyzedFunctions = 0;
  std::vector<EmaMutationHintRecord> EmaMutationHints;
};

// ============================================================================
// AST Semantic Helpers
// ============================================================================

const clang::Expr *stripParensAndImplicit(const clang::Expr *E) {
  while (E) {
    E = E->IgnoreParens();
    if (const auto *ICE = llvm::dyn_cast<clang::ImplicitCastExpr>(E)) {
      E = ICE->getSubExpr();
      continue;
    }
    if (const auto *EWC = llvm::dyn_cast<clang::ExprWithCleanups>(E)) {
      E = EWC->getSubExpr();
      continue;
    }
    if (const auto *MTE = llvm::dyn_cast<clang::MaterializeTemporaryExpr>(E)) {
      E = MTE->getSubExpr();
      continue;
    }
    if (const auto *BTE = llvm::dyn_cast<clang::CXXBindTemporaryExpr>(E)) {
      E = BTE->getSubExpr();
      continue;
    }
    if (const auto *CE = llvm::dyn_cast<clang::ConstantExpr>(E)) {
      E = CE->getSubExpr();
      continue;
    }
    break;
  }
  return E;
}

const clang::Expr *stripAllCasts(const clang::Expr *E) {
  while (E) {
    const clang::Expr *Next = stripParensAndImplicit(E);
    if (const auto *ECE = llvm::dyn_cast<clang::ExplicitCastExpr>(Next)) {
      E = ECE->getSubExpr();
      continue;
    }
    return Next;
  }
  return nullptr;
}

std::optional<int64_t> evalConstInt(const clang::Expr *E,
                                    clang::ASTContext &Ctx) {
  if (!E || E->isValueDependent() || E->isTypeDependent())
    return std::nullopt;
  clang::Expr::EvalResult Res;
  if (E->EvaluateAsInt(Res, Ctx))
    return Res.Val.getInt().getExtValue();

  // Also support SDK unit constant expressions (FuncRva, ByteOffset, StrideBytes, VtableSlot)
  if (E->EvaluateAsConstantExpr(Res, Ctx)) {
    if (Res.Val.isInt())
      return Res.Val.getInt().getExtValue();
    if (Res.Val.isStruct() && Res.Val.getStructNumFields() == 1 &&
        Res.Val.getStructField(0).isInt()) {
      return Res.Val.getStructField(0).getInt().getExtValue();
    }
  }
  return std::nullopt;
}

std::optional<uint64_t> normalizeRvaInt(int64_t Raw, bool IsMacTarget) {
  if (Raw < 0)
    return std::nullopt;
  uint64_t U = static_cast<uint64_t>(Raw);
  if (IsMacTarget && U >= kMachoTextVmAddr &&
      U < kMachoTextVmAddr + kMaxValidRva) {
    U -= kMachoTextVmAddr;
  }
  if (U >= kMinValidCodeRva && U < kMaxValidRva)
    return U;
  return std::nullopt;
}

std::optional<std::string> extractStringLiteral(const clang::Expr *E) {
  E = stripAllCasts(E);
  if (const auto *SL = llvm::dyn_cast_or_null<clang::StringLiteral>(E)) {
    if (SL->isOrdinary() || SL->isUTF8())
      return SL->getString().str();
  }
  return std::nullopt;
}

bool isNullOrZeroPtrExpr(const clang::Expr *E, clang::ASTContext &Ctx) {
  if (!E)
    return true;
  const clang::Expr *S = stripParensAndImplicit(E);
  if (llvm::isa<clang::CXXNullPtrLiteralExpr>(S) ||
      llvm::isa<clang::GNUNullExpr>(S))
    return true;
  if (E->isNullPointerConstant(Ctx, clang::Expr::NPC_ValueDependentIsNotNull) !=
      clang::Expr::NPCK_NotNull)
    return true;
  if (auto V = evalConstInt(S, Ctx))
    return *V == 0;
  return false;
}

bool isByteElemType(clang::QualType QT) {
  clang::QualType Canon = QT.getCanonicalType().getUnqualifiedType();
  if (const auto *BT = Canon->getAs<clang::BuiltinType>()) {
    auto K = BT->getKind();
    return K == clang::BuiltinType::UChar || K == clang::BuiltinType::Char_U ||
           K == clang::BuiltinType::SChar || K == clang::BuiltinType::Char_S;
  }
  return false;
}

bool isCharPtrType(clang::QualType QT) {
  clang::QualType Canon = QT.getCanonicalType();
  if (const auto *PT = Canon->getAs<clang::PointerType>()) {
    clang::QualType Pointee = PT->getPointeeType().getUnqualifiedType();
    if (const auto *BT = Pointee->getAs<clang::BuiltinType>()) {
      auto K = BT->getKind();
      return K == clang::BuiltinType::Char_S || K == clang::BuiltinType::Char_U;
    }
  }
  return false;
}

bool isBytePtrOrByteArrayType(clang::QualType QT,
                              std::optional<int64_t> *OutFixedDim = nullptr) {
  if (OutFixedDim)
    *OutFixedDim = std::nullopt;
  clang::QualType Canon = QT.getCanonicalType();
  if (const auto *PT = Canon->getAs<clang::PointerType>()) {
    return isByteElemType(PT->getPointeeType());
  }
  if (const auto *CAT = llvm::dyn_cast<clang::ConstantArrayType>(Canon.getTypePtr())) {
    if (isByteElemType(CAT->getElementType())) {
      if (OutFixedDim)
        *OutFixedDim = CAT->getSize().getZExtValue();
      return true;
    }
  }
  if (const auto *TST = Canon->getAs<clang::RecordType>()) {
    if (const auto *CTSD =
            llvm::dyn_cast<clang::ClassTemplateSpecializationDecl>(
                TST->getDecl())) {
      if (CTSD->getQualifiedNameAsString() == "std::array" &&
          CTSD->getTemplateArgs().size() >= 2) {
        const auto &A0 = CTSD->getTemplateArgs()[0];
        const auto &A1 = CTSD->getTemplateArgs()[1];
        if (A0.getKind() == clang::TemplateArgument::Type &&
            isByteElemType(A0.getAsType()) &&
            A1.getKind() == clang::TemplateArgument::Integral) {
          if (OutFixedDim)
            *OutFixedDim = A1.getAsIntegral().getExtValue();
          return true;
        }
      }
    }
  }
  return false;
}

std::string getSdkUnitKind(clang::QualType QT) {
  if (QT.isNull())
    return "";
  clang::QualType Canon =
      QT.getCanonicalType().getNonReferenceType().getUnqualifiedType();
  if (const auto *RD = Canon->getAsCXXRecordDecl()) {
    std::string QN = RD->getQualifiedNameAsString();
    if (QN == "mts::sdk::ByteOffset")
      return "ByteOffset";
    if (QN == "mts::sdk::StrideBytes")
      return "StrideBytes";
    if (QN == "mts::sdk::FuncRva")
      return "FuncRva";
    if (QN == "mts::sdk::VtableSlot")
      return "VtableSlot";
  }
  return "";
}

bool isInsideMtsSdkNamespace(const clang::DeclContext *DC) {
  for (const clang::DeclContext *Cur = DC; Cur; Cur = Cur->getParent()) {
    if (const auto *NS = llvm::dyn_cast<clang::NamespaceDecl>(Cur)) {
      std::string QN = NS->getQualifiedNameAsString();
      if (QN == "mts::sdk" || llvm::StringRef(QN).starts_with("mts::sdk::"))
        return true;
    }
  }
  return false;
}

std::string getEnclosingNamedFunction(const clang::DeclContext *DC) {
  const clang::FunctionDecl *BestFn = nullptr;
  for (const clang::DeclContext *Cur = DC; Cur; Cur = Cur->getParent()) {
    if (const auto *MD = llvm::dyn_cast<clang::CXXMethodDecl>(Cur)) {
      if (MD->getParent() && MD->getParent()->isLambda())
        continue;
      return MD->getNameAsString();
    }
    if (const auto *FD = llvm::dyn_cast<clang::FunctionDecl>(Cur)) {
      BestFn = FD;
      break;
    }
  }
  return BestFn ? BestFn->getNameAsString() : "<file>";
}

struct ByteArrayInfo {
  const clang::VarDecl *Decl = nullptr;
  bool IsConst = false;
  bool HasInitBytes = false;
  std::optional<int64_t> DeclaredDim;
  std::vector<uint8_t> Bytes;
  std::string DimError;
};

bool parseInitListBytes(const clang::InitListExpr *ILE, clang::ASTContext &Ctx,
                        std::vector<uint8_t> &OutBytes,
                        std::optional<int64_t> DeclaredDim,
                        std::string &OutErr) {
  if (!ILE)
    return false;
  // Unwrap std::array double brace `{{0x48, ...}}`
  if (ILE->getNumInits() == 1) {
    if (const auto *Inner =
            llvm::dyn_cast<clang::InitListExpr>(stripParensAndImplicit(ILE->getInit(0)))) {
      if (!ILE->getInit(0)->getType()->isIntegerType())
        ILE = Inner;
    }
  }
  const clang::InitListExpr *Syn =
      ILE->getSyntacticForm() ? ILE->getSyntacticForm() : ILE;
  if (Syn->getNumInits() == 1) {
    if (const auto *InnerSyn =
            llvm::dyn_cast<clang::InitListExpr>(stripParensAndImplicit(Syn->getInit(0)))) {
      if (!Syn->getInit(0)->getType()->isIntegerType())
        Syn = InnerSyn;
    }
  }
  if (Syn->getNumInits() == 0)
    return false;

  if (DeclaredDim &&
      static_cast<int64_t>(Syn->getNumInits()) != *DeclaredDim) {
    OutErr = llvm::formatv("byte array declared size [{0}] != initializer length ({1}B)",
                           *DeclaredDim, Syn->getNumInits())
                 .str();
    return false;
  }

  OutBytes.clear();
  OutBytes.reserve(Syn->getNumInits());
  for (unsigned I = 0; I < Syn->getNumInits(); ++I) {
    const clang::Expr *Elem = Syn->getInit(I);
    if (llvm::isa<clang::ImplicitValueInitExpr>(Elem)) {
      OutErr = "byte array has fewer explicit initializers than declared dimension";
      return false;
    }
    auto V = evalConstInt(Elem, Ctx);
    if (!V || *V < 0 || *V > 255) {
      OutErr = "byte array initializer contains non-constant or out-of-range byte";
      return false;
    }
    OutBytes.push_back(static_cast<uint8_t>(*V));
  }
  return true;
}

std::optional<ByteArrayInfo> extractByteArrayVar(const clang::VarDecl *VD,
                                                 clang::ASTContext &Ctx) {
  if (!VD)
    return std::nullopt;
  VD = VD->getCanonicalDecl();
  if (const clang::VarDecl *Def = VD->getDefinition())
    VD = Def;

  clang::QualType QT = VD->getType();
  std::optional<int64_t> FixedDim;
  bool IsByteArr = false;
  clang::QualType Canon = QT.getCanonicalType();
  if (const auto *CAT = llvm::dyn_cast<clang::ConstantArrayType>(Canon.getTypePtr())) {
    if (isByteElemType(CAT->getElementType())) {
      IsByteArr = true;
      FixedDim = CAT->getSize().getZExtValue();
    }
  } else if (const auto *IAT =
                 llvm::dyn_cast<clang::IncompleteArrayType>(Canon.getTypePtr())) {
    if (isByteElemType(IAT->getElementType()))
      IsByteArr = true;
  } else if (isBytePtrOrByteArrayType(QT, &FixedDim) && FixedDim.has_value()) {
    IsByteArr = true;
  }
  if (!IsByteArr)
    return std::nullopt;

  ByteArrayInfo Info;
  Info.Decl = VD->getCanonicalDecl();
  Info.IsConst = QT.isConstQualified() || VD->isConstexpr();
  Info.DeclaredDim = FixedDim;
  if (FixedDim && *FixedDim <= 0)
    Info.DimError = "byte array has non-positive dimension";

  if (const clang::Expr *Init = VD->getAnyInitializer()) {
    const clang::Expr *S = stripParensAndImplicit(Init);
    if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(S)) {
      if (CXXC->getNumArgs() >= 1)
        S = stripParensAndImplicit(CXXC->getArg(0));
    }
    if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(S)) {
      std::vector<uint8_t> Bytes;
      std::string Err;
      // Only enforce exact init count == dim on const/non-empty initializers
      const clang::InitListExpr *Syn =
          ILE->getSyntacticForm() ? ILE->getSyntacticForm() : ILE;
      if (Syn->getNumInits() > 0) {
        if (parseInitListBytes(ILE, Ctx, Bytes,
                               Info.IsConst ? FixedDim : std::nullopt, Err)) {
          Info.HasInitBytes = true;
          Info.Bytes = std::move(Bytes);
          if (!Info.DeclaredDim)
            Info.DeclaredDim = static_cast<int64_t>(Info.Bytes.size());
        } else if (!Err.empty()) {
          Info.DimError = Err;
        }
      }
    }
  }
  return Info;
}

const clang::VarDecl *unwrapByteArrayExprDecl(const clang::Expr *E) {
  E = stripAllCasts(E);
  if (!E)
    return nullptr;
  // Handle `arr.data()` on std::array
  if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(E)) {
    if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
      if (MD->getName() == "data")
        E = stripAllCasts(MCE->getImplicitObjectArgument());
    }
  }
  // Handle `&arr[0]`
  if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(E)) {
    if (UO->getOpcode() == clang::UO_AddrOf) {
      const clang::Expr *Sub = stripAllCasts(UO->getSubExpr());
      if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(Sub)) {
        E = stripAllCasts(ASE->getBase());
      } else if (const auto *OCE =
                     llvm::dyn_cast<clang::CXXOperatorCallExpr>(Sub)) {
        if (OCE->getNumArgs() >= 1)
          E = stripAllCasts(OCE->getArg(0));
      }
    }
  }
  if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(E)) {
    if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl()))
      return VD->getCanonicalDecl();
  }
  return nullptr;
}

struct HookStructRole {
  const clang::RecordDecl *Record = nullptr;
  const clang::FieldDecl *NameField = nullptr;
  const clang::FieldDecl *RvaField = nullptr;
  const clang::FieldDecl *ExpectedSigField = nullptr;
  std::optional<int64_t> ExpectedSigFixedDim;
  const clang::FieldDecl *PatchField = nullptr;
  std::optional<int64_t> PatchFixedDim;
  const clang::FieldDecl *LenField = nullptr;
  const clang::FieldDecl *IsPatchBoolField = nullptr;
  const clang::FieldDecl *DetourFnField = nullptr;
};

bool isKnownLenFieldName(llvm::StringRef Name) {
  std::string L = toLowerAscii(Name);
  return L == "len" || L == "sig_len" || L == "expected_len" ||
         L == "patch_len" || L == "byte_len" || L == "bytes_len" ||
         L == "length" || L == "size";
}

std::optional<HookStructRole>
classifyHookStruct(const clang::RecordDecl *RD) {
  if (!RD)
    return std::nullopt;
  RD = RD->getDefinition();
  if (!RD)
    return std::nullopt;

  std::vector<const clang::FieldDecl *> Fields;
  for (const auto *Field : RD->fields())
    Fields.push_back(Field);
  if (Fields.size() < 3)
    return std::nullopt;

  // Field 0: const char* name
  if (!isCharPtrType(Fields[0]->getType()))
    return std::nullopt;

  // Field 1: integer RVA or FuncRva
  clang::QualType F1Ty = Fields[1]->getType();
  if (!F1Ty->isIntegerType() && getSdkUnitKind(F1Ty) != "FuncRva")
    return std::nullopt;

  HookStructRole Role;
  Role.Record = llvm::cast<clang::RecordDecl>(RD->getCanonicalDecl());
  Role.NameField = Fields[0];
  Role.RvaField = Fields[1];

  // Field 2 in dispatch metadata HookSpec (dllmain.cpp / v314_dispatch.cpp) is
  // `uint32_t flags` — reject structs whose 3rd field is an integer/enum!
  if (Fields[2]->getType()->isIntegerType() ||
      Fields[2]->getType()->isEnumeralType()) {
    return std::nullopt;
  }

  for (size_t I = 2; I < Fields.size(); ++I) {
    const clang::FieldDecl *FD = Fields[I];
    clang::QualType FTy = FD->getType();
    std::optional<int64_t> FixedDim;
    if (isBytePtrOrByteArrayType(FTy, &FixedDim)) {
      if (!Role.ExpectedSigField) {
        Role.ExpectedSigField = FD;
        Role.ExpectedSigFixedDim = FixedDim;
      } else if (!Role.PatchField) {
        Role.PatchField = FD;
        Role.PatchFixedDim = FixedDim;
      }
    } else if (FTy->isBooleanType()) {
      if (!Role.IsPatchBoolField)
        Role.IsPatchBoolField = FD;
    } else if (FTy->isIntegerType()) {
      if (!Role.LenField && isKnownLenFieldName(FD->getName()))
        Role.LenField = FD;
    } else if (FTy->isFunctionPointerType() || FTy->isVoidPointerType()) {
      if (!Role.DetourFnField)
        Role.DetourFnField = FD;
    }
  }

  if (!Role.ExpectedSigField)
    return std::nullopt;
  return Role;
}

// ============================================================================
// Hook/Patch Table Parsing & Monotone CFG Dataflow Analysis
// ============================================================================

struct ParsedHookTable {
  const clang::VarDecl *TableDecl = nullptr;
  HookStructRole StructRole;
  TableDeclarationRecord Record;
  bool IsTableMutated = false;
  std::set<int> VerifiedCoveredSet;
  std::set<int> BoundAnySet;
};

struct SigValueState {
  enum Kind { Unset, ValidConstBytes, KnownWrongOrNull, UnknownDynamic } State = Unset;
  std::vector<uint8_t> Bytes;
  std::optional<int64_t> Capacity;
  bool IsLocalScratch = false;
  int MutationLine = 0;
  std::string Reason;

  bool operator==(const SigValueState &O) const {
    return State == O.State && Bytes == O.Bytes && Capacity == O.Capacity &&
           IsLocalScratch == O.IsLocalScratch &&
           MutationLine == O.MutationLine && Reason == O.Reason;
  }
};

struct RowBindingState {
  enum Kind {
    Unbound,
    ImmutableRef,
    UnmodifiedCopy,
    ModifiedCopy,
    UnknownMutatedOrEscaped
  } State = Unbound;

  const clang::VarDecl *TableDecl = nullptr;
  const clang::ParmVarDecl *FromParamDecl = nullptr;
  const clang::Expr *RawSubscriptExpr = nullptr;
  bool IsOriginalRefOrUnmodified = false;
  bool IsValueCopy = false;
  std::vector<int> Rows;
  bool LoopBoundUnproven = false;

  // Concrete overrides on ModifiedCopy
  bool HasNameOverride = false;
  std::optional<std::string> NameOverride;
  bool HasRvaOverride = false;
  std::optional<uint64_t> RvaOverride;
  bool HasSigOverride = false;
  SigValueState SigOverride;
  bool HasPatchOverride = false;
  SigValueState PatchOverride;
  bool HasLenOverride = false;
  std::optional<int64_t> LenOverride;
  int LastMutationLine = 0;
  std::string EscapeReason;

  bool operator==(const RowBindingState &O) const {
    return State == O.State && TableDecl == O.TableDecl &&
           FromParamDecl == O.FromParamDecl &&
           IsValueCopy == O.IsValueCopy && Rows == O.Rows &&
           LoopBoundUnproven == O.LoopBoundUnproven &&
           HasNameOverride == O.HasNameOverride &&
           NameOverride == O.NameOverride &&
           HasRvaOverride == O.HasRvaOverride &&
           RvaOverride == O.RvaOverride &&
           HasSigOverride == O.HasSigOverride && SigOverride == O.SigOverride &&
           HasPatchOverride == O.HasPatchOverride &&
           PatchOverride == O.PatchOverride &&
           HasLenOverride == O.HasLenOverride &&
           LenOverride == O.LenOverride &&
           LastMutationLine == O.LastMutationLine;
  }
};

struct RvaBindingState {
  enum Kind {
    Unset,
    PureModuleBase,
    ConstInt,
    RowFieldRva,
    ParamRva,
    BasePlusConstRva,
    BasePlusRowField,
    BasePlusParamRva,
    DisplacedOrInvalidTarget,
    InvalidOrNull,
    UnknownDynamic
  } State = Unset;

  int64_t IntVal = 0;
  uint64_t RvaVal = 0;
  bool FromParamOrLocal = false;
  const clang::VarDecl *RowVar = nullptr;
  RowBindingState CapturedRowState;
  const clang::FieldDecl *RowField = nullptr;
  const clang::VarDecl *ParamDecl = nullptr;
  const clang::Expr *UnmutatedExpr = nullptr;
  int DefLine = 0;
  std::string Reason;

  bool operator==(const RvaBindingState &O) const {
    return State == O.State && IntVal == O.IntVal && RvaVal == O.RvaVal &&
           FromParamOrLocal == O.FromParamOrLocal && RowVar == O.RowVar &&
           CapturedRowState == O.CapturedRowState &&
           RowField == O.RowField && ParamDecl == O.ParamDecl &&
           UnmutatedExpr == O.UnmutatedExpr && DefLine == O.DefLine;
  }
};

struct OffsetProvenance {
  bool Valid = false;
  bool Ambiguous = false;
  std::string BaseExpr;
  std::string OffsetSymbol;
  std::string QualifiedSymbol;
  std::optional<int64_t> IntValue;
  std::string ViaPointerVar;
  int DeclLine = 0;

  bool operator==(const OffsetProvenance &O) const {
    return Valid == O.Valid && Ambiguous == O.Ambiguous &&
           BaseExpr == O.BaseExpr && OffsetSymbol == O.OffsetSymbol &&
           QualifiedSymbol == O.QualifiedSymbol && IntValue == O.IntValue &&
           ViaPointerVar == O.ViaPointerVar && DeclLine == O.DeclLine;
  }
};

struct FieldTarget {
  const clang::VarDecl *BaseVar = nullptr;
  const clang::FieldDecl *Field = nullptr; // nullptr == whole BaseVar object

  bool operator==(const FieldTarget &O) const {
    return BaseVar == O.BaseVar && Field == O.Field;
  }
  bool operator<(const FieldTarget &O) const {
    return std::tie(BaseVar, Field) < std::tie(O.BaseVar, O.Field);
  }
};

struct PointsToSet {
  bool Unknown = false;
  std::set<const clang::VarDecl *> Targets;
  std::set<FieldTarget> FieldTargets;

  void addWholeVar(const clang::VarDecl *V) {
    if (!V)
      return;
    const clang::VarDecl *C = V->getCanonicalDecl();
    Targets.insert(C);
    FieldTargets.insert(FieldTarget{C, nullptr});
  }

  void addFieldVar(const clang::VarDecl *V, const clang::FieldDecl *FD) {
    if (!V)
      return;
    const clang::VarDecl *C = V->getCanonicalDecl();
    const clang::FieldDecl *FC = FD ? FD->getCanonicalDecl() : nullptr;
    Targets.insert(C);
    FieldTargets.insert(FieldTarget{C, FC});
  }

  void mergeFrom(const PointsToSet &O) {
    Unknown = Unknown || O.Unknown;
    Targets.insert(O.Targets.begin(), O.Targets.end());
    FieldTargets.insert(O.FieldTargets.begin(), O.FieldTargets.end());
  }

  bool operator==(const PointsToSet &O) const {
    return Unknown == O.Unknown && Targets == O.Targets &&
           FieldTargets == O.FieldTargets;
  }
};

struct MemberPtrSet {
  bool Unknown = false;
  std::set<const clang::FieldDecl *> Fields;

  void addField(const clang::FieldDecl *FD) {
    if (FD)
      Fields.insert(FD->getCanonicalDecl());
  }

  void mergeFrom(const MemberPtrSet &O) {
    Unknown = Unknown || O.Unknown;
    Fields.insert(O.Fields.begin(), O.Fields.end());
  }

  bool operator==(const MemberPtrSet &O) const {
    return Unknown == O.Unknown && Fields == O.Fields;
  }
};

struct BlockDataflowState {
  bool Initialized = false;
  std::map<const clang::VarDecl *, RowBindingState> RowVars;
  std::map<const clang::VarDecl *, RvaBindingState> RvaVars;
  std::map<const clang::VarDecl *, SigValueState> BufVars;
  std::map<const clang::VarDecl *, OffsetProvenance> PtrVars;
  std::map<const clang::VarDecl *, const clang::Expr *> PtrAliasVars;
  std::set<const clang::VarDecl *> InitializedLocalVars;
  std::set<const clang::VarDecl *> MutatedVars;
  std::map<const clang::VarDecl *, PointsToSet> RefTargets;
  std::map<const clang::VarDecl *, PointsToSet> PtrTargets;
  std::map<const clang::VarDecl *, MemberPtrSet> MemPtrTargets;
  std::map<FieldTarget, PointsToSet> FieldRefTargets;
  std::map<FieldTarget, PointsToSet> FieldPtrTargets;
  std::set<FieldTarget> AddressTakenTargets;
  std::set<const clang::VarDecl *> PoisonedBaseObjs;
  std::map<const clang::VarDecl *, int> PoisonedBaseLines;
  std::set<const clang::VarDecl *> ReviewBaseObjs;
  std::map<const clang::VarDecl *, int> ReviewBaseLines;

  void poisonBaseObj(const clang::VarDecl *V, int Line = 0) {
    if (!V)
      return;
    const clang::VarDecl *C = V->getCanonicalDecl();
    PoisonedBaseObjs.insert(C);
    if (Line > 0) {
      auto It = PoisonedBaseLines.find(C);
      if (It == PoisonedBaseLines.end() || Line > It->second)
        PoisonedBaseLines[C] = Line;
    }
  }

  void markReviewBaseObj(const clang::VarDecl *V, int Line = 0) {
    if (!V)
      return;
    const clang::VarDecl *C = V->getCanonicalDecl();
    ReviewBaseObjs.insert(C);
    if (Line > 0) {
      auto It = ReviewBaseLines.find(C);
      if (It == ReviewBaseLines.end() || Line > It->second)
        ReviewBaseLines[C] = Line;
    }
  }

  void unpoisonBaseObj(const clang::VarDecl *V) {
    if (!V)
      return;
    const clang::VarDecl *C = V->getCanonicalDecl();
    PoisonedBaseObjs.erase(C);
    PoisonedBaseLines.erase(C);
    ReviewBaseObjs.erase(C);
    ReviewBaseLines.erase(C);
  }

  bool operator==(const BlockDataflowState &O) const {
    return Initialized == O.Initialized && RowVars == O.RowVars &&
           RvaVars == O.RvaVars && BufVars == O.BufVars &&
           PtrVars == O.PtrVars && PtrAliasVars == O.PtrAliasVars &&
           InitializedLocalVars == O.InitializedLocalVars &&
           MutatedVars == O.MutatedVars && RefTargets == O.RefTargets &&
           PtrTargets == O.PtrTargets && MemPtrTargets == O.MemPtrTargets &&
           FieldRefTargets == O.FieldRefTargets &&
           FieldPtrTargets == O.FieldPtrTargets &&
           AddressTakenTargets == O.AddressTakenTargets &&
           PoisonedBaseObjs == O.PoisonedBaseObjs &&
           PoisonedBaseLines == O.PoisonedBaseLines &&
           ReviewBaseObjs == O.ReviewBaseObjs &&
           ReviewBaseLines == O.ReviewBaseLines;
  }
};

BlockDataflowState joinDataflowStates(const BlockDataflowState &A,
                                      const BlockDataflowState &B) {
  if (!A.Initialized)
    return B;
  if (!B.Initialized)
    return A;

  BlockDataflowState Out = A;

  for (const auto &[VD, BRow] : B.RowVars) {
    auto It = Out.RowVars.find(VD);
    if (It == Out.RowVars.end() || It->second.State == RowBindingState::Unbound) {
      Out.RowVars[VD] = BRow;
    } else if (!(It->second == BRow) && BRow.State != RowBindingState::Unbound) {
      RowBindingState Merged;
      Merged.State = RowBindingState::UnknownMutatedOrEscaped;
      Merged.TableDecl = It->second.TableDecl ? It->second.TableDecl : BRow.TableDecl;
      Merged.Rows = It->second.Rows;
      for (int R : BRow.Rows)
        if (std::find(Merged.Rows.begin(), Merged.Rows.end(), R) == Merged.Rows.end())
          Merged.Rows.push_back(R);
      Merged.LastMutationLine =
          std::max(It->second.LastMutationLine, BRow.LastMutationLine);
      Merged.EscapeReason = "conflicting table row states across CFG branches";
      It->second = std::move(Merged);
    }
  }

  for (const auto &[VD, BRva] : B.RvaVars) {
    auto It = Out.RvaVars.find(VD);
    if (It == Out.RvaVars.end() || It->second.State == RvaBindingState::Unset) {
      Out.RvaVars[VD] = BRva;
    } else if (!(It->second == BRva) && BRva.State != RvaBindingState::Unset) {
      if (It->second.State == RvaBindingState::DisplacedOrInvalidTarget) {
        // Keep existing DisplacedOrInvalidTarget diagnostic state
      } else if (BRva.State == RvaBindingState::DisplacedOrInvalidTarget) {
        It->second = BRva;
      } else {
        RvaBindingState Merged;
        Merged.State = RvaBindingState::UnknownDynamic;
        Merged.DefLine = std::max(It->second.DefLine, BRva.DefLine);
        Merged.Reason = "conflicting RVA/integer values across CFG branches";
        It->second = std::move(Merged);
      }
    }
  }

  for (const auto &[VD, BBuf] : B.BufVars) {
    auto It = Out.BufVars.find(VD);
    if (It == Out.BufVars.end() || It->second.State == SigValueState::Unset) {
      Out.BufVars[VD] = BBuf;
    } else if (!(It->second == BBuf) && BBuf.State != SigValueState::Unset) {
      SigValueState Merged;
      Merged.State = SigValueState::UnknownDynamic;
      if (It->second.Capacity == BBuf.Capacity)
        Merged.Capacity = It->second.Capacity;
      Merged.IsLocalScratch =
          It->second.IsLocalScratch && BBuf.IsLocalScratch;
      Merged.MutationLine =
          std::max(It->second.MutationLine, BBuf.MutationLine);
      Merged.Reason = "conflicting byte buffer states across CFG branches";
      It->second = std::move(Merged);
    }
  }

  for (const auto &[VD, BPtr] : B.PtrVars) {
    auto It = Out.PtrVars.find(VD);
    if (It == Out.PtrVars.end() || !It->second.Valid) {
      Out.PtrVars[VD] = BPtr;
    } else if (!(It->second == BPtr) && BPtr.Valid) {
      OffsetProvenance Merged = It->second;
      Merged.Ambiguous = true;
      It->second = std::move(Merged);
    }
  }

  for (auto It = Out.PtrAliasVars.begin(); It != Out.PtrAliasVars.end();) {
    auto BIt = B.PtrAliasVars.find(It->first);
    if (BIt == B.PtrAliasVars.end() || BIt->second != It->second) {
      It = Out.PtrAliasVars.erase(It);
    } else {
      ++It;
    }
  }

  Out.InitializedLocalVars.insert(B.InitializedLocalVars.begin(),
                                  B.InitializedLocalVars.end());
  Out.MutatedVars.insert(B.MutatedVars.begin(), B.MutatedVars.end());
  Out.AddressTakenTargets.insert(B.AddressTakenTargets.begin(),
                                 B.AddressTakenTargets.end());
  Out.PoisonedBaseObjs.insert(B.PoisonedBaseObjs.begin(),
                              B.PoisonedBaseObjs.end());
  for (const auto &[VD, BLn] : B.PoisonedBaseLines) {
    auto It = Out.PoisonedBaseLines.find(VD);
    if (It == Out.PoisonedBaseLines.end() || BLn > It->second)
      Out.PoisonedBaseLines[VD] = BLn;
  }
  Out.ReviewBaseObjs.insert(B.ReviewBaseObjs.begin(), B.ReviewBaseObjs.end());
  for (const auto &[VD, RLn] : B.ReviewBaseLines) {
    auto It = Out.ReviewBaseLines.find(VD);
    if (It == Out.ReviewBaseLines.end() || RLn > It->second)
      Out.ReviewBaseLines[VD] = RLn;
  }

  for (const auto &[VD, BRef] : B.RefTargets) {
    auto It = Out.RefTargets.find(VD);
    if (It == Out.RefTargets.end()) {
      Out.RefTargets[VD] = BRef;
    } else {
      It->second.mergeFrom(BRef);
    }
  }

  for (const auto &[VD, BPts] : B.PtrTargets) {
    auto It = Out.PtrTargets.find(VD);
    if (It == Out.PtrTargets.end()) {
      Out.PtrTargets[VD] = BPts;
    } else {
      It->second.mergeFrom(BPts);
    }
  }

  for (const auto &[VD, BMp] : B.MemPtrTargets) {
    auto It = Out.MemPtrTargets.find(VD);
    if (It == Out.MemPtrTargets.end()) {
      Out.MemPtrTargets[VD] = BMp;
    } else {
      It->second.mergeFrom(BMp);
    }
  }

  for (const auto &[FT, BFRef] : B.FieldRefTargets) {
    auto It = Out.FieldRefTargets.find(FT);
    if (It == Out.FieldRefTargets.end()) {
      Out.FieldRefTargets[FT] = BFRef;
    } else {
      It->second.mergeFrom(BFRef);
    }
  }

  for (const auto &[FT, BFPtr] : B.FieldPtrTargets) {
    auto It = Out.FieldPtrTargets.find(FT);
    if (It == Out.FieldPtrTargets.end()) {
      Out.FieldPtrTargets[FT] = BFPtr;
    } else {
      It->second.mergeFrom(BFPtr);
    }
  }

  return Out;
}

struct LoopCoverageInfo {
  const clang::VarDecl *InductionVar = nullptr;
  bool Proven = false;
  bool OutOfBounds = false;
  int64_t Lo = 0;
  int64_t Hi = 0;
  int64_t Step = 1;
  clang::BinaryOperatorKind CmpOp = clang::BO_LT;
  int LoopLine = 0;
  std::string UnprovenReason;

  std::vector<int> computeVisitedForTable(int TableRowCount,
                                          bool &OutOob) const {
    OutOob = false;
    if (!Proven || Step <= 0)
      return {};
    std::vector<int> Visited;
    int64_t Cur = Lo;
    int Guard = 0;
    while (Guard++ <= TableRowCount + 2) {
      bool CondOk = false;
      if (CmpOp == clang::BO_LT)
        CondOk = (Cur < Hi);
      else if (CmpOp == clang::BO_LE)
        CondOk = (Cur <= Hi);
      else if (CmpOp == clang::BO_NE)
        CondOk = (Cur != Hi);
      if (!CondOk)
        break;
      if (Cur < 0 || Cur >= TableRowCount) {
        OutOob = true;
        return {};
      }
      Visited.push_back(static_cast<int>(Cur));
      Cur += Step;
    }
    if (Guard > TableRowCount + 2) {
      OutOob = true;
      return {};
    }
    return Visited;
  }
};

struct RangeForCoverageInfo {
  const clang::VarDecl *LoopVar = nullptr;
  const clang::VarDecl *TableDecl = nullptr;
  bool IsConstRef = false;
  bool ProvenFull = false;
  int LoopLine = 0;
};

// Inspect a loop body for writes or non-const address escapes of InductionVar,
// or unconditional top-level break/return before any sink/helper call.
class LoopBodyMutationChecker
    : public clang::RecursiveASTVisitor<LoopBodyMutationChecker> {
public:
  const clang::VarDecl *TargetVar = nullptr;
  bool MutatedOrEscaped = false;

  explicit LoopBodyMutationChecker(const clang::VarDecl *V)
      : TargetVar(V ? V->getCanonicalDecl() : nullptr) {}

  bool referencesTarget(const clang::Expr *E) const {
    E = stripParensAndImplicit(E);
    if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(E)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl()))
        return VD->getCanonicalDecl() == TargetVar;
    }
    return false;
  }

  bool VisitUnaryOperator(clang::UnaryOperator *UO) {
    if (UO->isIncrementDecrementOp() && referencesTarget(UO->getSubExpr()))
      MutatedOrEscaped = true;
    if (UO->getOpcode() == clang::UO_AddrOf &&
        referencesTarget(UO->getSubExpr()))
      MutatedOrEscaped = true;
    return true;
  }

  bool VisitBinaryOperator(clang::BinaryOperator *BO) {
    if (BO->isAssignmentOp() && referencesTarget(BO->getLHS()))
      MutatedOrEscaped = true;
    return true;
  }

  bool VisitCallExpr(clang::CallExpr *CE) {
    const clang::FunctionProtoType *FPT = nullptr;
    if (const clang::FunctionDecl *FD = CE->getDirectCallee())
      FPT = FD->getType()->getAs<clang::FunctionProtoType>();
    else if (CE->getCallee()) {
      clang::QualType CT = CE->getCallee()->getType();
      if (const auto *PT = CT->getAs<clang::PointerType>())
        FPT = PT->getPointeeType()->getAs<clang::FunctionProtoType>();
      else
        FPT = CT->getAs<clang::FunctionProtoType>();
    }
    if (!FPT)
      return true;
    for (unsigned I = 0; I < CE->getNumArgs() && I < FPT->getNumParams(); ++I) {
      clang::QualType PTy = FPT->getParamType(I);
      if (PTy->isLValueReferenceType() &&
          !PTy.getNonReferenceType().isConstQualified() &&
          referencesTarget(CE->getArg(I))) {
        MutatedOrEscaped = true;
      }
    }
    return true;
  }
};

struct PrimitiveSinkMatch {
  bool IsSink = false;
  std::string Kind; // "detour" | "patch"
  bool IsMacStyle5ArgDetour = false;
  int NameIdx = 0;
  int TargetIdx = 1;
  int DetourFnIdx = -1;
  int OutOrigIdx = -1;
  int ExpectedSigIdx = -1;
  int PatchBytesIdx = -1;
  int LenIdx = -1;
  bool BadArity = false;
  std::string CalleeName;
};

PrimitiveSinkMatch classifyPrimitiveSinkCall(const clang::CallExpr *CE) {
  PrimitiveSinkMatch M;
  if (!CE)
    return M;

  std::string Name;
  if (const clang::FunctionDecl *FD = CE->getDirectCallee()) {
    Name = FD->getNameAsString();
  } else if (const auto *ME =
                 llvm::dyn_cast<clang::MemberExpr>(stripParensAndImplicit(CE->getCallee()))) {
    Name = ME->getMemberDecl()->getNameAsString();
  } else if (const auto *DRE =
                 llvm::dyn_cast<clang::DeclRefExpr>(stripParensAndImplicit(CE->getCallee()))) {
    Name = DRE->getDecl()->getNameAsString();
  }

  const unsigned N = CE->getNumArgs();
  if (Name == "mts_install_detour") {
    M.IsSink = true;
    M.Kind = "detour";
    M.CalleeName = Name;
    if (N != 6) {
      M.BadArity = true;
      return M;
    }
    M.NameIdx = 0;
    M.TargetIdx = 1;
    M.DetourFnIdx = 2;
    M.OutOrigIdx = 3;
    M.ExpectedSigIdx = 4;
    M.LenIdx = 5;
    return M;
  }

  if (Name == "mac_install_detour" || Name == "install_detour") {
    M.IsSink = true;
    M.Kind = "detour";
    M.CalleeName = Name;
    if (N == 5) {
      M.IsMacStyle5ArgDetour = true;
      M.NameIdx = 0;
      M.TargetIdx = 1;
      M.ExpectedSigIdx = 2;
      M.DetourFnIdx = 3;
      M.OutOrigIdx = 4;
      M.LenIdx = -1;
      return M;
    }
    if (N == 6) {
      M.NameIdx = 0;
      M.TargetIdx = 1;
      M.LenIdx = 5;
      // Distinguish (name, target, expected_sig, detour, orig, len) vs
      // (name, target, detour, orig, expected_sig, len) by AST argument types!
      if (isBytePtrOrByteArrayType(CE->getArg(2)->getType())) {
        M.ExpectedSigIdx = 2;
        M.DetourFnIdx = 3;
        M.OutOrigIdx = 4;
      } else {
        M.DetourFnIdx = 2;
        M.OutOrigIdx = 3;
        M.ExpectedSigIdx = 4;
      }
      return M;
    }
    M.BadArity = true;
    return M;
  }

  if (Name == "mts_apply_code_patch" || Name == "mac_apply_patch" ||
      Name == "apply_patch") {
    M.IsSink = true;
    M.Kind = "patch";
    M.CalleeName = Name;
    if (N != 5) {
      M.BadArity = true;
      return M;
    }
    M.NameIdx = 0;
    M.TargetIdx = 1;
    M.ExpectedSigIdx = 2;
    M.PatchBytesIdx = 3;
    M.LenIdx = 4;
    return M;
  }

  return M;
}

// ============================================================================
// Per-TU AST + CFG Semantic Analyzer
// ============================================================================

struct ParamBindingEnv {
  std::map<const clang::VarDecl *, const clang::Expr *> ArgExprs;
  const clang::Expr *ImplicitThisObj = nullptr;
  const BlockDataflowState *CallerState = nullptr;
  const std::map<const clang::VarDecl *, LoopCoverageInfo> *CallerForLoops =
      nullptr;
  const std::map<const clang::VarDecl *, RangeForCoverageInfo>
      *CallerRangeLoops = nullptr;
  const ParamBindingEnv *ParentEnv = nullptr;
  std::string CallerFunctionName;
  int OuterCallLine = 0;
  clang::SourceLocation OuterCallLoc;
};

class TuSemanticAnalyzer {
public:
  clang::ASTContext &Ctx;
  clang::SourceManager &SM;
  std::string TargetId;
  std::string ModuleName;
  std::string Role;
  std::string NormRepoRoot;
  std::string NormCdbRoot;
  bool IsMacTarget = false;

  TuResult &TuOut;
  GlobalReport &Report;

  std::map<const clang::VarDecl *, ParsedHookTable> Tables;
  std::map<const clang::FunctionDecl *, BlockDataflowState> FnExitStates;
  std::map<const clang::Stmt *, BlockDataflowState> StmtStates;
  std::map<const clang::FunctionDecl *,
           std::map<const clang::VarDecl *, LoopCoverageInfo>>
      FnForLoops;
  std::map<const clang::FunctionDecl *,
           std::map<const clang::VarDecl *, RangeForCoverageInfo>>
      FnRangeLoops;
  std::set<const clang::FunctionDecl *> HelperFunctionsWithSinks;
  mutable std::map<const clang::FunctionDecl *, std::unique_ptr<clang::CFG>>
      CachedCfgs;
  std::map<const clang::FunctionDecl *, BlockDataflowState>
      CachedCalleeSummaries;
  llvm::SmallPtrSet<const clang::FunctionDecl *, 8> ActiveInlineSimFns;
  mutable llvm::SmallPtrSet<const clang::FunctionDecl *, 8>
      ActiveReturnResolveFns;

  TuSemanticAnalyzer(clang::ASTContext &Ctx, llvm::StringRef TargetId,
                     llvm::StringRef ModuleName, llvm::StringRef Role,
                     llvm::StringRef NormRepoRoot, llvm::StringRef NormCdbRoot,
                     TuResult &TuOut, GlobalReport &Report)
      : Ctx(Ctx), SM(Ctx.getSourceManager()), TargetId(TargetId.str()),
        ModuleName(ModuleName.str()), Role(Role.str()),
        NormRepoRoot(NormRepoRoot.str()), NormCdbRoot(NormCdbRoot.str()),
        TuOut(TuOut), Report(Report) {
    const auto &Triple = Ctx.getTargetInfo().getTriple();
    IsMacTarget = (this->TargetId == "macos_arm64_v462_9281") ||
                  Triple.isOSDarwin() || Triple.isAArch64();
  }

  bool isUserSourceLoc(clang::SourceLocation Loc) const {
    if (Loc.isInvalid())
      return false;
    clang::SourceLocation Exp = SM.getExpansionLoc(Loc);
    if (SM.isInSystemHeader(Exp) || SM.isInSystemMacro(Exp))
      return false;
    llvm::StringRef FName = SM.getFilename(Exp);
    if (FName.empty())
      return false;
    std::string Rel = sanitizeToRepoRel(FName, NormRepoRoot, NormCdbRoot);
    std::string Low = toLowerAscii(Rel);
    if (Low.rfind("mt/third_party/", 0) == 0 ||
        Low.rfind("third_party/", 0) == 0)
      return false;
    return true;
  }

  bool isSdkHeaderLoc(clang::SourceLocation Loc) const {
    if (Loc.isInvalid())
      return false;
    clang::SourceLocation Exp = SM.getExpansionLoc(Loc);
    llvm::StringRef FName = SM.getFilename(Exp);
    if (FName.empty())
      return false;
    std::string Rel =
        toLowerAscii(sanitizeToRepoRel(FName, NormRepoRoot, NormCdbRoot));
    return Rel.rfind("mt/sdk/", 0) == 0 ||
           Rel.find("/sdk/include/") != std::string::npos ||
           Rel.find("/sdk/generated/") != std::string::npos ||
           Rel.find("mts_sdk/") != std::string::npos;
  }

  struct LocInfo {
    std::string File;
    int Line = 0;
    int Col = 0;
  };

  LocInfo getLocInfo(clang::SourceLocation Loc) const {
    LocInfo Out;
    if (Loc.isInvalid())
      return Out;
    clang::SourceLocation Exp = SM.getExpansionLoc(Loc);
    Out.File = sanitizeToRepoRel(SM.getFilename(Exp), NormRepoRoot, NormCdbRoot);
    Out.Line = static_cast<int>(SM.getExpansionLineNumber(Exp));
    Out.Col = static_cast<int>(SM.getExpansionColumnNumber(Exp));
    return Out;
  }

  std::string getExprSourceText(const clang::Expr *E) const {
    if (!E)
      return "";
    clang::SourceRange SR = E->getSourceRange();
    if (SR.isInvalid())
      return "";
    clang::CharSourceRange CSR = clang::CharSourceRange::getTokenRange(SR);
    llvm::StringRef Txt =
        clang::Lexer::getSourceText(CSR, SM, Ctx.getLangOpts());
    std::string Out;
    Out.reserve(Txt.size());
    bool LastSpace = false;
    for (char C : Txt) {
      if (std::isspace(static_cast<unsigned char>(C))) {
        if (!LastSpace && !Out.empty())
          Out.push_back(' ');
        LastSpace = true;
      } else {
        Out.push_back(C);
        LastSpace = false;
      }
    }
    if (!Out.empty() && Out.back() == ' ')
      Out.pop_back();
    return Out;
  }

  // --------------------------------------------------------------------------
  // Step 1: Collect RecoveryExprs, Hook/Patch Tables, Functions, and SDK Items
  // --------------------------------------------------------------------------

  void collectTablesAndFunctions(
      std::vector<const clang::FunctionDecl *> &OutFunctions) {
    class Collector : public clang::RecursiveASTVisitor<Collector> {
    public:
      TuSemanticAnalyzer &Self;
      std::vector<const clang::FunctionDecl *> &Functions;
      llvm::DenseSet<const clang::FunctionDecl *> SeenFns;
      llvm::DenseSet<const clang::VarDecl *> SeenTables;

      Collector(TuSemanticAnalyzer &S,
                std::vector<const clang::FunctionDecl *> &F)
          : Self(S), Functions(F) {}

      bool shouldVisitTemplateInstantiations() const { return true; }

      bool VisitRecoveryExpr(clang::RecoveryExpr *RE) {
        if (Self.isUserSourceLoc(RE->getBeginLoc())) {
          auto L = Self.getLocInfo(RE->getBeginLoc());
          ++Self.TuOut.RecoveryExprCount;
          Self.TuOut.Diagnostics.push_back(
              llvm::formatv("{0}:{1}:{2}: clang::RecoveryExpr in user source",
                            L.File, L.Line, L.Col)
                  .str());
        }
        return true;
      }

      bool VisitVarDecl(clang::VarDecl *VD) {
        if (!VD || llvm::isa<clang::ParmVarDecl>(VD))
          return true;
        if (!Self.isUserSourceLoc(VD->getLocation()) ||
            Self.isSdkHeaderLoc(VD->getLocation()) ||
            isInsideMtsSdkNamespace(VD->getDeclContext()))
          return true;
        if (VD->isTemplated())
          return true;
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        if (SeenTables.contains(Canon))
          return true;
        if (Self.Role != "core_infra")
          Self.tryParseHookTableDecl(VD, SeenTables);
        return true;
      }

      bool VisitFunctionDecl(clang::FunctionDecl *FD) {
        if (!FD || !FD->doesThisDeclarationHaveABody() ||
            FD->isDependentContext())
          return true;
        if (!Self.isUserSourceLoc(FD->getLocation()) ||
            Self.isSdkHeaderLoc(FD->getLocation()) ||
            isInsideMtsSdkNamespace(FD->getDeclContext()))
          return true;
        if (SeenFns.insert(FD).second)
          Functions.push_back(FD);
        return true;
      }

      bool VisitLambdaExpr(clang::LambdaExpr *LE) {
        if (!LE)
          return true;
        if (!Self.isUserSourceLoc(LE->getBeginLoc()) ||
            Self.isSdkHeaderLoc(LE->getBeginLoc()))
          return true;
        if (clang::CXXMethodDecl *CallOp = LE->getCallOperator()) {
          if (CallOp->doesThisDeclarationHaveABody() &&
              !CallOp->isDependentContext()) {
            if (SeenFns.insert(CallOp).second)
              Functions.push_back(CallOp);
          }
        }
        return true;
      }
    };

    Collector C(*this, OutFunctions);
    C.TraverseDecl(Ctx.getTranslationUnitDecl());
  }

  void tryParseHookTableDecl(const clang::VarDecl *VD,
                             llvm::DenseSet<const clang::VarDecl *> &Seen) {
    const clang::Expr *Init = VD->getAnyInitializer();
    if (!Init)
      return;

    clang::QualType QT = VD->getType().getCanonicalType();
    const clang::RecordDecl *ElemRecord = nullptr;
    int64_t ElemCount = -1;

    if (const auto *CAT =
            llvm::dyn_cast<clang::ConstantArrayType>(QT.getTypePtr())) {
      ElemRecord = CAT->getElementType()->getAsRecordDecl();
      ElemCount = CAT->getSize().getZExtValue();
    } else if (const auto *RT = QT->getAs<clang::RecordType>()) {
      if (const auto *CTSD =
              llvm::dyn_cast<clang::ClassTemplateSpecializationDecl>(
                  RT->getDecl())) {
        if (CTSD->getQualifiedNameAsString() == "std::array" &&
            CTSD->getTemplateArgs().size() >= 2) {
          const auto &A0 = CTSD->getTemplateArgs()[0];
          const auto &A1 = CTSD->getTemplateArgs()[1];
          if (A0.getKind() == clang::TemplateArgument::Type &&
              A1.getKind() == clang::TemplateArgument::Integral) {
            ElemRecord = A0.getAsType()->getAsRecordDecl();
            ElemCount = A1.getAsIntegral().getExtValue();
          }
        }
      }
    }
    if (!ElemRecord || ElemCount <= 0)
      return;

    auto RoleOpt = classifyHookStruct(ElemRecord);
    if (!RoleOpt)
      return;

    const clang::Expr *S = stripParensAndImplicit(Init);
    if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(S)) {
      if (CXXC->getNumArgs() >= 1)
        S = stripParensAndImplicit(CXXC->getArg(0));
    }
    const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(S);
    if (!ILE)
      return;
    // Unwrap std::array outer brace
    if (ILE->getNumInits() == 1 && ElemCount >= 1) {
      if (const auto *Inner = llvm::dyn_cast<clang::InitListExpr>(
              stripParensAndImplicit(ILE->getInit(0)))) {
        if (Inner->getType()->isArrayType())
          ILE = Inner;
      }
    }

    Seen.insert(VD->getCanonicalDecl());
    ParsedHookTable Tbl;
    Tbl.TableDecl = VD->getCanonicalDecl();
    Tbl.StructRole = *RoleOpt;

    auto TblLoc = getLocInfo(VD->getLocation());
    Tbl.Record.TargetId = TargetId;
    Tbl.Record.Module = ModuleName;
    Tbl.Record.File = TblLoc.File;
    Tbl.Record.Line = TblLoc.Line;
    Tbl.Record.TableName = VD->getNameAsString();
    Tbl.Record.StructType = ElemRecord->getNameAsString();
    Tbl.Record.RowCount = static_cast<int>(ILE->getNumInits());
    Tbl.Record.IsConst = VD->getType().isConstQualified() || VD->isConstexpr();

    std::vector<const clang::FieldDecl *> Fields;
    for (const auto *Field : RoleOpt->Record->getDefinition()->fields())
      Fields.push_back(Field);

    for (unsigned R = 0; R < ILE->getNumInits(); ++R) {
      TableRowRecord Row;
      Row.RowIndex = static_cast<int>(R);
      const clang::Expr *RowExpr = stripParensAndImplicit(ILE->getInit(R));
      auto RLoc = getLocInfo(RowExpr->getBeginLoc());
      Row.File = RLoc.File;
      Row.Line = RLoc.Line;
      Row.Kind = RoleOpt->PatchField ? "patch" : "table";

      const auto *RowILE = llvm::dyn_cast<clang::InitListExpr>(RowExpr);
      if (!RowILE) {
        Row.Status = "failed";
        Row.Diagnostic =
            llvm::formatv("{0}:{1}: non-brace table row initializer", RLoc.File,
                          RLoc.Line)
                .str();
        Tbl.Record.Rows.push_back(std::move(Row));
        continue;
      }

      auto getFieldInit = [&](const clang::FieldDecl *FD) -> const clang::Expr * {
        if (!FD)
          return nullptr;
        unsigned Idx = FD->getFieldIndex();
        return Idx < RowILE->getNumInits() ? RowILE->getInit(Idx) : nullptr;
      };

      if (const clang::Expr *NE = getFieldInit(RoleOpt->NameField)) {
        if (auto Str = extractStringLiteral(NE))
          Row.SiteName = *Str;
      }
      if (Row.SiteName.empty())
        Row.SiteName = llvm::formatv("<row_{0}>", R).str();

      if (const clang::Expr *RE = getFieldInit(RoleOpt->RvaField)) {
        if (auto RawRva = evalConstInt(RE, Ctx))
          Row.Rva = normalizeRvaInt(*RawRva, IsMacTarget);
      }
      if (!Row.Rva) {
        Row.Status = "failed";
        Row.Diagnostic =
            llvm::formatv("{0}:{1}: table row '{2}' has unresolved or invalid RVA",
                          Row.File, Row.Line, Row.SiteName)
                .str();
      }

      if (const clang::Expr *SE = getFieldInit(RoleOpt->ExpectedSigField)) {
        SigValueState SigSt = evalStaticSigExpr(SE, RoleOpt->ExpectedSigFixedDim);
        if (SigSt.State == SigValueState::ValidConstBytes) {
          Row.ExpectedSigHex = bytesToHex(SigSt.Bytes);
          Row.ExpectedSigLen = static_cast<int64_t>(SigSt.Bytes.size());
        } else if (Row.Status == "verified") {
          Row.Status = (SigSt.State == SigValueState::UnknownDynamic)
                           ? "needs_review"
                           : "failed";
          Row.Diagnostic =
              llvm::formatv("{0}:{1}: table row '{2}' invalid signature ({3})",
                            Row.File, Row.Line, Row.SiteName, SigSt.Reason)
                  .str();
        }
      }

      if (const clang::Expr *PE = getFieldInit(RoleOpt->PatchField)) {
        SigValueState PatSt = evalStaticSigExpr(PE, RoleOpt->PatchFixedDim);
        if (PatSt.State == SigValueState::ValidConstBytes) {
          Row.PatchBufLen = static_cast<int64_t>(PatSt.Bytes.size());
        } else if (PatSt.Capacity) {
          Row.PatchBufLen = *PatSt.Capacity;
        } else if (Row.Status == "verified") {
          Row.Status = "failed";
          Row.Diagnostic =
              llvm::formatv("{0}:{1}: table row '{2}' invalid patch buffer ({3})",
                            Row.File, Row.Line, Row.SiteName, PatSt.Reason)
                  .str();
        }
      }

      if (const clang::Expr *BE = getFieldInit(RoleOpt->IsPatchBoolField)) {
        if (auto BVal = evalConstInt(BE, Ctx))
          Row.Kind = (*BVal != 0) ? "patch" : "detour";
      }

      if (const clang::Expr *LE = getFieldInit(RoleOpt->LenField)) {
        // Check syntactic form did not omit required length field!
        const clang::InitListExpr *SynRow =
            RowILE->getSyntacticForm() ? RowILE->getSyntacticForm() : RowILE;
        unsigned LIdx = RoleOpt->LenField->getFieldIndex();
        if (LIdx >= SynRow->getNumInits() ||
            llvm::isa<clang::ImplicitValueInitExpr>(LE)) {
          if (Row.Status == "verified") {
            Row.Status = "failed";
            Row.Diagnostic = llvm::formatv(
                                 "{0}:{1}: table row '{2}' omits required length field",
                                 Row.File, Row.Line, Row.SiteName)
                                 .str();
          }
        } else if (auto LVal = evalLenExprStrict(LE)) {
          Row.DeclaredLen = *LVal;
        } else if (Row.Status == "verified") {
          Row.Status = "failed";
          Row.Diagnostic =
              llvm::formatv("{0}:{1}: table row '{2}' has invalid length field",
                            Row.File, Row.Line, Row.SiteName)
                  .str();
        }
      }

      Tbl.Record.Rows.push_back(std::move(Row));
    }

    Tables[Tbl.TableDecl] = std::move(Tbl);
  }

  SigValueState evalStaticSigExpr(const clang::Expr *E,
                                  std::optional<int64_t> FixedFieldDim = std::nullopt) {
    SigValueState Out;
    if (!E) {
      Out.State = SigValueState::KnownWrongOrNull;
      Out.Reason = "missing signature expression";
      return Out;
    }
    if (isNullOrZeroPtrExpr(E, Ctx)) {
      Out.State = SigValueState::KnownWrongOrNull;
      Out.Reason = "null signature pointer";
      return Out;
    }

    const clang::Expr *S = stripParensAndImplicit(E);
    if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(S)) {
      if (CXXC->getNumArgs() >= 1)
        S = stripParensAndImplicit(CXXC->getArg(0));
    }
    if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(S)) {
      std::vector<uint8_t> Bytes;
      std::string Err;
      if (parseInitListBytes(ILE, Ctx, Bytes, FixedFieldDim, Err) &&
          !Bytes.empty()) {
        Out.State = SigValueState::ValidConstBytes;
        Out.Bytes = std::move(Bytes);
        Out.Capacity = static_cast<int64_t>(Out.Bytes.size());
        return Out;
      }
      Out.State = SigValueState::KnownWrongOrNull;
      Out.Reason = Err.empty() ? "empty or non-constant byte initializer" : Err;
      return Out;
    }

    if (const clang::VarDecl *VD = unwrapByteArrayExprDecl(E)) {
      if (auto ArrInfo = extractByteArrayVar(VD, Ctx)) {
        if (!ArrInfo->DimError.empty()) {
          Out.State = SigValueState::KnownWrongOrNull;
          Out.Reason = ArrInfo->DimError;
          return Out;
        }
        if (ArrInfo->IsConst && ArrInfo->HasInitBytes &&
            !ArrInfo->Bytes.empty()) {
          if (FixedFieldDim &&
              static_cast<int64_t>(ArrInfo->Bytes.size()) != *FixedFieldDim) {
            Out.State = SigValueState::KnownWrongOrNull;
            Out.Reason = "signature array size mismatches struct field array bound";
            return Out;
          }
          Out.State = SigValueState::ValidConstBytes;
          Out.Bytes = ArrInfo->Bytes;
          Out.Capacity = ArrInfo->DeclaredDim;
          return Out;
        }
        if (!ArrInfo->IsConst) {
          Out.State = SigValueState::UnknownDynamic;
          Out.Capacity = ArrInfo->DeclaredDim;
          Out.IsLocalScratch = VD->isLocalVarDecl();
          Out.Bytes = ArrInfo->Bytes;
          Out.Reason = "non-const mutable byte buffer";
          return Out;
        }
      }
    }

    Out.State = SigValueState::KnownWrongOrNull;
    Out.Reason = "expression does not reference a const byte array";
    return Out;
  }

  // Strict length evaluator: rejects `sizeof(pointer_expr)` hazard!
  std::optional<int64_t> evalLenExprStrict(const clang::Expr *E,
                                           std::string *OutPtrHazardErr = nullptr) {
    if (!E)
      return std::nullopt;

    class SizeofPtrChecker
        : public clang::RecursiveASTVisitor<SizeofPtrChecker> {
    public:
      bool HasSizeofPtr = false;
      bool VisitUnaryExprOrTypeTraitExpr(clang::UnaryExprOrTypeTraitExpr *U) {
        if (U->getKind() == clang::UETT_SizeOf && !U->isArgumentType()) {
          const clang::Expr *Arg = U->getArgumentExpr()->IgnoreParens();
          if (Arg->getType()->isPointerType())
            HasSizeofPtr = true;
        }
        return true;
      }
    };

    SizeofPtrChecker SPC;
    SPC.TraverseStmt(const_cast<clang::Expr *>(E));
    if (SPC.HasSizeofPtr) {
      if (OutPtrHazardErr)
        *OutPtrHazardErr =
            "sizeof(...) applied to pointer expression rather than byte array";
      return std::nullopt;
    }

    return evalConstInt(E, Ctx);
  }

  // --------------------------------------------------------------------------
  // Step 2: Loop Analysis (`ForStmt` & `CXXForRangeStmt`) + CFG Dataflow
  // --------------------------------------------------------------------------

  void analyzeFunctionLoops(const clang::FunctionDecl *FD) {
    auto &ForMap = FnForLoops[FD];
    auto &RangeMap = FnRangeLoops[FD];

    class LoopVisitor : public clang::RecursiveASTVisitor<LoopVisitor> {
    public:
      TuSemanticAnalyzer &Self;
      std::map<const clang::VarDecl *, LoopCoverageInfo> &ForMap;
      std::map<const clang::VarDecl *, RangeForCoverageInfo> &RangeMap;

      LoopVisitor(TuSemanticAnalyzer &S,
                  std::map<const clang::VarDecl *, LoopCoverageInfo> &FM,
                  std::map<const clang::VarDecl *, RangeForCoverageInfo> &RM)
          : Self(S), ForMap(FM), RangeMap(RM) {}

      bool TraverseLambdaExpr(clang::LambdaExpr *) {
        // Each lambda's operator() is analyzed as its own FunctionDecl.
        return true;
      }

      bool VisitCXXForRangeStmt(clang::CXXForRangeStmt *RS) {
        const clang::VarDecl *LoopVD = RS->getLoopVariable();
        if (!LoopVD)
          return true;
        LoopVD = LoopVD->getCanonicalDecl();
        const clang::Expr *RangeInit = stripAllCasts(RS->getRangeInit());
        const clang::VarDecl *TblVD = nullptr;
        if (const auto *DRE =
                llvm::dyn_cast_or_null<clang::DeclRefExpr>(RangeInit)) {
          if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
            if (Self.Tables.count(VD->getCanonicalDecl()))
              TblVD = VD->getCanonicalDecl();
          }
        }
        if (TblVD) {
          RangeForCoverageInfo Info;
          Info.LoopVar = LoopVD;
          Info.TableDecl = TblVD;
          clang::QualType LTy = LoopVD->getType();
          Info.IsConstRef =
              LTy->isReferenceType() &&
              LTy.getNonReferenceType().isConstQualified() &&
              Self.Tables[TblVD].Record.IsConst &&
              !Self.Tables[TblVD].IsTableMutated;
          Info.ProvenFull = !Self.hasUnconditionalEarlyExitBeforeCall(RS->getBody());
          Info.LoopLine = Self.getLocInfo(RS->getForLoc()).Line;
          RangeMap[LoopVD] = Info;
        }
        return true;
      }

      bool VisitForStmt(clang::ForStmt *FS) {
        const clang::VarDecl *IdxVD = nullptr;
        std::optional<int64_t> LoVal;

        if (const clang::Stmt *Init = FS->getInit()) {
          if (const auto *DS = llvm::dyn_cast<clang::DeclStmt>(Init)) {
            if (DS->isSingleDecl()) {
              if (const auto *VD =
                      llvm::dyn_cast<clang::VarDecl>(DS->getSingleDecl())) {
                if (VD->getType()->isIntegerType()) {
                  IdxVD = VD->getCanonicalDecl();
                  LoVal = evalConstInt(VD->getInit(), Self.Ctx);
                }
              }
            }
          } else if (const auto *BO =
                         llvm::dyn_cast<clang::BinaryOperator>(Init)) {
            if (BO->getOpcode() == clang::BO_Assign) {
              if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(
                      stripParensAndImplicit(BO->getLHS()))) {
                if (const auto *VD =
                        llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
                  if (VD->getType()->isIntegerType()) {
                    IdxVD = VD->getCanonicalDecl();
                    LoVal = evalConstInt(BO->getRHS(), Self.Ctx);
                  }
                }
              }
            }
          }
        }
        if (!IdxVD)
          return true;

        LoopCoverageInfo Info;
        Info.InductionVar = IdxVD;
        Info.LoopLine = Self.getLocInfo(FS->getForLoc()).Line;

        if (!LoVal) {
          Info.Proven = false;
          Info.UnprovenReason = "non-constant loop lower bound";
          ForMap[IdxVD] = Info;
          return true;
        }
        Info.Lo = *LoVal;

        // Parse condition
        std::optional<int64_t> HiVal;
        clang::BinaryOperatorKind Op = clang::BO_LT;
        bool CondParsed = false;
        if (const auto *CondBO = llvm::dyn_cast_or_null<clang::BinaryOperator>(
                stripParensAndImplicit(FS->getCond()))) {
          auto isIdxRef = [&](const clang::Expr *X) -> bool {
            X = stripParensAndImplicit(X);
            if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(X))
              if (const auto *VD =
                      llvm::dyn_cast<clang::VarDecl>(DRE->getDecl()))
                return VD->getCanonicalDecl() == IdxVD;
            return false;
          };
          auto BOK = CondBO->getOpcode();
          if (isIdxRef(CondBO->getLHS()) &&
              (BOK == clang::BO_LT || BOK == clang::BO_LE ||
               BOK == clang::BO_NE)) {
            Op = BOK;
            HiVal = evalConstInt(CondBO->getRHS(), Self.Ctx);
            CondParsed = HiVal.has_value();
          } else if (isIdxRef(CondBO->getRHS()) &&
                     (BOK == clang::BO_GT || BOK == clang::BO_GE ||
                      BOK == clang::BO_NE)) {
            Op = (BOK == clang::BO_GT)
                     ? clang::BO_LT
                     : ((BOK == clang::BO_GE) ? clang::BO_LE : clang::BO_NE);
            HiVal = evalConstInt(CondBO->getLHS(), Self.Ctx);
            CondParsed = HiVal.has_value();
          }
        }
        if (!CondParsed) {
          Info.Proven = false;
          Info.UnprovenReason = "non-constant or unproven loop upper bound";
          ForMap[IdxVD] = Info;
          return true;
        }
        Info.Hi = *HiVal;
        Info.CmpOp = Op;

        // Parse increment
        std::optional<int64_t> StepVal;
        if (const clang::Expr *Inc = stripParensAndImplicit(FS->getInc())) {
          auto isIdxRef = [&](const clang::Expr *X) -> bool {
            X = stripParensAndImplicit(X);
            if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(X))
              if (const auto *VD =
                      llvm::dyn_cast<clang::VarDecl>(DRE->getDecl()))
                return VD->getCanonicalDecl() == IdxVD;
            return false;
          };
          if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(Inc)) {
            if ((UO->getOpcode() == clang::UO_PreInc ||
                 UO->getOpcode() == clang::UO_PostInc) &&
                isIdxRef(UO->getSubExpr())) {
              StepVal = 1;
            }
          } else if (const auto *BO =
                         llvm::dyn_cast<clang::BinaryOperator>(Inc)) {
            if (BO->getOpcode() == clang::BO_AddAssign &&
                isIdxRef(BO->getLHS())) {
              StepVal = evalConstInt(BO->getRHS(), Self.Ctx);
            } else if (BO->getOpcode() == clang::BO_Assign &&
                       isIdxRef(BO->getLHS())) {
              if (const auto *RhsAdd = llvm::dyn_cast<clang::BinaryOperator>(
                      stripParensAndImplicit(BO->getRHS()))) {
                if (RhsAdd->getOpcode() == clang::BO_Add) {
                  if (isIdxRef(RhsAdd->getLHS()))
                    StepVal = evalConstInt(RhsAdd->getRHS(), Self.Ctx);
                  else if (isIdxRef(RhsAdd->getRHS()))
                    StepVal = evalConstInt(RhsAdd->getLHS(), Self.Ctx);
                }
              }
            }
          }
        }

        if (!StepVal || *StepVal <= 0) {
          Info.Proven = false;
          Info.UnprovenReason = "non-constant or non-positive loop stride";
          ForMap[IdxVD] = Info;
          return true;
        }
        Info.Step = *StepVal;

        LoopBodyMutationChecker BodyChk(IdxVD);
        BodyChk.TraverseStmt(FS->getBody());
        if (BodyChk.MutatedOrEscaped) {
          Info.Proven = false;
          Info.UnprovenReason =
              "loop induction variable mutated or escaped inside body";
          ForMap[IdxVD] = Info;
          return true;
        }
        if (Self.hasUnconditionalEarlyExitBeforeCall(FS->getBody())) {
          Info.Proven = false;
          Info.UnprovenReason = "early break/return before install call";
          ForMap[IdxVD] = Info;
          return true;
        }

        Info.Proven = true;
        ForMap[IdxVD] = Info;
        return true;
      }
    };

    LoopVisitor LV(*this, ForMap, RangeMap);
    LV.TraverseStmt(FD->getBody());
  }

  bool hasUnconditionalEarlyExitBeforeCall(const clang::Stmt *Body) const {
    const auto *CS = llvm::dyn_cast_or_null<clang::CompoundStmt>(Body);
    if (!CS)
      return false;
    for (const clang::Stmt *S : CS->body()) {
      if (llvm::isa<clang::BreakStmt>(S) || llvm::isa<clang::ReturnStmt>(S) ||
          llvm::isa<clang::ContinueStmt>(S))
        return true;
    }
    return false;
  }

  // Extract offset provenance from `<game_ptr> + <off>` or `&<game_ptr>[<off>]`
  std::optional<OffsetProvenance>
  extractDirectOffsetProvenance(const clang::Expr *E,
                                const BlockDataflowState &State) const {
    if (!E)
      return std::nullopt;
    const clang::Expr *Cur = stripAllCasts(E);
    if (!Cur)
      return std::nullopt;

    // Check local pointer/reference variable already holding OffsetProvenance
    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(Cur)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        auto It = State.PtrVars.find(VD->getCanonicalDecl());
        if (It != State.PtrVars.end() && It->second.Valid)
          return It->second;
      }
    }

    auto isExcludedBasePtr = [&](const clang::Expr *BaseE) -> bool {
      const clang::Expr *B = stripAllCasts(BaseE);
      if (!B)
        return true;
      if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(B)) {
        if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
          // Exclude local stack arrays (`uint8_t stub[32]`, `patch[14]`)
          if (VD->isLocalVarDecl() && VD->getType()->isArrayType())
            return true;
          std::string Low = toLowerAscii(VD->getName());
          if (Low.find("exe_base") != std::string::npos ||
              Low.find("module_base") != std::string::npos ||
              Low.find("image_base") != std::string::npos || Low == "stub" ||
              Low == "stub_mem" || Low == "patch" || Low == "patch_bytes")
            return true;
          // Exclude buffers allocated via near-exec / VirtualAlloc / malloc
          if (const clang::Expr *Init = VD->getAnyInitializer()) {
            std::string InitTxt = toLowerAscii(getExprSourceText(Init));
            if (InitTxt.find("alloc_near") != std::string::npos ||
                InitTxt.find("virtualalloc") != std::string::npos ||
                InitTxt.find("malloc") != std::string::npos)
              return true;
          }
        }
      }
      if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(B)) {
        std::string Low = toLowerAscii(ME->getMemberDecl()->getName());
        if (Low.find("exe_base") != std::string::npos)
          return true;
      }
      return false;
    };

    auto populateOffsetTerm = [&](const clang::Expr *BaseE,
                                  const clang::Expr *OffE,
                                  clang::SourceLocation Loc)
        -> std::optional<OffsetProvenance> {
      if (isExcludedBasePtr(BaseE))
        return std::nullopt;

      const clang::Expr *CleanOff = stripParensAndImplicit(OffE);
      // Unwrap `kOff.bytes()` on ByteOffset
      if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(CleanOff)) {
        if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
          if (MD->getName() == "bytes")
            CleanOff = stripParensAndImplicit(MCE->getImplicitObjectArgument());
        }
      }
      CleanOff = stripAllCasts(CleanOff);

      auto OffVal = evalConstInt(OffE, Ctx);
      const clang::ValueDecl *SymDecl = nullptr;
      if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(CleanOff))
        SymDecl = DRE->getDecl();

      if (!OffVal && !SymDecl)
        return std::nullopt;

      OffsetProvenance Prov;
      Prov.Valid = true;
      Prov.BaseExpr = getExprSourceText(stripAllCasts(BaseE));
      if (SymDecl) {
        Prov.OffsetSymbol = SymDecl->getNameAsString();
        Prov.QualifiedSymbol = SymDecl->getQualifiedNameAsString();
      }
      Prov.IntValue = OffVal;
      Prov.DeclLine = getLocInfo(Loc).Line;
      return Prov;
    };

    // Form 1: `base_ptr + offset` or `offset + base_ptr`
    if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(Cur)) {
      if (BO->getOpcode() == clang::BO_Add) {
        bool LPtr = BO->getLHS()->getType()->isPointerType();
        bool RPtr = BO->getRHS()->getType()->isPointerType();
        if (LPtr && !RPtr)
          return populateOffsetTerm(BO->getLHS(), BO->getRHS(),
                                    BO->getBeginLoc());
        if (RPtr && !LPtr)
          return populateOffsetTerm(BO->getRHS(), BO->getLHS(),
                                    BO->getBeginLoc());
      }
    }

    // Form 2: `&base_ptr[offset]` where base_ptr is a byte pointer
    if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(Cur)) {
      if (UO->getOpcode() == clang::UO_AddrOf) {
        const clang::Expr *Sub = stripParensAndImplicit(UO->getSubExpr());
        if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(Sub)) {
          if (isBytePtrOrByteArrayType(ASE->getBase()->getType()))
            return populateOffsetTerm(ASE->getBase(), ASE->getIdx(),
                                      UO->getBeginLoc());
        }
      }
    }

    return std::nullopt;
  }

  std::optional<RowBindingState>
  evalTableSubscriptRowBinding(const clang::Expr *E,
                               const BlockDataflowState &State,
                               const std::map<const clang::VarDecl *, LoopCoverageInfo>
                                   &ForLoops,
                               const ParamBindingEnv *Env = nullptr) {
    const clang::Expr *S = stripParensAndImplicit(E);
    const clang::Expr *BaseExpr = nullptr;
    const clang::Expr *IdxExpr = nullptr;

    if (const auto *ASE = llvm::dyn_cast_or_null<clang::ArraySubscriptExpr>(S)) {
      BaseExpr = stripAllCasts(ASE->getBase());
      IdxExpr = stripParensAndImplicit(ASE->getIdx());
    } else if (const auto *OCE =
                   llvm::dyn_cast_or_null<clang::CXXOperatorCallExpr>(S)) {
      if (OCE->getOperator() == clang::OO_Subscript && OCE->getNumArgs() >= 2) {
        BaseExpr = stripAllCasts(OCE->getArg(0));
        IdxExpr = stripParensAndImplicit(OCE->getArg(1));
      }
    }
    if (!BaseExpr || !IdxExpr)
      return std::nullopt;

    const clang::VarDecl *TblVD = nullptr;
    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(BaseExpr)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        if (Tables.count(VD->getCanonicalDecl()))
          TblVD = VD->getCanonicalDecl();
      }
    }
    if (!TblVD)
      return std::nullopt;

    auto &Tbl = Tables[TblVD];
    RowBindingState RB;
    RB.TableDecl = TblVD;
    if (!Tbl.Record.IsConst || Tbl.IsTableMutated) {
      RB.State = RowBindingState::UnknownMutatedOrEscaped;
      RB.EscapeReason = "hook/patch table is non-const and may be mutated";
      return RB;
    }

    // Check local CFG mutation on IdxExpr parameter/reference BEFORE caller Env substitution!
    const std::map<const clang::VarDecl *, LoopCoverageInfo> *ActiveLoops =
        &ForLoops;
    const BlockDataflowState *ActiveIdxState = &State;
    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(IdxExpr)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *IdxCanon = VD->getCanonicalDecl();
        if (VD->getType()->isReferenceType()) {
          if (const PointsToSet *RefPts = lookupRefTargets(IdxCanon, State, Env)) {
            if (RefPts->Unknown || RefPts->FieldTargets.size() != 1 ||
                RefPts->FieldTargets.begin()->Field != nullptr) {
              RB.State = RowBindingState::UnknownMutatedOrEscaped;
              RB.LoopBoundUnproven = true;
              RB.EscapeReason = "ambiguous reference alias for table index";
              return RB;
            }
            IdxCanon = RefPts->FieldTargets.begin()->BaseVar;
          }
        }
        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(IdxCanon)) {
          if (State.MutatedVars.count(IdxCanon)) {
            RB.State = RowBindingState::ModifiedCopy;
            RB.EscapeReason =
                "table index parameter mutated before table row lookup";
            return RB;
          }
          if (Env) {
            auto It = Env->ArgExprs.find(PVD->getCanonicalDecl());
            if (It != Env->ArgExprs.end()) {
              IdxExpr = stripParensAndImplicit(It->second);
              if (Env->CallerForLoops)
                ActiveLoops = Env->CallerForLoops;
              if (Env->CallerState)
                ActiveIdxState = Env->CallerState;
            }
          }
        }
      }
    }
    (void)ActiveIdxState;

    if (auto ConstIdx = evalConstInt(IdxExpr, Ctx)) {
      if (*ConstIdx < 0 || *ConstIdx >= Tbl.Record.RowCount) {
        RB.State = RowBindingState::ModifiedCopy;
        RB.EscapeReason = llvm::formatv("table index {0} out of range [0, {1})",
                                        *ConstIdx, Tbl.Record.RowCount)
                              .str();
        return RB;
      }
      RB.State = RowBindingState::ImmutableRef;
      RB.Rows = {static_cast<int>(*ConstIdx)};
      return RB;
    }

    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(IdxExpr)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *CanonIdx = VD->getCanonicalDecl();
        auto LIt = ActiveLoops->find(CanonIdx);
        if (LIt != ActiveLoops->end()) {
          if (!LIt->second.Proven) {
            RB.State = RowBindingState::UnknownMutatedOrEscaped;
            RB.LoopBoundUnproven = true;
            RB.EscapeReason = LIt->second.UnprovenReason;
            return RB;
          }
          bool Oob = false;
          std::vector<int> Visited =
              LIt->second.computeVisitedForTable(Tbl.Record.RowCount, Oob);
          if (Oob) {
            RB.State = RowBindingState::ModifiedCopy;
            RB.EscapeReason = "loop bounds out of range for hook/patch table";
            return RB;
          }
          RB.State = RowBindingState::ImmutableRef;
          RB.Rows = std::move(Visited);
          return RB;
        }
      }
    }

    RB.State = RowBindingState::UnknownMutatedOrEscaped;
    RB.LoopBoundUnproven = true;
    RB.EscapeReason = "unproven runtime index into hook/patch table";
    return RB;
  }

  static bool isBaseFieldName(llvm::StringRef Name) {
    std::string Low = toLowerAscii(Name);
    return Low == "exe_base" || Low == "module_base" || Low == "image_base";
  }

  static bool recordHasBaseField(const clang::RecordDecl *RD, int Depth = 0) {
    if (!RD || Depth > 4)
      return false;
    RD = RD->getDefinition();
    if (!RD)
      return false;
    if (const auto *CXXRD = llvm::dyn_cast<clang::CXXRecordDecl>(RD)) {
      for (const clang::CXXBaseSpecifier &BS : CXXRD->bases()) {
        if (const clang::RecordDecl *BaseRD = BS.getType()->getAsRecordDecl()) {
          if (recordHasBaseField(BaseRD, Depth + 1))
            return true;
        }
      }
    }
    for (const clang::FieldDecl *F : RD->fields()) {
      if (isBaseFieldName(F->getName()))
        return true;
      if (const clang::RecordDecl *SubRD =
              F->getType().getNonReferenceType()->getAsRecordDecl()) {
        if (recordHasBaseField(SubRD, Depth + 1))
          return true;
      }
    }
    return false;
  }

  const PointsToSet *
  lookupRefTargets(const clang::VarDecl *Canon, const BlockDataflowState &State,
                   const ParamBindingEnv *Env = nullptr) const {
    if (!Canon)
      return nullptr;
    Canon = Canon->getCanonicalDecl();
    auto It = State.RefTargets.find(Canon);
    if (It != State.RefTargets.end())
      return &It->second;
    if (!llvm::isa<clang::ParmVarDecl>(Canon)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->CallerState) {
          auto CIt = CurEnv->CallerState->RefTargets.find(Canon);
          if (CIt != CurEnv->CallerState->RefTargets.end())
            return &CIt->second;
        }
      }
      if (const auto *OuterFD = llvm::dyn_cast_or_null<clang::FunctionDecl>(
              Canon->getDeclContext())) {
        auto ExIt = FnExitStates.find(OuterFD);
        if (ExIt != FnExitStates.end()) {
          auto OIt = ExIt->second.RefTargets.find(Canon);
          if (OIt != ExIt->second.RefTargets.end())
            return &OIt->second;
        }
      }
    }
    return nullptr;
  }

  const PointsToSet *
  lookupPtrTargets(const clang::VarDecl *Canon, const BlockDataflowState &State,
                   const ParamBindingEnv *Env = nullptr) const {
    if (!Canon)
      return nullptr;
    Canon = Canon->getCanonicalDecl();
    auto It = State.PtrTargets.find(Canon);
    if (It != State.PtrTargets.end())
      return &It->second;
    if (!llvm::isa<clang::ParmVarDecl>(Canon)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->CallerState) {
          auto CIt = CurEnv->CallerState->PtrTargets.find(Canon);
          if (CIt != CurEnv->CallerState->PtrTargets.end())
            return &CIt->second;
        }
      }
      if (const auto *OuterFD = llvm::dyn_cast_or_null<clang::FunctionDecl>(
              Canon->getDeclContext())) {
        auto ExIt = FnExitStates.find(OuterFD);
        if (ExIt != FnExitStates.end()) {
          auto OIt = ExIt->second.PtrTargets.find(Canon);
          if (OIt != ExIt->second.PtrTargets.end())
            return &OIt->second;
        }
      }
    }
    return nullptr;
  }

  const PointsToSet *
  lookupFieldRefTargets(const FieldTarget &FT, const BlockDataflowState &State,
                        const ParamBindingEnv *Env = nullptr) const {
    if (!FT.BaseVar || !FT.Field)
      return nullptr;
    FieldTarget Key{FT.BaseVar->getCanonicalDecl(),
                    FT.Field->getCanonicalDecl()};
    auto It = State.FieldRefTargets.find(Key);
    if (It != State.FieldRefTargets.end())
      return &It->second;
    if (!llvm::isa<clang::ParmVarDecl>(Key.BaseVar)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->CallerState) {
          auto CIt = CurEnv->CallerState->FieldRefTargets.find(Key);
          if (CIt != CurEnv->CallerState->FieldRefTargets.end())
            return &CIt->second;
        }
      }
      if (const auto *OuterFD = llvm::dyn_cast_or_null<clang::FunctionDecl>(
              Key.BaseVar->getDeclContext())) {
        auto ExIt = FnExitStates.find(OuterFD);
        if (ExIt != FnExitStates.end()) {
          auto OIt = ExIt->second.FieldRefTargets.find(Key);
          if (OIt != ExIt->second.FieldRefTargets.end())
            return &OIt->second;
        }
      }
    }
    return nullptr;
  }

  const PointsToSet *
  lookupFieldPtrTargets(const FieldTarget &FT, const BlockDataflowState &State,
                        const ParamBindingEnv *Env = nullptr) const {
    if (!FT.BaseVar || !FT.Field)
      return nullptr;
    FieldTarget Key{FT.BaseVar->getCanonicalDecl(),
                    FT.Field->getCanonicalDecl()};
    auto It = State.FieldPtrTargets.find(Key);
    if (It != State.FieldPtrTargets.end())
      return &It->second;
    if (!llvm::isa<clang::ParmVarDecl>(Key.BaseVar)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->CallerState) {
          auto CIt = CurEnv->CallerState->FieldPtrTargets.find(Key);
          if (CIt != CurEnv->CallerState->FieldPtrTargets.end())
            return &CIt->second;
        }
      }
      if (const auto *OuterFD = llvm::dyn_cast_or_null<clang::FunctionDecl>(
              Key.BaseVar->getDeclContext())) {
        auto ExIt = FnExitStates.find(OuterFD);
        if (ExIt != FnExitStates.end()) {
          auto OIt = ExIt->second.FieldPtrTargets.find(Key);
          if (OIt != ExIt->second.FieldPtrTargets.end())
            return &OIt->second;
        }
      }
    }
    return nullptr;
  }

  std::optional<PointsToSet> resolveInlineRecordMemberTargets(
      const clang::Expr *BaseExpr, const clang::FieldDecl *FD, bool IsRefField,
      const BlockDataflowState &State, int Depth,
      const ParamBindingEnv *Env) const {
    if (!BaseExpr || !FD || Depth > 8)
      return std::nullopt;
    const clang::Expr *BS = stripAllCasts(BaseExpr);
    if (!BS)
      return std::nullopt;

    auto extractFromInitVec =
        [&](const clang::RecordDecl *RD,
            llvm::ArrayRef<const clang::Expr *> Inits)
        -> std::optional<PointsToSet> {
      if (!RD)
        return std::nullopt;
      RD = RD->getDefinition();
      if (!RD)
        return std::nullopt;
      unsigned BaseOffset = 0;
      if (const auto *CXXRD = llvm::dyn_cast<clang::CXXRecordDecl>(RD))
        BaseOffset = CXXRD->getNumBases();
      for (const clang::FieldDecl *CurF : RD->fields()) {
        if (CurF->getCanonicalDecl() == FD->getCanonicalDecl()) {
          unsigned Idx = BaseOffset + CurF->getFieldIndex();
          if (Idx < Inits.size() && Inits[Idx]) {
            return IsRefField ? resolveLValueTargets(Inits[Idx], State,
                                                     Depth + 1, Env)
                              : evalPointerTargets(Inits[Idx], State,
                                                   Depth + 1, Env);
          }
          break;
        }
      }
      return std::nullopt;
    };

    if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(BS)) {
      std::vector<const clang::Expr *> Inits;
      Inits.reserve(ILE->getNumInits());
      for (unsigned I = 0; I < ILE->getNumInits(); ++I)
        Inits.push_back(ILE->getInit(I));
      return extractFromInitVec(ILE->getType()->getAsRecordDecl(), Inits);
    }
    if (const auto *PLIE = llvm::dyn_cast<clang::CXXParenListInitExpr>(BS)) {
      std::vector<const clang::Expr *> Inits;
      for (const clang::Expr *IE : PLIE->getInitExprs())
        Inits.push_back(IE);
      return extractFromInitVec(PLIE->getType()->getAsRecordDecl(), Inits);
    }
    if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(BS)) {
      if (const clang::CXXConstructorDecl *CD = CXXC->getConstructor()) {
        if (CD->isCopyOrMoveConstructor() && CXXC->getNumArgs() >= 1) {
          return resolveInlineRecordMemberTargets(
              CXXC->getArg(0), FD, IsRefField, State, Depth + 1, Env);
        }
        if (const auto *DefCD = llvm::dyn_cast_or_null<clang::CXXConstructorDecl>(
                CD->getDefinition())) {
          for (const clang::CXXCtorInitializer *CI : DefCD->inits()) {
            const clang::FieldDecl *InitFD = CI->getMember();
            if (!InitFD ||
                InitFD->getCanonicalDecl() != FD->getCanonicalDecl() ||
                !CI->getInit())
              continue;
            const clang::Expr *IE = stripAllCasts(CI->getInit());
            if (const auto *DRE =
                    llvm::dyn_cast_or_null<clang::DeclRefExpr>(IE)) {
              if (const auto *PVD =
                      llvm::dyn_cast<clang::ParmVarDecl>(DRE->getDecl())) {
                unsigned PIdx = PVD->getFunctionScopeIndex();
                if (PIdx < CXXC->getNumArgs()) {
                  return IsRefField
                             ? resolveLValueTargets(CXXC->getArg(PIdx), State,
                                                    Depth + 1, Env)
                             : evalPointerTargets(CXXC->getArg(PIdx), State,
                                                  Depth + 1, Env);
                }
              }
            }
          }
        }
      }
    }
    return std::nullopt;
  }

  const MemberPtrSet *
  lookupMemPtrTargets(const clang::VarDecl *Canon,
                      const BlockDataflowState &State,
                      const ParamBindingEnv *Env = nullptr) const {
    if (!Canon)
      return nullptr;
    Canon = Canon->getCanonicalDecl();
    auto It = State.MemPtrTargets.find(Canon);
    if (It != State.MemPtrTargets.end())
      return &It->second;
    if (!llvm::isa<clang::ParmVarDecl>(Canon)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->CallerState) {
          auto CIt = CurEnv->CallerState->MemPtrTargets.find(Canon);
          if (CIt != CurEnv->CallerState->MemPtrTargets.end())
            return &CIt->second;
        }
      }
      if (const auto *OuterFD = llvm::dyn_cast_or_null<clang::FunctionDecl>(
              Canon->getDeclContext())) {
        auto ExIt = FnExitStates.find(OuterFD);
        if (ExIt != FnExitStates.end()) {
          auto OIt = ExIt->second.MemPtrTargets.find(Canon);
          if (OIt != ExIt->second.MemPtrTargets.end())
            return &OIt->second;
        }
      }
    }
    return nullptr;
  }

  MemberPtrSet evalMemberPointerFields(
      const clang::Expr *RhsE, const BlockDataflowState &State, int Depth = 0,
      const ParamBindingEnv *Env = nullptr) const {
    MemberPtrSet Out;
    if (!RhsE || Depth > 8) {
      Out.Unknown = true;
      return Out;
    }
    const clang::Expr *S = stripAllCasts(RhsE);
    if (!S) {
      Out.Unknown = true;
      return Out;
    }
    if (isNullOrZeroPtrExpr(S, Ctx))
      return Out;

    if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
      if (UO->getOpcode() == clang::UO_AddrOf) {
        const clang::Expr *Sub = stripParensAndImplicit(UO->getSubExpr());
        if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(Sub)) {
          if (const auto *FD = llvm::dyn_cast<clang::FieldDecl>(DRE->getDecl())) {
            Out.addField(FD);
            return Out;
          }
        }
      }
    }

    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(S)) {
      if (const auto *BD = llvm::dyn_cast<clang::BindingDecl>(DRE->getDecl())) {
        if (const clang::Expr *BE = BD->getBinding())
          return evalMemberPointerFields(BE, State, Depth + 1, Env);
      }
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        if (VD->getType()->isReferenceType()) {
          PointsToSet RefPts = resolveLValueTargets(S, State, Depth + 1, Env);
          if (RefPts.Unknown || RefPts.FieldTargets.empty()) {
            Out.Unknown = true;
            return Out;
          }
          for (const FieldTarget &FT : RefPts.FieldTargets) {
            if (FT.Field != nullptr) {
              Out.Unknown = true;
              continue;
            }
            if (const MemberPtrSet *MFound =
                    lookupMemPtrTargets(FT.BaseVar, State, Env)) {
              Out.mergeFrom(*MFound);
            } else if ((FT.BaseVar->isConstexpr() ||
                        FT.BaseVar->getType().isConstQualified()) &&
                       !State.MutatedVars.count(FT.BaseVar) &&
                       FT.BaseVar->getAnyInitializer()) {
              Out.mergeFrom(evalMemberPointerFields(
                  FT.BaseVar->getAnyInitializer(), State, Depth + 1, Env));
            } else {
              Out.Unknown = true;
            }
          }
          return Out;
        }
        if (const MemberPtrSet *Found = lookupMemPtrTargets(Canon, State, Env))
          return *Found;
        if (State.MutatedVars.count(Canon)) {
          Out.Unknown = true;
          return Out;
        }
        if (VD->isInitCapture() && VD->getInit())
          return evalMemberPointerFields(VD->getInit(), State, Depth + 1, Env);
        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(VD)) {
          if (Env && Env->CallerState && !State.MutatedVars.count(Canon)) {
            auto PIt = Env->ArgExprs.find(PVD->getCanonicalDecl());
            if (PIt != Env->ArgExprs.end()) {
              return evalMemberPointerFields(PIt->second, *Env->CallerState,
                                             Depth + 1, Env->ParentEnv);
            }
          }
        }
        // Only trust static/const initializers; mutable member pointers not
        // present in the active CFG `MemPtrTargets` state must fail closed!
        if ((VD->isConstexpr() || VD->getType().isConstQualified()) &&
            VD->getAnyInitializer()) {
          return evalMemberPointerFields(VD->getAnyInitializer(), State,
                                         Depth + 1, Env);
        }
        Out.Unknown = true;
        return Out;
      }
    }

    if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(S)) {
      if (BO->getOpcode() == clang::BO_Assign)
        return evalMemberPointerFields(BO->getRHS(), State, Depth + 1, Env);
    }

    if (const auto *CO = llvm::dyn_cast<clang::ConditionalOperator>(S)) {
      MemberPtrSet TSet =
          evalMemberPointerFields(CO->getTrueExpr(), State, Depth + 1, Env);
      MemberPtrSet FSet =
          evalMemberPointerFields(CO->getFalseExpr(), State, Depth + 1, Env);
      Out.mergeFrom(TSet);
      Out.mergeFrom(FSet);
      return Out;
    }

    if (const auto *CE = llvm::dyn_cast<clang::CallExpr>(S)) {
      const clang::FunctionDecl *DirectCallee = CE->getDirectCallee();
      if (DirectCallee && DirectCallee->doesThisDeclarationHaveABody() &&
          isUserSourceLoc(DirectCallee->getLocation()) &&
          !isSdkHeaderLoc(DirectCallee->getLocation())) {
        const clang::FunctionDecl *DefFD = DirectCallee->getDefinition()
                                               ? DirectCallee->getDefinition()
                                               : DirectCallee;
        if (DefFD && DefFD->getBody() &&
            DefFD->getReturnType()->isMemberDataPointerType()) {
          // Conservative support boundary: ONLY resolve pure mutation-free
          // bodies (e.g. `return &Class::field;`). Any assignment, increment,
          // call, non-const reference, or address-of variable inside DefFD
          // degrades immediately to `Out.Unknown = true` (`needs_review`).
          class PureMemberPtrBodyChecker
              : public clang::RecursiveASTVisitor<PureMemberPtrBodyChecker> {
          public:
            bool Impure = false;
            std::vector<const clang::Expr *> RetExprs;
            bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }
            bool VisitBinaryOperator(clang::BinaryOperator *B) {
              if (B && B->isAssignmentOp())
                Impure = true;
              return !Impure;
            }
            bool VisitUnaryOperator(clang::UnaryOperator *U) {
              if (!U)
                return true;
              if (U->isIncrementDecrementOp()) {
                Impure = true;
              } else if (U->getOpcode() == clang::UO_AddrOf) {
                const clang::Expr *SubE =
                    stripParensAndImplicit(U->getSubExpr());
                const auto *D = llvm::dyn_cast_or_null<clang::DeclRefExpr>(SubE);
                if (!D || !llvm::isa<clang::FieldDecl>(D->getDecl()))
                  Impure = true;
              }
              return !Impure;
            }
            bool VisitCallExpr(clang::CallExpr *) {
              Impure = true;
              return false;
            }
            bool VisitVarDecl(clang::VarDecl *V) {
              if (V && !V->isConstexpr() &&
                  !V->getType().getNonReferenceType().isConstQualified()) {
                Impure = true;
              }
              return !Impure;
            }
            bool VisitCXXConstructExpr(clang::CXXConstructExpr *CCE) {
              if (CCE && CCE->getConstructor() &&
                  !CCE->getConstructor()->isTrivial())
                Impure = true;
              return !Impure;
            }
            bool VisitReturnStmt(clang::ReturnStmt *RS) {
              if (RS && RS->getRetValue())
                RetExprs.push_back(RS->getRetValue());
              return !Impure;
            }
          };
          PureMemberPtrBodyChecker Checker;
          Checker.TraverseStmt(DefFD->getBody());
          if (!Checker.Impure && !Checker.RetExprs.empty()) {
            const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE) &&
                                  llvm::isa<clang::CXXMethodDecl>(DefFD);
            const unsigned ArgShift = IsOpCall ? 1u : 0u;
            ParamBindingEnv CallEnv;
            for (unsigned P = 0;
                 P < DefFD->getNumParams() && (P + ArgShift) < CE->getNumArgs();
                 ++P) {
              CallEnv.ArgExprs[DefFD->getParamDecl(P)->getCanonicalDecl()] =
                  CE->getArg(P + ArgShift);
            }
            CallEnv.CallerState = &State;
            CallEnv.ParentEnv = Env;
            for (const clang::Expr *RE : Checker.RetExprs) {
              Out.mergeFrom(
                  evalMemberPointerFields(RE, State, Depth + 1, &CallEnv));
            }
            return Out;
          }
        }
      }
    }

    Out.Unknown = true;
    return Out;
  }

  void collectPureCalleeDeclAliases(const clang::Stmt *S,
                                    BlockDataflowState &Cur, int Depth,
                                    const ParamBindingEnv *CallEnv) const {
    const auto *DS = llvm::dyn_cast_or_null<clang::DeclStmt>(S);
    if (!DS)
      return;
    for (const clang::Decl *D : DS->decls()) {
      const auto *VD = llvm::dyn_cast<clang::VarDecl>(D);
      if (!VD)
        continue;
      const clang::VarDecl *Canon = VD->getCanonicalDecl();
      const clang::Expr *Init = VD->getInit();
      if (!Init)
        continue;
      Cur.InitializedLocalVars.insert(Canon);
      const clang::Expr *CleanInit = stripParensAndImplicit(Init);
      if (const auto *CXXC =
              llvm::dyn_cast<clang::CXXConstructExpr>(CleanInit)) {
        if (CXXC->getNumArgs() == 1)
          CleanInit = stripParensAndImplicit(CXXC->getArg(0));
      }
      if (VD->getType()->isReferenceType()) {
        Cur.RefTargets[Canon] =
            resolveLValueTargets(CleanInit, Cur, Depth + 1, CallEnv);
        continue;
      }
      if (VD->getType()->isPointerType()) {
        Cur.PtrTargets[Canon] =
            evalPointerTargets(Init, Cur, Depth + 1, CallEnv);
        continue;
      }
      if (VD->getType()->isMemberDataPointerType()) {
        Cur.MemPtrTargets[Canon] =
            evalMemberPointerFields(Init, Cur, Depth + 1, CallEnv);
        continue;
      }
      if (const clang::RecordDecl *VarRD = VD->getType()->getAsRecordDecl()) {
        recordAggregateMemberAliases(Canon, VarRD, Init, Cur, Depth + 1,
                                     CallEnv);
      }
    }
  }

  std::optional<PointsToSet>
  resolveCallReturnedTargets(const clang::CallExpr *CE, bool ExpectRefReturn,
                             const BlockDataflowState &State, int Depth,
                             const ParamBindingEnv *Env) const {
    if (!CE)
      return std::nullopt;
    const clang::FunctionDecl *DirectCallee = CE->getDirectCallee();
    if (!DirectCallee || !DirectCallee->doesThisDeclarationHaveABody() ||
        !isUserSourceLoc(DirectCallee->getLocation()) ||
        isSdkHeaderLoc(DirectCallee->getLocation())) {
      return std::nullopt;
    }
    const clang::FunctionDecl *DefFD = DirectCallee->getDefinition()
                                           ? DirectCallee->getDefinition()
                                           : DirectCallee;
    if (!DefFD || !DefFD->getBody())
      return std::nullopt;
    if (ExpectRefReturn && !DefFD->getReturnType()->isReferenceType())
      return std::nullopt;
    if (!ExpectRefReturn && !DefFD->getReturnType()->isPointerType())
      return std::nullopt;

    if (Depth > 8 || ActiveReturnResolveFns.contains(DefFD) ||
        ActiveReturnResolveFns.size() >= 4) {
      PointsToSet FailClosed;
      FailClosed.Unknown = true;
      return FailClosed;
    }

    // Conservative support boundary: DO NOT expand multi-hop mutation/redirection
    // analysis inside reference/pointer-returning functions. If DefFD contains ANY
    // assignment, increment/decrement, call, non-trivial constructor, or address/ref
    // taken of a pointer/member-pointer, fail closed (`Unknown = true` -> `needs_review`).
    class PureAliasBodyChecker
        : public clang::RecursiveASTVisitor<PureAliasBodyChecker> {
    public:
      bool Impure = false;
      bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }
      bool VisitBinaryOperator(clang::BinaryOperator *B) {
        if (B && B->isAssignmentOp())
          Impure = true;
        return !Impure;
      }
      bool VisitUnaryOperator(clang::UnaryOperator *U) {
        if (U && U->isIncrementDecrementOp())
          Impure = true;
        if (U && U->getOpcode() == clang::UO_AddrOf && U->getSubExpr()) {
          clang::QualType SubTy = U->getSubExpr()->getType();
          if (SubTy->isPointerType() || SubTy->isMemberPointerType())
            Impure = true;
        }
        return !Impure;
      }
      bool VisitCallExpr(clang::CallExpr *) {
        Impure = true;
        return false;
      }
      bool VisitCXXConstructExpr(clang::CXXConstructExpr *CCE) {
        if (CCE && CCE->getConstructor() &&
            !CCE->getConstructor()->isCopyOrMoveConstructor() &&
            !CCE->getConstructor()->isTrivial()) {
          Impure = true;
        }
        return !Impure;
      }
      bool VisitVarDecl(clang::VarDecl *V) {
        if (V && V->getType()->isReferenceType()) {
          clang::QualType ReferentTy = V->getType().getNonReferenceType();
          if (ReferentTy->isPointerType() || ReferentTy->isMemberPointerType())
            Impure = true;
        }
        return !Impure;
      }
    };
    PureAliasBodyChecker BodyCheck;
    BodyCheck.TraverseStmt(DefFD->getBody());
    if (BodyCheck.Impure) {
      PointsToSet FailClosed;
      FailClosed.Unknown = true;
      return FailClosed;
    }

    const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE) &&
                          llvm::isa<clang::CXXMethodDecl>(DefFD);
    const unsigned ArgShift = IsOpCall ? 1u : 0u;

    ParamBindingEnv CallEnv;
    if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(CE)) {
      CallEnv.ImplicitThisObj = MCE->getImplicitObjectArgument();
    } else if (IsOpCall && CE->getNumArgs() >= 1) {
      CallEnv.ImplicitThisObj = CE->getArg(0);
    }
    CallEnv.CallerState = &State;
    CallEnv.ParentEnv = Env;

    ActiveReturnResolveFns.insert(DefFD);
    BlockDataflowState SeedEntry = State;
    SeedEntry.Initialized = true;

    for (unsigned P = 0;
         P < DefFD->getNumParams() && (P + ArgShift) < CE->getNumArgs(); ++P) {
      const clang::ParmVarDecl *PVD = DefFD->getParamDecl(P);
      const clang::VarDecl *PCanon = PVD->getCanonicalDecl();
      const clang::Expr *ArgE = CE->getArg(P + ArgShift);
      CallEnv.ArgExprs[PCanon] = ArgE;
      if (PVD->getType()->isReferenceType()) {
        SeedEntry.RefTargets[PCanon] =
            resolveLValueTargets(ArgE, State, Depth + 1, Env);
      } else if (PVD->getType()->isPointerType()) {
        SeedEntry.PtrTargets[PCanon] =
            evalPointerTargets(ArgE, State, Depth + 1, Env);
      } else if (PVD->getType()->isMemberDataPointerType()) {
        SeedEntry.MemPtrTargets[PCanon] =
            evalMemberPointerFields(ArgE, State, Depth + 1, Env);
      } else if (const clang::RecordDecl *PRD =
                     PVD->getType()->getAsRecordDecl()) {
        recordAggregateMemberAliases(PCanon, PRD, ArgE, SeedEntry, Depth + 1,
                                     Env);
      }
    }

    const clang::CFG *Cfg = getFunctionCfg(DefFD);
    if (!Cfg) {
      ActiveReturnResolveFns.erase(DefFD);
      PointsToSet FailClosed;
      FailClosed.Unknown = true;
      return FailClosed;
    }

    std::vector<BlockDataflowState> InStates(Cfg->getNumBlockIDs());
    std::vector<BlockDataflowState> OutStates(Cfg->getNumBlockIDs());
    const unsigned EntryID = Cfg->getEntry().getBlockID();
    InStates[EntryID] = SeedEntry;

    std::deque<const clang::CFGBlock *> Worklist;
    std::vector<bool> InQueue(Cfg->getNumBlockIDs(), false);
    Worklist.push_back(&Cfg->getEntry());
    InQueue[EntryID] = true;

    int Iterations = 0;
    const int MaxIterations =
        static_cast<int>(Cfg->getNumBlockIDs()) * 16 + 64;
    while (!Worklist.empty() && Iterations++ < MaxIterations) {
      const clang::CFGBlock *Block = Worklist.front();
      Worklist.pop_front();
      unsigned BID = Block->getBlockID();
      InQueue[BID] = false;

      BlockDataflowState JoinedIn;
      if (Block == &Cfg->getEntry()) {
        JoinedIn = SeedEntry;
      } else {
        for (auto PIt = Block->pred_begin(); PIt != Block->pred_end(); ++PIt) {
          const clang::CFGBlock *Pred = *PIt;
          if (Pred && OutStates[Pred->getBlockID()].Initialized)
            JoinedIn = joinDataflowStates(JoinedIn, OutStates[Pred->getBlockID()]);
        }
        if (!JoinedIn.Initialized)
          continue;
      }
      InStates[BID] = JoinedIn;

      BlockDataflowState Cur = JoinedIn;
      for (const clang::CFGElement &Elem : *Block) {
        if (auto CS = Elem.getAs<clang::CFGStmt>())
          collectPureCalleeDeclAliases(CS->getStmt(), Cur, Depth, &CallEnv);
      }

      if (!(Cur == OutStates[BID])) {
        OutStates[BID] = Cur;
        for (auto SIt = Block->succ_begin(); SIt != Block->succ_end(); ++SIt) {
          const clang::CFGBlock *Succ = *SIt;
          if (Succ && !InQueue[Succ->getBlockID()]) {
            Worklist.push_back(Succ);
            InQueue[Succ->getBlockID()] = true;
          }
        }
      }
    }

    PointsToSet Merged;
    bool SawReturn = false;
    for (const clang::CFGBlock *Block : *Cfg) {
      if (!Block || !InStates[Block->getBlockID()].Initialized)
        continue;
      BlockDataflowState Cur = InStates[Block->getBlockID()];
      for (const clang::CFGElement &Elem : *Block) {
        auto CS = Elem.getAs<clang::CFGStmt>();
        if (!CS)
          continue;
        const clang::Stmt *St = CS->getStmt();
        collectPureCalleeDeclAliases(St, Cur, Depth, &CallEnv);
        const auto *RS = llvm::dyn_cast_or_null<clang::ReturnStmt>(St);
        if (!RS || !RS->getRetValue())
          continue;
        SawReturn = true;
        PointsToSet Sub =
            ExpectRefReturn
                ? resolveLValueTargets(RS->getRetValue(), Cur, Depth + 1,
                                       &CallEnv)
                : evalPointerTargets(RS->getRetValue(), Cur, Depth + 1,
                                     &CallEnv);
        if (Sub.Unknown)
          Merged.Unknown = true;
        if (ExpectRefReturn && Sub.FieldTargets.empty())
          Merged.Unknown = true;
        for (const FieldTarget &FT : Sub.FieldTargets) {
          if (!FT.BaseVar ||
              (FT.BaseVar->getDeclContext() == DefFD &&
               FT.BaseVar->isLocalVarDeclOrParm())) {
            Merged.Unknown = true;
          } else if (FT.Field) {
            Merged.addFieldVar(FT.BaseVar, FT.Field);
          } else {
            Merged.addWholeVar(FT.BaseVar);
          }
        }
      }
    }

    ActiveReturnResolveFns.erase(DefFD);
    if (!SawReturn || (ExpectRefReturn && Merged.FieldTargets.empty()))
      Merged.Unknown = true;
    return Merged;
  }

  PointsToSet resolveLValueTargets(const clang::Expr *LV,
                                   const BlockDataflowState &State,
                                   int Depth = 0,
                                   const ParamBindingEnv *Env = nullptr) const {
    PointsToSet Out;
    if (!LV || Depth > 8) {
      Out.Unknown = true;
      return Out;
    }
    const clang::Expr *S = stripAllCasts(LV);
    if (!S) {
      Out.Unknown = true;
      return Out;
    }

    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(S)) {
      if (const auto *BD = llvm::dyn_cast<clang::BindingDecl>(DRE->getDecl())) {
        if (const clang::VarDecl *HV = BD->getHoldingVar()) {
          const clang::VarDecl *HCanon = HV->getCanonicalDecl();
          if (HV->getType()->isReferenceType()) {
            if (const PointsToSet *Found = lookupRefTargets(HCanon, State, Env))
              return *Found;
            Out.Unknown = true;
            return Out;
          }
          Out.addWholeVar(HCanon);
          return Out;
        }
        if (const clang::Expr *BE = BD->getBinding()) {
          PointsToSet BPts = resolveLValueTargets(BE, State, Depth + 1, Env);
          if (!BPts.Unknown || !BPts.FieldTargets.empty())
            return BPts;
        }
        if (const auto *DD =
                llvm::dyn_cast_or_null<clang::VarDecl>(BD->getDecomposedDecl())) {
          const clang::VarDecl *DCanon = DD->getCanonicalDecl();
          if (DD->getType()->isReferenceType() && !State.RowVars.count(DCanon)) {
            if (const PointsToSet *Found = lookupRefTargets(DCanon, State, Env)) {
              for (const clang::VarDecl *T : Found->Targets)
                Out.addWholeVar(T);
              Out.Unknown = Found->Unknown;
              return Out;
            }
            Out.Unknown = true;
            return Out;
          }
          Out.addWholeVar(DCanon);
          return Out;
        }
      }
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        if (VD->getType()->isReferenceType() && !State.RowVars.count(Canon)) {
          if (const PointsToSet *Found = lookupRefTargets(Canon, State, Env))
            return *Found;
          if (VD->isInitCapture() && VD->getInit())
            return resolveLValueTargets(VD->getInit(), State, Depth + 1, Env);
          if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(VD)) {
            const bool IsHookSpecParam =
                classifyHookStruct(
                    PVD->getType().getNonReferenceType()->getAsRecordDecl())
                    .has_value();
            if (Env && Env->CallerState && !State.MutatedVars.count(Canon) &&
                !IsHookSpecParam) {
              auto PIt = Env->ArgExprs.find(PVD->getCanonicalDecl());
              if (PIt != Env->ArgExprs.end()) {
                return resolveLValueTargets(PIt->second, *Env->CallerState,
                                            Depth + 1, Env->ParentEnv);
              }
            }
          } else {
            if (VD->getInit())
              return resolveLValueTargets(VD->getInit(), State, Depth + 1, Env);
            Out.Unknown = true;
            return Out;
          }
        }
        Out.addWholeVar(Canon);
        return Out;
      }
    }

    if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
      if (UO->getOpcode() == clang::UO_Deref)
        return evalPointerTargets(UO->getSubExpr(), State, Depth + 1, Env);
      if (UO->getOpcode() == clang::UO_PreInc ||
          UO->getOpcode() == clang::UO_PreDec)
        return resolveLValueTargets(UO->getSubExpr(), State, Depth + 1, Env);
    }

    if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(S)) {
      if (const clang::VarDecl *ArrVD = unwrapByteArrayExprDecl(ASE->getBase())) {
        if (ArrVD->getType()->isArrayType() || State.BufVars.count(ArrVD)) {
          Out.addWholeVar(ArrVD);
          return Out;
        }
      }
      const clang::Expr *BaseS = stripAllCasts(ASE->getBase());
      if (const auto *BaseDRE =
              llvm::dyn_cast_or_null<clang::DeclRefExpr>(BaseS)) {
        if (const auto *BaseVD =
                llvm::dyn_cast<clang::VarDecl>(BaseDRE->getDecl())) {
          if (BaseVD->getType()->isArrayType()) {
            Out.addWholeVar(BaseVD->getCanonicalDecl());
            return Out;
          }
        }
      }
      return evalPointerTargets(ASE->getBase(), State, Depth + 1, Env);
    }

    if (const auto *CE = llvm::dyn_cast<clang::CallExpr>(S)) {
      if (auto RetPts =
              resolveCallReturnedTargets(CE, /*ExpectRefReturn=*/true, State,
                                         Depth + 1, Env)) {
        return *RetPts;
      }
      if (const auto *OCE = llvm::dyn_cast<clang::CXXOperatorCallExpr>(CE)) {
        if ((OCE->getOperator() == clang::OO_Subscript ||
             OCE->getOperator() == clang::OO_Star) &&
            OCE->getNumArgs() >= 1) {
          return resolveLValueTargets(OCE->getArg(0), State, Depth + 1, Env);
        }
      }
    }

    if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(S)) {
      if (const auto *FD =
              llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
        if (FD->getType()->isReferenceType()) {
          if (!ME->isArrow()) {
            if (auto TempPts = resolveInlineRecordMemberTargets(
                    ME->getBase(), FD, /*IsRefField=*/true, State, Depth + 1,
                    Env)) {
              return *TempPts;
            }
          }
          PointsToSet BasePts =
              ME->isArrow()
                  ? evalPointerTargets(ME->getBase(), State, Depth + 1, Env)
                  : resolveLValueTargets(ME->getBase(), State, Depth + 1, Env);
          Out.Unknown = BasePts.Unknown;
          if (BasePts.Targets.empty())
            Out.Unknown = true;
          for (const clang::VarDecl *ObjV : BasePts.Targets) {
            if (const PointsToSet *Found = lookupFieldRefTargets(
                    FieldTarget{ObjV, FD}, State, Env)) {
              Out.mergeFrom(*Found);
            } else {
              Out.Unknown = true;
            }
          }
          return Out;
        }

        PointsToSet BasePts =
            ME->isArrow()
                ? evalPointerTargets(ME->getBase(), State, Depth + 1, Env)
                : resolveLValueTargets(ME->getBase(), State, Depth + 1, Env);
        Out.Unknown = BasePts.Unknown;
        for (const FieldTarget &FT : BasePts.FieldTargets)
          Out.addFieldVar(FT.BaseVar, FD);
        return Out;
      }
      return ME->isArrow()
                 ? evalPointerTargets(ME->getBase(), State, Depth + 1, Env)
                 : resolveLValueTargets(ME->getBase(), State, Depth + 1, Env);
    }

    if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(S)) {
      if (BO->isAssignmentOp())
        return resolveLValueTargets(BO->getLHS(), State, Depth + 1, Env);
      if (BO->getOpcode() == clang::BO_PtrMemD ||
          BO->getOpcode() == clang::BO_PtrMemI) {
        PointsToSet BasePts =
            (BO->getOpcode() == clang::BO_PtrMemI)
                ? evalPointerTargets(BO->getLHS(), State, Depth + 1, Env)
                : resolveLValueTargets(BO->getLHS(), State, Depth + 1, Env);
        MemberPtrSet MP =
            evalMemberPointerFields(BO->getRHS(), State, Depth + 1, Env);
        if (!MP.Unknown && !MP.Fields.empty()) {
          Out.Unknown = BasePts.Unknown;
          for (const clang::VarDecl *ObjV : BasePts.Targets) {
            for (const clang::FieldDecl *FD : MP.Fields)
              Out.addFieldVar(ObjV, FD);
          }
          return Out;
        }
        // Unconfirmed member-pointer source or indirect redirection:
        // do NOT guess by field type; force `Out.Unknown = true` so writes
        // route the target object directly to `needs_review`!
        Out.Unknown = true;
        for (const clang::VarDecl *ObjV : BasePts.Targets)
          Out.addWholeVar(ObjV);
        return Out;
      }
    }

    if (const auto *CO = llvm::dyn_cast<clang::ConditionalOperator>(S)) {
      PointsToSet TSet =
          resolveLValueTargets(CO->getTrueExpr(), State, Depth + 1, Env);
      PointsToSet FSet =
          resolveLValueTargets(CO->getFalseExpr(), State, Depth + 1, Env);
      Out.mergeFrom(TSet);
      Out.mergeFrom(FSet);
      return Out;
    }

    Out.Unknown = true;
    return Out;
  }

  PointsToSet evalPointerTargets(const clang::Expr *PtrE,
                                 const BlockDataflowState &State,
                                 int Depth = 0,
                                 const ParamBindingEnv *Env = nullptr) const {
    PointsToSet Out;
    if (!PtrE || Depth > 8) {
      Out.Unknown = true;
      return Out;
    }
    const clang::Expr *S = stripAllCasts(PtrE);
    if (!S) {
      Out.Unknown = true;
      return Out;
    }
    if (isNullOrZeroPtrExpr(S, Ctx))
      return Out;

    if (llvm::isa<clang::CXXThisExpr>(S)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->ImplicitThisObj && CurEnv->CallerState) {
          if (CurEnv->ImplicitThisObj->getType()->isPointerType()) {
            return evalPointerTargets(CurEnv->ImplicitThisObj,
                                      *CurEnv->CallerState, Depth + 1,
                                      CurEnv->ParentEnv);
          }
          return resolveLValueTargets(CurEnv->ImplicitThisObj,
                                      *CurEnv->CallerState, Depth + 1,
                                      CurEnv->ParentEnv);
        }
      }
      Out.Unknown = true;
      return Out;
    }

    if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
      if (UO->getOpcode() == clang::UO_AddrOf)
        return resolveLValueTargets(UO->getSubExpr(), State, Depth + 1, Env);
      if (UO->getOpcode() == clang::UO_PreInc ||
          UO->getOpcode() == clang::UO_PostInc ||
          UO->getOpcode() == clang::UO_PreDec ||
          UO->getOpcode() == clang::UO_PostDec)
        return evalPointerTargets(UO->getSubExpr(), State, Depth + 1, Env);
    }

    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(S)) {
      if (const auto *BD = llvm::dyn_cast<clang::BindingDecl>(DRE->getDecl())) {
        if (const clang::Expr *BE = BD->getBinding())
          return evalPointerTargets(BE, State, Depth + 1, Env);
      }
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        if (VD->getType()->isArrayType() || State.BufVars.count(Canon)) {
          Out.addWholeVar(Canon);
          return Out;
        }
        if (VD->getType()->isReferenceType()) {
          PointsToSet RefPts = resolveLValueTargets(S, State, Depth + 1, Env);
          if (RefPts.Unknown) {
            Out.Unknown = true;
            return Out;
          }
          for (const FieldTarget &FT : RefPts.FieldTargets) {
            if (FT.Field != nullptr) {
              Out.Unknown = true;
              continue;
            }
            if (const PointsToSet *PFound =
                    lookupPtrTargets(FT.BaseVar, State, Env)) {
              Out.mergeFrom(*PFound);
            } else {
              Out.Unknown = true;
            }
          }
          return Out;
        }
        if (const PointsToSet *Found = lookupPtrTargets(Canon, State, Env))
          return *Found;
        if (VD->isInitCapture() && VD->getInit())
          return evalPointerTargets(VD->getInit(), State, Depth + 1, Env);
        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(VD)) {
          if (Env && Env->CallerState && !State.MutatedVars.count(Canon)) {
            auto PIt = Env->ArgExprs.find(PVD->getCanonicalDecl());
            if (PIt != Env->ArgExprs.end()) {
              return evalPointerTargets(PIt->second, *Env->CallerState,
                                        Depth + 1, Env->ParentEnv);
            }
          }
        }
        Out.Unknown = true;
        return Out;
      }
    }

    if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(S)) {
      if (BO->getOpcode() == clang::BO_Add ||
          BO->getOpcode() == clang::BO_Sub) {
        if (BO->getLHS()->getType()->isPointerType() ||
            BO->getLHS()->getType()->isArrayType())
          return evalPointerTargets(BO->getLHS(), State, Depth + 1, Env);
        if (BO->getRHS()->getType()->isPointerType() ||
            BO->getRHS()->getType()->isArrayType())
          return evalPointerTargets(BO->getRHS(), State, Depth + 1, Env);
      }
      if (BO->isAssignmentOp())
        return evalPointerTargets(BO->getLHS(), State, Depth + 1, Env);
    }

    if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(S)) {
      if (const auto *FD =
              llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
        if (FD->getType()->isPointerType()) {
          if (!ME->isArrow()) {
            if (auto TempPts = resolveInlineRecordMemberTargets(
                    ME->getBase(), FD, /*IsRefField=*/false, State, Depth + 1,
                    Env)) {
              return *TempPts;
            }
          }
          PointsToSet BasePts =
              ME->isArrow()
                  ? evalPointerTargets(ME->getBase(), State, Depth + 1, Env)
                  : resolveLValueTargets(ME->getBase(), State, Depth + 1, Env);
          Out.Unknown = BasePts.Unknown;
          if (BasePts.Targets.empty())
            Out.Unknown = true;
          for (const clang::VarDecl *ObjV : BasePts.Targets) {
            if (const PointsToSet *Found = lookupFieldPtrTargets(
                    FieldTarget{ObjV, FD}, State, Env)) {
              Out.mergeFrom(*Found);
            } else {
              Out.Unknown = true;
            }
          }
          return Out;
        }
      }
    }

    if (llvm::isa<clang::CXXNewExpr>(S))
      return Out;

    if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(S)) {
      if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
        if (MD->getName() == "data")
          return resolveLValueTargets(MCE->getImplicitObjectArgument(), State,
                                      Depth + 1, Env);
      }
    }

    if (const auto *CE = llvm::dyn_cast<clang::CallExpr>(S)) {
      if (const clang::FunctionDecl *FD = CE->getDirectCallee()) {
        std::string Low = toLowerAscii(FD->getName());
        if (Low.find("alloc_near") != std::string::npos ||
            Low == "virtualalloc" || Low == "malloc" || Low == "calloc" ||
            Low == "realloc") {
          return Out;
        }
      }
      if (auto RetPts =
              resolveCallReturnedTargets(CE, /*ExpectRefReturn=*/false, State,
                                         Depth + 1, Env)) {
        return *RetPts;
      }
    }

    if (const auto *CO = llvm::dyn_cast<clang::ConditionalOperator>(S)) {
      PointsToSet TSet =
          evalPointerTargets(CO->getTrueExpr(), State, Depth + 1, Env);
      PointsToSet FSet =
          evalPointerTargets(CO->getFalseExpr(), State, Depth + 1, Env);
      Out.mergeFrom(TSet);
      Out.mergeFrom(FSet);
      return Out;
    }

    Out.Unknown = true;
    return Out;
  }

  void recordAggregateMemberAliases(const clang::VarDecl *ObjCanon,
                                    const clang::RecordDecl *RD,
                                    const clang::Expr *InitExpr,
                                    BlockDataflowState &State, int Depth = 0,
                                    const ParamBindingEnv *Env = nullptr) const {
    if (!ObjCanon || !RD || !InitExpr || Depth > 8)
      return;
    ObjCanon = ObjCanon->getCanonicalDecl();
    RD = RD->getDefinition();
    if (!RD)
      return;

    const clang::Expr *S = stripAllCasts(InitExpr);
    if (!S)
      return;

    auto bindFromInitVec = [&](llvm::ArrayRef<const clang::Expr *> Inits) {
      unsigned BaseOffset = 0;
      if (const auto *CXXRD = llvm::dyn_cast<clang::CXXRecordDecl>(RD))
        BaseOffset = CXXRD->getNumBases();
      for (const clang::FieldDecl *FD : RD->fields()) {
        unsigned Idx = BaseOffset + FD->getFieldIndex();
        if (Idx >= Inits.size() || !Inits[Idx])
          continue;
        const clang::FieldDecl *FCanon = FD->getCanonicalDecl();
        if (FD->getType()->isReferenceType()) {
          PointsToSet FPts =
              resolveLValueTargets(Inits[Idx], State, Depth + 1, Env);
          State.FieldRefTargets[FieldTarget{ObjCanon, FCanon}] = FPts;
          if (!FD->getType().getNonReferenceType().isConstQualified()) {
            State.AddressTakenTargets.insert(FPts.FieldTargets.begin(),
                                             FPts.FieldTargets.end());
          }
        } else if (FD->getType()->isPointerType()) {
          PointsToSet PPts =
              evalPointerTargets(Inits[Idx], State, Depth + 1, Env);
          State.FieldPtrTargets[FieldTarget{ObjCanon, FCanon}] = PPts;
          if (!FD->getType()->getPointeeType().isConstQualified()) {
            State.AddressTakenTargets.insert(PPts.FieldTargets.begin(),
                                             PPts.FieldTargets.end());
          }
        }
      }
    };

    if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(S)) {
      std::vector<const clang::Expr *> Inits;
      Inits.reserve(ILE->getNumInits());
      for (unsigned I = 0; I < ILE->getNumInits(); ++I)
        Inits.push_back(ILE->getInit(I));
      bindFromInitVec(Inits);
      return;
    }
    if (const auto *PLIE = llvm::dyn_cast<clang::CXXParenListInitExpr>(S)) {
      std::vector<const clang::Expr *> Inits;
      for (const clang::Expr *IE : PLIE->getInitExprs())
        Inits.push_back(IE);
      bindFromInitVec(Inits);
      return;
    }
    if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(S)) {
      const clang::CXXConstructorDecl *CD = CXXC->getConstructor();
      if (!CD)
        return;
      if (CD->isCopyOrMoveConstructor() && CXXC->getNumArgs() >= 1) {
        PointsToSet SrcPts =
            resolveLValueTargets(CXXC->getArg(0), State, Depth + 1, Env);
        if (!SrcPts.Unknown && SrcPts.Targets.size() == 1) {
          const clang::VarDecl *SrcCanon = *SrcPts.Targets.begin();
          for (const clang::FieldDecl *FD : RD->fields()) {
            const clang::FieldDecl *FCanon = FD->getCanonicalDecl();
            FieldTarget SrcFT{SrcCanon, FCanon};
            FieldTarget DstFT{ObjCanon, FCanon};
            if (const PointsToSet *FR =
                    lookupFieldRefTargets(SrcFT, State, Env))
              State.FieldRefTargets[DstFT] = *FR;
            if (const PointsToSet *FP =
                    lookupFieldPtrTargets(SrcFT, State, Env))
              State.FieldPtrTargets[DstFT] = *FP;
          }
        } else {
          recordAggregateMemberAliases(ObjCanon, RD, CXXC->getArg(0), State,
                                       Depth + 1, Env);
        }
        return;
      }
      if (const auto *DefCD = llvm::dyn_cast_or_null<clang::CXXConstructorDecl>(
              CD->getDefinition())) {
        for (const clang::CXXCtorInitializer *CI : DefCD->inits()) {
          const clang::FieldDecl *FD = CI->getMember();
          if (!FD || !CI->getInit())
            continue;
          const clang::FieldDecl *FCanon = FD->getCanonicalDecl();
          const clang::Expr *IE = stripAllCasts(CI->getInit());
          const clang::Expr *MappedArg = nullptr;
          if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(IE)) {
            if (const auto *PVD =
                    llvm::dyn_cast<clang::ParmVarDecl>(DRE->getDecl())) {
              unsigned PIdx = PVD->getFunctionScopeIndex();
              if (PIdx < CXXC->getNumArgs())
                MappedArg = CXXC->getArg(PIdx);
            }
          }
          if (FD->getType()->isReferenceType()) {
            PointsToSet FPts;
            if (MappedArg)
              FPts = resolveLValueTargets(MappedArg, State, Depth + 1, Env);
            else
              FPts.Unknown = true;
            State.FieldRefTargets[FieldTarget{ObjCanon, FCanon}] = FPts;
            if (!FD->getType().getNonReferenceType().isConstQualified()) {
              State.AddressTakenTargets.insert(FPts.FieldTargets.begin(),
                                               FPts.FieldTargets.end());
            }
          } else if (FD->getType()->isPointerType() && MappedArg) {
            PointsToSet PPts =
                evalPointerTargets(MappedArg, State, Depth + 1, Env);
            State.FieldPtrTargets[FieldTarget{ObjCanon, FCanon}] = PPts;
            if (!FD->getType()->getPointeeType().isConstQualified()) {
              State.AddressTakenTargets.insert(PPts.FieldTargets.begin(),
                                               PPts.FieldTargets.end());
            }
          }
        }
      }
    }
  }

  void scanAddressTakenInExpr(const clang::Stmt *Root,
                              BlockDataflowState &State) const {
    if (!Root)
      return;
    class AddrScanner : public clang::RecursiveASTVisitor<AddrScanner> {
    public:
      const TuSemanticAnalyzer &Self;
      BlockDataflowState &St;
      AddrScanner(const TuSemanticAnalyzer &S, BlockDataflowState &St)
          : Self(S), St(St) {}
      bool TraverseLambdaExpr(clang::LambdaExpr *LE) {
        if (LE) {
          for (const clang::LambdaCapture &Cap : LE->captures()) {
            if (!Cap.capturesVariable() ||
                Cap.getCaptureKind() != clang::LCK_ByRef)
              continue;
            const auto *CVD =
                llvm::dyn_cast_or_null<clang::VarDecl>(Cap.getCapturedVar());
            if (!CVD)
              continue;
            const clang::VarDecl *CCanon = CVD->getCanonicalDecl();
            if (CVD->getType()->isReferenceType()) {
              if (const PointsToSet *RP = Self.lookupRefTargets(CCanon, St)) {
                for (const FieldTarget &FT : RP->FieldTargets) {
                  if (FT.BaseVar &&
                      !FT.BaseVar->getType()
                           .getNonReferenceType()
                           .isConstQualified()) {
                    St.AddressTakenTargets.insert(FT);
                  }
                }
              } else if (!CVD->getType()
                              .getNonReferenceType()
                              .isConstQualified()) {
                St.AddressTakenTargets.insert(FieldTarget{CCanon, nullptr});
              }
            } else if (!CVD->getType().isConstQualified()) {
              St.AddressTakenTargets.insert(FieldTarget{CCanon, nullptr});
            }
          }
        }
        return true;
      }
      bool VisitUnaryOperator(clang::UnaryOperator *UO) {
        if (UO->getOpcode() == clang::UO_AddrOf) {
          PointsToSet Pts = Self.resolveLValueTargets(UO->getSubExpr(), St);
          St.AddressTakenTargets.insert(Pts.FieldTargets.begin(),
                                        Pts.FieldTargets.end());
        }
        return true;
      }
      bool VisitInitListExpr(clang::InitListExpr *ILE) {
        const clang::RecordDecl *RD =
            ILE->getType()->getAsRecordDecl()
                ? ILE->getType()->getAsRecordDecl()->getDefinition()
                : nullptr;
        if (!RD)
          return true;
        unsigned BaseOffset = 0;
        if (const auto *CXXRD = llvm::dyn_cast<clang::CXXRecordDecl>(RD))
          BaseOffset = CXXRD->getNumBases();
        for (const clang::FieldDecl *FD : RD->fields()) {
          unsigned Idx = BaseOffset + FD->getFieldIndex();
          if (Idx >= ILE->getNumInits() || !ILE->getInit(Idx))
            continue;
          if (FD->getType()->isLValueReferenceType() &&
              !FD->getType().getNonReferenceType().isConstQualified()) {
            PointsToSet Pts = Self.resolveLValueTargets(ILE->getInit(Idx), St);
            St.AddressTakenTargets.insert(Pts.FieldTargets.begin(),
                                          Pts.FieldTargets.end());
          }
        }
        return true;
      }
      bool VisitCXXParenListInitExpr(clang::CXXParenListInitExpr *PLIE) {
        const clang::RecordDecl *RD =
            PLIE->getType()->getAsRecordDecl()
                ? PLIE->getType()->getAsRecordDecl()->getDefinition()
                : nullptr;
        if (!RD)
          return true;
        std::vector<const clang::Expr *> Inits;
        for (const clang::Expr *IE : PLIE->getInitExprs())
          Inits.push_back(IE);
        unsigned BaseOffset = 0;
        if (const auto *CXXRD = llvm::dyn_cast<clang::CXXRecordDecl>(RD))
          BaseOffset = CXXRD->getNumBases();
        for (const clang::FieldDecl *FD : RD->fields()) {
          unsigned Idx = BaseOffset + FD->getFieldIndex();
          if (Idx >= Inits.size() || !Inits[Idx])
            continue;
          if (FD->getType()->isLValueReferenceType() &&
              !FD->getType().getNonReferenceType().isConstQualified()) {
            PointsToSet Pts = Self.resolveLValueTargets(Inits[Idx], St);
            St.AddressTakenTargets.insert(Pts.FieldTargets.begin(),
                                          Pts.FieldTargets.end());
          }
        }
        return true;
      }
      bool VisitCXXConstructExpr(clang::CXXConstructExpr *CCE) {
        const clang::CXXConstructorDecl *CD = CCE->getConstructor();
        if (!CD)
          return true;
        for (unsigned I = 0; I < CD->getNumParams() && I < CCE->getNumArgs();
             ++I) {
          clang::QualType PTy = CD->getParamDecl(I)->getType();
          if (PTy->isLValueReferenceType() &&
              !PTy.getNonReferenceType().isConstQualified()) {
            PointsToSet Pts = Self.resolveLValueTargets(CCE->getArg(I), St);
            St.AddressTakenTargets.insert(Pts.FieldTargets.begin(),
                                          Pts.FieldTargets.end());
          }
        }
        return true;
      }
      bool VisitCallExpr(clang::CallExpr *CE) {
        if (!CE)
          return true;
        const bool ReturnsMutableAlias =
            (CE->isGLValue() && !CE->getType().isConstQualified()) ||
            (CE->getType()->isPointerType() &&
             !CE->getType()->getPointeeType().isConstQualified());
        if (!ReturnsMutableAlias)
          return true;
        auto recordArgObj = [&](const clang::Expr *Arg) {
          if (!Arg)
            return;
          PointsToSet Pts = Arg->getType()->isPointerType()
                                ? Self.evalPointerTargets(Arg, St)
                                : (Arg->isGLValue()
                                       ? Self.resolveLValueTargets(Arg, St)
                                       : PointsToSet{});
          for (const FieldTarget &FT : Pts.FieldTargets) {
            if (FT.BaseVar &&
                !FT.BaseVar->getType()
                     .getNonReferenceType()
                     .isConstQualified()) {
              St.AddressTakenTargets.insert(FT);
            }
          }
        };
        if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(CE))
          recordArgObj(MCE->getImplicitObjectArgument());
        for (unsigned I = 0; I < CE->getNumArgs(); ++I)
          recordArgObj(CE->getArg(I));
        return true;
      }
    };
    AddrScanner AS(*this, State);
    AS.TraverseStmt(const_cast<clang::Stmt *>(Root));
  }

  void ensureParamRowVarMaterialized(const clang::VarDecl *TargetCanon,
                                     BlockDataflowState &State) const {
    if (!TargetCanon || State.RowVars.count(TargetCanon))
      return;
    if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(TargetCanon)) {
      const clang::RecordDecl *PRD =
          PVD->getType().getNonReferenceType()->getAsRecordDecl();
      if (classifyHookStruct(PRD).has_value()) {
        RowBindingState RB;
        RB.FromParamDecl =
            llvm::cast<clang::ParmVarDecl>(PVD->getCanonicalDecl());
        const bool IsRef = PVD->getType()->isReferenceType();
        RB.IsValueCopy = !IsRef;
        RB.State = IsRef ? RowBindingState::ImmutableRef
                         : RowBindingState::UnmodifiedCopy;
        RB.IsOriginalRefOrUnmodified = true;
        State.RowVars[TargetCanon] = std::move(RB);
      }
    }
  }

  void invalidateOrMutateVar(const clang::VarDecl *TargetCanon,
                             BlockDataflowState &State, int Line,
                             llvm::StringRef Reason,
                             bool IsExternalUnknownEscape = false,
                             bool IsUnconfirmedIndirectWrite = false) {
    if (!TargetCanon)
      return;
    TargetCanon = TargetCanon->getCanonicalDecl();
    State.MutatedVars.insert(TargetCanon);

    clang::QualType NonRefTy = TargetCanon->getType().getNonReferenceType();
    if (NonRefTy->isIntegerType()) {
      RvaBindingState Bad;
      Bad.State = IsUnconfirmedIndirectWrite
                      ? RvaBindingState::UnknownDynamic
                      : RvaBindingState::DisplacedOrInvalidTarget;
      Bad.UnmutatedExpr = nullptr;
      Bad.DefLine = Line;
      Bad.Reason = Reason.str();
      State.RvaVars[TargetCanon] = std::move(Bad);
      if (IsUnconfirmedIndirectWrite)
        State.markReviewBaseObj(TargetCanon, Line);
      else
        State.poisonBaseObj(TargetCanon, Line);
    } else if (recordHasBaseField(NonRefTy->getAsRecordDecl())) {
      if (IsUnconfirmedIndirectWrite)
        State.markReviewBaseObj(TargetCanon, Line);
      else
        State.poisonBaseObj(TargetCanon, Line);
    }

    ensureParamRowVarMaterialized(TargetCanon, State);
    auto RIt = State.RowVars.find(TargetCanon);
    if (RIt != State.RowVars.end()) {
      if (IsExternalUnknownEscape || IsUnconfirmedIndirectWrite) {
        RIt->second.State = RowBindingState::UnknownMutatedOrEscaped;
      } else {
        RIt->second.State = RowBindingState::ModifiedCopy;
        RIt->second.HasRvaOverride = true;
        RIt->second.RvaOverride = std::nullopt;
      }
      RIt->second.LastMutationLine = Line;
      RIt->second.EscapeReason = Reason.str();
    }

    if (Tables.count(TargetCanon))
      Tables[TargetCanon].IsTableMutated = true;

    auto BIt = State.BufVars.find(TargetCanon);
    if (BIt != State.BufVars.end() && !BIt->second.IsLocalScratch) {
      BIt->second.State = SigValueState::UnknownDynamic;
      BIt->second.MutationLine = Line;
      BIt->second.Reason = Reason.str();
    }

    if (NonRefTy->isPointerType()) {
      if (State.PtrVars.count(TargetCanon))
        State.PtrVars[TargetCanon].Ambiguous = true;
      // Clear stale pointer targets completely on indirect/unknown mutation!
      State.PtrTargets[TargetCanon] = PointsToSet{};
      State.PtrTargets[TargetCanon].Unknown = true;
    }
    if (NonRefTy->isMemberDataPointerType()) {
      // Clear stale member-pointer fields completely on indirect/unknown mutation!
      State.MemPtrTargets[TargetCanon] = MemberPtrSet{};
      State.MemPtrTargets[TargetCanon].Unknown = true;
    }
    for (auto &[FT, FPts] : State.FieldPtrTargets) {
      if (FT.BaseVar == TargetCanon) {
        FPts = PointsToSet{};
        FPts.Unknown = true;
      }
    }
    State.PtrAliasVars.erase(TargetCanon);
  }

  void invalidateOrMutateFieldTarget(
      const FieldTarget &FT, BlockDataflowState &State, int Line,
      llvm::StringRef Reason, bool IsExternalUnknownEscape = false,
      std::optional<clang::BinaryOperatorKind> AssignOp = std::nullopt,
      const clang::Expr *AssignRHS = nullptr,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> *ForLoops =
          nullptr,
      bool IsUnambiguousSingleTarget = false,
      bool IsUnconfirmedIndirectWrite = false) {
    const clang::VarDecl *V =
        FT.BaseVar ? FT.BaseVar->getCanonicalDecl() : nullptr;
    if (!V)
      return;

    if (!FT.Field) {
      auto BIt = State.BufVars.find(V);
      if (BIt != State.BufVars.end() && BIt->second.IsLocalScratch)
        return;
      invalidateOrMutateVar(V, State, Line, Reason, IsExternalUnknownEscape,
                            IsUnconfirmedIndirectWrite);
      return;
    }

    const clang::FieldDecl *FD = FT.Field;
    if (FD->getType()->isPointerType()) {
      FieldTarget Key{V, FD->getCanonicalDecl()};
      State.FieldPtrTargets[Key] = PointsToSet{};
      State.FieldPtrTargets[Key].Unknown = true;
    }
    const clang::RecordDecl *FieldRD =
        FD->getType().getNonReferenceType()->getAsRecordDecl();
    const bool HitsBaseField =
        isBaseFieldName(FD->getName()) || recordHasBaseField(FieldRD);

    if (HitsBaseField) {
      if (IsUnconfirmedIndirectWrite) {
        State.markReviewBaseObj(V, Line);
      } else {
        bool ValidPureBaseAssign = false;
        if (!IsExternalUnknownEscape && IsUnambiguousSingleTarget && AssignOp &&
            *AssignOp == clang::BO_Assign && AssignRHS && ForLoops) {
          if (isBaseFieldName(FD->getName())) {
            RvaBindingState RhsSt =
                evalRvaStateExpr(AssignRHS, State, *ForLoops);
            ValidPureBaseAssign =
                (RhsSt.State == RvaBindingState::PureModuleBase);
          } else if (recordHasBaseField(FieldRD)) {
            ValidPureBaseAssign =
                isExprCleanBaseStruct(AssignRHS, State, *ForLoops);
          }
        }
        if (ValidPureBaseAssign)
          State.unpoisonBaseObj(V);
        else
          State.poisonBaseObj(V, Line);
      }
    }

    if (Tables.count(V))
      Tables[V].IsTableMutated = true;

    ensureParamRowVarMaterialized(V, State);
    auto RIt = State.RowVars.find(V);
    if (RIt != State.RowVars.end() &&
        (RIt->second.TableDecl || RIt->second.FromParamDecl)) {
      if (!IsExternalUnknownEscape && IsUnambiguousSingleTarget && AssignOp &&
          ForLoops) {
        RowBindingState Before = RIt->second;
        applyRowFieldMutation(RIt->second, FD, *AssignOp, AssignRHS, State,
                              *ForLoops, Line);
        if (!(RIt->second == Before))
          State.MutatedVars.insert(V);
      } else {
        State.MutatedVars.insert(V);
        RIt->second.State = RowBindingState::UnknownMutatedOrEscaped;
        RIt->second.LastMutationLine = Line;
        RIt->second.EscapeReason = Reason.str();
      }
    }
  }

  static bool stmtReferencesVarDecl(const clang::Stmt *S,
                                    const clang::VarDecl *TargetCanon) {
    if (!S || !TargetCanon)
      return false;
    class RefChecker : public clang::RecursiveASTVisitor<RefChecker> {
    public:
      const clang::VarDecl *Target;
      bool Found = false;
      explicit RefChecker(const clang::VarDecl *T) : Target(T) {}
      bool VisitDeclRefExpr(clang::DeclRefExpr *DRE) {
        if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
          if (VD->getCanonicalDecl() == Target)
            Found = true;
        }
        return !Found;
      }
    };
    RefChecker RC(TargetCanon->getCanonicalDecl());
    RC.TraverseStmt(const_cast<clang::Stmt *>(S));
    return RC.Found;
  }

  static bool exprReferencesVarDecl(const clang::Expr *E,
                                    const clang::VarDecl *TargetCanon) {
    return stmtReferencesVarDecl(E, TargetCanon);
  }

  static RowBindingState
  overlayRowBindingOverrides(const RowBindingState &Overlay,
                             RowBindingState Base) {
    if (Overlay.State == RowBindingState::UnknownMutatedOrEscaped) {
      Base.State = RowBindingState::UnknownMutatedOrEscaped;
      Base.LastMutationLine =
          Overlay.LastMutationLine ? Overlay.LastMutationLine
                                   : Base.LastMutationLine;
      if (!Overlay.EscapeReason.empty())
        Base.EscapeReason = Overlay.EscapeReason;
      return Base;
    }
    if (Overlay.State == RowBindingState::ModifiedCopy) {
      if (Base.State != RowBindingState::UnknownMutatedOrEscaped)
        Base.State = RowBindingState::ModifiedCopy;
      if (Overlay.LastMutationLine)
        Base.LastMutationLine = Overlay.LastMutationLine;
      if (Overlay.HasNameOverride) {
        Base.HasNameOverride = true;
        Base.NameOverride = Overlay.NameOverride;
      }
      if (Overlay.HasRvaOverride) {
        Base.HasRvaOverride = true;
        Base.RvaOverride = Overlay.RvaOverride;
      }
      if (Overlay.HasSigOverride) {
        Base.HasSigOverride = true;
        Base.SigOverride = Overlay.SigOverride;
      }
      if (Overlay.HasPatchOverride) {
        Base.HasPatchOverride = true;
        Base.PatchOverride = Overlay.PatchOverride;
      }
      if (Overlay.HasLenOverride) {
        Base.HasLenOverride = true;
        Base.LenOverride = Overlay.LenOverride;
      }
      return Base;
    }
    if (Overlay.IsValueCopy && Base.State == RowBindingState::ImmutableRef) {
      Base.State = RowBindingState::UnmodifiedCopy;
    }
    return Base;
  }

  RvaBindingState combineBaseAndRvaStates(const RvaBindingState &BaseSt,
                                          const RvaBindingState &RvaSt,
                                          int FallbackLine) const {
    (void)BaseSt;
    if (RvaSt.State == RvaBindingState::ConstInt) {
      if (auto Norm = normalizeRvaInt(RvaSt.IntVal, IsMacTarget)) {
        RvaBindingState Res = RvaSt;
        Res.State = RvaBindingState::BasePlusConstRva;
        Res.RvaVal = *Norm;
        Res.DefLine = FallbackLine;
        return Res;
      }
      RvaBindingState Bad;
      Bad.State = RvaBindingState::DisplacedOrInvalidTarget;
      Bad.DefLine = FallbackLine;
      Bad.Reason =
          "extra displacement or out-of-range offset added to module base";
      return Bad;
    }
    if (RvaSt.State == RvaBindingState::RowFieldRva) {
      RvaBindingState Res = RvaSt;
      Res.State = RvaBindingState::BasePlusRowField;
      return Res;
    }
    if (RvaSt.State == RvaBindingState::ParamRva) {
      RvaBindingState Res = RvaSt;
      Res.State = RvaBindingState::BasePlusParamRva;
      return Res;
    }
    if (RvaSt.State == RvaBindingState::DisplacedOrInvalidTarget ||
        RvaSt.State == RvaBindingState::InvalidOrNull) {
      RvaBindingState Bad;
      Bad.State = RvaBindingState::DisplacedOrInvalidTarget;
      Bad.DefLine = RvaSt.DefLine ? RvaSt.DefLine : FallbackLine;
      Bad.Reason = RvaSt.Reason.empty()
                       ? "invalid or displaced RVA expression"
                       : RvaSt.Reason;
      return Bad;
    }
    if (RvaSt.State == RvaBindingState::PureModuleBase ||
        RvaSt.State == RvaBindingState::BasePlusConstRva ||
        RvaSt.State == RvaBindingState::BasePlusRowField ||
        RvaSt.State == RvaBindingState::BasePlusParamRva) {
      RvaBindingState Bad;
      Bad.State = RvaBindingState::DisplacedOrInvalidTarget;
      Bad.DefLine = FallbackLine;
      Bad.Reason = "duplicate module base or extra displacement on target VA";
      return Bad;
    }
    RvaBindingState Unk;
    Unk.State = RvaBindingState::UnknownDynamic;
    Unk.DefLine = RvaSt.DefLine ? RvaSt.DefLine : FallbackLine;
    Unk.Reason = RvaSt.Reason.empty() ? "unresolvable dynamic RVA expression"
                                      : RvaSt.Reason;
    return Unk;
  }

  static bool isModuleBaseParamName(llvm::StringRef Name) {
    std::string Low = toLowerAscii(Name);
    return Low == "exe_base" || Low == "base" || Low == "b" ||
           Low == "module_base" || Low == "image_base" || Low == "slide";
  }

  bool isVarMutatedInStateOrEnv(const clang::VarDecl *V,
                                const BlockDataflowState &State,
                                const ParamBindingEnv *Env = nullptr) const {
    if (!V)
      return false;
    V = V->getCanonicalDecl();
    if (State.MutatedVars.count(V))
      return true;
    for (const ParamBindingEnv *CurEnv = Env; CurEnv;
         CurEnv = CurEnv->ParentEnv) {
      if (CurEnv->CallerState && CurEnv->CallerState->MutatedVars.count(V))
        return true;
    }
    return false;
  }

  bool isBaseObjPoisoned(
      const clang::VarDecl *ObjCanon, const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env = nullptr, int *OutLine = nullptr,
      int Depth = 0) {
    if (!ObjCanon || Depth > 8)
      return false;
    ObjCanon = ObjCanon->getCanonicalDecl();

    if (State.PoisonedBaseObjs.count(ObjCanon)) {
      if (OutLine) {
        auto LIt = State.PoisonedBaseLines.find(ObjCanon);
        if (LIt != State.PoisonedBaseLines.end() && LIt->second > 0)
          *OutLine = LIt->second;
      }
      return true;
    }

    for (const ParamBindingEnv *CurEnv = Env; CurEnv;
         CurEnv = CurEnv->ParentEnv) {
      if (CurEnv->CallerState &&
          CurEnv->CallerState->PoisonedBaseObjs.count(ObjCanon)) {
        if (OutLine) {
          auto LIt = CurEnv->CallerState->PoisonedBaseLines.find(ObjCanon);
          if (LIt != CurEnv->CallerState->PoisonedBaseLines.end() &&
              LIt->second > 0)
            *OutLine = LIt->second;
        }
        return true;
      }
    }

    if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(ObjCanon)) {
      if (Env && Env->CallerState) {
        auto PIt = Env->ArgExprs.find(PVD->getCanonicalDecl());
        if (PIt != Env->ArgExprs.end()) {
          const clang::Expr *ArgE = PIt->second;
          const auto &CallerLoops =
              Env->CallerForLoops ? *Env->CallerForLoops : ForLoops;
          if (PVD->getType()->isPointerType()) {
            PointsToSet PtrPts = evalPointerTargets(ArgE, *Env->CallerState, 0,
                                                    Env->ParentEnv);
            if (PtrPts.Unknown || PtrPts.Targets.empty()) {
              if (OutLine && *OutLine == 0)
                *OutLine = getLocInfo(ArgE->getBeginLoc()).Line;
              return true;
            }
            for (const clang::VarDecl *T : PtrPts.Targets) {
              if (isBaseObjPoisoned(T, *Env->CallerState, CallerLoops,
                                    Env->ParentEnv, OutLine, Depth + 1))
                return true;
            }
          } else if (recordHasBaseField(PVD->getType()
                                            .getNonReferenceType()
                                            ->getAsRecordDecl())) {
            if (!isExprCleanBaseStruct(ArgE, *Env->CallerState, CallerLoops,
                                       Env->ParentEnv, OutLine, Depth + 1)) {
              if (OutLine && *OutLine == 0)
                *OutLine = getLocInfo(ArgE->getBeginLoc()).Line;
              return true;
            }
          }
        }
      }
    }

    return false;
  }

  bool isBaseObjNeedsReview(
      const clang::VarDecl *ObjCanon, const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env = nullptr, int *OutLine = nullptr,
      int Depth = 0) {
    if (!ObjCanon || Depth > 8)
      return false;
    ObjCanon = ObjCanon->getCanonicalDecl();
    if (State.ReviewBaseObjs.count(ObjCanon)) {
      if (OutLine) {
        auto LIt = State.ReviewBaseLines.find(ObjCanon);
        if (LIt != State.ReviewBaseLines.end() && LIt->second > 0)
          *OutLine = LIt->second;
      }
      return true;
    }
    for (const ParamBindingEnv *CurEnv = Env; CurEnv;
         CurEnv = CurEnv->ParentEnv) {
      if (CurEnv->CallerState &&
          CurEnv->CallerState->ReviewBaseObjs.count(ObjCanon)) {
        if (OutLine) {
          auto LIt = CurEnv->CallerState->ReviewBaseLines.find(ObjCanon);
          if (LIt != CurEnv->CallerState->ReviewBaseLines.end() &&
              LIt->second > 0)
            *OutLine = LIt->second;
        }
        return true;
      }
    }
    if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(ObjCanon)) {
      if (Env && Env->CallerState) {
        auto PIt = Env->ArgExprs.find(PVD->getCanonicalDecl());
        if (PIt != Env->ArgExprs.end()) {
          const clang::Expr *ArgE = PIt->second;
          const auto &CallerLoops =
              Env->CallerForLoops ? *Env->CallerForLoops : ForLoops;
          PointsToSet Pts = PVD->getType()->isPointerType()
                                ? evalPointerTargets(ArgE, *Env->CallerState, 0,
                                                     Env->ParentEnv)
                                : resolveLValueTargets(ArgE, *Env->CallerState,
                                                       0, Env->ParentEnv);
          for (const clang::VarDecl *T : Pts.Targets) {
            if (isBaseObjNeedsReview(T, *Env->CallerState, CallerLoops,
                                     Env->ParentEnv, OutLine, Depth + 1))
              return true;
          }
        }
      }
    }
    return false;
  }

  bool checkAggregateBaseFieldInits(
      const clang::RecordDecl *RD, llvm::ArrayRef<const clang::Expr *> Inits,
      const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env, int *OutLine, int Depth) {
    if (!RD)
      return false;
    RD = RD->getDefinition();
    if (!RD)
      return false;

    unsigned BaseOffset = 0;
    if (const auto *CXXRD = llvm::dyn_cast<clang::CXXRecordDecl>(RD)) {
      BaseOffset = CXXRD->getNumBases();
      unsigned BIdx = 0;
      for (const clang::CXXBaseSpecifier &BS : CXXRD->bases()) {
        if (const clang::RecordDecl *BaseRD =
                BS.getType()->getAsRecordDecl()) {
          if (recordHasBaseField(BaseRD)) {
            if (BIdx >= Inits.size() ||
                !isExprCleanBaseStruct(Inits[BIdx], State, ForLoops, Env,
                                       OutLine, Depth + 1))
              return false;
          }
        }
        ++BIdx;
      }
    }

    for (const clang::FieldDecl *FD : RD->fields()) {
      unsigned Idx = BaseOffset + FD->getFieldIndex();
      if (isBaseFieldName(FD->getName())) {
        if (Idx >= Inits.size())
          return false;
        const clang::Expr *FE = Inits[Idx];
        if (!FE || llvm::isa<clang::ImplicitValueInitExpr>(FE))
          return false;
        if (const auto *DIE = llvm::dyn_cast<clang::CXXDefaultInitExpr>(FE))
          FE = DIE->getExpr();
        RvaBindingState FSt = evalRvaStateExpr(FE, State, ForLoops, Env);
        if (FSt.State != RvaBindingState::PureModuleBase) {
          if (OutLine && FSt.DefLine > 0)
            *OutLine = FSt.DefLine;
          return false;
        }
      } else if (const clang::RecordDecl *SubRD =
                     FD->getType().getNonReferenceType()->getAsRecordDecl()) {
        if (recordHasBaseField(SubRD)) {
          if (Idx >= Inits.size() ||
              !isExprCleanBaseStruct(Inits[Idx], State, ForLoops, Env, OutLine,
                                     Depth + 1))
            return false;
        }
      }
    }
    return true;
  }

  bool isExprCleanBaseStruct(
      const clang::Expr *E, const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env = nullptr, int *OutLine = nullptr,
      int Depth = 0) {
    if (!E || Depth > 8)
      return false;
    const clang::Expr *S = stripAllCasts(E);
    if (!S)
      return false;

    if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(S)) {
      if (CXXC->getConstructor()->isCopyOrMoveConstructor() &&
          CXXC->getNumArgs() >= 1) {
        return isExprCleanBaseStruct(CXXC->getArg(0), State, ForLoops, Env,
                                     OutLine, Depth + 1);
      }
      if (CXXC->getNumArgs() == 0)
        return false;
      const clang::CXXConstructorDecl *CD = CXXC->getConstructor();
      if (CD) {
        if (const auto *DefCD = llvm::dyn_cast_or_null<clang::CXXConstructorDecl>(
                CD->getDefinition())) {
          bool SawBaseInit = false;
          for (const clang::CXXCtorInitializer *CI : DefCD->inits()) {
            const clang::FieldDecl *FD = CI->getMember();
            if (!FD)
              continue;
            if (isBaseFieldName(FD->getName())) {
              SawBaseInit = true;
              const clang::Expr *IE = stripAllCasts(CI->getInit());
              if (const auto *DRE =
                      llvm::dyn_cast_or_null<clang::DeclRefExpr>(IE)) {
                if (const auto *PVD =
                        llvm::dyn_cast<clang::ParmVarDecl>(DRE->getDecl())) {
                  unsigned PIdx = PVD->getFunctionScopeIndex();
                  if (PIdx < CXXC->getNumArgs()) {
                    RvaBindingState ASt = evalRvaStateExpr(
                        CXXC->getArg(PIdx), State, ForLoops, Env);
                    if (ASt.State != RvaBindingState::PureModuleBase) {
                      if (OutLine && ASt.DefLine > 0)
                        *OutLine = ASt.DefLine;
                      return false;
                    }
                    continue;
                  }
                }
              }
              RvaBindingState ISt =
                  evalRvaStateExpr(CI->getInit(), State, ForLoops, Env);
              if (ISt.State != RvaBindingState::PureModuleBase)
                return false;
            }
          }
          if (SawBaseInit)
            return true;
        }
      }
      return false;
    }

    if (llvm::isa<clang::CXXScalarValueInitExpr>(S))
      return false;

    if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(S)) {
      std::vector<const clang::Expr *> Inits;
      Inits.reserve(ILE->getNumInits());
      for (unsigned I = 0; I < ILE->getNumInits(); ++I)
        Inits.push_back(ILE->getInit(I));
      return checkAggregateBaseFieldInits(ILE->getType()->getAsRecordDecl(),
                                          Inits, State, ForLoops, Env, OutLine,
                                          Depth);
    }

    if (const auto *PLIE = llvm::dyn_cast<clang::CXXParenListInitExpr>(S)) {
      std::vector<const clang::Expr *> Inits;
      for (const clang::Expr *IE : PLIE->getInitExprs())
        Inits.push_back(IE);
      return checkAggregateBaseFieldInits(PLIE->getType()->getAsRecordDecl(),
                                          Inits, State, ForLoops, Env, OutLine,
                                          Depth);
    }

    if (const auto *CO = llvm::dyn_cast<clang::ConditionalOperator>(S)) {
      return isExprCleanBaseStruct(CO->getTrueExpr(), State, ForLoops, Env,
                                   OutLine, Depth + 1) &&
             isExprCleanBaseStruct(CO->getFalseExpr(), State, ForLoops, Env,
                                   OutLine, Depth + 1);
    }

    if (S->isGLValue()) {
      PointsToSet Pts = resolveLValueTargets(S, State, 0, Env);
      if (Pts.Unknown || Pts.Targets.empty())
        return false;
      for (const clang::VarDecl *ObjCanon : Pts.Targets) {
        if (isBaseObjPoisoned(ObjCanon, State, ForLoops, Env, OutLine,
                              Depth + 1) ||
            isBaseObjNeedsReview(ObjCanon, State, ForLoops, Env, OutLine,
                                 Depth + 1))
          return false;
      }
      return true;
    }

    return false;
  }

  RvaBindingState evalRvaStateExpr(
      const clang::Expr *E, const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env = nullptr,
      llvm::SmallPtrSetImpl<const clang::VarDecl *> *ActiveVars = nullptr) {
    RvaBindingState Out;
    if (!E) {
      Out.State = RvaBindingState::InvalidOrNull;
      Out.Reason = "missing RVA expression";
      return Out;
    }
    const clang::Expr *S = stripAllCasts(E);
    Out.DefLine = getLocInfo(E->getBeginLoc()).Line;

    if (isNullOrZeroPtrExpr(S, Ctx)) {
      Out.State = RvaBindingState::InvalidOrNull;
      Out.Reason = "null or zero target address";
      return Out;
    }

    llvm::SmallPtrSet<const clang::VarDecl *, 8> LocalActive;
    llvm::SmallPtrSetImpl<const clang::VarDecl *> &SeenVars =
        ActiveVars ? *ActiveVars : LocalActive;

    // 1. Check variable/parameter/reference/binding in local CFG State BEFORE caller Env substitution!
    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(S)) {
      if (const auto *BD = llvm::dyn_cast<clang::BindingDecl>(DRE->getDecl())) {
        if (const clang::Expr *BE = BD->getBinding())
          return evalRvaStateExpr(BE, State, ForLoops, Env, &SeenVars);
      }
      if (const auto *OrigVD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *VD = OrigVD;
        const clang::VarDecl *Canon = VD->getCanonicalDecl();

        // Resolve reference alias (`uintptr_t& ref = target;` or `uintptr_t& rb = c.exe_base;`)
        if (VD->getType()->isReferenceType()) {
          PointsToSet InitCapStorage;
          const PointsToSet *RefPts = lookupRefTargets(Canon, State, Env);
          if (!RefPts && VD->isInitCapture() && VD->getInit()) {
            InitCapStorage = resolveLValueTargets(VD->getInit(), State, 0, Env);
            RefPts = &InitCapStorage;
          }
          if (RefPts) {
            if (RefPts->Unknown || RefPts->FieldTargets.size() != 1) {
              for (const FieldTarget &FT : RefPts->FieldTargets) {
                if (!FT.Field &&
                    isVarMutatedInStateOrEnv(FT.BaseVar, State, Env)) {
                  Out.State = RvaBindingState::DisplacedOrInvalidTarget;
                  Out.Reason =
                      "target/RVA variable mutated through reference alias";
                  return Out;
                }
                if (!FT.Field || isBaseFieldName(FT.Field->getName())) {
                  int PoisonLn = 0;
                  if (isBaseObjPoisoned(FT.BaseVar, State, ForLoops, Env,
                                        &PoisonLn)) {
                    Out.State = RvaBindingState::DisplacedOrInvalidTarget;
                    if (PoisonLn > 0)
                      Out.DefLine = PoisonLn;
                    Out.Reason =
                        "module base field mutated through reference alias";
                    return Out;
                  }
                }
              }
              Out.State = RvaBindingState::UnknownDynamic;
              Out.Reason = "ambiguous reference alias target";
              return Out;
            }

            const FieldTarget &FT = *RefPts->FieldTargets.begin();
            if (FT.Field != nullptr) {
              if (isBaseFieldName(FT.Field->getName())) {
                int PoisonLn = 0;
                if (isBaseObjPoisoned(FT.BaseVar, State, ForLoops, Env,
                                      &PoisonLn)) {
                  Out.State = RvaBindingState::DisplacedOrInvalidTarget;
                  if (PoisonLn > 0)
                    Out.DefLine = PoisonLn;
                  Out.Reason = "module base field mutated to non-base value";
                  return Out;
                }
                int ReviewLn = 0;
                if (isBaseObjNeedsReview(FT.BaseVar, State, ForLoops, Env,
                                         &ReviewLn)) {
                  Out.State = RvaBindingState::UnknownDynamic;
                  if (ReviewLn > 0)
                    Out.DefLine = ReviewLn;
                  Out.Reason =
                      "unconfirmed indirect pointer/member-pointer redirection may affect module base";
                  return Out;
                }
                Out.State = RvaBindingState::PureModuleBase;
                return Out;
              }
              Out.State = RvaBindingState::UnknownDynamic;
              Out.Reason = "reference bound to non-base struct field";
              return Out;
            }
            Canon = FT.BaseVar;
            VD = Canon;
          }
        }

        // 1a. Check local CFG RvaVars & MutatedVars FIRST!
        auto It = State.RvaVars.find(Canon);
        if (It != State.RvaVars.end() &&
            It->second.State != RvaBindingState::Unset) {
          RvaBindingState Copy = It->second;
          if (State.MutatedVars.count(Canon) ||
              Copy.State == RvaBindingState::DisplacedOrInvalidTarget ||
              Copy.State == RvaBindingState::InvalidOrNull) {
            return Copy;
          }
          // Re-evaluate unmutated helper-local expression (e.g.
          // `const uintptr_t target = ctx.exe_base + spec.rva;` or `b + rva`)
          // in its exact definition CFG state under the caller's `Env`!
          if (Env && Copy.UnmutatedExpr && !SeenVars.contains(Canon)) {
            SeenVars.insert(Canon);
            auto DefStIt = StmtStates.find(Copy.UnmutatedExpr);
            const BlockDataflowState &DefState =
                (DefStIt != StmtStates.end()) ? DefStIt->second : State;
            RvaBindingState ReEval = evalRvaStateExpr(
                Copy.UnmutatedExpr, DefState, ForLoops, Env, &SeenVars);
            SeenVars.erase(Canon);
            return ReEval;
          }
          if (Copy.State == RvaBindingState::BasePlusParamRva && Env &&
              Copy.ParamDecl) {
            auto PIt = Env->ArgExprs.find(Copy.ParamDecl->getCanonicalDecl());
            if (PIt != Env->ArgExprs.end() && Env->CallerState) {
              RvaBindingState BaseDummy;
              BaseDummy.State = RvaBindingState::PureModuleBase;
              RvaBindingState Sub = evalRvaStateExpr(
                  PIt->second, *Env->CallerState,
                  Env->CallerForLoops ? *Env->CallerForLoops : ForLoops,
                  Env->ParentEnv);
              return combineBaseAndRvaStates(BaseDummy, Sub, Copy.DefLine);
            }
          }
          return Copy;
        }

        if (State.MutatedVars.count(Canon)) {
          Out.State = RvaBindingState::DisplacedOrInvalidTarget;
          Out.Reason =
              "target/RVA variable or parameter mutated before install call";
          return Out;
        }

        // 1b. Unmutated ParmVarDecl: substitute caller argument via Env, or classify entry parameter
        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(VD)) {
          if (Env) {
            auto PIt = Env->ArgExprs.find(Canon);
            if (PIt != Env->ArgExprs.end() && Env->CallerState) {
              RvaBindingState Sub = evalRvaStateExpr(
                  PIt->second, *Env->CallerState,
                  Env->CallerForLoops ? *Env->CallerForLoops : ForLoops,
                  Env->ParentEnv);
              if (Sub.State == RvaBindingState::ConstInt)
                Sub.FromParamOrLocal = true;
              return Sub;
            }
          }
          if (!State.PoisonedBaseObjs.count(Canon) &&
              isModuleBaseParamName(PVD->getName())) {
            if (State.ReviewBaseObjs.count(Canon)) {
              Out.State = RvaBindingState::UnknownDynamic;
              auto LIt = State.ReviewBaseLines.find(Canon);
              if (LIt != State.ReviewBaseLines.end() && LIt->second > 0)
                Out.DefLine = LIt->second;
              Out.Reason = "unconfirmed indirect write may affect global module base";
              return Out;
            }
            for (const ParamBindingEnv *CurEnv = Env; CurEnv;
                 CurEnv = CurEnv->ParentEnv) {
              if (CurEnv->CallerState &&
                  CurEnv->CallerState->ReviewBaseObjs.count(Canon)) {
                Out.State = RvaBindingState::UnknownDynamic;
                auto LIt = CurEnv->CallerState->ReviewBaseLines.find(Canon);
                if (LIt != CurEnv->CallerState->ReviewBaseLines.end() &&
                    LIt->second > 0)
                  Out.DefLine = LIt->second;
                Out.Reason = "unconfirmed indirect write may affect global module base";
                return Out;
              }
            }
            Out.State = RvaBindingState::PureModuleBase;
            return Out;
          }
          Out.State = RvaBindingState::ParamRva;
          Out.ParamDecl = Canon;
          return Out;
        }

        // 1c. Lambda-captured local variable from enclosing function (`const uintptr_t b = ctx.exe_base;`)
        if (VD->isLocalVarDecl()) {
          for (const ParamBindingEnv *CurEnv = Env; CurEnv;
               CurEnv = CurEnv->ParentEnv) {
            if (!CurEnv->CallerState)
              continue;
            const BlockDataflowState &CSt = *CurEnv->CallerState;
            auto CIt = CSt.RvaVars.find(Canon);
            if (CIt != CSt.RvaVars.end() &&
                CIt->second.State != RvaBindingState::Unset) {
              RvaBindingState Copy = CIt->second;
              if (CSt.MutatedVars.count(Canon) ||
                  Copy.State == RvaBindingState::DisplacedOrInvalidTarget ||
                  Copy.State == RvaBindingState::InvalidOrNull) {
                return Copy;
              }
              if (CurEnv->ParentEnv && Copy.UnmutatedExpr &&
                  !SeenVars.contains(Canon)) {
                SeenVars.insert(Canon);
                auto DefStIt = StmtStates.find(Copy.UnmutatedExpr);
                const BlockDataflowState &DefState =
                    (DefStIt != StmtStates.end()) ? DefStIt->second : CSt;
                RvaBindingState ReEval = evalRvaStateExpr(
                    Copy.UnmutatedExpr, DefState,
                    CurEnv->CallerForLoops ? *CurEnv->CallerForLoops : ForLoops,
                    CurEnv->ParentEnv, &SeenVars);
                SeenVars.erase(Canon);
                return ReEval;
              }
              return Copy;
            }
            if (CSt.MutatedVars.count(Canon)) {
              Out.State = RvaBindingState::DisplacedOrInvalidTarget;
              Out.Reason =
                  "captured outer target/base variable mutated before call";
              return Out;
            }
          }
          if (const auto *OuterFD =
                  llvm::dyn_cast_or_null<clang::FunctionDecl>(
                      VD->getDeclContext())) {
            auto ExIt = FnExitStates.find(OuterFD);
            if (ExIt != FnExitStates.end()) {
              auto CIt = ExIt->second.RvaVars.find(Canon);
              if (CIt != ExIt->second.RvaVars.end() &&
                  CIt->second.State != RvaBindingState::Unset) {
                return CIt->second;
              }
            }
          }
        }

        // 1d. Global/namespace-scope mutable module base (`g_exe_base`)
        if (VD->hasGlobalStorage() && !VD->isLocalVarDecl() &&
            !VD->isConstexpr() && !VD->getType().isConstQualified()) {
          std::string VLow = toLowerAscii(VD->getName());
          if (VLow == "exe_base" || VLow == "g_exe_base" ||
              VLow.find("exe_base") != std::string::npos ||
              VLow.find("module_base") != std::string::npos ||
              VLow.find("image_base") != std::string::npos) {
            if (State.PoisonedBaseObjs.count(Canon)) {
              Out.State = RvaBindingState::DisplacedOrInvalidTarget;
              Out.Reason = "global module base mutated to invalid offset";
              return Out;
            }
            for (const ParamBindingEnv *CurEnv = Env; CurEnv;
                 CurEnv = CurEnv->ParentEnv) {
              if (CurEnv->CallerState &&
                  CurEnv->CallerState->PoisonedBaseObjs.count(Canon)) {
                Out.State = RvaBindingState::DisplacedOrInvalidTarget;
                Out.Reason = "global module base mutated to invalid offset";
                return Out;
              }
            }
            if (State.ReviewBaseObjs.count(Canon)) {
              Out.State = RvaBindingState::UnknownDynamic;
              auto LIt = State.ReviewBaseLines.find(Canon);
              if (LIt != State.ReviewBaseLines.end() && LIt->second > 0)
                Out.DefLine = LIt->second;
              Out.Reason = "unconfirmed indirect write may affect global module base";
              return Out;
            }
            for (const ParamBindingEnv *CurEnv = Env; CurEnv;
                 CurEnv = CurEnv->ParentEnv) {
              if (CurEnv->CallerState &&
                  CurEnv->CallerState->ReviewBaseObjs.count(Canon)) {
                Out.State = RvaBindingState::UnknownDynamic;
                auto LIt = CurEnv->CallerState->ReviewBaseLines.find(Canon);
                if (LIt != CurEnv->CallerState->ReviewBaseLines.end() &&
                    LIt->second > 0)
                  Out.DefLine = LIt->second;
                Out.Reason = "unconfirmed indirect write may affect global module base";
                return Out;
              }
            }
            Out.State = RvaBindingState::PureModuleBase;
            return Out;
          }
        }
      }
    }

    // 2. Pointer dereference `*p` reading a tracked integer/target/base-field variable
    if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
      if (UO->getOpcode() == clang::UO_Deref) {
        PointsToSet Pts = evalPointerTargets(UO->getSubExpr(), State, 0, Env);
        if (!Pts.Unknown && Pts.FieldTargets.size() == 1) {
          const FieldTarget &FT = *Pts.FieldTargets.begin();
          if (FT.Field != nullptr) {
            if (isBaseFieldName(FT.Field->getName())) {
              int PoisonLn = 0;
              if (isBaseObjPoisoned(FT.BaseVar, State, ForLoops, Env,
                                    &PoisonLn)) {
                Out.State = RvaBindingState::DisplacedOrInvalidTarget;
                if (PoisonLn > 0)
                  Out.DefLine = PoisonLn;
                Out.Reason = "module base field mutated to non-base value";
                return Out;
              }
              int ReviewLn = 0;
              if (isBaseObjNeedsReview(FT.BaseVar, State, ForLoops, Env,
                                       &ReviewLn)) {
                Out.State = RvaBindingState::UnknownDynamic;
                if (ReviewLn > 0)
                  Out.DefLine = ReviewLn;
                Out.Reason =
                    "unconfirmed indirect pointer/member-pointer redirection may affect module base";
                return Out;
              }
              Out.State = RvaBindingState::PureModuleBase;
              return Out;
            }
          } else {
            const clang::VarDecl *T = FT.BaseVar;
            auto It = State.RvaVars.find(T);
            if (It != State.RvaVars.end() &&
                It->second.State != RvaBindingState::Unset) {
              if (State.MutatedVars.count(T))
                return It->second;
              if (Env && It->second.UnmutatedExpr && !SeenVars.contains(T)) {
                SeenVars.insert(T);
                auto DefStIt = StmtStates.find(It->second.UnmutatedExpr);
                const BlockDataflowState &DefState =
                    (DefStIt != StmtStates.end()) ? DefStIt->second : State;
                RvaBindingState ReEval = evalRvaStateExpr(
                    It->second.UnmutatedExpr, DefState, ForLoops, Env,
                    &SeenVars);
                SeenVars.erase(T);
                return ReEval;
              }
              return It->second;
            }
            int PoisonLn = 0;
            if (isBaseObjPoisoned(T, State, ForLoops, Env, &PoisonLn)) {
              Out.State = RvaBindingState::DisplacedOrInvalidTarget;
              if (PoisonLn > 0)
                Out.DefLine = PoisonLn;
              Out.Reason = "module base variable mutated to non-base value";
              return Out;
            }
          }
        } else {
          for (const FieldTarget &FT : Pts.FieldTargets) {
            if (!FT.Field || isBaseFieldName(FT.Field->getName())) {
              int PoisonLn = 0;
              if (isBaseObjPoisoned(FT.BaseVar, State, ForLoops, Env,
                                    &PoisonLn)) {
                Out.State = RvaBindingState::DisplacedOrInvalidTarget;
                if (PoisonLn > 0)
                  Out.DefLine = PoisonLn;
                Out.Reason =
                    "module base field mutated through pointer alias";
                return Out;
              }
            }
          }
        }
      }
    }

    // 3. Unwrap `x.rva()` on FuncRva
    const clang::Expr *UnwrappedRvaCall = S;
    if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(S)) {
      if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
        if (MD->getName() == "rva")
          UnwrappedRvaCall =
              stripAllCasts(MCE->getImplicitObjectArgument());
      }
    }

    // 4. Struct member `ctx.exe_base`, `g_sched.exe_base`, `row.rva`, `p->rva`, or `kTable[idx].rva`
    if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(UnwrappedRvaCall)) {
      if (const auto *FD = llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
        if (isBaseFieldName(FD->getName())) {
          if (!ME->isArrow() && !ME->getBase()->isGLValue()) {
            int PoisonLn = 0;
            if (!isExprCleanBaseStruct(ME->getBase(), State, ForLoops, Env,
                                       &PoisonLn)) {
              Out.State = RvaBindingState::DisplacedOrInvalidTarget;
              if (PoisonLn > 0)
                Out.DefLine = PoisonLn;
              Out.Reason =
                  "module base field initialized or mutated to non-base value";
              return Out;
            }
          }
          PointsToSet BasePts =
              ME->isArrow() ? evalPointerTargets(ME->getBase(), State, 0, Env)
                            : resolveLValueTargets(ME->getBase(), State, 0, Env);
          for (const clang::VarDecl *ObjCanon : BasePts.Targets) {
            int PoisonLn = 0;
            if (isBaseObjPoisoned(ObjCanon, State, ForLoops, Env, &PoisonLn)) {
              Out.State = RvaBindingState::DisplacedOrInvalidTarget;
              if (PoisonLn > 0)
                Out.DefLine = PoisonLn;
              Out.Reason = "module base field mutated to non-base value";
              return Out;
            }
            int ReviewLn = 0;
            if (isBaseObjNeedsReview(ObjCanon, State, ForLoops, Env,
                                     &ReviewLn)) {
              Out.State = RvaBindingState::UnknownDynamic;
              if (ReviewLn > 0)
                Out.DefLine = ReviewLn;
              Out.Reason =
                  "unconfirmed indirect pointer/member-pointer redirection may affect module base";
              return Out;
            }
          }
          if (BasePts.Unknown) {
            Out.State = RvaBindingState::UnknownDynamic;
            Out.Reason = "unconfirmed indirect object reference for module base";
            return Out;
          }
          Out.State = RvaBindingState::PureModuleBase;
          return Out;
        }

        if (auto ResolvedRB =
                resolveObjExprToRowBinding(ME->getBase(), State, ForLoops, Env)) {
          const HookStructRole *RolePtr = nullptr;
          std::optional<HookStructRole> ParamRoleStorage;
          if (ResolvedRB->TableDecl && Tables.count(ResolvedRB->TableDecl)) {
            RolePtr = &Tables[ResolvedRB->TableDecl].StructRole;
          } else if (ResolvedRB->FromParamDecl) {
            ParamRoleStorage = classifyHookStruct(
                ResolvedRB->FromParamDecl->getType()
                    .getNonReferenceType()
                    ->getAsRecordDecl());
            if (ParamRoleStorage)
              RolePtr = &*ParamRoleStorage;
          }
          if (RolePtr && FD != RolePtr->RvaField) {
            Out.State = RvaBindingState::DisplacedOrInvalidTarget;
            Out.Reason = "target RVA accesses non-RVA struct field";
            return Out;
          }
          if (ResolvedRB->HasRvaOverride && !ResolvedRB->RvaOverride) {
            Out.State = RvaBindingState::DisplacedOrInvalidTarget;
            if (ResolvedRB->LastMutationLine > 0)
              Out.DefLine = ResolvedRB->LastMutationLine;
            Out.Reason =
                "struct row RVA field mutated to invalid/displaced value";
            return Out;
          }
          Out.State = RvaBindingState::RowFieldRva;
          PointsToSet BasePts =
              ME->isArrow() ? evalPointerTargets(ME->getBase(), State, 0, Env)
                            : resolveLValueTargets(ME->getBase(), State, 0, Env);
          if (!BasePts.Unknown && BasePts.Targets.size() == 1)
            Out.RowVar = *BasePts.Targets.begin();
          Out.CapturedRowState = std::move(*ResolvedRB);
          Out.RowField = FD;
          return Out;
        }
      }
    }

    // 5. `resolve_target_va(base, rva_part)`
    if (const auto *CE = llvm::dyn_cast<clang::CallExpr>(S)) {
      if (const clang::FunctionDecl *Callee = CE->getDirectCallee()) {
        if (Callee->getName() == "resolve_target_va" && CE->getNumArgs() == 2) {
          RvaBindingState BaseSt =
              evalRvaStateExpr(CE->getArg(0), State, ForLoops, Env, &SeenVars);
          RvaBindingState RvaSt =
              evalRvaStateExpr(CE->getArg(1), State, ForLoops, Env, &SeenVars);
          if (BaseSt.State == RvaBindingState::PureModuleBase)
            return combineBaseAndRvaStates(BaseSt, RvaSt, Out.DefLine);
          if (BaseSt.State == RvaBindingState::UnknownDynamic &&
              RvaSt.State != RvaBindingState::DisplacedOrInvalidTarget &&
              RvaSt.State != RvaBindingState::InvalidOrNull) {
            Out.State = RvaBindingState::UnknownDynamic;
            Out.DefLine = BaseSt.DefLine ? BaseSt.DefLine : Out.DefLine;
            Out.Reason = "unproven dynamic base passed to resolve_target_va";
            return Out;
          }
          Out.State = RvaBindingState::DisplacedOrInvalidTarget;
          if (BaseSt.State == RvaBindingState::DisplacedOrInvalidTarget &&
              BaseSt.DefLine)
            Out.DefLine = BaseSt.DefLine;
          Out.Reason = BaseSt.Reason.empty()
                           ? "non-base or displaced base passed to resolve_target_va"
                           : BaseSt.Reason;
          return Out;
        }
      }
    }

    // 6. Strict Module-Base Provenance & Arithmetic Verification (`+`, `-`, bitwise, etc.)
    if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(S)) {
      const auto Op = BO->getOpcode();
      if (Op == clang::BO_Add) {
        RvaBindingState LSt =
            evalRvaStateExpr(BO->getLHS(), State, ForLoops, Env, &SeenVars);
        RvaBindingState RSt =
            evalRvaStateExpr(BO->getRHS(), State, ForLoops, Env, &SeenVars);
        if (LSt.State == RvaBindingState::PureModuleBase &&
            RSt.State != RvaBindingState::PureModuleBase) {
          return combineBaseAndRvaStates(LSt, RSt, Out.DefLine);
        }
        if (RSt.State == RvaBindingState::PureModuleBase &&
            LSt.State != RvaBindingState::PureModuleBase) {
          return combineBaseAndRvaStates(RSt, LSt, Out.DefLine);
        }
        if (LSt.State == RvaBindingState::ConstInt &&
            RSt.State == RvaBindingState::ConstInt) {
          if (!LSt.FromParamOrLocal && !RSt.FromParamOrLocal) {
            if (auto CVal = evalConstInt(UnwrappedRvaCall, Ctx)) {
              Out.State = RvaBindingState::ConstInt;
              Out.IntVal = *CVal;
              return Out;
            }
          }
          Out.State = RvaBindingState::DisplacedOrInvalidTarget;
          Out.Reason =
              "extra arithmetic displacement on RVA parameter or local";
          return Out;
        }
        auto isValidRvaRhsTerm = [](RvaBindingState::Kind K) {
          return K == RvaBindingState::ConstInt ||
                 K == RvaBindingState::RowFieldRva ||
                 K == RvaBindingState::ParamRva;
        };
        if (LSt.State == RvaBindingState::UnknownDynamic &&
            isValidRvaRhsTerm(RSt.State)) {
          Out.State = RvaBindingState::UnknownDynamic;
          if (LSt.DefLine)
            Out.DefLine = LSt.DefLine;
          Out.Reason = LSt.Reason.empty()
                           ? "unproven dynamic base in target addition"
                           : LSt.Reason;
          return Out;
        }
        if (RSt.State == RvaBindingState::UnknownDynamic &&
            isValidRvaRhsTerm(LSt.State)) {
          Out.State = RvaBindingState::UnknownDynamic;
          if (RSt.DefLine)
            Out.DefLine = RSt.DefLine;
          Out.Reason = RSt.Reason.empty()
                           ? "unproven dynamic RVA/base in target addition"
                           : RSt.Reason;
          return Out;
        }
        auto isStructuredAddrTerm = [](RvaBindingState::Kind K) {
          return K == RvaBindingState::DisplacedOrInvalidTarget ||
                 K == RvaBindingState::InvalidOrNull ||
                 K == RvaBindingState::PureModuleBase ||
                 K == RvaBindingState::RowFieldRva ||
                 K == RvaBindingState::ParamRva ||
                 K == RvaBindingState::BasePlusConstRva ||
                 K == RvaBindingState::BasePlusRowField ||
                 K == RvaBindingState::BasePlusParamRva;
        };
        if (isStructuredAddrTerm(LSt.State) ||
            isStructuredAddrTerm(RSt.State)) {
          Out.State = RvaBindingState::DisplacedOrInvalidTarget;
          if (LSt.State == RvaBindingState::DisplacedOrInvalidTarget &&
              LSt.DefLine) {
            Out.DefLine = LSt.DefLine;
            Out.Reason = LSt.Reason;
          } else if (RSt.State == RvaBindingState::DisplacedOrInvalidTarget &&
                     RSt.DefLine) {
            Out.DefLine = RSt.DefLine;
            Out.Reason = RSt.Reason;
          }
          if (Out.Reason.empty())
            Out.Reason =
                "extra displacement added to target, module base, or RVA";
          return Out;
        }
        Out.State = RvaBindingState::UnknownDynamic;
        Out.Reason = "unresolvable dynamic target/RVA addition";
        return Out;
      }

      if (Op == clang::BO_Sub || Op == clang::BO_Mul || Op == clang::BO_Div ||
          Op == clang::BO_Rem || Op == clang::BO_Shl || Op == clang::BO_Shr ||
          Op == clang::BO_And || Op == clang::BO_Xor || Op == clang::BO_Or) {
        RvaBindingState LSt =
            evalRvaStateExpr(BO->getLHS(), State, ForLoops, Env, &SeenVars);
        RvaBindingState RSt =
            evalRvaStateExpr(BO->getRHS(), State, ForLoops, Env, &SeenVars);
        if (LSt.State == RvaBindingState::ConstInt &&
            RSt.State == RvaBindingState::ConstInt && !LSt.FromParamOrLocal &&
            !RSt.FromParamOrLocal) {
          if (auto CVal = evalConstInt(UnwrappedRvaCall, Ctx)) {
            Out.State = RvaBindingState::ConstInt;
            Out.IntVal = *CVal;
            return Out;
          }
        }
        auto isAddrOrParamTerm = [](const RvaBindingState &St) {
          return St.State == RvaBindingState::DisplacedOrInvalidTarget ||
                 St.State == RvaBindingState::InvalidOrNull ||
                 St.State == RvaBindingState::PureModuleBase ||
                 St.State == RvaBindingState::RowFieldRva ||
                 St.State == RvaBindingState::ParamRva ||
                 St.State == RvaBindingState::BasePlusConstRva ||
                 St.State == RvaBindingState::BasePlusRowField ||
                 St.State == RvaBindingState::BasePlusParamRva ||
                 (St.State == RvaBindingState::ConstInt && St.FromParamOrLocal);
        };
        if (isAddrOrParamTerm(LSt) || isAddrOrParamTerm(RSt)) {
          Out.State = RvaBindingState::DisplacedOrInvalidTarget;
          Out.Reason =
              "subtraction or bitwise displacement on target, module base, or RVA";
          return Out;
        }
        Out.State = RvaBindingState::UnknownDynamic;
        Out.Reason = "unresolvable dynamic target/RVA arithmetic";
        return Out;
      }
    }

    if (auto CVal = evalConstInt(UnwrappedRvaCall, Ctx)) {
      Out.State = RvaBindingState::ConstInt;
      Out.IntVal = *CVal;
      return Out;
    }

    Out.State = RvaBindingState::UnknownDynamic;
    Out.Reason = "unresolvable non-constant target/RVA expression";
    return Out;
  }

  std::optional<RowBindingState> resolveObjExprToRowBinding(
      const clang::Expr *ObjExpr, const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env = nullptr) {
    const clang::Expr *S = stripAllCasts(ObjExpr);
    if (const auto *CXXC = llvm::dyn_cast_or_null<clang::CXXConstructExpr>(S)) {
      if (CXXC->getConstructor()->isCopyOrMoveConstructor() &&
          CXXC->getNumArgs() >= 1) {
        S = stripAllCasts(CXXC->getArg(0));
      }
    }
    if (!S)
      return std::nullopt;
    if (auto SubRB = evalTableSubscriptRowBinding(S, State, ForLoops, Env))
      return SubRB;

    PointsToSet BasePts = S->getType()->isPointerType()
                              ? evalPointerTargets(S, State, 0, Env)
                              : resolveLValueTargets(S, State, 0, Env);
    if (BasePts.Unknown || BasePts.Targets.size() != 1) {
      for (const clang::VarDecl *Cand : BasePts.Targets) {
        auto It = State.RowVars.find(Cand);
        if (It != State.RowVars.end() &&
            It->second.State != RowBindingState::Unbound) {
          RowBindingState Esc = It->second;
          Esc.State = RowBindingState::UnknownMutatedOrEscaped;
          Esc.EscapeReason = "ambiguous pointer/reference alias to struct row";
          return Esc;
        }
      }
      return std::nullopt;
    }

    const clang::VarDecl *TargetCanon = *BasePts.Targets.begin();

    // Check local CFG RowVars FIRST (precedes caller Env ParmVarDecl substitution!)
    auto lookupInState =
        [&](const BlockDataflowState &CheckSt,
            const ParamBindingEnv *CheckEnv,
            const std::map<const clang::VarDecl *, LoopCoverageInfo>
                &CheckLoops) -> std::optional<RowBindingState> {
      auto It = CheckSt.RowVars.find(TargetCanon);
      if (It != CheckSt.RowVars.end() &&
          It->second.State != RowBindingState::Unbound) {
        RowBindingState EffRB = It->second;
        if (!EffRB.TableDecl && EffRB.FromParamDecl && CheckEnv) {
          auto PIt = CheckEnv->ArgExprs.find(
              EffRB.FromParamDecl->getCanonicalDecl());
          if (PIt != CheckEnv->ArgExprs.end() && CheckEnv->CallerState) {
            if (auto CallerRB = resolveObjExprToRowBinding(
                    PIt->second, *CheckEnv->CallerState,
                    CheckEnv->CallerForLoops ? *CheckEnv->CallerForLoops
                                             : CheckLoops,
                    CheckEnv->ParentEnv)) {
              return overlayRowBindingOverrides(EffRB, std::move(*CallerRB));
            }
          }
        }
        if (CheckEnv && EffRB.LoopBoundUnproven && EffRB.RawSubscriptExpr &&
            EffRB.IsOriginalRefOrUnmodified && EffRB.LastMutationLine == 0) {
          auto DefIt = StmtStates.find(EffRB.RawSubscriptExpr);
          const BlockDataflowState &DefSt =
              (DefIt != StmtStates.end()) ? DefIt->second : CheckSt;
          if (auto ReEval = evalTableSubscriptRowBinding(
                  EffRB.RawSubscriptExpr, DefSt, CheckLoops, CheckEnv)) {
            EffRB = *ReEval;
            if (!TargetCanon->getType()->isReferenceType() &&
                EffRB.State == RowBindingState::ImmutableRef)
              EffRB.State = RowBindingState::UnmodifiedCopy;
          }
        }
        return EffRB;
      }
      return std::nullopt;
    };

    if (auto FoundLocal = lookupInState(State, Env, ForLoops))
      return FoundLocal;

    // Next check unmutated ParmVarDecl substitution via caller Env
    if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(TargetCanon)) {
      if (Env && !State.MutatedVars.count(TargetCanon)) {
        auto It = Env->ArgExprs.find(PVD->getCanonicalDecl());
        if (It != Env->ArgExprs.end() && Env->CallerState) {
          return resolveObjExprToRowBinding(
              It->second, *Env->CallerState,
              Env->CallerForLoops ? *Env->CallerForLoops : ForLoops,
              Env->ParentEnv);
        }
      }
    }

    // Check enclosing function CallerState if captured by lambda
    if (TargetCanon->isLocalVarDecl() &&
        !llvm::isa<clang::ParmVarDecl>(TargetCanon)) {
      for (const ParamBindingEnv *CurEnv = Env; CurEnv;
           CurEnv = CurEnv->ParentEnv) {
        if (CurEnv->CallerState) {
          if (auto FoundOuter = lookupInState(
                  *CurEnv->CallerState, CurEnv->ParentEnv,
                  CurEnv->CallerForLoops ? *CurEnv->CallerForLoops : ForLoops))
            return FoundOuter;
        }
      }
    }

    return std::nullopt;
  }

  void recordStmtStateTree(const clang::Stmt *S,
                           const BlockDataflowState &State) {
    if (!S)
      return;
    if (llvm::isa<clang::LambdaExpr>(S))
      return;
    StmtStates[S] = State;
    for (const clang::Stmt *Child : S->children()) {
      if (Child)
        recordStmtStateTree(Child, State);
    }
  }

  void transferStmt(const clang::Stmt *S, BlockDataflowState &State,
                    const std::map<const clang::VarDecl *, LoopCoverageInfo>
                        &ForLoops,
                    const std::map<const clang::VarDecl *, RangeForCoverageInfo>
                        &RangeLoops,
                    bool RecordStmtStates = true) {
    if (!S)
      return;
    if (RecordStmtStates)
      recordStmtStateTree(S, State);
    const int Line = getLocInfo(S->getBeginLoc()).Line;

    if (const auto *DS = llvm::dyn_cast<clang::DeclStmt>(S)) {
      for (const clang::Decl *D : DS->decls()) {
        const auto *VD = llvm::dyn_cast<clang::VarDecl>(D);
        if (!VD)
          continue;
        const clang::VarDecl *Canon = VD->getCanonicalDecl();

        // 1. Check range-for loop variable initialization
        auto RngIt = RangeLoops.find(Canon);
        if (RngIt != RangeLoops.end()) {
          State.InitializedLocalVars.insert(Canon);
          RowBindingState RB;
          RB.TableDecl = RngIt->second.TableDecl;
          const auto &Tbl = Tables[RB.TableDecl];
          if (!RngIt->second.ProvenFull || !Tbl.Record.IsConst ||
              Tbl.IsTableMutated) {
            RB.State = RowBindingState::UnknownMutatedOrEscaped;
            RB.LoopBoundUnproven = !RngIt->second.ProvenFull;
            RB.EscapeReason = "range-for over mutated or early-exiting table";
          } else {
            RB.State = VD->getType()->isReferenceType()
                           ? (VD->getType().getNonReferenceType().isConstQualified()
                                  ? RowBindingState::ImmutableRef
                                  : RowBindingState::UnknownMutatedOrEscaped)
                           : RowBindingState::UnmodifiedCopy;
            for (int I = 0; I < Tbl.Record.RowCount; ++I)
              RB.Rows.push_back(I);
          }
          State.RowVars[Canon] = std::move(RB);
          continue;
        }

        const clang::Expr *Init = VD->getInit();
        // 2. Check byte array local variable
        if (auto BInfo = extractByteArrayVar(VD, Ctx)) {
          State.InitializedLocalVars.insert(Canon);
          SigValueState BS;
          BS.Capacity = BInfo->DeclaredDim;
          BS.IsLocalScratch = !BInfo->IsConst;
          if (!BInfo->DimError.empty()) {
            BS.State = SigValueState::KnownWrongOrNull;
            BS.Reason = BInfo->DimError;
          } else if (BInfo->IsConst && BInfo->HasInitBytes) {
            BS.State = SigValueState::ValidConstBytes;
            BS.Bytes = BInfo->Bytes;
          } else {
            BS.State = SigValueState::UnknownDynamic;
            BS.Bytes = BInfo->Bytes;
            BS.Reason = "local mutable byte array";
          }
          State.BufVars[Canon] = std::move(BS);
          continue;
        }

        if (!Init) {
          if (!VD->getType()->isReferenceType() &&
              !VD->getType()->isPointerType() &&
              recordHasBaseField(VD->getType()->getAsRecordDecl())) {
            State.poisonBaseObj(Canon, Line);
          }
          continue;
        }
        State.InitializedLocalVars.insert(Canon);
        if (RecordStmtStates)
          recordStmtStateTree(Init, State);

        // 3. Check struct row variable (`const auto& s = kTable[i];`, `RefSpec s = kTable[i];`,
        //    `const auto& s = spec_param;`, `RefSpec copy = spec;`, or `RefSpec& r = copy;`)
        const clang::Expr *CleanInit = stripParensAndImplicit(Init);
        if (const auto *CXXC =
                llvm::dyn_cast<clang::CXXConstructExpr>(CleanInit)) {
          if (CXXC->getNumArgs() == 1)
            CleanInit = stripParensAndImplicit(CXXC->getArg(0));
        }
        if (auto RBOpt =
                evalTableSubscriptRowBinding(CleanInit, State, ForLoops)) {
          RowBindingState RB = *RBOpt;
          RB.RawSubscriptExpr = CleanInit;
          RB.IsValueCopy = !VD->getType()->isReferenceType();
          if (RB.State == RowBindingState::ImmutableRef) {
            if (VD->getType()->isReferenceType()) {
              if (!VD->getType().getNonReferenceType().isConstQualified()) {
                RB.State = RowBindingState::UnknownMutatedOrEscaped;
                RB.EscapeReason = "non-const reference to hook/patch table row";
                Tables[RB.TableDecl].IsTableMutated = true;
              } else {
                RB.IsOriginalRefOrUnmodified = true;
              }
            } else {
              RB.State = RowBindingState::UnmodifiedCopy;
              RB.IsOriginalRefOrUnmodified = true;
            }
          } else if (RB.LoopBoundUnproven) {
            RB.IsOriginalRefOrUnmodified =
                !VD->getType()->isReferenceType() ||
                VD->getType().getNonReferenceType().isConstQualified();
          }
          State.RowVars[Canon] = std::move(RB);
          continue;
        }

        // For non-reference value copies of a row variable/parameter/deref (`MacAiHookSpec copy = spec;` or `copy = *p;`)
        if (!VD->getType()->isReferenceType() &&
            !VD->getType()->isPointerType()) {
          if (auto SrcRB =
                  resolveObjExprToRowBinding(CleanInit, State, ForLoops)) {
            RowBindingState RB = std::move(*SrcRB);
            RB.IsValueCopy = true;
            if (RB.State == RowBindingState::ImmutableRef)
              RB.State = RowBindingState::UnmodifiedCopy;
            State.RowVars[Canon] = std::move(RB);
            continue;
          }
          PointsToSet InitPts = resolveLValueTargets(CleanInit, State);
          if (!InitPts.Unknown && InitPts.Targets.size() == 1) {
            const clang::VarDecl *SrcCanon = *InitPts.Targets.begin();
            if (const auto *PVD =
                    llvm::dyn_cast<clang::ParmVarDecl>(SrcCanon)) {
              const clang::RecordDecl *PRD =
                  PVD->getType().getNonReferenceType()->getAsRecordDecl();
              if (classifyHookStruct(PRD).has_value()) {
                RowBindingState RB;
                RB.FromParamDecl =
                    llvm::cast<clang::ParmVarDecl>(PVD->getCanonicalDecl());
                RB.IsValueCopy = true;
                RB.State = RowBindingState::UnmodifiedCopy;
                RB.IsOriginalRefOrUnmodified = true;
                State.RowVars[Canon] = std::move(RB);
                continue;
              }
            }
          }
        }

        // 4. Reference & Pointer & Member-Pointer Alias Tracking + Offset Provenance
        //    (`uintptr_t& ref = target;`, `MacAiHookSpec& r = copy;`, `uintptr_t* p = &target;`, `auto pm = &Ctx::exe_base;`)
        scanAddressTakenInExpr(Init, State);

        if (VD->getType()->isReferenceType()) {
          PointsToSet RefPts = resolveLValueTargets(CleanInit, State);
          State.RefTargets[Canon] = RefPts;
          if (!VD->getType().getNonReferenceType().isConstQualified()) {
            State.AddressTakenTargets.insert(RefPts.FieldTargets.begin(),
                                             RefPts.FieldTargets.end());
            for (const clang::VarDecl *T : RefPts.Targets) {
              if (Tables.count(T))
                Tables[T].IsTableMutated = true;
            }
          }
          const clang::Expr *PtrSrc = Init;
          const clang::Expr *Sub = stripParensAndImplicit(Init);
          if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(Sub)) {
            if (UO->getOpcode() == clang::UO_Deref)
              PtrSrc = UO->getSubExpr();
          }
          if (auto Prov = extractDirectOffsetProvenance(PtrSrc, State)) {
            Prov->ViaPointerVar = VD->getNameAsString();
            State.PtrVars[Canon] = std::move(*Prov);
          }
          continue;
        }

        if (VD->getType()->isPointerType()) {
          PointsToSet Pts = evalPointerTargets(Init, State);
          State.PtrTargets[Canon] = Pts;
          if (!VD->getType()->getPointeeType().isConstQualified()) {
            State.AddressTakenTargets.insert(Pts.FieldTargets.begin(),
                                             Pts.FieldTargets.end());
          }
          if (auto Prov = extractDirectOffsetProvenance(Init, State)) {
            Prov->ViaPointerVar = VD->getNameAsString();
            State.PtrVars[Canon] = std::move(*Prov);
          }
          if (!exprReferencesVarDecl(Init, Canon))
            State.PtrAliasVars[Canon] = Init;
          continue;
        }

        if (VD->getType()->isMemberDataPointerType()) {
          State.MemPtrTargets[Canon] = evalMemberPointerFields(Init, State);
          continue;
        }

        // 4b. Propagate or validate module-base provenance & reference/pointer member aliases across struct copies / aggregate initializers
        if (const clang::RecordDecl *VarRD =
                VD->getType()->getAsRecordDecl()) {
          recordAggregateMemberAliases(Canon, VarRD, Init, State);
          if (recordHasBaseField(VarRD)) {
            int PoisonLn = 0;
            if (!isExprCleanBaseStruct(Init, State, ForLoops, nullptr,
                                       &PoisonLn)) {
              State.poisonBaseObj(Canon, PoisonLn > 0 ? PoisonLn : Line);
            } else {
              State.unpoisonBaseObj(Canon);
            }
          }
        }

        // 5. Check integer / RVA / base variable (`const uintptr_t target = ctx.exe_base + spec.rva;`)
        if (VD->getType()->isIntegerType()) {
          RvaBindingState RSt = evalRvaStateExpr(Init, State, ForLoops);
          if (!VD->isConstexpr() && !VD->getType().isConstQualified() &&
              RSt.State == RvaBindingState::ConstInt) {
            RSt.FromParamOrLocal = true;
          }
          if (!exprReferencesVarDecl(Init, Canon))
            RSt.UnmutatedExpr = Init;
          State.RvaVars[Canon] = std::move(RSt);
        }
      }
      return;
    }

    // Track mutations via BinaryOperator (`=`, `+=`, etc.) including indirect ref/pointer writes!
    if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(S)) {
      if (BO->isAssignmentOp()) {
        const clang::Expr *LHS = stripParensAndImplicit(BO->getLHS());
        if (RecordStmtStates)
          recordStmtStateTree(BO->getRHS(), State);
        scanAddressTakenInExpr(BO->getLHS(), State);
        scanAddressTakenInExpr(BO->getRHS(), State);

        // Case A: Non-reference value field mutation `s.field = ...`, `r.field = ...`, `p->field = ...`, `(*p).field = ...`
        // (Reference-typed fields such as `struct H { U& x; }; h.x += 4` write through the reference alias and fall through to Case D!)
        if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(LHS)) {
          if (const auto *FD =
                  llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
            if (!FD->getType()->isReferenceType()) {
              const bool IsBaseField = isBaseFieldName(FD->getName());
              PointsToSet BasePts =
                  ME->isArrow() ? evalPointerTargets(ME->getBase(), State)
                                : resolveLValueTargets(ME->getBase(), State);

              if (FD->getType()->isPointerType() &&
                  BO->getOpcode() == clang::BO_Assign && !BasePts.Unknown &&
                  BasePts.Targets.size() == 1) {
                State.FieldPtrTargets[FieldTarget{
                    *BasePts.Targets.begin(), FD->getCanonicalDecl()}] =
                    evalPointerTargets(BO->getRHS(), State);
              }

              if (IsBaseField) {
                bool ValidPureBaseAssign = false;
                if (BO->getOpcode() == clang::BO_Assign) {
                  RvaBindingState RhsSt =
                      evalRvaStateExpr(BO->getRHS(), State, ForLoops);
                  ValidPureBaseAssign =
                      (RhsSt.State == RvaBindingState::PureModuleBase);
                }
                for (const clang::VarDecl *ObjCanon : BasePts.Targets) {
                  if (ValidPureBaseAssign && !BasePts.Unknown &&
                      BasePts.Targets.size() == 1)
                    State.unpoisonBaseObj(ObjCanon);
                  else
                    State.poisonBaseObj(ObjCanon, Line);
                }
              }

              if (!ME->isArrow()) {
                if (auto TblSub = evalTableSubscriptRowBinding(
                        ME->getBase(), State, ForLoops)) {
                  if (TblSub->TableDecl)
                    Tables[TblSub->TableDecl].IsTableMutated = true;
                }
              }

              for (const clang::VarDecl *ObjCanon : BasePts.Targets) {
                if (Tables.count(ObjCanon))
                  Tables[ObjCanon].IsTableMutated = true;
                ensureParamRowVarMaterialized(ObjCanon, State);
                auto It = State.RowVars.find(ObjCanon);
                if (It != State.RowVars.end() &&
                    (It->second.TableDecl || It->second.FromParamDecl)) {
                  if (!BasePts.Unknown && BasePts.Targets.size() == 1) {
                    applyRowFieldMutation(It->second, FD, BO->getOpcode(),
                                          BO->getRHS(), State, ForLoops, Line);
                  } else {
                    It->second.State = RowBindingState::UnknownMutatedOrEscaped;
                    It->second.LastMutationLine = Line;
                    It->second.EscapeReason =
                        "ambiguous alias mutation on struct row field";
                  }
                }
              }
              if (BasePts.Unknown) {
                for (const FieldTarget &AT : State.AddressTakenTargets)
                  invalidateOrMutateFieldTarget(
                      FieldTarget{AT.BaseVar, nullptr}, State, Line,
                      "variable may be mutated through unconfirmed struct pointer",
                      /*IsExternalUnknownEscape=*/true, std::nullopt, nullptr,
                      nullptr, false, /*IsUnconfirmedIndirectWrite=*/true);
              }
              return;
            }
          } else {
            return;
          }
        }

        // Case B: Array element mutation `buf[i] = ...;` on a known local byte buffer
        if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(LHS)) {
          if (const clang::VarDecl *ArrVD =
                  unwrapByteArrayExprDecl(ASE->getBase())) {
            auto BIt = State.BufVars.find(ArrVD);
            if (BIt != State.BufVars.end()) {
              BIt->second.State = SigValueState::UnknownDynamic;
              BIt->second.MutationLine = Line;
              BIt->second.Reason = "local byte buffer mutated via element write";
              return;
            }
          }
        }

        // Case C: Direct variable assignment vs indirect reference / pointer / subscript write
        if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(LHS)) {
          if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
            const clang::VarDecl *Canon = VD->getCanonicalDecl();

            // Writing through a reference variable (`ref = ...`, `ref += ...`) mutates its referent(s)!
            if (VD->getType()->isReferenceType()) {
              PointsToSet RefPts = resolveLValueTargets(LHS, State);
              const bool Unambig =
                  !RefPts.Unknown && RefPts.FieldTargets.size() == 1;
              for (const FieldTarget &FT : RefPts.FieldTargets) {
                invalidateOrMutateFieldTarget(
                    FT, State, Line,
                    "target/RVA/base variable or field mutated through reference alias",
                    /*IsExternalUnknownEscape=*/false, BO->getOpcode(),
                    BO->getRHS(), &ForLoops, Unambig,
                    /*IsUnconfirmedIndirectWrite=*/RefPts.Unknown);
              }
              if (RefPts.Unknown) {
                for (const FieldTarget &AT : State.AddressTakenTargets)
                  invalidateOrMutateFieldTarget(
                      FieldTarget{AT.BaseVar, nullptr}, State, Line,
                      "target/RVA/base variable may be mutated through unconfirmed reference",
                      /*IsExternalUnknownEscape=*/true, std::nullopt, nullptr,
                      nullptr, false, /*IsUnconfirmedIndirectWrite=*/true);
              }
              return;
            }

            // Reseating/modifying a pointer variable (`p = &other;`, `p += 1;`)
            if (VD->getType()->isPointerType()) {
              const bool WasParam = llvm::isa<clang::ParmVarDecl>(VD);
              if (WasParam || State.InitializedLocalVars.count(Canon))
                State.MutatedVars.insert(Canon);
              State.InitializedLocalVars.insert(Canon);

              if (BO->getOpcode() == clang::BO_Assign) {
                PointsToSet NewPts = evalPointerTargets(BO->getRHS(), State);
                State.PtrTargets[Canon] = NewPts;
                if (!VD->getType()->getPointeeType().isConstQualified()) {
                  State.AddressTakenTargets.insert(NewPts.FieldTargets.begin(),
                                                   NewPts.FieldTargets.end());
                }
                if (auto Prov =
                        extractDirectOffsetProvenance(BO->getRHS(), State)) {
                  Prov->ViaPointerVar = VD->getNameAsString();
                  State.PtrVars[Canon] = std::move(*Prov);
                } else {
                  State.PtrVars.erase(Canon);
                }
                if (!WasParam && !exprReferencesVarDecl(BO->getRHS(), Canon))
                  State.PtrAliasVars[Canon] = BO->getRHS();
                else
                  State.PtrAliasVars.erase(Canon);
              } else {
                if (State.PtrVars.count(Canon))
                  State.PtrVars[Canon].Ambiguous = true;
                State.PtrTargets[Canon] = PointsToSet{};
                State.PtrTargets[Canon].Unknown = true;
                State.PtrAliasVars.erase(Canon);
              }
              return;
            }

            if (VD->getType()->isMemberDataPointerType()) {
              const bool WasParam = llvm::isa<clang::ParmVarDecl>(VD);
              if (WasParam || State.InitializedLocalVars.count(Canon))
                State.MutatedVars.insert(Canon);
              State.InitializedLocalVars.insert(Canon);
              if (BO->getOpcode() == clang::BO_Assign) {
                State.MemPtrTargets[Canon] =
                    evalMemberPointerFields(BO->getRHS(), State);
              } else {
                State.MemPtrTargets[Canon].Unknown = true;
              }
              return;
            }

            // Integer / RVA / target variable or parameter (`rva += 4`, `rva = ...`, `target += 4`, `target = ...`)
            if (VD->getType()->isIntegerType()) {
              const bool IsParam = llvm::isa<clang::ParmVarDecl>(VD);
              const bool AlreadyInit = State.InitializedLocalVars.count(Canon);
              if (!IsParam && !AlreadyInit &&
                  BO->getOpcode() == clang::BO_Assign) {
                // First initialization of a local variable declared without an initializer
                State.InitializedLocalVars.insert(Canon);
                RvaBindingState NewSt =
                    evalRvaStateExpr(BO->getRHS(), State, ForLoops);
                NewSt.DefLine = Line;
                if (NewSt.State == RvaBindingState::ConstInt)
                  NewSt.FromParamOrLocal = true;
                if (!exprReferencesVarDecl(BO->getRHS(), Canon))
                  NewSt.UnmutatedExpr = BO->getRHS();
                State.RvaVars[Canon] = std::move(NewSt);
              } else {
                invalidateOrMutateVar(
                    Canon, State, Line,
                    IsParam
                        ? "target/RVA parameter mutated before address computation"
                        : "target/RVA variable mutated before install call");
              }
              return;
            }

            // Other direct variable reassignment (e.g. struct row or context struct)
            invalidateOrMutateVar(Canon, State, Line,
                                  "variable reassigned before install call");
            if (BO->getOpcode() == clang::BO_Assign &&
                recordHasBaseField(VD->getType()->getAsRecordDecl())) {
              int PoisonLn = 0;
              if (isExprCleanBaseStruct(BO->getRHS(), State, ForLoops, nullptr,
                                        &PoisonLn)) {
                State.unpoisonBaseObj(Canon);
              } else {
                State.poisonBaseObj(Canon, PoisonLn > 0 ? PoisonLn : Line);
              }
            }
            return;
          }
        }

        // Case D: Indirect pointer dereference / member-pointer / call-return / subscript write (`*p = ...`, `obj.*pm = ...`, `fn() += ...`)
        PointsToSet LhsPts = resolveLValueTargets(LHS, State);
        const bool Unambig =
            !LhsPts.Unknown && LhsPts.FieldTargets.size() == 1;
        for (const FieldTarget &FT : LhsPts.FieldTargets) {
          invalidateOrMutateFieldTarget(
              FT, State, Line,
              LhsPts.Unknown
                  ? "unconfirmed indirect pointer/member-pointer write may affect target or base"
                  : "target/RVA/base variable or field mutated through pointer dereference",
              /*IsExternalUnknownEscape=*/LhsPts.Unknown, BO->getOpcode(),
              BO->getRHS(), &ForLoops, Unambig,
              /*IsUnconfirmedIndirectWrite=*/LhsPts.Unknown);
        }
        if (LhsPts.Unknown) {
          for (const FieldTarget &AT : State.AddressTakenTargets)
            invalidateOrMutateFieldTarget(
                FieldTarget{AT.BaseVar, nullptr}, State, Line,
                "address/reference-escaped variable may be mutated through unconfirmed indirect write",
                /*IsExternalUnknownEscape=*/true, std::nullopt, nullptr,
                nullptr, false, /*IsUnconfirmedIndirectWrite=*/true);
        }
      }
    }

    // Track `++` / `--` on variables, references, `*p`, `p[i]`, `s.field`, `p->field`
    if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
      if (UO->isIncrementDecrementOp()) {
        const clang::Expr *Sub = stripParensAndImplicit(UO->getSubExpr());
        scanAddressTakenInExpr(Sub, State);
        if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(Sub)) {
          if (const auto *FD =
                  llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
            if (!FD->getType()->isReferenceType()) {
              const bool IsBaseField = isBaseFieldName(FD->getName());
              PointsToSet BasePts =
                  ME->isArrow() ? evalPointerTargets(ME->getBase(), State)
                                : resolveLValueTargets(ME->getBase(), State);
              for (const clang::VarDecl *ObjCanon : BasePts.Targets) {
                if (IsBaseField)
                  State.poisonBaseObj(ObjCanon, Line);
                if (Tables.count(ObjCanon))
                  Tables[ObjCanon].IsTableMutated = true;
                ensureParamRowVarMaterialized(ObjCanon, State);
                auto It = State.RowVars.find(ObjCanon);
                if (It != State.RowVars.end()) {
                  applyRowFieldMutation(It->second, FD, clang::BO_AddAssign,
                                        nullptr, State, ForLoops, Line);
                }
              }
              if (BasePts.Unknown) {
                for (const FieldTarget &AT : State.AddressTakenTargets)
                  invalidateOrMutateFieldTarget(
                      FieldTarget{AT.BaseVar, nullptr}, State, Line,
                      "variable may be incremented through unconfirmed pointer",
                      /*IsExternalUnknownEscape=*/true, std::nullopt, nullptr,
                      nullptr, false, /*IsUnconfirmedIndirectWrite=*/true);
              }
              return;
            }
          }
        }

        if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(Sub)) {
          if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
            if (VD->getType()->isPointerType()) {
              const clang::VarDecl *Canon = VD->getCanonicalDecl();
              State.MutatedVars.insert(Canon);
              if (State.PtrVars.count(Canon))
                State.PtrVars[Canon].Ambiguous = true;
              State.PtrTargets[Canon] = PointsToSet{};
              State.PtrTargets[Canon].Unknown = true;
              State.PtrAliasVars.erase(Canon);
              return;
            }
          }
        }

        PointsToSet SubPts = resolveLValueTargets(Sub, State);
        for (const FieldTarget &FT : SubPts.FieldTargets) {
          invalidateOrMutateFieldTarget(
              FT, State, Line,
              SubPts.Unknown
                  ? "unconfirmed indirect increment/decrement may affect target or base"
                  : "target/RVA/base variable or field incremented/decremented before install call",
              /*IsExternalUnknownEscape=*/SubPts.Unknown, clang::BO_AddAssign,
              nullptr, &ForLoops,
              !SubPts.Unknown && SubPts.FieldTargets.size() == 1,
              /*IsUnconfirmedIndirectWrite=*/SubPts.Unknown);
        }
        if (SubPts.Unknown) {
          for (const FieldTarget &AT : State.AddressTakenTargets)
            invalidateOrMutateFieldTarget(
                FieldTarget{AT.BaseVar, nullptr}, State, Line,
                "address/reference-escaped variable may be incremented through unconfirmed indirect write",
                /*IsExternalUnknownEscape=*/true, std::nullopt, nullptr,
                nullptr, false, /*IsUnconfirmedIndirectWrite=*/true);
        }
      }
    }

    // Track overloaded C++ assignment / mutation operators (`copy = other_spec;`, `r = other_spec;`, `*p = other_spec;`)
    // and non-const pointer/reference escapes + inline lambda/helper mutations in CallExpr
    if (const auto *CE = llvm::dyn_cast<clang::CallExpr>(S)) {
      if (const auto *OCE = llvm::dyn_cast<clang::CXXOperatorCallExpr>(CE)) {
        const auto Op = OCE->getOperator();
        if ((Op == clang::OO_Equal || Op == clang::OO_PlusEqual ||
             Op == clang::OO_MinusEqual || Op == clang::OO_PipeEqual ||
             Op == clang::OO_AmpEqual || Op == clang::OO_CaretEqual ||
             Op == clang::OO_PlusPlus || Op == clang::OO_MinusMinus) &&
            OCE->getNumArgs() >= 1) {
          PointsToSet ObjPts = resolveLValueTargets(OCE->getArg(0), State);
          const bool UnambigSingle =
              !ObjPts.Unknown && ObjPts.FieldTargets.size() == 1;
          const clang::RecordDecl *LhsRD =
              OCE->getArg(0)->getType().getNonReferenceType()->getAsRecordDecl();
          const bool HasRhsStructAssign =
              (Op == clang::OO_Equal && OCE->getNumArgs() >= 2 &&
               recordHasBaseField(LhsRD));
          int RhsPoisonLn = 0;
          const bool RhsCleanBase =
              HasRhsStructAssign &&
              isExprCleanBaseStruct(OCE->getArg(1), State, ForLoops, nullptr,
                                    &RhsPoisonLn);

          for (const FieldTarget &FT : ObjPts.FieldTargets) {
            invalidateOrMutateFieldTarget(
                FT, State, Line,
                "struct/object mutated via overloaded assignment operator",
                /*IsExternalUnknownEscape=*/false,
                Op == clang::OO_Equal
                    ? std::optional<clang::BinaryOperatorKind>(clang::BO_Assign)
                    : std::nullopt,
                (Op == clang::OO_Equal && OCE->getNumArgs() >= 2)
                    ? OCE->getArg(1)
                    : nullptr,
                &ForLoops, UnambigSingle);
            if (HasRhsStructAssign && !FT.Field && FT.BaseVar) {
              if (UnambigSingle && RhsCleanBase)
                State.unpoisonBaseObj(FT.BaseVar);
              else
                State.poisonBaseObj(FT.BaseVar,
                                    RhsPoisonLn > 0 ? RhsPoisonLn : Line);
            }
          }
          if (ObjPts.Unknown) {
            for (const FieldTarget &AT : State.AddressTakenTargets)
              invalidateOrMutateFieldTarget(
                  FieldTarget{AT.BaseVar, nullptr}, State, Line,
                  "address/reference-escaped variable may be mutated via overloaded operator",
                  /*IsExternalUnknownEscape=*/true, std::nullopt, nullptr,
                  nullptr, false, /*IsUnconfirmedIndirectWrite=*/true);
          }
          return;
        }
      }

      PrimitiveSinkMatch SinkM = classifyPrimitiveSinkCall(CE);
      if (SinkM.IsSink && !SinkM.BadArity)
        return;

      const clang::FunctionProtoType *FPT = getCalleeProtoType(CE);
      const clang::FunctionDecl *DirectCallee = CE->getDirectCallee();
      const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE) &&
                            llvm::isa_and_nonnull<clang::CXXMethodDecl>(
                                DirectCallee);
      const unsigned ArgShift = IsOpCall ? 1u : 0u;

      const BlockDataflowState *CalleeSummary = nullptr;
      const auto *DirectMethod =
          llvm::dyn_cast_or_null<clang::CXXMethodDecl>(DirectCallee);
      const bool IsDirectLambdaCall =
          DirectMethod && DirectMethod->getParent() &&
          DirectMethod->getParent()->isLambda();
      if (!IsDirectLambdaCall && DirectCallee &&
          DirectCallee->doesThisDeclarationHaveABody() &&
          isUserSourceLoc(DirectCallee->getLocation()) &&
          !isSdkHeaderLoc(DirectCallee->getLocation())) {
        CalleeSummary = getOrComputeCalleeSummary(DirectCallee);
      }

      for (unsigned I = ArgShift; I < CE->getNumArgs(); ++I) {
        const clang::Expr *Arg = CE->getArg(I);
        unsigned ParamIdx = I - ArgShift;
        bool TakesNonConstPtr = false;
        bool TakesNonConstRef = false;
        bool CalleeMutatesConstParam = false;
        if (FPT && ParamIdx < FPT->getNumParams()) {
          clang::QualType PTy = FPT->getParamType(ParamIdx);
          if (const auto *PtrT = PTy->getAs<clang::PointerType>())
            TakesNonConstPtr = !PtrT->getPointeeType().isConstQualified();
          else if (PTy->isReferenceType())
            TakesNonConstRef =
                !PTy.getNonReferenceType().isConstQualified();

          if (!TakesNonConstPtr && !TakesNonConstRef && CalleeSummary &&
              DirectCallee && ParamIdx < DirectCallee->getNumParams()) {
            const clang::FunctionDecl *DefCallee =
                DirectCallee->getDefinition() ? DirectCallee->getDefinition()
                                              : DirectCallee;
            if (ParamIdx < DefCallee->getNumParams()) {
              const clang::VarDecl *PCanon =
                  DefCallee->getParamDecl(ParamIdx)->getCanonicalDecl();
              if (CalleeSummary->PoisonedBaseObjs.count(PCanon) ||
                  CalleeSummary->MutatedVars.count(PCanon)) {
                CalleeMutatesConstParam =
                    PTy->isReferenceType() || PTy->isPointerType();
                if (PTy->isReferenceType())
                  TakesNonConstRef = CalleeMutatesConstParam;
                else if (PTy->isPointerType())
                  TakesNonConstPtr = CalleeMutatesConstParam;
              }
            }
          }
        } else {
          // Variadic or unprototyped C argument: always passed by value; only
          // non-const pointer arguments can mutate pointees!
          clang::QualType ATy = Arg->getType().getCanonicalType();
          if (const auto *PtrT = ATy->getAs<clang::PointerType>())
            TakesNonConstPtr = !PtrT->getPointeeType().isConstQualified();
          else if (const auto *ArrT =
                       llvm::dyn_cast<clang::ArrayType>(ATy.getTypePtr()))
            TakesNonConstPtr = !ArrT->getElementType().isConstQualified();
        }

        // If a lambda closure object is passed as an argument (e.g. `std::invoke(tweak)`),
        // simulate its call operator side effects on outer/global variables!
        if (const clang::CXXRecordDecl *ArgRD =
                Arg->getType().getNonReferenceType()->getAsCXXRecordDecl()) {
          if (ArgRD->isLambda()) {
            if (const clang::CXXMethodDecl *ArgLambdaOp =
                    ArgRD->getLambdaCallOperator()) {
              simulateLambdaCallEffects(ArgLambdaOp, nullptr, State, Line);
            }
          }
        }

        if (!TakesNonConstPtr && !TakesNonConstRef)
          continue;

        PointsToSet EscPts = TakesNonConstRef
                                 ? resolveLValueTargets(Arg, State)
                                 : evalPointerTargets(Arg, State);
        for (const FieldTarget &FT : EscPts.FieldTargets) {
          invalidateOrMutateFieldTarget(
              FT, State, Line,
              "variable, base field, or table row copy escaped via non-const pointer/reference",
              /*IsExternalUnknownEscape=*/true);
        }
      }

      if (IsDirectLambdaCall) {
        simulateLambdaCallEffects(DirectMethod, CE, State, Line);
      } else if (CalleeSummary) {
        for (const clang::VarDecl *GV : CalleeSummary->PoisonedBaseObjs) {
          if (GV && GV->hasGlobalStorage() && !GV->isLocalVarDecl()) {
            int GLn = Line;
            auto LIt = CalleeSummary->PoisonedBaseLines.find(GV);
            if (LIt != CalleeSummary->PoisonedBaseLines.end() && LIt->second > 0)
              GLn = LIt->second;
            State.poisonBaseObj(GV, GLn);
          }
        }
      }
    }
  }

  void applyRowFieldMutation(
      RowBindingState &RB, const clang::FieldDecl *FD,
      clang::BinaryOperatorKind Op, const clang::Expr *RHS,
      const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      int Line) {
    if (RB.State == RowBindingState::UnknownMutatedOrEscaped)
      return;

    std::optional<HookStructRole> ParamRoleStorage;
    const HookStructRole *RolePtr = nullptr;
    if (RB.TableDecl && Tables.count(RB.TableDecl)) {
      RolePtr = &Tables[RB.TableDecl].StructRole;
    } else if (RB.FromParamDecl) {
      ParamRoleStorage = classifyHookStruct(
          RB.FromParamDecl->getType().getNonReferenceType()->getAsRecordDecl());
      if (ParamRoleStorage)
        RolePtr = &*ParamRoleStorage;
    }
    if (!RolePtr) {
      RB.LastMutationLine = Line;
      RB.State = RowBindingState::UnknownMutatedOrEscaped;
      RB.EscapeReason = "mutated unknown struct row variable";
      return;
    }
    const auto &Role = *RolePtr;
    const clang::FieldDecl *FCanon = FD ? FD->getCanonicalDecl() : nullptr;
    auto sameRoleField = [&](const clang::FieldDecl *RF) {
      return RF && FCanon && RF->getCanonicalDecl() == FCanon;
    };
    if (!sameRoleField(Role.NameField) && !sameRoleField(Role.RvaField) &&
        !sameRoleField(Role.ExpectedSigField) &&
        !sameRoleField(Role.PatchField) && !sameRoleField(Role.LenField)) {
      (void)State;
      (void)ForLoops;
      return;
    }

    RB.LastMutationLine = Line;
    RB.State = RowBindingState::ModifiedCopy;

    if (Op != clang::BO_Assign || !RHS) {
      if (sameRoleField(Role.RvaField)) {
        RB.HasRvaOverride = true;
        RB.RvaOverride = std::nullopt;
      } else if (sameRoleField(Role.LenField)) {
        RB.HasLenOverride = true;
        RB.LenOverride = std::nullopt;
      } else if (sameRoleField(Role.ExpectedSigField)) {
        RB.HasSigOverride = true;
        RB.SigOverride.State = SigValueState::KnownWrongOrNull;
        RB.SigOverride.MutationLine = Line;
        RB.SigOverride.Reason = "compound/increment mutation on expected_sig";
      } else if (sameRoleField(Role.PatchField)) {
        RB.HasPatchOverride = true;
        RB.PatchOverride.State = SigValueState::KnownWrongOrNull;
        RB.PatchOverride.MutationLine = Line;
        RB.PatchOverride.Reason = "compound/increment mutation on patch_bytes";
      } else {
        RB.State = RowBindingState::UnknownMutatedOrEscaped;
        RB.EscapeReason = "compound assignment on table row name field";
      }
      return;
    }

    if (FD == Role.NameField) {
      if (auto S = extractStringLiteral(RHS)) {
        RB.HasNameOverride = true;
        RB.NameOverride = *S;
      } else {
        RB.State = RowBindingState::UnknownMutatedOrEscaped;
        RB.EscapeReason = "table row name mutated to non-literal value";
      }
    } else if (FD == Role.RvaField) {
      if (auto C = evalConstInt(RHS, Ctx)) {
        RB.HasRvaOverride = true;
        RB.RvaOverride = normalizeRvaInt(*C, IsMacTarget);
      } else {
        RB.HasRvaOverride = true;
        RB.RvaOverride = std::nullopt;
      }
    } else if (FD == Role.ExpectedSigField) {
      SigValueState SigSt = evalStaticSigExpr(RHS, Role.ExpectedSigFixedDim);
      if (SigSt.State == SigValueState::UnknownDynamic) {
        RB.State = RowBindingState::UnknownMutatedOrEscaped;
        RB.EscapeReason = "table row expected_sig mutated to dynamic buffer";
      } else {
        RB.HasSigOverride = true;
        SigSt.MutationLine = Line;
        RB.SigOverride = std::move(SigSt);
      }
    } else if (FD == Role.PatchField) {
      SigValueState PatSt = evalStaticSigExpr(RHS, Role.PatchFixedDim);
      if (PatSt.State == SigValueState::UnknownDynamic &&
          !PatSt.IsLocalScratch) {
        RB.State = RowBindingState::UnknownMutatedOrEscaped;
        RB.EscapeReason = "table row patch buffer mutated dynamically";
      } else {
        RB.HasPatchOverride = true;
        PatSt.MutationLine = Line;
        RB.PatchOverride = std::move(PatSt);
      }
    } else if (FD == Role.LenField) {
      if (auto L = evalLenExprStrict(RHS)) {
        RB.HasLenOverride = true;
        RB.LenOverride = *L;
      } else {
        RB.HasLenOverride = true;
        RB.LenOverride = std::nullopt;
      }
    } else {
      (void)State;
      (void)ForLoops;
    }
  }

  const clang::FunctionProtoType *
  getCalleeProtoType(const clang::CallExpr *CE) const {
    if (!CE)
      return nullptr;
    if (const clang::FunctionDecl *FD = CE->getDirectCallee())
      return FD->getType()->getAs<clang::FunctionProtoType>();
    if (const clang::Expr *Callee = CE->getCallee()) {
      clang::QualType CT = Callee->getType().getCanonicalType();
      if (const auto *PT = CT->getAs<clang::PointerType>())
        return PT->getPointeeType()->getAs<clang::FunctionProtoType>();
      return CT->getAs<clang::FunctionProtoType>();
    }
    return nullptr;
  }

  const clang::CFG *getFunctionCfg(const clang::FunctionDecl *FD) const {
    if (!FD || !FD->getBody())
      return nullptr;
    auto It = CachedCfgs.find(FD);
    if (It != CachedCfgs.end())
      return It->second.get();
    clang::CFG::BuildOptions BO;
    BO.setAllAlwaysAdd();
    std::unique_ptr<clang::CFG> Cfg =
        clang::CFG::buildCFG(FD, FD->getBody(), &Ctx, BO);
    const clang::CFG *Ptr = Cfg.get();
    CachedCfgs[FD] = std::move(Cfg);
    return Ptr;
  }

  BlockDataflowState
  executeCfgDataflow(const clang::FunctionDecl *FD,
                     const BlockDataflowState &InitialEntryState,
                     bool RecordStmtStates) {
    BlockDataflowState Empty;
    const clang::CFG *Cfg = getFunctionCfg(FD);
    if (!Cfg)
      return Empty;

    if (!FnForLoops.count(FD) && !FnRangeLoops.count(FD))
      analyzeFunctionLoops(FD);
    const auto &ForLoops = FnForLoops[FD];
    const auto &RangeLoops = FnRangeLoops[FD];

    std::vector<BlockDataflowState> InStates(Cfg->getNumBlockIDs());
    std::vector<BlockDataflowState> OutStates(Cfg->getNumBlockIDs());

    BlockDataflowState SeedEntry = InitialEntryState;
    SeedEntry.Initialized = true;

    unsigned EntryID = Cfg->getEntry().getBlockID();
    InStates[EntryID] = SeedEntry;

    std::deque<const clang::CFGBlock *> Worklist;
    std::vector<bool> InQueue(Cfg->getNumBlockIDs(), false);
    Worklist.push_back(&Cfg->getEntry());
    InQueue[EntryID] = true;

    int Iterations = 0;
    const int MaxIterations =
        static_cast<int>(Cfg->getNumBlockIDs()) * 16 + 64;

    while (!Worklist.empty() && Iterations++ < MaxIterations) {
      const clang::CFGBlock *Block = Worklist.front();
      Worklist.pop_front();
      unsigned BID = Block->getBlockID();
      InQueue[BID] = false;

      BlockDataflowState JoinedIn;
      if (Block == &Cfg->getEntry()) {
        JoinedIn = SeedEntry;
      } else {
        for (auto PIt = Block->pred_begin(); PIt != Block->pred_end(); ++PIt) {
          const clang::CFGBlock *Pred = *PIt;
          if (!Pred)
            continue;
          const auto &PredOut = OutStates[Pred->getBlockID()];
          if (PredOut.Initialized)
            JoinedIn = joinDataflowStates(JoinedIn, PredOut);
        }
        if (!JoinedIn.Initialized)
          continue;
      }
      InStates[BID] = JoinedIn;

      BlockDataflowState Cur = JoinedIn;
      for (const clang::CFGElement &Elem : *Block) {
        if (auto CS = Elem.getAs<clang::CFGStmt>())
          transferStmt(CS->getStmt(), Cur, ForLoops, RangeLoops,
                       RecordStmtStates);
      }

      if (!(Cur == OutStates[BID])) {
        OutStates[BID] = Cur;
        for (auto SIt = Block->succ_begin(); SIt != Block->succ_end(); ++SIt) {
          const clang::CFGBlock *Succ = *SIt;
          if (Succ && !InQueue[Succ->getBlockID()]) {
            Worklist.push_back(Succ);
            InQueue[Succ->getBlockID()] = true;
          }
        }
      }
    }

    return OutStates[Cfg->getExit().getBlockID()];
  }

  const BlockDataflowState *
  getOrComputeCalleeSummary(const clang::FunctionDecl *CalleeFD) {
    if (!CalleeFD || !CalleeFD->doesThisDeclarationHaveABody())
      return nullptr;
    CalleeFD =
        CalleeFD->getDefinition() ? CalleeFD->getDefinition() : CalleeFD;
    auto ExIt = FnExitStates.find(CalleeFD);
    if (ExIt != FnExitStates.end())
      return &ExIt->second;
    auto SumIt = CachedCalleeSummaries.find(CalleeFD);
    if (SumIt != CachedCalleeSummaries.end())
      return &SumIt->second;
    if (ActiveInlineSimFns.contains(CalleeFD) ||
        ActiveInlineSimFns.size() >= 4)
      return nullptr;
    ActiveInlineSimFns.insert(CalleeFD);
    BlockDataflowState Entry;
    Entry.Initialized = true;
    BlockDataflowState ExitSt =
        executeCfgDataflow(CalleeFD, Entry, /*RecordStmtStates=*/false);
    ActiveInlineSimFns.erase(CalleeFD);
    auto [InsIt, _] =
        CachedCalleeSummaries.emplace(CalleeFD, std::move(ExitSt));
    return &InsIt->second;
  }

  void simulateLambdaCallEffects(const clang::CXXMethodDecl *CallOp,
                                 const clang::CallExpr *CE,
                                 BlockDataflowState &CallerState,
                                 int CallLine) {
    if (!CallOp || !CallOp->doesThisDeclarationHaveABody())
      return;
    const auto *DefOp = llvm::dyn_cast_or_null<clang::CXXMethodDecl>(
        CallOp->getDefinition() ? CallOp->getDefinition() : CallOp);
    if (!DefOp || !DefOp->getBody())
      return;
    if (ActiveInlineSimFns.contains(DefOp) || ActiveInlineSimFns.size() >= 4)
      return;

    ActiveInlineSimFns.insert(DefOp);
    BlockDataflowState EntryState = CallerState;
    EntryState.Initialized = true;

    if (CE) {
      const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE);
      const unsigned ArgShift = IsOpCall ? 1u : 0u;
      for (unsigned P = 0;
           P < DefOp->getNumParams() && (P + ArgShift) < CE->getNumArgs();
           ++P) {
        const clang::ParmVarDecl *PVD = DefOp->getParamDecl(P);
        const clang::VarDecl *PCanon = PVD->getCanonicalDecl();
        const clang::Expr *ArgE = CE->getArg(P + ArgShift);
        if (PVD->getType()->isReferenceType()) {
          EntryState.RefTargets[PCanon] =
              resolveLValueTargets(ArgE, CallerState);
        } else if (PVD->getType()->isPointerType()) {
          EntryState.PtrTargets[PCanon] =
              evalPointerTargets(ArgE, CallerState);
        }
      }
    }

    BlockDataflowState ExitState =
        executeCfgDataflow(DefOp, EntryState, /*RecordStmtStates=*/false);
    ActiveInlineSimFns.erase(DefOp);

    for (const clang::VarDecl *V : ExitState.PoisonedBaseObjs) {
      if (V && V->getDeclContext() != DefOp) {
        int PLn = CallLine;
        auto LIt = ExitState.PoisonedBaseLines.find(V);
        if (LIt != ExitState.PoisonedBaseLines.end() && LIt->second > 0)
          PLn = LIt->second;
        CallerState.poisonBaseObj(V, PLn);
      }
    }
    for (const clang::VarDecl *V : ExitState.ReviewBaseObjs) {
      if (V && V->getDeclContext() != DefOp) {
        int RLn = CallLine;
        auto LIt = ExitState.ReviewBaseLines.find(V);
        if (LIt != ExitState.ReviewBaseLines.end() && LIt->second > 0)
          RLn = LIt->second;
        CallerState.markReviewBaseObj(V, RLn);
      }
    }
    for (const clang::VarDecl *V : ExitState.MutatedVars) {
      if (V && V->getDeclContext() != DefOp) {
        CallerState.MutatedVars.insert(V);
        clang::QualType NonRefTy = V->getType().getNonReferenceType();
        if (NonRefTy->isPointerType()) {
          CallerState.PtrTargets[V] = PointsToSet{};
          CallerState.PtrTargets[V].Unknown = true;
          CallerState.PtrAliasVars.erase(V);
        } else if (NonRefTy->isMemberDataPointerType()) {
          CallerState.MemPtrTargets[V] = MemberPtrSet{};
          CallerState.MemPtrTargets[V].Unknown = true;
        }
      }
    }
    for (const auto &[FT, FPts] : ExitState.FieldPtrTargets) {
      if (FT.BaseVar && FT.BaseVar->getDeclContext() != DefOp) {
        if (!(CallerState.FieldPtrTargets.count(FT) &&
              CallerState.FieldPtrTargets[FT] == FPts)) {
          CallerState.FieldPtrTargets[FT] = PointsToSet{};
          CallerState.FieldPtrTargets[FT].Unknown = true;
        }
      }
    }
    for (const auto &[V, RSt] : ExitState.RvaVars) {
      if (V && V->getDeclContext() != DefOp)
        CallerState.RvaVars[V] = RSt;
    }
    for (const auto &[V, RowSt] : ExitState.RowVars) {
      if (V && V->getDeclContext() != DefOp)
        CallerState.RowVars[V] = RowSt;
    }
    for (const auto &[V, BufSt] : ExitState.BufVars) {
      if (V && V->getDeclContext() != DefOp)
        CallerState.BufVars[V] = BufSt;
    }
    for (const FieldTarget &AT : ExitState.AddressTakenTargets) {
      if (AT.BaseVar && AT.BaseVar->getDeclContext() != DefOp)
        CallerState.AddressTakenTargets.insert(AT);
    }
  }

  void runFunctionCfgDataflow(const clang::FunctionDecl *FD) {
    BlockDataflowState Entry;
    Entry.Initialized = true;
    FnExitStates[FD] =
        executeCfgDataflow(FD, Entry, /*RecordStmtStates=*/true);
  }

  // --------------------------------------------------------------------------
  // Step 3: Hook/Patch Sink & Helper Call Evaluation
  // --------------------------------------------------------------------------

  bool exprDependsOnOwnParam(const clang::Expr *E,
                             const clang::FunctionDecl *OwnerFn) const {
    if (!E || !OwnerFn)
      return false;

    class ParamFinder : public clang::RecursiveASTVisitor<ParamFinder> {
    public:
      const TuSemanticAnalyzer &Self;
      const clang::FunctionDecl *Owner;
      llvm::DenseSet<const clang::VarDecl *> VisitedLocals;
      bool Found = false;
      ParamFinder(const TuSemanticAnalyzer &S, const clang::FunctionDecl *F)
          : Self(S), Owner(F) {}
      bool VisitDeclRefExpr(clang::DeclRefExpr *DRE) {
        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(DRE->getDecl())) {
          if (PVD->getDeclContext() == Owner) {
            std::string Low = toLowerAscii(PVD->getName());
            if (!isModuleBaseParamName(Low) && Low != "ctx") {
              Found = true;
            }
          }
        } else if (const auto *LVD =
                       llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
          const clang::VarDecl *Canon = LVD->getCanonicalDecl();
          if (LVD->getDeclContext() == Owner &&
              VisitedLocals.insert(Canon).second) {
            if (const clang::Expr *Init = LVD->getInit())
              TraverseStmt(const_cast<clang::Expr *>(Init));
            auto StIt = Self.StmtStates.find(DRE);
            if (StIt != Self.StmtStates.end()) {
              auto RIt = StIt->second.RvaVars.find(Canon);
              if (RIt != StIt->second.RvaVars.end() &&
                  RIt->second.UnmutatedExpr)
                TraverseStmt(
                    const_cast<clang::Expr *>(RIt->second.UnmutatedExpr));
              auto AIt = StIt->second.PtrAliasVars.find(Canon);
              if (AIt != StIt->second.PtrAliasVars.end() && AIt->second)
                TraverseStmt(const_cast<clang::Expr *>(AIt->second));
            }
          }
        }
        return true;
      }
    };

    ParamFinder PF(*this, OwnerFn);
    PF.TraverseStmt(const_cast<clang::Expr *>(E));
    return PF.Found;
  }

  const clang::Expr *substituteParamExpr(const clang::Expr *E,
                                         const ParamBindingEnv *Env,
                                         const BlockDataflowState *&OutState,
                                         const ParamBindingEnv *&OutNextEnv,
                                         bool *OutWasMutated = nullptr) const {
    (void)Env;
    if (OutWasMutated)
      *OutWasMutated = false;
    const clang::Expr *Cur = E;
    llvm::SmallPtrSet<const clang::VarDecl *, 8> SeenAliases;
    for (int Step = 0; Step < 6 && Cur; ++Step) {
      const clang::Expr *S = stripParensAndImplicit(Cur);
      if (!S)
        break;
      const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(S);
      if (!DRE)
        break;
      const auto *OrigVD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl());
      if (!OrigVD)
        break;
      const clang::VarDecl *VD = OrigVD;
      const clang::VarDecl *Canon = VD->getCanonicalDecl();

      if (OutState && VD->getType()->isReferenceType()) {
        if (const PointsToSet *RefPts =
                lookupRefTargets(Canon, *OutState, OutNextEnv)) {
          if (RefPts->Unknown || RefPts->FieldTargets.size() != 1) {
            if (OutWasMutated)
              *OutWasMutated = true;
            break;
          }
          const FieldTarget &FT = *RefPts->FieldTargets.begin();
          if (FT.Field != nullptr) {
            if (OutState->MutatedVars.count(FT.BaseVar) && OutWasMutated)
              *OutWasMutated = true;
            break;
          }
          Canon = FT.BaseVar;
          VD = Canon;
        }
      }

      // Local CFG mutation MUST precede caller Env ParmVarDecl substitution!
      if (OutState && OutState->MutatedVars.count(Canon)) {
        if (OutWasMutated)
          *OutWasMutated = true;
        break;
      }

      if (OutState) {
        auto AIt = OutState->PtrAliasVars.find(Canon);
        if (AIt != OutState->PtrAliasVars.end() && AIt->second &&
            SeenAliases.insert(Canon).second) {
          Cur = AIt->second;
          auto SIt = StmtStates.find(Cur);
          if (SIt != StmtStates.end())
            OutState = &SIt->second;
          continue;
        }
      }
      if (OutNextEnv) {
        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(VD)) {
          auto It = OutNextEnv->ArgExprs.find(PVD->getCanonicalDecl());
          if (It != OutNextEnv->ArgExprs.end()) {
            Cur = It->second;
            if (OutNextEnv->CallerState)
              OutState = OutNextEnv->CallerState;
            OutNextEnv = OutNextEnv->ParentEnv;
            SeenAliases.clear();
            continue;
          }
        }
      }
      break;
    }
    return Cur;
  }

  struct MemberFieldAccess {
    RowBindingState RowBind;
    const clang::FieldDecl *Field = nullptr;
  };

  std::optional<MemberFieldAccess> extractRowMemberAccess(
      const clang::Expr *OrigE, const BlockDataflowState &State,
      const std::map<const clang::VarDecl *, LoopCoverageInfo> &ForLoops,
      const ParamBindingEnv *Env, bool AllowDataOrAddr0 = false) {
    const BlockDataflowState *EffState = &State;
    const ParamBindingEnv *EffEnv = Env;
    bool SubMutated = false;
    const clang::Expr *E =
        substituteParamExpr(OrigE, Env, EffState, EffEnv, &SubMutated);
    if (SubMutated)
      return std::nullopt;
    // Also unwrap an unmutated integer local variable (`const size_t n = spec.sig_len;`)
    if (const auto *DRE =
            llvm::dyn_cast_or_null<clang::DeclRefExpr>(stripAllCasts(E))) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        if (!EffState->MutatedVars.count(Canon)) {
          auto RIt = EffState->RvaVars.find(Canon);
          if (RIt != EffState->RvaVars.end() && RIt->second.UnmutatedExpr) {
            const clang::Expr *Unm = RIt->second.UnmutatedExpr;
            auto SIt = StmtStates.find(Unm);
            if (SIt != StmtStates.end())
              EffState = &SIt->second;
            bool InnerMut = false;
            E = substituteParamExpr(Unm, EffEnv, EffState, EffEnv, &InnerMut);
            if (InnerMut)
              return std::nullopt;
          }
        }
      }
    }
    const auto &EffLoops =
        (EffState != &State && Env && Env->CallerForLoops)
            ? *Env->CallerForLoops
            : ForLoops;

    const clang::Expr *S = stripAllCasts(E);
    if (!S)
      return std::nullopt;
    if (const auto *BDRE = llvm::dyn_cast<clang::DeclRefExpr>(S)) {
      if (const auto *BD = llvm::dyn_cast<clang::BindingDecl>(BDRE->getDecl())) {
        if (const clang::Expr *BE = BD->getBinding())
          S = stripAllCasts(BE);
      }
    }
    if (!S)
      return std::nullopt;

    if (AllowDataOrAddr0) {
      if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(S)) {
        if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
          if (MD->getName() == "data")
            S = stripAllCasts(MCE->getImplicitObjectArgument());
        }
      } else if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
        if (UO->getOpcode() == clang::UO_AddrOf) {
          const clang::Expr *Sub = stripParensAndImplicit(UO->getSubExpr());
          if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(Sub)) {
            if (auto IdxV = evalConstInt(ASE->getIdx(), Ctx);
                IdxV && *IdxV == 0) {
              S = stripAllCasts(ASE->getBase());
            }
          }
        }
      }
    }

    if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(S)) {
      if (const auto *FD =
              llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
        if (auto RB = resolveObjExprToRowBinding(ME->getBase(), *EffState,
                                                 EffLoops, EffEnv)) {
          MemberFieldAccess Out;
          Out.RowBind = std::move(*RB);
          Out.Field = FD;
          return Out;
        }
      }
    }
    return std::nullopt;
  }

  std::string checkPlatformLenContract(llvm::StringRef Kind,
                                       std::optional<int64_t> PassedLen,
                                       std::optional<int64_t> ExpectedSigLen,
                                       std::optional<int64_t> PatchBufLen,
                                       bool AllowPatchScratchOversize) const {
    if (!PassedLen)
      return "unparseable or non-constant signature/patch length argument";
    if (*PassedLen <= 0)
      return llvm::formatv("non-positive length {0}", *PassedLen).str();
    if (ExpectedSigLen && *PassedLen != *ExpectedSigLen) {
      return llvm::formatv(
                 "passed length {0} != expected signature array length {1}B",
                 *PassedLen, *ExpectedSigLen)
          .str();
    }
    if (IsMacTarget) {
      if (Kind == "detour") {
        if (*PassedLen != 12)
          return llvm::formatv(
                     "ARM64 detour requires 12B signature, got {0}B",
                     *PassedLen)
              .str();
      } else {
        if (*PassedLen < 4 || (*PassedLen % 4) != 0)
          return llvm::formatv(
                     "ARM64 patch length {0}B violates 4N-byte alignment (>= 4B)",
                     *PassedLen)
              .str();
      }
    } else {
      const int64_t MinLen = (Kind == "patch") ? 5 : 12;
      if (*PassedLen < MinLen)
        return llvm::formatv("{0} length {1}B < {2}B minimum", Kind, *PassedLen,
                             MinLen)
            .str();
    }

    if (Kind == "patch") {
      if (!PatchBufLen)
        return "unresolved or invalid patch_bytes buffer";
      if (AllowPatchScratchOversize) {
        if (*PatchBufLen < *PassedLen)
          return llvm::formatv(
                     "patch scratch buffer capacity {0}B < passed length {1}B",
                     *PatchBufLen, *PassedLen)
              .str();
      } else if (ExpectedSigLen && *PatchBufLen != *ExpectedSigLen) {
        return llvm::formatv(
                   "patch buffer length {0}B != expected signature length {1}B",
                   *PatchBufLen, *ExpectedSigLen)
            .str();
      }
    }
    return "";
  }

  SigValueState evalSigArgInContext(const clang::Expr *OrigE,
                                    const BlockDataflowState &State,
                                    const ParamBindingEnv *Env) {
    const BlockDataflowState *EffState = &State;
    const ParamBindingEnv *EffEnv = Env;
    bool Mut1 = false;
    const clang::Expr *E =
        substituteParamExpr(OrigE, Env, EffState, EffEnv, &Mut1);
    if (Mut1) {
      SigValueState Bad;
      Bad.State = SigValueState::KnownWrongOrNull;
      Bad.Reason = "signature pointer or parameter mutated before install call";
      return Bad;
    }
    if (EffEnv) {
      bool Mut2 = false;
      E = substituteParamExpr(E, EffEnv, EffState, EffEnv, &Mut2);
      if (Mut2) {
        SigValueState Bad;
        Bad.State = SigValueState::KnownWrongOrNull;
        Bad.Reason =
            "signature pointer or parameter mutated before install call";
        return Bad;
      }
    }

    if (const clang::VarDecl *VD = unwrapByteArrayExprDecl(E)) {
      auto BIt = EffState->BufVars.find(VD);
      if (BIt != EffState->BufVars.end() &&
          BIt->second.State != SigValueState::Unset) {
        return BIt->second;
      }
    }
    return evalStaticSigExpr(E);
  }

  std::optional<int64_t> evalLenArgInContext(const clang::Expr *OrigE,
                                             const BlockDataflowState &State,
                                             const ParamBindingEnv *Env,
                                             std::string &OutErr,
                                             bool &OutDynamicNeedsReview,
                                             int Depth = 0) {
    OutDynamicNeedsReview = false;
    if (Depth > 6) {
      OutErr = "excessive helper length alias recursion depth";
      return std::nullopt;
    }
    const BlockDataflowState *EffState = &State;
    const ParamBindingEnv *EffEnv = Env;
    bool WasMutated = false;
    const clang::Expr *E =
        substituteParamExpr(OrigE, Env, EffState, EffEnv, &WasMutated);
    if (WasMutated) {
      OutErr = "signature/patch length variable or parameter mutated before call";
      return std::nullopt;
    }

    // Check local CFG mutation BEFORE evalConstInt (e.g. if const_cast/ref mutated)!
    const clang::Expr *S = stripAllCasts(E);
    if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(S)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        if (EffState->MutatedVars.count(Canon)) {
          OutErr =
              "signature/patch length variable or parameter mutated before call";
          return std::nullopt;
        }
      }
    }

    std::string PtrHazard;
    if (auto V = evalLenExprStrict(E, &PtrHazard))
      return V;
    if (!PtrHazard.empty()) {
      OutErr = PtrHazard;
      return std::nullopt;
    }

    // Check non-const or parameter-dependent local integer variable tracked in CFG
    if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(S)) {
      if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
        const clang::VarDecl *Canon = VD->getCanonicalDecl();
        auto RIt = EffState->RvaVars.find(Canon);
        if (RIt != EffState->RvaVars.end()) {
          if (RIt->second.State == RvaBindingState::DisplacedOrInvalidTarget ||
              RIt->second.State == RvaBindingState::InvalidOrNull) {
            OutErr = RIt->second.Reason.empty()
                         ? "length variable mutated before install call"
                         : RIt->second.Reason;
            return std::nullopt;
          }
          if (RIt->second.State == RvaBindingState::ConstInt)
            return RIt->second.IntVal;
          if (RIt->second.UnmutatedExpr && EffEnv) {
            auto SIt = StmtStates.find(RIt->second.UnmutatedExpr);
            const BlockDataflowState &DefSt =
                (SIt != StmtStates.end()) ? SIt->second : *EffState;
            return evalLenArgInContext(RIt->second.UnmutatedExpr, DefSt, EffEnv,
                                       OutErr, OutDynamicNeedsReview,
                                       Depth + 1);
          }
          if (RIt->second.State == RvaBindingState::UnknownDynamic) {
            OutDynamicNeedsReview = true;
            OutErr = "length variable holds unproven runtime/branch-merged value";
            return std::nullopt;
          }
        }
      }
    }

    OutErr = "unresolvable signature/patch length expression";
    return std::nullopt;
  }

  void evaluateSinkCall(const clang::FunctionDecl *SinkFn,
                        const clang::CallExpr *SinkCE,
                        const PrimitiveSinkMatch &Sink,
                        const ParamBindingEnv *Env,
                        const std::pair<int, std::string> *CallerBaseError =
                            nullptr) {
    clang::SourceLocation EffectiveCallLoc =
        (Env && Env->OuterCallLoc.isValid()) ? Env->OuterCallLoc
                                             : SinkCE->getBeginLoc();
    LocInfo CallLoc = getLocInfo(EffectiveCallLoc);

    if (Sink.BadArity) {
      HookPatchSiteRecord Rec;
      Rec.TargetId = TargetId;
      Rec.Module = ModuleName;
      Rec.File = CallLoc.File;
      Rec.Line = CallLoc.Line;
      Rec.Col = CallLoc.Col;
      Rec.CallLine = CallLoc.Line;
      Rec.DiagnosticLine = CallLoc.Line;
      Rec.Function = getEnclosingNamedFunction(SinkFn);
      Rec.TopLevelFunction = Rec.Function;
      Rec.SiteName = "<bad_arity>";
      Rec.Kind = Sink.Kind;
      Rec.BindingMode = "direct_call";
      Rec.Status = "failed";
      Rec.Diagnostic = llvm::formatv("{0}:{1}: invalid argument count to '{2}'",
                                     CallLoc.File, CallLoc.Line, Sink.CalleeName)
                           .str();
      Report.HookPatchSites.push_back(std::move(Rec));
      return;
    }

    const BlockDataflowState &SinkState = StmtStates[SinkCE];
    const auto &ForLoops = FnForLoops[SinkFn];

    const clang::Expr *NameArg = SinkCE->getArg(Sink.NameIdx);
    const clang::Expr *TargetArg = SinkCE->getArg(Sink.TargetIdx);
    const clang::Expr *DetourArg =
        Sink.DetourFnIdx >= 0 ? SinkCE->getArg(Sink.DetourFnIdx) : nullptr;
    const clang::Expr *SigArg = SinkCE->getArg(Sink.ExpectedSigIdx);
    const clang::Expr *PatchArg =
        Sink.PatchBytesIdx >= 0 ? SinkCE->getArg(Sink.PatchBytesIdx) : nullptr;
    const clang::Expr *LenArg =
        Sink.LenIdx >= 0 ? SinkCE->getArg(Sink.LenIdx) : nullptr;

    // Resolve NameArg through helper parameter if needed
    const BlockDataflowState *NameState = &SinkState;
    const ParamBindingEnv *NameNextEnv = Env;
    bool NameMut1 = false;
    bool NameMut2 = false;
    const clang::Expr *EffNameExpr =
        substituteParamExpr(NameArg, Env, NameState, NameNextEnv, &NameMut1);
    if (!NameMut1 && NameNextEnv)
      EffNameExpr = substituteParamExpr(EffNameExpr, NameNextEnv, NameState,
                                        NameNextEnv, &NameMut2);
    const bool NameWasMutated = NameMut1 || NameMut2;

    // Case 1: Direct literal site name `"SiteName"`
    if (!NameWasMutated) {
      if (auto LitName = extractStringLiteral(EffNameExpr)) {
        // Skip `init_opt_allocator_for_test` `"test_*"` mock hooks
        std::string EnclFn =
            (Env && !Env->CallerFunctionName.empty())
                ? Env->CallerFunctionName
                : getEnclosingNamedFunction(SinkFn);
        if (llvm::StringRef(*LitName).starts_with("test_") &&
            llvm::StringRef(EnclFn).ends_with("_for_test")) {
          return;
        }

        HookPatchSiteRecord Rec;
        Rec.TargetId = TargetId;
        Rec.Module = ModuleName;
        Rec.File = CallLoc.File;
        Rec.Line = CallLoc.Line;
        Rec.Col = CallLoc.Col;
        Rec.CallLine = CallLoc.Line;
        Rec.DiagnosticLine = CallLoc.Line;
        Rec.Function = EnclFn;
        Rec.TopLevelFunction = EnclFn;
        Rec.SiteName = *LitName;
        Rec.Kind = Sink.Kind;
        Rec.BindingMode = Env ? "helper_call" : "direct_call";
        Rec.Status = "verified";

        if (CallerBaseError) {
          Rec.Status = "failed";
          Rec.DiagnosticLine = CallerBaseError->first > 0
                                   ? CallerBaseError->first
                                   : CallLoc.Line;
          Rec.Diagnostic =
              llvm::formatv("{0}:{1}: {2} '{3}' called with invalid or displaced module base ({4})",
                            Rec.File, Rec.DiagnosticLine, Sink.Kind,
                            Rec.SiteName, CallerBaseError->second)
                  .str();
        }

        // 1a. Target RVA (`<base> + <rva>` or `resolve_target_va`)
        RvaBindingState RvaSt =
            evalRvaStateExpr(TargetArg, SinkState, ForLoops, Env);
        if (RvaSt.State == RvaBindingState::BasePlusConstRva) {
          if (Rec.Status == "verified")
            Rec.Rva = RvaSt.RvaVal;
        } else if (RvaSt.State == RvaBindingState::UnknownDynamic) {
          if (Rec.Status == "verified") {
            Rec.Status = "needs_review";
            Rec.DiagnosticLine = RvaSt.DefLine ? RvaSt.DefLine : CallLoc.Line;
            Rec.Diagnostic =
                llvm::formatv("{0}:{1}: {2} '{3}' target RVA cannot be statically proven ({4})",
                              Rec.File, Rec.DiagnosticLine, Sink.Kind,
                              Rec.SiteName, RvaSt.Reason)
                    .str();
          }
        } else if (Rec.Status != "failed") {
          Rec.Status = "failed";
          Rec.DiagnosticLine =
              RvaSt.DefLine
                  ? RvaSt.DefLine
                  : (Env ? CallLoc.Line
                         : getLocInfo(TargetArg->getBeginLoc()).Line);
          Rec.Diagnostic =
              llvm::formatv("{0}:{1}: {2} '{3}' has invalid or missing '<base> + <rva>' target ({4})",
                            Rec.File, Rec.DiagnosticLine, Sink.Kind,
                            Rec.SiteName,
                            RvaSt.Reason.empty() ? "invalid target expression"
                                                 : RvaSt.Reason)
                  .str();
        }

        // 1b. Detour function non-null check
        if (Sink.Kind == "detour" && DetourArg) {
          const BlockDataflowState *DetSt = &SinkState;
          const ParamBindingEnv *DetEnv = Env;
          bool DetMut1 = false;
          bool DetMut2 = false;
          const clang::Expr *EffDet =
              substituteParamExpr(DetourArg, Env, DetSt, DetEnv, &DetMut1);
          if (!DetMut1 && DetEnv)
            EffDet =
                substituteParamExpr(EffDet, DetEnv, DetSt, DetEnv, &DetMut2);
          if ((DetMut1 || DetMut2 || isNullOrZeroPtrExpr(EffDet, Ctx)) &&
              Rec.Status == "verified") {
            Rec.Status = "failed";
            Rec.DiagnosticLine = getLocInfo(EffDet->getBeginLoc()).Line;
            Rec.Diagnostic =
                llvm::formatv("{0}:{1}: detour '{2}' passes null or mutated detour function",
                              Rec.File, Rec.DiagnosticLine, Rec.SiteName)
                    .str();
          }
        }

        // 1c. Expected signature bytes
        SigValueState SigSt = evalSigArgInContext(SigArg, SinkState, Env);
        if (SigSt.State == SigValueState::ValidConstBytes) {
          Rec.ExpectedSigHex = bytesToHex(SigSt.Bytes);
          Rec.ExpectedSigLen = static_cast<int64_t>(SigSt.Bytes.size());
        } else if (SigSt.State == SigValueState::UnknownDynamic) {
          if (Rec.Status == "verified") {
            Rec.Status = "needs_review";
            Rec.DiagnosticLine =
                SigSt.MutationLine ? SigSt.MutationLine : CallLoc.Line;
            Rec.Diagnostic =
                llvm::formatv("{0}:{1}: {2} '{3}' expected_sig is non-const or dynamically mutated ({4})",
                              Rec.File, Rec.DiagnosticLine, Sink.Kind,
                              Rec.SiteName, SigSt.Reason)
                    .str();
          }
        } else if (Rec.Status == "verified") {
          Rec.Status = "failed";
          Rec.DiagnosticLine =
              SigSt.MutationLine ? SigSt.MutationLine : CallLoc.Line;
          Rec.Diagnostic =
              llvm::formatv("{0}:{1}: {2} '{3}' invalid expected_sig ({4})",
                            Rec.File, Rec.DiagnosticLine, Sink.Kind,
                            Rec.SiteName, SigSt.Reason)
                  .str();
        }

        // 1d. Patch buffer (for patch calls)
        bool AllowScratchOversize = false;
        if (Sink.Kind == "patch" && PatchArg) {
          const BlockDataflowState *PatStPtr = &SinkState;
          const ParamBindingEnv *PatEnv = Env;
          const clang::Expr *EffPat =
              substituteParamExpr(PatchArg, Env, PatStPtr, PatEnv);
          if (PatEnv)
            EffPat = substituteParamExpr(EffPat, PatEnv, PatStPtr, PatEnv);

          if (isNullOrZeroPtrExpr(EffPat, Ctx)) {
            if (Rec.Status == "verified") {
              Rec.Status = "failed";
              Rec.Diagnostic =
                  llvm::formatv("{0}:{1}: patch '{2}' passes null patch_bytes",
                                Rec.File, CallLoc.Line, Rec.SiteName)
                      .str();
            }
          } else {
            // Reject passing the same const array as both expected_bytes and patch_bytes
            const clang::VarDecl *ExpVD = unwrapByteArrayExprDecl(
                substituteParamExpr(SigArg, Env, PatStPtr, PatEnv));
            const clang::VarDecl *PatVD = unwrapByteArrayExprDecl(EffPat);
            if (ExpVD && PatVD && ExpVD == PatVD && Rec.Status == "verified") {
              Rec.Status = "failed";
              Rec.Diagnostic = llvm::formatv(
                                   "{0}:{1}: patch '{2}' passes identical array for expected_bytes and patch_bytes",
                                   Rec.File, CallLoc.Line, Rec.SiteName)
                                   .str();
            }
            SigValueState PatSt = evalSigArgInContext(PatchArg, SinkState, Env);
            if (PatSt.State == SigValueState::ValidConstBytes) {
              Rec.PatchBufLen = static_cast<int64_t>(PatSt.Bytes.size());
            } else if (PatSt.IsLocalScratch && PatSt.Capacity) {
              Rec.PatchBufLen = *PatSt.Capacity;
              AllowScratchOversize = true;
            }
          }
        }

        // 1e. Passed length check
        if (Sink.IsMacStyle5ArgDetour) {
          Rec.PassedLen = 12;
        } else if (LenArg) {
          std::string LenErr;
          bool DynNeedsReview = false;
          Rec.PassedLen = evalLenArgInContext(LenArg, SinkState, Env, LenErr,
                                              DynNeedsReview);
          if (!Rec.PassedLen && Rec.Status == "verified") {
            Rec.Status = DynNeedsReview ? "needs_review" : "failed";
            LocInfo LLoc = getLocInfo(LenArg->getBeginLoc());
            Rec.DiagnosticLine = Env ? CallLoc.Line : LLoc.Line;
            Rec.Diagnostic =
                llvm::formatv("{0}:{1}: {2} '{3}' {4}", Rec.File,
                              Rec.DiagnosticLine, Sink.Kind, Rec.SiteName,
                              LenErr)
                    .str();
          }
        }

        if (Rec.Status == "verified") {
          std::string LenContractErr = checkPlatformLenContract(
              Sink.Kind, Rec.PassedLen, Rec.ExpectedSigLen, Rec.PatchBufLen,
              AllowScratchOversize);
          if (!LenContractErr.empty()) {
            Rec.Status = "failed";
            LocInfo LLoc =
                LenArg ? getLocInfo(LenArg->getBeginLoc()) : CallLoc;
            Rec.DiagnosticLine = Env ? CallLoc.Line : LLoc.Line;
            Rec.Diagnostic = llvm::formatv("{0}:{1}: {2} '{3}' {4}", Rec.File,
                                           Rec.DiagnosticLine, Sink.Kind,
                                           Rec.SiteName, LenContractErr)
                                 .str();
          }
        }

        Report.HookPatchSites.push_back(std::move(Rec));
        return;
      }
    }

    // Case 2: Struct/Table-driven install call (`s.name` or `kTable[i].name`)
    if (!NameWasMutated) {
      if (auto NameMem =
              extractRowMemberAccess(NameArg, SinkState, ForLoops, Env, false)) {
        evaluateTableBoundSinkCall(SinkFn, SinkCE, Sink, Env, CallLoc,
                                   NameMem->RowBind, NameMem->Field,
                                   CallerBaseError);
        return;
      }
    }

    // Case 3: Unresolved / dynamic / mutated-name call
    HookPatchSiteRecord Unres;
    Unres.TargetId = TargetId;
    Unres.Module = ModuleName;
    Unres.File = CallLoc.File;
    Unres.Line = CallLoc.Line;
    Unres.Col = CallLoc.Col;
    Unres.CallLine = CallLoc.Line;
    Unres.DiagnosticLine = CallLoc.Line;
    Unres.Function = getEnclosingNamedFunction(SinkFn);
    Unres.TopLevelFunction = Unres.Function;
    Unres.SiteName = "<unresolved_call>";
    Unres.Kind = Sink.Kind;
    Unres.BindingMode = "unresolved";
    Unres.Status = NameWasMutated ? "failed" : "needs_review";
    Unres.Diagnostic =
        NameWasMutated
            ? llvm::formatv("{0}:{1}: {2} site name variable or parameter mutated before call",
                            CallLoc.File, CallLoc.Line, Sink.Kind)
                  .str()
            : llvm::formatv("{0}:{1}: could not statically resolve {2} site name or table binding",
                            CallLoc.File, CallLoc.Line, Sink.Kind)
                  .str();
    Report.HookPatchSites.push_back(std::move(Unres));
  }

  void evaluateTableBoundSinkCall(
      const clang::FunctionDecl *SinkFn, const clang::CallExpr *SinkCE,
      const PrimitiveSinkMatch &Sink, const ParamBindingEnv *Env,
      const LocInfo &CallLoc, const RowBindingState &RB,
      const clang::FieldDecl *AccessedNameField,
      const std::pair<int, std::string> *CallerBaseError = nullptr) {
    const BlockDataflowState &SinkState = StmtStates[SinkCE];
    const auto &ForLoops = FnForLoops[SinkFn];
    std::string EnclFn =
        (Env && !Env->CallerFunctionName.empty())
            ? Env->CallerFunctionName
            : getEnclosingNamedFunction(SinkFn);

    if (!RB.TableDecl || !Tables.count(RB.TableDecl)) {
      HookPatchSiteRecord Bad;
      Bad.TargetId = TargetId;
      Bad.Module = ModuleName;
      Bad.File = CallLoc.File;
      Bad.Line = CallLoc.Line;
      Bad.Col = CallLoc.Col;
      Bad.CallLine = CallLoc.Line;
      Bad.DiagnosticLine = CallLoc.Line;
      Bad.Function = EnclFn;
      Bad.TopLevelFunction = EnclFn;
      Bad.SiteName = "<unbound_struct_call>";
      Bad.Kind = Sink.Kind;
      Bad.BindingMode = "table_call";
      Bad.Status = "needs_review";
      Bad.Diagnostic = llvm::formatv(
                           "{0}:{1}: struct variable in {2} call cannot be proven bound to a hook/patch table",
                           CallLoc.File, CallLoc.Line, Sink.Kind)
                           .str();
      Report.HookPatchSites.push_back(std::move(Bad));
      return;
    }

    auto &Tbl = Tables[RB.TableDecl];
    const auto &Role = Tbl.StructRole;

    // Unproven loop bound (`i < dynamic_limit`) -> needs_review, 0 covered rows!
    if (RB.LoopBoundUnproven) {
      Tbl.Record.TouchedByUnprovenLoop = true;
      HookPatchSiteRecord Unproven;
      Unproven.TargetId = TargetId;
      Unproven.Module = ModuleName;
      Unproven.File = CallLoc.File;
      Unproven.Line = CallLoc.Line;
      Unproven.Col = CallLoc.Col;
      Unproven.CallLine = CallLoc.Line;
      Unproven.DiagnosticLine = CallLoc.Line;
      Unproven.Function = EnclFn;
      Unproven.TopLevelFunction = EnclFn;
      Unproven.SiteName =
          llvm::formatv("<unproven_loop:{0}>", Tbl.Record.TableName).str();
      Unproven.Kind = Sink.Kind;
      Unproven.TableName = Tbl.Record.TableName;
      Unproven.BindingMode = "unproven_loop";
      Unproven.Status = "needs_review";
      Unproven.Diagnostic =
          llvm::formatv("{0}:{1}: loop over '{2}' has unproven bounds ({3}); refusing to assume table coverage",
                        CallLoc.File, CallLoc.Line, Tbl.Record.TableName,
                        RB.EscapeReason)
              .str();
      Report.HookPatchSites.push_back(std::move(Unproven));
      return;
    }

    // Out-of-bounds constant index / loop or mutated index parameter
    if (RB.Rows.empty() && !RB.EscapeReason.empty()) {
      HookPatchSiteRecord Oob;
      Oob.TargetId = TargetId;
      Oob.Module = ModuleName;
      Oob.File = CallLoc.File;
      Oob.Line = CallLoc.Line;
      Oob.Col = CallLoc.Col;
      Oob.CallLine = CallLoc.Line;
      Oob.DiagnosticLine = CallLoc.Line;
      Oob.Function = EnclFn;
      Oob.TopLevelFunction = EnclFn;
      Oob.SiteName =
          llvm::formatv("<invalid_index:{0}>", Tbl.Record.TableName).str();
      Oob.Kind = Sink.Kind;
      Oob.TableName = Tbl.Record.TableName;
      Oob.BindingMode = "table_call";
      Oob.Status =
          (RB.State == RowBindingState::UnknownMutatedOrEscaped) ? "needs_review"
                                                                 : "failed";
      Oob.Diagnostic = llvm::formatv("{0}:{1}: {2}", CallLoc.File, CallLoc.Line,
                                     RB.EscapeReason)
                           .str();
      Report.HookPatchSites.push_back(std::move(Oob));
      return;
    }

    const clang::Expr *TargetArg = SinkCE->getArg(Sink.TargetIdx);
    const clang::Expr *DetourArg =
        Sink.DetourFnIdx >= 0 ? SinkCE->getArg(Sink.DetourFnIdx) : nullptr;
    const clang::Expr *SigArg = SinkCE->getArg(Sink.ExpectedSigIdx);
    const clang::Expr *PatchArg =
        Sink.PatchBytesIdx >= 0 ? SinkCE->getArg(Sink.PatchBytesIdx) : nullptr;
    const clang::Expr *LenArg =
        Sink.LenIdx >= 0 ? SinkCE->getArg(Sink.LenIdx) : nullptr;

    // Validate call-level field bindings common across RB.Rows
    std::string CommonStatus = "verified";
    std::string CommonErr;
    int CommonDiagLine = CallLoc.Line;

    auto setCommonIssue = [&](llvm::StringRef St, int DLine,
                              std::string Msg) {
      if (CommonStatus == "verified" ||
          (CommonStatus == "needs_review" && St == "failed")) {
        CommonStatus = St.str();
        CommonDiagLine = DLine > 0 ? DLine : CallLoc.Line;
        CommonErr = std::move(Msg);
      }
    };

    if (CallerBaseError) {
      const int BLine =
          CallerBaseError->first > 0 ? CallerBaseError->first : CallLoc.Line;
      setCommonIssue(
          "failed", BLine,
          llvm::formatv("{0}:{1}: table {2} call invoked with invalid or displaced module base ({3})",
                        CallLoc.File, BLine, Sink.Kind,
                        CallerBaseError->second)
              .str());
    }

    if (RB.State == RowBindingState::UnknownMutatedOrEscaped) {
      const int MLine = RB.LastMutationLine > 0 ? RB.LastMutationLine : CallLoc.Line;
      setCommonIssue(
          "needs_review", MLine,
          llvm::formatv("{0}:{1}: table row variable in '{2}' may be mutated or escaped before {3} call ({4})",
                        CallLoc.File, MLine, Tbl.Record.TableName,
                        Sink.Kind, RB.EscapeReason)
              .str());
    }

    if (AccessedNameField != Role.NameField) {
      setCommonIssue("failed", CallLoc.Line,
                     llvm::formatv("{0}:{1}: {2} call name argument does not access '{3}::{4}'",
                                   CallLoc.File, CallLoc.Line, Sink.Kind,
                                   Tbl.Record.StructType,
                                   Role.NameField->getName())
                         .str());
    }

    // Target RVA binding check
    RvaBindingState RvaSt =
        evalRvaStateExpr(TargetArg, SinkState, ForLoops, Env);
    bool TargetUsesRowRva = false;
    bool CapturedHasRvaOverride = false;
    std::optional<uint64_t> OverriddenTargetRva;
    if (RvaSt.State == RvaBindingState::BasePlusRowField &&
        RvaSt.RowField == Role.RvaField &&
        RvaSt.CapturedRowState.TableDecl == RB.TableDecl &&
        RvaSt.CapturedRowState.Rows == RB.Rows) {
      TargetUsesRowRva = true;
      if (RvaSt.CapturedRowState.State ==
          RowBindingState::UnknownMutatedOrEscaped) {
        const int MLine = RvaSt.CapturedRowState.LastMutationLine > 0
                              ? RvaSt.CapturedRowState.LastMutationLine
                              : CallLoc.Line;
        setCommonIssue("needs_review", MLine,
                       llvm::formatv("{0}:{1}: target RVA derived from escaped/mutated row variable",
                                     CallLoc.File, MLine)
                           .str());
      } else if (RvaSt.CapturedRowState.HasRvaOverride) {
        CapturedHasRvaOverride = true;
        OverriddenTargetRva = RvaSt.CapturedRowState.RvaOverride;
      }
    } else if (RvaSt.State == RvaBindingState::BasePlusConstRva) {
      CapturedHasRvaOverride = true;
      OverriddenTargetRva = RvaSt.RvaVal;
    } else if (RvaSt.State == RvaBindingState::UnknownDynamic) {
      const int DLine = RvaSt.DefLine ? RvaSt.DefLine : CallLoc.Line;
      setCommonIssue("needs_review", DLine,
                     llvm::formatv("{0}:{1}: target RVA variable cannot be statically proven ({2})",
                                   CallLoc.File, DLine, RvaSt.Reason)
                         .str());
    } else {
      const int DLine = RvaSt.DefLine ? RvaSt.DefLine : CallLoc.Line;
      setCommonIssue(
          "failed", DLine,
          llvm::formatv("{0}:{1}: target argument does not bind to valid '<base> + <row>.{2}' ({3})",
                        CallLoc.File, DLine, Role.RvaField->getName(),
                        RvaSt.Reason.empty() ? "invalid target expression"
                                             : RvaSt.Reason)
              .str());
    }

    // Detour fn non-null check
    if (Sink.Kind == "detour" && DetourArg) {
      const BlockDataflowState *DetSt = &SinkState;
      const ParamBindingEnv *DetEnv = Env;
      bool DetMut1 = false;
      bool DetMut2 = false;
      const clang::Expr *EffDet =
          substituteParamExpr(DetourArg, Env, DetSt, DetEnv, &DetMut1);
      if (!DetMut1 && DetEnv)
        EffDet = substituteParamExpr(EffDet, DetEnv, DetSt, DetEnv, &DetMut2);
      if (DetMut1 || DetMut2 || isNullOrZeroPtrExpr(EffDet, Ctx)) {
        setCommonIssue("failed", CallLoc.Line,
                       llvm::formatv("{0}:{1}: detour call passes null or mutated detour function",
                                     CallLoc.File, CallLoc.Line)
                           .str());
      }
    }

    // Expected signature argument check
    bool SigUsesRowField = false;
    RowBindingState SigRowBind = RB;
    SigValueState ExplicitCallSig;
    if (auto SigMem =
            extractRowMemberAccess(SigArg, SinkState, ForLoops, Env, true)) {
      if (SigMem->Field != Role.ExpectedSigField ||
          SigMem->RowBind.TableDecl != RB.TableDecl ||
          SigMem->RowBind.Rows != RB.Rows) {
        setCommonIssue("failed", CallLoc.Line,
                       llvm::formatv("{0}:{1}: expected_sig accesses wrong struct field or mismatched row '{2}'",
                                     CallLoc.File, CallLoc.Line,
                                     SigMem->Field->getName())
                           .str());
      } else {
        SigUsesRowField = true;
        SigRowBind = SigMem->RowBind;
        if (SigRowBind.State == RowBindingState::UnknownMutatedOrEscaped) {
          const int MLine = SigRowBind.LastMutationLine > 0
                                ? SigRowBind.LastMutationLine
                                : CallLoc.Line;
          setCommonIssue("needs_review", MLine,
                         llvm::formatv("{0}:{1}: expected_sig row variable may be mutated or escaped",
                                       CallLoc.File, MLine)
                             .str());
        }
      }
    } else {
      ExplicitCallSig = evalSigArgInContext(SigArg, SinkState, Env);
    }

    // Patch buffer argument check
    bool PatchUsesRowField = false;
    RowBindingState PatchRowBind = RB;
    SigValueState ExplicitPatchSig;
    if (Sink.Kind == "patch" && PatchArg) {
      if (auto PatMem = extractRowMemberAccess(PatchArg, SinkState, ForLoops,
                                               Env, true)) {
        if (!Role.PatchField || PatMem->Field != Role.PatchField ||
            PatMem->Field == Role.ExpectedSigField ||
            PatMem->RowBind.TableDecl != RB.TableDecl ||
            PatMem->RowBind.Rows != RB.Rows) {
          setCommonIssue("failed", CallLoc.Line,
                         llvm::formatv("{0}:{1}: patch_bytes accesses wrong struct field '{2}'",
                                       CallLoc.File, CallLoc.Line,
                                       PatMem->Field->getName())
                             .str());
        } else {
          PatchUsesRowField = true;
          PatchRowBind = PatMem->RowBind;
          if (PatchRowBind.State == RowBindingState::UnknownMutatedOrEscaped) {
            const int MLine = PatchRowBind.LastMutationLine > 0
                                  ? PatchRowBind.LastMutationLine
                                  : CallLoc.Line;
            setCommonIssue("needs_review", MLine,
                           llvm::formatv("{0}:{1}: patch_bytes row variable may be mutated or escaped",
                                         CallLoc.File, MLine)
                               .str());
          }
        }
      } else {
        ExplicitPatchSig = evalSigArgInContext(PatchArg, SinkState, Env);
      }
    }

    // Length argument check
    bool LenUsesRowField = false;
    RowBindingState LenRowBind = RB;
    std::optional<int64_t> FixedCallLen;
    if (Sink.IsMacStyle5ArgDetour) {
      FixedCallLen = 12;
    } else if (LenArg) {
      if (auto LenMem =
              extractRowMemberAccess(LenArg, SinkState, ForLoops, Env, false)) {
        if (!Role.LenField || LenMem->Field != Role.LenField ||
            LenMem->RowBind.TableDecl != RB.TableDecl ||
            LenMem->RowBind.Rows != RB.Rows) {
          setCommonIssue("failed", CallLoc.Line,
                         llvm::formatv("{0}:{1}: length argument accesses non-length struct field '{2}'",
                                       CallLoc.File, CallLoc.Line,
                                       LenMem->Field->getName())
                             .str());
        } else {
          LenUsesRowField = true;
          LenRowBind = LenMem->RowBind;
          if (LenRowBind.State == RowBindingState::UnknownMutatedOrEscaped) {
            const int MLine = LenRowBind.LastMutationLine > 0
                                  ? LenRowBind.LastMutationLine
                                  : CallLoc.Line;
            setCommonIssue("needs_review", MLine,
                           llvm::formatv("{0}:{1}: length row variable may be mutated or escaped",
                                         CallLoc.File, MLine)
                               .str());
          }
        }
      } else {
        // Also support `sizeof(s.expected_bytes)` when expected_sig is a fixed array field
        const BlockDataflowState *LSt = &SinkState;
        const ParamBindingEnv *LEnv = Env;
        bool LenSubMut = false;
        const clang::Expr *EffLen =
            substituteParamExpr(LenArg, Env, LSt, LEnv, &LenSubMut);
        bool HandledFieldSizeof = false;
        if (!LenSubMut) {
          if (const auto *UETT =
                  llvm::dyn_cast<clang::UnaryExprOrTypeTraitExpr>(
                      stripParensAndImplicit(EffLen))) {
            if (UETT->getKind() == clang::UETT_SizeOf &&
                !UETT->isArgumentType()) {
              if (auto SzMem = extractRowMemberAccess(
                      UETT->getArgumentExpr(), *LSt, ForLoops, LEnv, false)) {
                if (SzMem->Field == Role.ExpectedSigField &&
                    Role.ExpectedSigFixedDim) {
                  FixedCallLen = *Role.ExpectedSigFixedDim;
                  HandledFieldSizeof = true;
                } else if (Sink.Kind == "patch" &&
                           SzMem->Field == Role.PatchField &&
                           Role.PatchFixedDim) {
                  FixedCallLen = *Role.PatchFixedDim;
                  HandledFieldSizeof = true;
                } else {
                  setCommonIssue(
                      "failed", CallLoc.Line,
                      llvm::formatv("{0}:{1}: sizeof(...) applied to non-array struct field '{2}'",
                                    CallLoc.File, CallLoc.Line,
                                    SzMem->Field->getName())
                          .str());
                  HandledFieldSizeof = true;
                }
              }
            }
          }
        }
        if (!HandledFieldSizeof) {
          std::string LenErr;
          bool DynRev = false;
          FixedCallLen =
              evalLenArgInContext(LenArg, SinkState, Env, LenErr, DynRev);
          if (!FixedCallLen) {
            setCommonIssue(DynRev ? "needs_review" : "failed", CallLoc.Line,
                           llvm::formatv("{0}:{1}: {2}", CallLoc.File,
                                         CallLoc.Line, LenErr)
                               .str());
          }
        }
      }
    }

    // Emit per-row site evaluation across RB.Rows
    for (int RIdx : RB.Rows) {
      if (RIdx < 0 || RIdx >= static_cast<int>(Tbl.Record.Rows.size()))
        continue;
      const auto &TRow = Tbl.Record.Rows[RIdx];
      Tbl.BoundAnySet.insert(RIdx);

      HookPatchSiteRecord Rec;
      Rec.TargetId = TargetId;
      Rec.Module = ModuleName;
      Rec.File = CallLoc.File;
      Rec.Line = CallLoc.Line;
      Rec.Col = CallLoc.Col;
      Rec.CallLine = CallLoc.Line;
      Rec.DiagnosticLine = CommonDiagLine;
      Rec.Function = EnclFn;
      Rec.TopLevelFunction = EnclFn;
      Rec.SiteName = (RB.HasNameOverride && RB.NameOverride)
                         ? *RB.NameOverride
                         : TRow.SiteName;
      Rec.Kind = Sink.Kind;
      Rec.TableName = Tbl.Record.TableName;
      Rec.TableRowIndex = RIdx;
      Rec.TableRowLine = TRow.Line;
      Rec.BindingMode = (RB.State == RowBindingState::ImmutableRef)
                            ? "table_const_ref"
                            : ((RB.State == RowBindingState::UnmodifiedCopy)
                                   ? "table_unmodified_copy"
                                   : "table_modified_or_escaped");
      Rec.Status = CommonStatus;
      Rec.Diagnostic = CommonErr;

      auto failRow = [&](llvm::StringRef St, int DLine, std::string Msg) {
        if (Rec.Status == "verified" ||
            (Rec.Status == "needs_review" && St == "failed")) {
          Rec.Status = St.str();
          Rec.DiagnosticLine = DLine > 0 ? DLine : CallLoc.Line;
          Rec.Diagnostic = std::move(Msg);
        }
      };

      if (TRow.Status != "verified")
        failRow(TRow.Status, TRow.Line, TRow.Diagnostic);

      if ((Sink.Kind == "detour" && TRow.Kind == "patch") ||
          (Sink.Kind == "patch" && TRow.Kind == "detour")) {
        failRow("failed", CallLoc.Line,
                llvm::formatv("{0}:{1}: {2} call binds to {3}-marked table row '{4}'",
                              CallLoc.File, CallLoc.Line, Sink.Kind, TRow.Kind,
                              TRow.SiteName)
                    .str());
      }

      // Effective RVA
      if (TargetUsesRowRva && !RB.HasRvaOverride && !CapturedHasRvaOverride) {
        Rec.Rva = TRow.Rva;
      } else if (RvaSt.State == RvaBindingState::UnknownDynamic &&
                 !RB.HasRvaOverride) {
        Rec.Rva = TRow.Rva;
      } else {
        std::optional<uint64_t> CandRva =
            RB.HasRvaOverride ? RB.RvaOverride : OverriddenTargetRva;
        Rec.Rva = CandRva;
        if (!CandRva || (TRow.Rva && *CandRva != *TRow.Rva)) {
          const int MLine =
              RB.LastMutationLine
                  ? RB.LastMutationLine
                  : (RvaSt.CapturedRowState.LastMutationLine
                         ? RvaSt.CapturedRowState.LastMutationLine
                         : (RvaSt.DefLine ? RvaSt.DefLine : CallLoc.Line));
          failRow("failed", MLine,
                  llvm::formatv("{0}:{1}: mutated or conflicting target RVA for table row '{2}'",
                                CallLoc.File, MLine, TRow.SiteName)
                      .str());
        }
      }

      // Effective Expected Signature
      const RowBindingState &ActiveSigRB =
          SigRowBind.HasSigOverride ? SigRowBind : RB;
      if (SigUsesRowField) {
        if (ActiveSigRB.HasSigOverride) {
          if (ActiveSigRB.SigOverride.State == SigValueState::ValidConstBytes) {
            std::string NewHex = bytesToHex(ActiveSigRB.SigOverride.Bytes);
            Rec.ExpectedSigHex = NewHex;
            Rec.ExpectedSigLen =
                static_cast<int64_t>(ActiveSigRB.SigOverride.Bytes.size());
            if (!TRow.ExpectedSigHex || NewHex != *TRow.ExpectedSigHex) {
              const int MLine = ActiveSigRB.SigOverride.MutationLine
                                    ? ActiveSigRB.SigOverride.MutationLine
                                    : CallLoc.Line;
              failRow("failed", MLine,
                      llvm::formatv("{0}:{1}: table row copy '{2}' mutated expected_sig before call",
                                    CallLoc.File, MLine, TRow.SiteName)
                          .str());
            }
          } else {
            const int MLine = ActiveSigRB.SigOverride.MutationLine
                                  ? ActiveSigRB.SigOverride.MutationLine
                                  : CallLoc.Line;
            failRow("failed", MLine,
                    llvm::formatv("{0}:{1}: table row copy '{2}' mutated expected_sig to invalid/null pointer ({3})",
                                  CallLoc.File, MLine, TRow.SiteName,
                                  ActiveSigRB.SigOverride.Reason)
                        .str());
          }
        } else {
          Rec.ExpectedSigHex = TRow.ExpectedSigHex;
          Rec.ExpectedSigLen = TRow.ExpectedSigLen;
        }
      } else {
        if (ExplicitCallSig.State == SigValueState::ValidConstBytes &&
            RB.Rows.size() == 1) {
          std::string H = bytesToHex(ExplicitCallSig.Bytes);
          Rec.ExpectedSigHex = H;
          Rec.ExpectedSigLen =
              static_cast<int64_t>(ExplicitCallSig.Bytes.size());
          if (TRow.ExpectedSigHex && H != *TRow.ExpectedSigHex) {
            failRow("failed", CallLoc.Line,
                    llvm::formatv("{0}:{1}: explicit expected_sig mismatches table row '{2}'",
                                  CallLoc.File, CallLoc.Line, TRow.SiteName)
                        .str());
          }
        } else {
          failRow(ExplicitCallSig.State == SigValueState::UnknownDynamic
                      ? "needs_review"
                      : "failed",
                  CallLoc.Line,
                  llvm::formatv("{0}:{1}: table call passes unverified expected_sig instead of '<row>.{2}'",
                                CallLoc.File, CallLoc.Line,
                                Role.ExpectedSigField->getName())
                      .str());
        }
      }

      // Effective Patch Buffer
      const RowBindingState &ActivePatRB =
          PatchRowBind.HasPatchOverride ? PatchRowBind : RB;
      bool AllowScratchOversize = false;
      if (Sink.Kind == "patch") {
        if (PatchUsesRowField) {
          if (ActivePatRB.HasPatchOverride) {
            if (ActivePatRB.PatchOverride.State ==
                SigValueState::ValidConstBytes)
              Rec.PatchBufLen =
                  static_cast<int64_t>(ActivePatRB.PatchOverride.Bytes.size());
            else
              failRow("failed", ActivePatRB.PatchOverride.MutationLine,
                      llvm::formatv("{0}:{1}: table row copy '{2}' mutated patch buffer to invalid value",
                                    CallLoc.File, CallLoc.Line, TRow.SiteName)
                          .str());
          } else {
            Rec.PatchBufLen = TRow.PatchBufLen;
          }
        } else if (ExplicitPatchSig.State == SigValueState::ValidConstBytes) {
          Rec.PatchBufLen =
              static_cast<int64_t>(ExplicitPatchSig.Bytes.size());
        } else if (ExplicitPatchSig.IsLocalScratch &&
                   ExplicitPatchSig.Capacity) {
          Rec.PatchBufLen = *ExplicitPatchSig.Capacity;
          AllowScratchOversize = true;
        }
      }

      // Effective Passed Length
      const RowBindingState &ActiveLenRB =
          LenRowBind.HasLenOverride ? LenRowBind : RB;
      if (LenUsesRowField) {
        Rec.PassedLen = ActiveLenRB.HasLenOverride ? ActiveLenRB.LenOverride
                                                   : TRow.DeclaredLen;
      } else {
        Rec.PassedLen = FixedCallLen;
      }

      if (Rec.Status == "verified") {
        std::string LenContractErr = checkPlatformLenContract(
            Sink.Kind, Rec.PassedLen, Rec.ExpectedSigLen, Rec.PatchBufLen,
            AllowScratchOversize);
        if (!LenContractErr.empty()) {
          const int MLine =
              ActiveLenRB.HasLenOverride && ActiveLenRB.LastMutationLine
                  ? ActiveLenRB.LastMutationLine
                  : CallLoc.Line;
          failRow("failed", MLine,
                  llvm::formatv("{0}:{1}: {2} '{3}' {4}", CallLoc.File, MLine,
                                Sink.Kind, Rec.SiteName, LenContractErr)
                      .str());
        }
      }

      if (Rec.Status == "verified")
        Tbl.VerifiedCoveredSet.insert(RIdx);

      Report.HookPatchSites.push_back(std::move(Rec));
    }
  }

  struct DirectSinkSite {
    const clang::FunctionDecl *OwnerFn = nullptr;
    const clang::CallExpr *Call = nullptr;
    PrimitiveSinkMatch Match;
    bool IsParameterizedHelper = false;
  };

  void extractAllHooksAndTables(
      const std::vector<const clang::FunctionDecl *> &Functions) {
    if (Role == "core_infra")
      return;

    std::vector<DirectSinkSite> DirectSinks;
    std::map<const clang::FunctionDecl *, std::vector<size_t>> HelperSinkMap;
    std::set<const clang::FunctionDecl *> NonParamSinkOwners;

    class SinkFinder : public clang::RecursiveASTVisitor<SinkFinder> {
    public:
      TuSemanticAnalyzer &Self;
      const clang::FunctionDecl *CurFn;
      std::vector<DirectSinkSite> &Sinks;
      std::map<const clang::FunctionDecl *, std::vector<size_t>> &HMap;
      std::set<const clang::FunctionDecl *> &NonParamOwners;

      SinkFinder(
          TuSemanticAnalyzer &S, const clang::FunctionDecl *F,
          std::vector<DirectSinkSite> &Out,
          std::map<const clang::FunctionDecl *, std::vector<size_t>> &HM,
          std::set<const clang::FunctionDecl *> &NPO)
          : Self(S), CurFn(F), Sinks(Out), HMap(HM), NonParamOwners(NPO) {}

      bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }

      bool VisitCallExpr(clang::CallExpr *CE) {
        PrimitiveSinkMatch M = classifyPrimitiveSinkCall(CE);
        if (!M.IsSink)
          return true;
        DirectSinkSite DS;
        DS.OwnerFn = CurFn;
        DS.Call = CE;
        DS.Match = M;
        if (!M.BadArity) {
          for (int ArgIdx : {M.NameIdx, M.TargetIdx, M.ExpectedSigIdx,
                             M.PatchBytesIdx, M.LenIdx}) {
            if (ArgIdx >= 0 &&
                static_cast<unsigned>(ArgIdx) < CE->getNumArgs() &&
                Self.exprDependsOnOwnParam(CE->getArg(ArgIdx), CurFn)) {
              DS.IsParameterizedHelper = true;
              break;
            }
          }
        }
        size_t Idx = Sinks.size();
        Sinks.push_back(DS);
        if (DS.IsParameterizedHelper)
          HMap[CurFn].push_back(Idx);
        else
          NonParamOwners.insert(CurFn);
        return true;
      }
    };

    for (const clang::FunctionDecl *FD : Functions) {
      SinkFinder SF(*this, FD, DirectSinks, HelperSinkMap, NonParamSinkOwners);
      SF.TraverseStmt(FD->getBody());
    }

    // Verify any intra-TU callers of single-base-parameter helpers (`helper(uintptr_t exe_base)`)
    // pass a genuine PureModuleBase (rejecting e.g. `helper(ctx.exe_base + 4u)`).
    std::map<const clang::FunctionDecl *, std::pair<int, std::string>>
        BadBaseCallers;
    if (!NonParamSinkOwners.empty()) {
      class BaseArgChecker
          : public clang::RecursiveASTVisitor<BaseArgChecker> {
      public:
        TuSemanticAnalyzer &Self;
        const clang::FunctionDecl *CallerFn;
        const std::set<const clang::FunctionDecl *> &Targets;
        std::map<const clang::FunctionDecl *, std::pair<int, std::string>>
            &OutBad;

        BaseArgChecker(
            TuSemanticAnalyzer &S, const clang::FunctionDecl *CF,
            const std::set<const clang::FunctionDecl *> &T,
            std::map<const clang::FunctionDecl *, std::pair<int, std::string>>
                &OB)
            : Self(S), CallerFn(CF), Targets(T), OutBad(OB) {}

        bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }

        bool VisitCallExpr(clang::CallExpr *CE) {
          const clang::FunctionDecl *Callee = CE->getDirectCallee();
          if (!Callee || !Targets.count(Callee))
            return true;
          const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE) &&
                                llvm::isa<clang::CXXMethodDecl>(Callee);
          const unsigned ArgShift = IsOpCall ? 1u : 0u;
          const BlockDataflowState &CSt = Self.StmtStates[CE];
          const auto &CLoops = Self.FnForLoops[CallerFn];
          for (unsigned P = 0;
               P < Callee->getNumParams() && (P + ArgShift) < CE->getNumArgs();
               ++P) {
            const clang::ParmVarDecl *PVD = Callee->getParamDecl(P);
            const clang::Expr *ArgE = CE->getArg(P + ArgShift);
            if (PVD->getType()->isIntegerType() &&
                isModuleBaseParamName(PVD->getName())) {
              RvaBindingState BSt =
                  Self.evalRvaStateExpr(ArgE, CSt, CLoops);
              if (BSt.State != RvaBindingState::PureModuleBase) {
                int ErrLn = BSt.DefLine
                                ? BSt.DefLine
                                : Self.getLocInfo(CE->getBeginLoc()).Line;
                OutBad[Callee] = {
                    ErrLn, BSt.Reason.empty() ? "non-pure module base argument"
                                              : BSt.Reason};
              }
            } else if (recordHasBaseField(PVD->getType()
                                              .getNonReferenceType()
                                              ->getAsRecordDecl())) {
              int PoisonLn = 0;
              if (!Self.isExprCleanBaseStruct(ArgE, CSt, CLoops, nullptr,
                                              &PoisonLn)) {
                int ErrLn = PoisonLn > 0
                                ? PoisonLn
                                : Self.getLocInfo(CE->getBeginLoc()).Line;
                OutBad[Callee] = {
                    ErrLn,
                    "context argument with mutated or displaced module base field"};
              }
            } else if (const auto *PtrT =
                           PVD->getType()->getAs<clang::PointerType>()) {
              if (recordHasBaseField(
                      PtrT->getPointeeType()->getAsRecordDecl())) {
                PointsToSet PtrPts = Self.evalPointerTargets(ArgE, CSt);
                int PoisonLn = 0;
                bool BadPtr = PtrPts.Unknown || PtrPts.Targets.empty();
                for (const clang::VarDecl *T : PtrPts.Targets) {
                  if (Self.isBaseObjPoisoned(T, CSt, CLoops, nullptr,
                                             &PoisonLn) ||
                      Self.isBaseObjNeedsReview(T, CSt, CLoops, nullptr,
                                                &PoisonLn))
                    BadPtr = true;
                }
                if (BadPtr) {
                  int ErrLn = PoisonLn > 0
                                  ? PoisonLn
                                  : Self.getLocInfo(CE->getBeginLoc()).Line;
                  OutBad[Callee] = {
                      ErrLn,
                      "context pointer argument with mutated or unknown module base"};
                }
              }
            }
          }
          if (!OutBad.count(Callee) && Callee->getBody()) {
            for (const clang::VarDecl *PV : CSt.PoisonedBaseObjs) {
              if (stmtReferencesVarDecl(Callee->getBody(), PV)) {
                int ErrLn = Self.getLocInfo(CE->getBeginLoc()).Line;
                auto LIt = CSt.PoisonedBaseLines.find(PV);
                if (LIt != CSt.PoisonedBaseLines.end() && LIt->second > 0)
                  ErrLn = LIt->second;
                OutBad[Callee] = {
                    ErrLn,
                    "captured or global module base mutated before helper/lambda call"};
                break;
              }
            }
            if (!OutBad.count(Callee)) {
              for (const clang::VarDecl *RV : CSt.ReviewBaseObjs) {
                if (stmtReferencesVarDecl(Callee->getBody(), RV)) {
                  int ErrLn = Self.getLocInfo(CE->getBeginLoc()).Line;
                  auto LIt = CSt.ReviewBaseLines.find(RV);
                  if (LIt != CSt.ReviewBaseLines.end() && LIt->second > 0)
                    ErrLn = LIt->second;
                  OutBad[Callee] = {
                      ErrLn,
                      "captured or global module base affected by unconfirmed indirect write"};
                  break;
                }
              }
            }
          }
          return true;
        }
      };

      for (const clang::FunctionDecl *FD : Functions) {
        BaseArgChecker BAC(*this, FD, NonParamSinkOwners, BadBaseCallers);
        BAC.TraverseStmt(FD->getBody());
      }
    }

    // Evaluate non-helper direct sink calls first
    for (const auto &DS : DirectSinks) {
      if (!DS.IsParameterizedHelper) {
        auto BadIt = BadBaseCallers.find(DS.OwnerFn);
        evaluateSinkCall(DS.OwnerFn, DS.Call, DS.Match, nullptr,
                         BadIt != BadBaseCallers.end() ? &BadIt->second
                                                       : nullptr);
      }
    }

    // Find all caller invocations of parameterized helper functions/lambdas
    std::set<const clang::FunctionDecl *> InvokedHelpers;

    class HelperCallFinder
        : public clang::RecursiveASTVisitor<HelperCallFinder> {
    public:
      TuSemanticAnalyzer &Self;
      const clang::FunctionDecl *CallerFn;
      const std::vector<DirectSinkSite> &Sinks;
      const std::map<const clang::FunctionDecl *, std::vector<size_t>> &HMap;
      std::set<const clang::FunctionDecl *> &Invoked;

      HelperCallFinder(
          TuSemanticAnalyzer &S, const clang::FunctionDecl *CF,
          const std::vector<DirectSinkSite> &DS,
          const std::map<const clang::FunctionDecl *, std::vector<size_t>> &HM,
          std::set<const clang::FunctionDecl *> &Inv)
          : Self(S), CallerFn(CF), Sinks(DS), HMap(HM), Invoked(Inv) {}

      bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }

      bool VisitCallExpr(clang::CallExpr *CE) {
        const clang::FunctionDecl *Callee = CE->getDirectCallee();
        if (!Callee)
          return true;
        auto HIt = HMap.find(Callee);
        if (HIt == HMap.end())
          return true;

        // If CallerFn itself forwards its own parameter to Callee, skip here
        // ONLY if CallerFn is also called elsewhere; otherwise evaluate now!
        Invoked.insert(Callee);

        const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE) &&
                              llvm::isa<clang::CXXMethodDecl>(Callee);
        const unsigned ArgShift = IsOpCall ? 1u : 0u;

        ParamBindingEnv Env;
        for (unsigned P = 0;
             P < Callee->getNumParams() && (P + ArgShift) < CE->getNumArgs();
             ++P) {
          Env.ArgExprs[Callee->getParamDecl(P)->getCanonicalDecl()] =
              CE->getArg(P + ArgShift);
        }
        Env.CallerState = &Self.StmtStates[CE];
        Env.CallerForLoops = &Self.FnForLoops[CallerFn];
        Env.CallerRangeLoops = &Self.FnRangeLoops[CallerFn];
        Env.CallerFunctionName = getEnclosingNamedFunction(CallerFn);
        Env.OuterCallLoc = CE->getBeginLoc();
        Env.OuterCallLine = Self.getLocInfo(CE->getBeginLoc()).Line;

        for (size_t SIdx : HIt->second) {
          const auto &DS = Sinks[SIdx];
          Self.evaluateSinkCall(DS.OwnerFn, DS.Call, DS.Match, &Env);
        }
        return true;
      }
    };

    for (const clang::FunctionDecl *FD : Functions) {
      HelperCallFinder HCF(*this, FD, DirectSinks, HelperSinkMap,
                           InvokedHelpers);
      HCF.TraverseStmt(FD->getBody());
    }

    // Any parameterized function with 0 intra-TU callers is a top-level entry
    // or standalone fixture function (e.g. `void run_loop(..., size_t dynamic_n)`):
    // evaluate it directly so uncalled functions/helpers never silently skip checks!
    for (const auto &DS : DirectSinks) {
      if (DS.IsParameterizedHelper && !InvokedHelpers.count(DS.OwnerFn))
        evaluateSinkCall(DS.OwnerFn, DS.Call, DS.Match, nullptr);
    }

    // Cross-reconcile static VerifyTable rows against direct/helper install calls
    // in the same module (verifying RVA, kind, and expected signature parity!).
    for (auto &[TblVD, Tbl] : Tables) {
      if (Tbl.Record.TouchedByUnprovenLoop)
        continue;
      const bool IsPureVerifyTable = Tbl.BoundAnySet.empty();
      for (int R = 0; R < Tbl.Record.RowCount; ++R) {
        if (Tbl.BoundAnySet.count(R))
          continue;
        auto &TRow = Tbl.Record.Rows[R];
        for (auto &Site : Report.HookPatchSites) {
          if (Site.TargetId != TargetId || Site.Module != ModuleName)
            continue;
          if (Site.BindingMode == "uncovered_table_row")
            continue;
          const bool NameMatch = (Site.SiteName == TRow.SiteName);
          const bool RvaAliasMatch =
              IsPureVerifyTable && TRow.Rva && Site.Rva &&
              (*TRow.Rva == *Site.Rva);
          if (!NameMatch && !RvaAliasMatch)
            continue;

          Tbl.BoundAnySet.insert(R);
          if (TRow.Status != "verified") {
            if (Site.Status == "verified") {
              Site.Status = TRow.Status;
              Site.Diagnostic = TRow.Diagnostic;
            }
          } else if (Site.Rva != TRow.Rva) {
            Site.Status = "failed";
            Site.Diagnostic =
                llvm::formatv("{0}:{1}: conflicting RVA between table '{2}' row '{3}' and install call",
                              Site.File, Site.Line, Tbl.Record.TableName,
                              TRow.SiteName)
                    .str();
          } else if (Site.ExpectedSigHex != TRow.ExpectedSigHex) {
            Site.Status = "failed";
            Site.Diagnostic =
                llvm::formatv("{0}:{1}: conflicting expected signature between table '{2}' row '{3}' and install call",
                              Site.File, Site.Line, Tbl.Record.TableName,
                              TRow.SiteName)
                    .str();
          } else if ((TRow.Kind == "detour" || TRow.Kind == "patch") &&
                     Site.Kind != TRow.Kind) {
            Site.Status = "failed";
            Site.Diagnostic =
                llvm::formatv("{0}:{1}: conflicting kind ('{2}' vs '{3}') between table '{4}' and install call",
                              Site.File, Site.Line, TRow.Kind, Site.Kind,
                              Tbl.Record.TableName)
                    .str();
          } else if (Site.Status == "verified") {
            Tbl.VerifiedCoveredSet.insert(R);
            if (RvaAliasMatch && !NameMatch)
              Site.SiteName = TRow.SiteName;
          }
        }
      }
    }

    // Finalize table coverage & emit explicit diagnostics for uncovered rows!
    for (auto &[TblVD, Tbl] : Tables) {
      Tbl.Record.CoveredRows.assign(Tbl.VerifiedCoveredSet.begin(),
                                    Tbl.VerifiedCoveredSet.end());
      Tbl.Record.UncoveredRows.clear();

      if (Tbl.Record.TouchedByUnprovenLoop) {
        // Never assume table rows are covered when a loop bound is unproven!
        Tbl.Record.CoveredRows.clear();
        for (int R = 0; R < Tbl.Record.RowCount; ++R) {
          Tbl.Record.UncoveredRows.push_back(R);
          Tbl.Record.Rows[R].Covered = false;
          if (Tbl.Record.Rows[R].Status == "verified") {
            Tbl.Record.Rows[R].Status = "needs_review";
            Tbl.Record.Rows[R].Diagnostic =
                llvm::formatv("{0}:{1}: table row {2} ('{3}') in '{4}' has unproven loop coverage",
                              Tbl.Record.Rows[R].File, Tbl.Record.Rows[R].Line,
                              R, Tbl.Record.Rows[R].SiteName,
                              Tbl.Record.TableName)
                    .str();
          }
        }
        Tbl.Record.Status = "needs_review";
        Tbl.Record.Diagnostic =
            llvm::formatv("{0}:{1}: hook/patch table '{2}' traversed by loop with unproven bounds",
                          Tbl.Record.File, Tbl.Record.Line,
                          Tbl.Record.TableName)
                .str();
      } else {
        for (int R = 0; R < Tbl.Record.RowCount; ++R) {
          if (Tbl.VerifiedCoveredSet.count(R)) {
            Tbl.Record.Rows[R].Covered = true;
          } else {
            Tbl.Record.UncoveredRows.push_back(R);
            Tbl.Record.Rows[R].Covered = false;
            if (!Tbl.BoundAnySet.count(R)) {
              std::string Msg =
                  llvm::formatv("{0}:{1}: table row {2} ('{3}') in '{4}' is not covered by any install call",
                                Tbl.Record.Rows[R].File,
                                Tbl.Record.Rows[R].Line, R,
                                Tbl.Record.Rows[R].SiteName,
                                Tbl.Record.TableName)
                      .str();
              Tbl.Record.Rows[R].Status = "failed";
              Tbl.Record.Rows[R].Diagnostic = Msg;

              // Also emit uncovered row into HookPatchSites at the row's exact file:line!
              HookPatchSiteRecord Uncov;
              Uncov.TargetId = TargetId;
              Uncov.Module = ModuleName;
              Uncov.File = Tbl.Record.Rows[R].File;
              Uncov.Line = Tbl.Record.Rows[R].Line;
              Uncov.CallLine = Tbl.Record.Rows[R].Line;
              Uncov.DiagnosticLine = Tbl.Record.Rows[R].Line;
              Uncov.Function = "<table_decl>";
              Uncov.TopLevelFunction = "<table_decl>";
              Uncov.SiteName = Tbl.Record.Rows[R].SiteName;
              Uncov.Kind = (Tbl.Record.Rows[R].Kind == "patch") ? "patch"
                                                                : "detour";
              Uncov.Rva = Tbl.Record.Rows[R].Rva;
              Uncov.ExpectedSigHex = Tbl.Record.Rows[R].ExpectedSigHex;
              Uncov.ExpectedSigLen = Tbl.Record.Rows[R].ExpectedSigLen;
              Uncov.PassedLen = Tbl.Record.Rows[R].DeclaredLen;
              Uncov.TableName = Tbl.Record.TableName;
              Uncov.TableRowIndex = R;
              Uncov.TableRowLine = Tbl.Record.Rows[R].Line;
              Uncov.BindingMode = "uncovered_table_row";
              Uncov.Status = "failed";
              Uncov.Diagnostic = Msg;
              Report.HookPatchSites.push_back(std::move(Uncov));
            }
          }
        }

        if (!Tbl.Record.UncoveredRows.empty()) {
          Tbl.Record.Status = "failed";
          Tbl.Record.Diagnostic =
              llvm::formatv("{0}:{1}: hook/patch table '{2}' has {3} uncovered/failed row(s)",
                            Tbl.Record.File, Tbl.Record.Line,
                            Tbl.Record.TableName,
                            Tbl.Record.UncoveredRows.size())
                  .str();
        }
      }

      Report.TableDeclarations.push_back(Tbl.Record);
    }

    // Parallel observational LLVM ExprMutationAnalyzer probe on hook/patch
    // installer & helper functions (strictly non-gating; recorded separately
    // under `llvm_probes.ema_mutation_hints` per Phase 1.5 design).
    std::set<const clang::FunctionDecl *> EmaCandidateFns;
    for (const auto &DS : DirectSinks) {
      if (DS.OwnerFn && DS.OwnerFn->getBody())
        EmaCandidateFns.insert(DS.OwnerFn);
    }
    if (!HelperSinkMap.empty()) {
      class HelperCallerCollector
          : public clang::RecursiveASTVisitor<HelperCallerCollector> {
      public:
        const clang::FunctionDecl *CurFn;
        const std::map<const clang::FunctionDecl *, std::vector<size_t>> &HMap;
        std::set<const clang::FunctionDecl *> &OutFns;
        HelperCallerCollector(
            const clang::FunctionDecl *F,
            const std::map<const clang::FunctionDecl *, std::vector<size_t>>
                &HM,
            std::set<const clang::FunctionDecl *> &OF)
            : CurFn(F), HMap(HM), OutFns(OF) {}
        bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }
        bool VisitCallExpr(clang::CallExpr *CE) {
          if (const clang::FunctionDecl *Callee = CE->getDirectCallee()) {
            if (HMap.count(Callee) && CurFn && CurFn->getBody())
              OutFns.insert(CurFn);
          }
          return true;
        }
      };
      for (const clang::FunctionDecl *FD : Functions) {
        HelperCallerCollector HCC(FD, HelperSinkMap, EmaCandidateFns);
        HCC.TraverseStmt(FD->getBody());
      }
    }

    for (const clang::FunctionDecl *FD : EmaCandidateFns) {
      if (!FD || !FD->getBody())
        continue;
      ++Report.EmaAnalyzedFunctions;
      const std::string FnName = getEnclosingNamedFunction(FD);
      const LocInfo FnLoc = getLocInfo(FD->getLocation());
      clang::ExprMutationAnalyzer EMA(*FD->getBody(), Ctx);

      class LocalAndMemberCollector
          : public clang::RecursiveASTVisitor<LocalAndMemberCollector> {
      public:
        const clang::FunctionDecl *Owner;
        std::vector<const clang::VarDecl *> Vars;
        std::vector<const clang::MemberExpr *> BaseMembers;
        explicit LocalAndMemberCollector(const clang::FunctionDecl *F)
            : Owner(F) {}
        bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }
        bool VisitVarDecl(clang::VarDecl *VD) {
          if (VD && VD->getDeclContext() == Owner && !VD->isConstexpr() &&
              !VD->isStaticLocal()) {
            Vars.push_back(VD);
          }
          return true;
        }
        bool VisitMemberExpr(clang::MemberExpr *ME) {
          if (ME) {
            if (const auto *FDl =
                    llvm::dyn_cast<clang::FieldDecl>(ME->getMemberDecl())) {
              if (isBaseFieldName(FDl->getName()))
                BaseMembers.push_back(ME);
            }
          }
          return true;
        }
      };

      LocalAndMemberCollector Col(FD);
      for (const clang::ParmVarDecl *PVD : FD->parameters()) {
        if (PVD)
          Col.Vars.push_back(PVD);
      }
      Col.TraverseStmt(FD->getBody());

      for (const clang::VarDecl *VD : Col.Vars) {
        if (!VD)
          continue;
        std::string Sym = VD->getNameAsString();
        if (Sym.empty())
          Sym = "<decomposition>";
        const int DeclLn = getLocInfo(VD->getLocation()).Line;
        if (const clang::Stmt *MutS = EMA.findMutation(VD)) {
          LocInfo MLoc = getLocInfo(MutS->getBeginLoc());
          EmaMutationHintRecord H;
          H.TargetId = TargetId;
          H.Module = ModuleName;
          H.File = MLoc.File.empty() ? FnLoc.File : MLoc.File;
          H.Function = FnName;
          H.Symbol = Sym;
          H.Kind = "var_mutation";
          H.DeclLine = DeclLn;
          H.MutationLine = MLoc.Line;
          H.MutationStmtClass = MutS->getStmtClassName();
          Report.EmaMutationHints.push_back(std::move(H));
        }
        if (VD->getType()->isPointerType()) {
          if (const clang::Stmt *PMutS = EMA.findPointeeMutation(VD)) {
            LocInfo MLoc = getLocInfo(PMutS->getBeginLoc());
            EmaMutationHintRecord H;
            H.TargetId = TargetId;
            H.Module = ModuleName;
            H.File = MLoc.File.empty() ? FnLoc.File : MLoc.File;
            H.Function = FnName;
            H.Symbol = Sym;
            H.Kind = "pointee_mutation";
            H.DeclLine = DeclLn;
            H.MutationLine = MLoc.Line;
            H.MutationStmtClass = PMutS->getStmtClassName();
            Report.EmaMutationHints.push_back(std::move(H));
          }
        }
      }
      for (const clang::MemberExpr *ME : Col.BaseMembers) {
        if (const clang::Stmt *MMutS = EMA.findMutation(ME)) {
          LocInfo UseLoc = getLocInfo(ME->getBeginLoc());
          LocInfo MLoc = getLocInfo(MMutS->getBeginLoc());
          EmaMutationHintRecord H;
          H.TargetId = TargetId;
          H.Module = ModuleName;
          H.File = MLoc.File.empty() ? FnLoc.File : MLoc.File;
          H.Function = FnName;
          H.Symbol = ME->getMemberDecl()->getNameAsString();
          H.Kind = "base_member_mutation";
          H.DeclLine = UseLoc.Line;
          H.MutationLine = MLoc.Line;
          H.MutationStmtClass = MMutS->getStmtClassName();
          Report.EmaMutationHints.push_back(std::move(H));
        }
      }
    }
  }

  // --------------------------------------------------------------------------
  // Step 4: SDK Layout Usages & Handwritten SDK Typed Offsets (`P2-02`)
  // --------------------------------------------------------------------------

  struct GenLayoutMemberInfo {
    std::string LayoutTargetId;
    std::string LayoutStruct;
    std::string LayoutCppName;
    std::string SemanticId;
    std::string MemberName;
    std::string FieldName;
    std::optional<int64_t> IntValue;
  };

  std::optional<GenLayoutMemberInfo>
  inspectGenLayoutVarDecl(const clang::VarDecl *VD) {
    if (!VD)
      return std::nullopt;
    const auto *RD = llvm::dyn_cast<clang::CXXRecordDecl>(VD->getDeclContext());
    if (!RD)
      return std::nullopt;
    std::string StructName = RD->getNameAsString();
    std::string QN = RD->getQualifiedNameAsString();
    const llvm::StringRef Prefix = "mts::sdk::gen::";
    if (!llvm::StringRef(QN).starts_with(Prefix))
      return std::nullopt;
    llvm::StringRef Rest = llvm::StringRef(QN).substr(Prefix.size());
    size_t Sep = Rest.find("::");
    if (Sep == llvm::StringRef::npos)
      return std::nullopt;

    std::string MemName = VD->getNameAsString();
    // Focus on field offset constants (`kDataOffset`, `kCapacityOffset`, `kSizeOffset`, or `kData`, `kCapacity`, `kSize`)
    bool IsOffsetUnit = !getSdkUnitKind(VD->getType()).empty();
    llvm::StringRef MRef(MemName);
    bool LooksLikeFieldConst =
        IsOffsetUnit ||
        (MRef.starts_with("k") &&
         MemName != "kMinReadableSize" && MemName != "kKnownExactSize" &&
         MemName != "kHasKnownExactSize" && MemName != "kAlignment" &&
         !MRef.ends_with("CanRead") && !MRef.ends_with("CanWrite") &&
         !(MRef.ends_with("Size") && MemName != "kSize"));
    if (!LooksLikeFieldConst)
      return std::nullopt;

    GenLayoutMemberInfo Info;
    Info.LayoutTargetId = Rest.substr(0, Sep).str();
    Info.LayoutStruct = StructName;
    Info.LayoutCppName = StructName;
    if (llvm::StringRef(Info.LayoutCppName).ends_with("Layout"))
      Info.LayoutCppName.resize(Info.LayoutCppName.size() - 6);
    Info.SemanticId = std::string("clausewitz.") + Info.LayoutCppName;
    Info.MemberName = MemName;

    llvm::StringRef FName(MemName);
    if (FName.starts_with("k") && FName.size() > 1 &&
        std::isupper(static_cast<unsigned char>(FName[1])))
      FName = FName.substr(1);
    if (FName.ends_with("Offset") && FName.size() > 6)
      FName = FName.drop_back(6);
    Info.FieldName = toLowerAscii(FName);

    if (const clang::Expr *Init = VD->getAnyInitializer())
      Info.IntValue = evalConstInt(Init, Ctx);
    return Info;
  }

  void collectSdkUsagesAndHandwrittenOffsets() {
    class SdkVisitor : public clang::RecursiveASTVisitor<SdkVisitor> {
    public:
      TuSemanticAnalyzer &Self;
      llvm::DenseSet<const clang::Stmt *> ClaimedSubExprs;
      std::string CurUserFunction = "<file>";

      explicit SdkVisitor(TuSemanticAnalyzer &S) : Self(S) {}

      bool shouldVisitTemplateInstantiations() const { return false; }

      void claimAllChildren(const clang::Stmt *Root) {
        if (!Root)
          return;
        ClaimedSubExprs.insert(Root);
        for (const clang::Stmt *Child : Root->children())
          if (Child)
            claimAllChildren(Child);
      }

      bool TraverseFunctionDecl(clang::FunctionDecl *FD) {
        if (!FD)
          return true;
        if (isInsideMtsSdkNamespace(FD->getDeclContext()) ||
            Self.isSdkHeaderLoc(FD->getLocation()))
          return true;
        std::string Prev = CurUserFunction;
        if (FD->doesThisDeclarationHaveABody())
          CurUserFunction = getEnclosingNamedFunction(FD);
        bool Res =
            clang::RecursiveASTVisitor<SdkVisitor>::TraverseFunctionDecl(FD);
        CurUserFunction = Prev;
        return Res;
      }

      bool TraverseNamespaceDecl(clang::NamespaceDecl *ND) {
        if (ND && isInsideMtsSdkNamespace(ND))
          return true;
        return clang::RecursiveASTVisitor<SdkVisitor>::TraverseNamespaceDecl(
            ND);
      }

      // 1. Direct reference in user code to `mts::sdk::gen::*Layout::k*`
      bool VisitDeclRefExpr(clang::DeclRefExpr *DRE) {
        if (!Self.isUserSourceLoc(DRE->getBeginLoc()) ||
            Self.isSdkHeaderLoc(DRE->getBeginLoc()))
          return true;
        if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
          if (auto Gen = Self.inspectGenLayoutVarDecl(VD)) {
            auto L = Self.getLocInfo(DRE->getBeginLoc());
            SdkLayoutUsageRecord U;
            U.TargetId = Self.TargetId;
            U.LayoutTargetId = Gen->LayoutTargetId;
            U.Module = Self.ModuleName;
            U.File = L.File;
            U.Line = L.Line;
            U.Col = L.Col;
            U.Function = CurUserFunction;
            U.LayoutStruct = Gen->LayoutStruct;
            U.LayoutCppName = Gen->LayoutCppName;
            U.SemanticId = Gen->SemanticId;
            U.MemberName = Gen->MemberName;
            U.FieldName = Gen->FieldName;
            U.IntValue = Gen->IntValue;
            U.Via = "direct_ref";
            Self.Report.SdkLayoutUsages.push_back(std::move(U));
          }
        }
        return true;
      }

      // 2. Call in user code to instantiated SDK view methods (`arr_view.data()`, `size()`, `capacity()`)
      bool VisitCallExpr(clang::CallExpr *CE) {
        if (!Self.isUserSourceLoc(CE->getBeginLoc()) ||
            Self.isSdkHeaderLoc(CE->getBeginLoc()))
          return true;

        if (const clang::FunctionDecl *Callee = CE->getDirectCallee()) {
          if (isInsideMtsSdkNamespace(Callee->getDeclContext()) &&
              Callee->getBody()) {
            // Scan instantiated SDK method body for `mts::sdk::gen::*Layout::k*`
            class BodyGenScanner
                : public clang::RecursiveASTVisitor<BodyGenScanner> {
            public:
              TuSemanticAnalyzer &Self;
              std::vector<GenLayoutMemberInfo> Found;
              explicit BodyGenScanner(TuSemanticAnalyzer &S) : Self(S) {}
              bool VisitDeclRefExpr(clang::DeclRefExpr *D) {
                if (const auto *VD =
                        llvm::dyn_cast<clang::VarDecl>(D->getDecl())) {
                  if (auto G = Self.inspectGenLayoutVarDecl(VD))
                    Found.push_back(std::move(*G));
                }
                return true;
              }
            };
            BodyGenScanner BGS(Self);
            BGS.TraverseStmt(Callee->getBody());
            auto L = Self.getLocInfo(CE->getBeginLoc());
            for (auto &Gen : BGS.Found) {
              SdkLayoutUsageRecord U;
              U.TargetId = Self.TargetId;
              U.LayoutTargetId = Gen.LayoutTargetId;
              U.Module = Self.ModuleName;
              U.File = L.File;
              U.Line = L.Line;
              U.Col = L.Col;
              U.Function = CurUserFunction;
              U.LayoutStruct = Gen.LayoutStruct;
              U.LayoutCppName = Gen.LayoutCppName;
              U.SemanticId = Gen.SemanticId;
              U.MemberName = Gen.MemberName;
              U.FieldName = Gen.FieldName;
              U.IntValue = Gen.IntValue;
              U.Via = "sdk_view_call";
              Self.Report.SdkLayoutUsages.push_back(std::move(U));
            }
          }

          // Check `std::bit_cast<SdkUnit>(...)`
          if (!ClaimedSubExprs.contains(CE) &&
              Callee->getName() == "bit_cast") {
            std::string Unit = getSdkUnitKind(CE->getType());
            if (!Unit.empty()) {
              claimAllChildren(CE);
              recordHandwritten(CE->getBeginLoc(), "<temporary>", "bit_cast",
                                Unit, CE);
            }
          }
        }
        return true;
      }

      // 3. Named / `auto` SDK typed offset declarations
      bool VisitVarDecl(clang::VarDecl *VD) {
        if (!VD || llvm::isa<clang::ParmVarDecl>(VD) || VD->isTemplated())
          return true;
        if (!Self.isUserSourceLoc(VD->getLocation()) ||
            Self.isSdkHeaderLoc(VD->getLocation()) ||
            isInsideMtsSdkNamespace(VD->getDeclContext()))
          return true;

        std::string Unit = getSdkUnitKind(VD->getType());
        if (Unit.empty())
          return true;

        const clang::Expr *Init = VD->getInit();
        if (Init) {
          claimAllChildren(Init);
          // Exclude pure copies of generated `mts::sdk::gen::*` constants or existing SDK vars
          const clang::Expr *S = stripParensAndImplicit(Init);
          if (const auto *CXXC = llvm::dyn_cast<clang::CXXConstructExpr>(S)) {
            if (CXXC->getConstructor()->isCopyOrMoveConstructor() &&
                CXXC->getNumArgs() >= 1) {
              const clang::Expr *Src =
                  stripParensAndImplicit(CXXC->getArg(0));
              if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(Src)) {
                if (const auto *SrcVD =
                        llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
                  if (Self.inspectGenLayoutVarDecl(SrcVD).has_value())
                    return true;
                  if (!getSdkUnitKind(SrcVD->getType()).empty() &&
                      SrcVD != VD)
                    return true;
                }
              }
            }
          }
        }

        const bool IsAuto =
            (VD->getType()->getContainedAutoType() != nullptr);
        std::optional<int64_t> Val;
        if (const clang::APValue *AP = VD->evaluateValue()) {
          if (AP->isStruct() && AP->getStructNumFields() == 1 &&
              AP->getStructField(0).isInt())
            Val = AP->getStructField(0).getInt().getExtValue();
        }
        if (!Val && Init)
          Val = Self.evalSdkUnitExprValue(Init);

        emitHandwrittenRecord(VD->getLocation(), VD->getNameAsString(),
                              IsAuto ? "auto_decl" : "named_decl", Unit, Val);
        return true;
      }

      // 4. Casts to SDK unit types (`static_cast`, C-style cast, `reinterpret_cast`, functional cast)
      bool VisitCXXStaticCastExpr(clang::CXXStaticCastExpr *E) {
        handleSdkCastOrTemp(E, "static_cast");
        return true;
      }

      bool VisitCStyleCastExpr(clang::CStyleCastExpr *E) {
        handleSdkCastOrTemp(E, "c_style_cast");
        return true;
      }

      bool VisitCXXReinterpretCastExpr(clang::CXXReinterpretCastExpr *E) {
        handleSdkCastOrTemp(E, "reinterpret_cast");
        return true;
      }

      bool VisitCXXFunctionalCastExpr(clang::CXXFunctionalCastExpr *E) {
        handleSdkCastOrTemp(E, "temporary_ctor");
        return true;
      }

      bool VisitCXXTemporaryObjectExpr(clang::CXXTemporaryObjectExpr *E) {
        handleSdkCastOrTemp(E, "temporary_ctor");
        return true;
      }

      bool VisitCXXConstructExpr(clang::CXXConstructExpr *E) {
        if (E->getConstructor()->isCopyOrMoveConstructor())
          return true;
        handleSdkCastOrTemp(E, "temporary_ctor");
        return true;
      }

      void handleSdkCastOrTemp(const clang::Expr *E, llvm::StringRef Form) {
        if (!E || ClaimedSubExprs.contains(E))
          return;
        if (!Self.isUserSourceLoc(E->getBeginLoc()) ||
            Self.isSdkHeaderLoc(E->getBeginLoc()))
          return;
        std::string Unit = getSdkUnitKind(E->getType());
        if (Unit.empty())
          return;
        claimAllChildren(E);
        recordHandwritten(E->getBeginLoc(), "<temporary>", Form, Unit, E);
      }

      void recordHandwritten(clang::SourceLocation Loc, llvm::StringRef Name,
                             llvm::StringRef Form, llvm::StringRef Unit,
                             const clang::Expr *E) {
        std::optional<int64_t> Val = Self.evalSdkUnitExprValue(E);
        emitHandwrittenRecord(Loc, Name, Form, Unit, Val);
      }

      void emitHandwrittenRecord(clang::SourceLocation Loc,
                                 llvm::StringRef Name, llvm::StringRef Form,
                                 llvm::StringRef Unit,
                                 std::optional<int64_t> Val) {
        if (Val && Unit == "FuncRva" && Self.IsMacTarget &&
            static_cast<uint64_t>(*Val) >= kMachoTextVmAddr &&
            static_cast<uint64_t>(*Val) < kMachoTextVmAddr + kMaxValidRva) {
          Val = static_cast<int64_t>(static_cast<uint64_t>(*Val) -
                                     kMachoTextVmAddr);
        }
        auto L = Self.getLocInfo(Loc);
        HandwrittenSdkOffsetRecord Rec;
        Rec.TargetId = Self.TargetId;
        Rec.Module = Self.ModuleName;
        Rec.File = L.File;
        Rec.Line = L.Line;
        Rec.Col = L.Col;
        Rec.Function = CurUserFunction;
        Rec.Name = Name.str();
        Rec.Form = Form.str();
        Rec.UnitType = Unit.str();
        Rec.IntValue = Val;
        Rec.Status = Val.has_value() ? "verified" : "needs_review";
        std::string ValStr = Val ? formatHex(*Val) : "<unresolved>";
        Rec.Fingerprint =
            llvm::formatv("sdk_unit:{0}:{1}:{2}={3}", CurUserFunction, Unit,
                          Name, ValStr)
                .str();
        Self.Report.HandwrittenSdkOffsets.push_back(std::move(Rec));
      }
    };

    SdkVisitor SV(*this);
    SV.TraverseDecl(Ctx.getTranslationUnitDecl());
  }

  std::optional<int64_t> evalSdkUnitExprValue(const clang::Expr *E) {
    if (!E)
      return std::nullopt;
    if (auto V = evalConstInt(E, Ctx))
      return V;
    const clang::Expr *S = stripAllCasts(E);
    if (const auto *CXXC = llvm::dyn_cast_or_null<clang::CXXConstructExpr>(S)) {
      if (CXXC->getNumArgs() == 1)
        return evalConstInt(CXXC->getArg(0), Ctx);
    }
    if (const auto *CE = llvm::dyn_cast_or_null<clang::CallExpr>(S)) {
      if (CE->getNumArgs() == 1)
        return evalConstInt(CE->getArg(0), Ctx);
    }
    return evalConstInt(S, Ctx);
  }

  // --------------------------------------------------------------------------
  // Step 5: Pointer Provenance & Indirect Reads / Writes / Escapes (`P2-03`)
  // --------------------------------------------------------------------------

  void collectRawOffsetAccesses(
      const std::vector<const clang::FunctionDecl *> &Functions) {
    for (const clang::FunctionDecl *FD : Functions) {
      if (Role == "core_infra")
        continue;
      scanFunctionOffsetUses(FD);
    }
  }

  void recordOffsetUse(const clang::FunctionDecl *FD, clang::SourceLocation Loc,
                       const OffsetProvenance &Prov, llvm::StringRef Access,
                       unsigned ArgumentIndex = 0) {
    auto L = getLocInfo(Loc);
    RawOffsetAccessRecord Rec;
    Rec.TargetId = TargetId;
    Rec.Module = ModuleName;
    Rec.File = L.File;
    Rec.Line = L.Line;
    Rec.UseLine = L.Line;
    Rec.DeclLine = Prov.DeclLine > 0 ? Prov.DeclLine : L.Line;
    Rec.Col = L.Col;
    Rec.Function = getEnclosingNamedFunction(FD);
    Rec.BaseExpr = Prov.BaseExpr;
    Rec.OffsetSymbol = Prov.OffsetSymbol;
    Rec.QualifiedSymbol = Prov.QualifiedSymbol;
    Rec.IntValue = Prov.IntValue;
    Rec.ViaPointerVar = Prov.ViaPointerVar;
    Rec.ArgumentIndex = ArgumentIndex;
    Rec.Access = Access.str();
    Rec.Status = (Access == "address_escape_unknown" || Prov.Ambiguous)
                     ? "needs_review"
                     : "verified";
    if (Access == "address_escape_unknown") {
      Rec.Diagnostic =
          llvm::formatv("{0}:{1}: offset-derived address passed to non-const unknown/indirect callee; cannot classify as read-only",
                        L.File, L.Line)
              .str();
    } else if (Prov.Ambiguous) {
      Rec.Diagnostic =
          llvm::formatv("{0}:{1}: pointer provenance ambiguous across CFG branches",
                        L.File, L.Line)
              .str();
    }
    Report.RawOffsetAccesses.push_back(std::move(Rec));
  }

  static bool isKnownMutatorMethodName(llvm::StringRef M) {
    return M == "store" || M == "exchange" ||
           M == "compare_exchange_weak" || M == "compare_exchange_strong" ||
           M == "fetch_add" || M == "fetch_sub" || M == "fetch_and" ||
           M == "fetch_or" || M == "fetch_xor" || M == "lock" ||
           M == "try_lock" || M == "unlock" || M == "lock_shared" ||
           M == "unlock_shared" || M == "notify_one" || M == "notify_all" ||
           M == "wait" || M == "clear" || M == "reset" ||
           M == "push_back" || M == "insert" || M == "erase" ||
           M == "operator=" || M == "operator+=" || M == "operator-=" ||
           M == "operator|=" || M == "operator&=" || M == "operator^=" ||
           M == "operator++" || M == "operator--";
  }

  static bool isKnownReadMethodName(llvm::StringRef M) {
    return M == "load" || M == "get" || M == "read" || M == "data" ||
           M == "size" || M == "capacity" || M == "empty" ||
           M == "is_lock_free";
  }

  void scanFunctionOffsetUses(const clang::FunctionDecl *FD) {
    const BlockDataflowState &ExitSt = FnExitStates[FD];

    class OffsetUseVisitor
        : public clang::RecursiveASTVisitor<OffsetUseVisitor> {
    public:
      TuSemanticAnalyzer &Self;
      const clang::FunctionDecl *OwnerFn;
      const BlockDataflowState *CurCfgState = nullptr;
      llvm::DenseSet<const clang::Stmt *> HandledExprs;

      OffsetUseVisitor(TuSemanticAnalyzer &S, const clang::FunctionDecl *F,
                       const BlockDataflowState &FallbackSt)
          : Self(S), OwnerFn(F), CurCfgState(&FallbackSt) {}

      bool TraverseLambdaExpr(clang::LambdaExpr *) { return true; }

      bool TraverseStmt(clang::Stmt *S) {
        if (!S)
          return true;
        const BlockDataflowState *Prev = CurCfgState;
        auto It = Self.StmtStates.find(S);
        if (It != Self.StmtStates.end() && It->second.Initialized)
          CurCfgState = &It->second;
        bool Res =
            clang::RecursiveASTVisitor<OffsetUseVisitor>::TraverseStmt(S);
        CurCfgState = Prev;
        return Res;
      }

      void claimExpr(const clang::Stmt *S) {
        if (!S)
          return;
        HandledExprs.insert(S);
        for (const clang::Stmt *C : S->children())
          if (C)
            claimExpr(C);
      }

      std::optional<OffsetProvenance> getProv(const clang::Expr *E) {
        return Self.extractDirectOffsetProvenance(E, *CurCfgState);
      }

      // Skip recording at local pointer/reference variable declaration itself;
      // actual reads, writes, and escapes of that variable are recorded at use lines!
      bool TraverseVarDecl(clang::VarDecl *VD) {
        if (VD && (VD->getType()->isPointerType() ||
                   VD->getType()->isReferenceType())) {
          if (const clang::Expr *Init = VD->getInit()) {
            const clang::Expr *PtrSrc = Init;
            if (VD->getType()->isReferenceType()) {
              if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(
                      stripParensAndImplicit(Init))) {
                if (UO->getOpcode() == clang::UO_Deref)
                  PtrSrc = UO->getSubExpr();
              }
            }
            if (getProv(PtrSrc).has_value()) {
              claimExpr(Init);
              return true;
            }
          }
        }
        return clang::RecursiveASTVisitor<OffsetUseVisitor>::TraverseVarDecl(
            VD);
      }

      // 1. Member method call on offset-derived pointer (`state_ptr->load()`, `state_ptr->store(2u)`)
      bool VisitCXXMemberCallExpr(clang::CXXMemberCallExpr *MCE) {
        if (HandledExprs.contains(MCE))
          return true;
        const clang::Expr *Obj = MCE->getImplicitObjectArgument();
        auto Prov = getProv(Obj);
        if (!Prov)
          return true;

        claimExpr(Obj);
        std::string MName;
        bool IsConstMethod = false;
        if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
          MName = MD->getNameAsString();
          IsConstMethod = MD->isConst();
        }

        if (isKnownMutatorMethodName(MName)) {
          Self.recordOffsetUse(OwnerFn, MCE->getBeginLoc(), *Prov, "write");
        } else if (isKnownReadMethodName(MName) || IsConstMethod) {
          Self.recordOffsetUse(OwnerFn, MCE->getBeginLoc(), *Prov, "read");
        } else {
          Self.recordOffsetUse(OwnerFn, MCE->getBeginLoc(), *Prov,
                               "address_escape_unknown");
        }
        return true;
      }

      // 2. Function/callback call passing offset-derived pointer (`cb.mtx_lock(slot + off)`, `memcpy(...)`, `_Interlocked*`)
      bool VisitCallExpr(clang::CallExpr *CE) {
        if (llvm::isa<clang::CXXMemberCallExpr>(CE))
          return true;

        std::string CalleeName;
        const clang::FunctionDecl *DirectFD = CE->getDirectCallee();
        if (DirectFD)
          CalleeName = DirectFD->getNameAsString();

        const clang::FunctionProtoType *FPT = Self.getCalleeProtoType(CE);
        const bool IsOpCall = llvm::isa<clang::CXXOperatorCallExpr>(CE) &&
                              llvm::isa_and_nonnull<clang::CXXMethodDecl>(
                                  DirectFD);
        const unsigned ArgShift = IsOpCall ? 1u : 0u;

        // Overloaded C++ assignment/increment operators on atomic/reference objects
        if (const auto *OCE = llvm::dyn_cast<clang::CXXOperatorCallExpr>(CE)) {
          if (OCE->getNumArgs() >= 1) {
            if (auto ObjProv = getProv(OCE->getArg(0))) {
              auto Op = OCE->getOperator();
              if (Op == clang::OO_Equal || Op == clang::OO_PlusEqual ||
                  Op == clang::OO_MinusEqual || Op == clang::OO_PipeEqual ||
                  Op == clang::OO_AmpEqual || Op == clang::OO_CaretEqual ||
                  Op == clang::OO_PlusPlus || Op == clang::OO_MinusMinus) {
                claimExpr(OCE->getArg(0));
                Self.recordOffsetUse(OwnerFn, CE->getBeginLoc(), *ObjProv,
                                     "write");
                return true;
              }
            }
          }
        }

        llvm::SmallVector<std::pair<unsigned, OffsetProvenance>, 2> OffsetArgs;
        for (unsigned I = ArgShift; I < CE->getNumArgs(); ++I) {
          const clang::Expr *Arg = CE->getArg(I);
          if (HandledExprs.contains(Arg))
            continue;
          auto Prov = getProv(Arg);
          if (!Prov)
            continue;
          claimExpr(Arg);
          OffsetArgs.emplace_back(I, std::move(*Prov));
        }

        for (const auto &[I, Prov] : OffsetArgs) {
          // Preserve the historical call anchor for a lone offset operand.
          // Otherwise each argument needs its own location, even for f(p, p).
          auto Loc = OffsetArgs.size() == 1 ? CE->getBeginLoc()
                                            : CE->getArg(I)->getBeginLoc();
          unsigned PIdx = I - ArgShift;
          auto Record = [&](llvm::StringRef Access) {
            Self.recordOffsetUse(OwnerFn, Loc, Prov, Access, PIdx);
          };
          // Known libc / Win32 / compiler atomic & memory intrinsics
          if ((CalleeName == "memcpy" || CalleeName == "memmove" ||
               CalleeName == "__builtin_memcpy" ||
               CalleeName == "__builtin_memmove")) {
            Record(PIdx == 0 ? "write" : "read");
            continue;
          }
          if (CalleeName == "memset" || CalleeName == "__builtin_memset" ||
              CalleeName == "RtlZeroMemory") {
            Record(PIdx == 0 ? "write" : "read");
            continue;
          }
          if (CalleeName == "memcmp" || CalleeName == "__builtin_memcmp" ||
              CalleeName == "read_field" || CalleeName == "from_raw" ||
              CalleeName == "from_embedded") {
            Record("read");
            continue;
          }
          if (llvm::StringRef(CalleeName).starts_with("_Interlocked") ||
              llvm::StringRef(CalleeName).starts_with("Interlocked") ||
              llvm::StringRef(CalleeName).starts_with("atomic_store") ||
              llvm::StringRef(CalleeName).starts_with("atomic_exchange") ||
              llvm::StringRef(CalleeName).starts_with(
                  "atomic_compare_exchange") ||
              llvm::StringRef(CalleeName).starts_with("atomic_fetch_") ||
              llvm::StringRef(CalleeName).starts_with("__atomic_store") ||
              llvm::StringRef(CalleeName).starts_with("__atomic_exchange") ||
              llvm::StringRef(CalleeName).starts_with(
                  "__atomic_compare_exchange") ||
              llvm::StringRef(CalleeName).starts_with("__atomic_fetch_") ||
              llvm::StringRef(CalleeName).starts_with("__c11_atomic_store") ||
              llvm::StringRef(CalleeName).starts_with("__c11_atomic_fetch_") ||
              CalleeName == "AcquireSRWLockExclusive" ||
              CalleeName == "ReleaseSRWLockExclusive" ||
              CalleeName == "AcquireSRWLockShared" ||
              CalleeName == "ReleaseSRWLockShared" ||
              CalleeName == "EnterCriticalSection" ||
              CalleeName == "LeaveCriticalSection" ||
              CalleeName == "pthread_mutex_lock" ||
              CalleeName == "pthread_mutex_unlock" ||
              CalleeName == "pthread_cond_signal" ||
              CalleeName == "pthread_cond_broadcast" ||
              CalleeName == "pthread_cond_wait") {
            Record(PIdx == 0 ? "write" : "read");
            continue;
          }
          if (llvm::StringRef(CalleeName).starts_with("atomic_load") ||
              llvm::StringRef(CalleeName).starts_with("__atomic_load") ||
              llvm::StringRef(CalleeName).starts_with("__c11_atomic_load")) {
            Record("read");
            continue;
          }

          // General parameter constness check (indirect callbacks like `cb.mtx_lock(void*)`!)
          bool IsConstTarget = false;
          if (FPT && PIdx < FPT->getNumParams()) {
            clang::QualType PTy = FPT->getParamType(PIdx);
            if (const auto *PtrT = PTy->getAs<clang::PointerType>())
              IsConstTarget = PtrT->getPointeeType().isConstQualified();
            else if (PTy->isReferenceType())
              IsConstTarget = PTy.getNonReferenceType().isConstQualified();
          }

          if (!IsConstTarget) {
            Record("address_escape_unknown");
          } else if (DirectFD) {
            Record("read");
          } else {
            Record("address_escape_unknown");
          }
        }
        return true;
      }

      // 3. RAII lock guards `std::lock_guard<M> lk(*ptr)` / `unique_lock`
      bool VisitCXXConstructExpr(clang::CXXConstructExpr *CCE) {
        std::string RecName;
        if (const auto *RD = CCE->getConstructor()->getParent())
          RecName = RD->getNameAsString();
        if (RecName == "lock_guard" || RecName == "unique_lock" ||
            RecName == "scoped_lock" || RecName == "shared_lock") {
          for (unsigned I = 0; I < CCE->getNumArgs(); ++I) {
            const clang::Expr *A = stripParensAndImplicit(CCE->getArg(I));
            if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(A)) {
              if (UO->getOpcode() == clang::UO_Deref) {
                if (auto Prov = getProv(UO->getSubExpr())) {
                  claimExpr(CCE->getArg(I));
                  Self.recordOffsetUse(OwnerFn, CCE->getBeginLoc(), *Prov,
                                       "write");
                }
              }
            }
          }
        }
        return true;
      }

      // 4. Assignments `*p = ...`, `p[i] = ...`, `ref = ...`
      bool VisitBinaryOperator(clang::BinaryOperator *BO) {
        if (!BO->isAssignmentOp())
          return true;
        if (auto LhsProv = extractLValueProv(BO->getLHS())) {
          claimExpr(BO->getLHS());
          Self.recordOffsetUse(OwnerFn, BO->getBeginLoc(), *LhsProv, "write");
        }
        return true;
      }

      // 5. Prefix/Postfix `++(*p)`, `--(*p)`
      bool VisitUnaryOperator(clang::UnaryOperator *UO) {
        if (UO->isIncrementDecrementOp()) {
          if (auto SubProv = extractLValueProv(UO->getSubExpr())) {
            claimExpr(UO->getSubExpr());
            Self.recordOffsetUse(OwnerFn, UO->getBeginLoc(), *SubProv, "write");
          }
          return true;
        }
        // Dereference read `*p` (when not already claimed as LHS of write!)
        if (UO->getOpcode() == clang::UO_Deref &&
            !HandledExprs.contains(UO)) {
          if (auto SubProv = getProv(UO->getSubExpr())) {
            claimExpr(UO);
            Self.recordOffsetUse(OwnerFn, UO->getBeginLoc(), *SubProv, "read");
          }
        }
        return true;
      }

      // 6. Subscript read `ptr[off]` or `p[i]` (when not already claimed as write or `&ptr[off]`)
      bool VisitArraySubscriptExpr(clang::ArraySubscriptExpr *ASE) {
        if (HandledExprs.contains(ASE))
          return true;
        if (auto SubProv = extractLValueProv(ASE)) {
          claimExpr(ASE);
          Self.recordOffsetUse(OwnerFn, ASE->getBeginLoc(), *SubProv, "read");
        }
        return true;
      }

      // 7. Reference variable LValue-to-RValue read
      bool VisitImplicitCastExpr(clang::ImplicitCastExpr *ICE) {
        if (ICE->getCastKind() != clang::CK_LValueToRValue ||
            HandledExprs.contains(ICE))
          return true;
        const clang::Expr *Sub = stripParensAndImplicit(ICE->getSubExpr());
        if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(Sub)) {
          if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
            if (VD->getType()->isReferenceType()) {
              auto It = CurCfgState->PtrVars.find(VD->getCanonicalDecl());
              if (It != CurCfgState->PtrVars.end() && It->second.Valid) {
                claimExpr(ICE);
                Self.recordOffsetUse(OwnerFn, ICE->getBeginLoc(), It->second,
                                     "read");
              }
            }
          }
        }
        return true;
      }

      std::optional<OffsetProvenance> extractLValueProv(const clang::Expr *LV) {
        const clang::Expr *S = stripParensAndImplicit(LV);
        if (!S)
          return std::nullopt;
        if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(S)) {
          if (UO->getOpcode() == clang::UO_Deref)
            return getProv(UO->getSubExpr());
        }
        if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(S)) {
          if (auto BaseProv = getProv(ASE->getBase()))
            return BaseProv;
          // Direct byte subscript `weapon[kWeaponHasArcOff]`
          if (isBytePtrOrByteArrayType(ASE->getBase()->getType())) {
            // Synthesize `&base[idx]` lookup via binary-like check
            const clang::Expr *BaseB = stripAllCasts(ASE->getBase());
            bool Excluded = false;
            if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(BaseB)) {
              if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
                if (VD->isLocalVarDecl() && VD->getType()->isArrayType())
                  Excluded = true;
                std::string Low = toLowerAscii(VD->getName());
                if (Low == "stub" || Low == "stub_mem" || Low == "patch" ||
                    Low == "patch_bytes")
                  Excluded = true;
              }
            }
            if (!Excluded) {
              const clang::Expr *IdxE = stripAllCasts(ASE->getIdx());
              auto CVal = evalConstInt(ASE->getIdx(), Self.Ctx);
              const clang::ValueDecl *Sym = nullptr;
              if (const auto *DRE =
                      llvm::dyn_cast_or_null<clang::DeclRefExpr>(IdxE))
                Sym = DRE->getDecl();
              if (CVal || Sym) {
                OffsetProvenance P;
                P.Valid = true;
                P.BaseExpr = Self.getExprSourceText(BaseB);
                if (Sym) {
                  P.OffsetSymbol = Sym->getNameAsString();
                  P.QualifiedSymbol = Sym->getQualifiedNameAsString();
                }
                P.IntValue = CVal;
                P.DeclLine = Self.getLocInfo(ASE->getBeginLoc()).Line;
                return P;
              }
            }
          }
        }
        if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(S)) {
          if (ME->isArrow())
            return getProv(ME->getBase());
        }
        if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(S)) {
          if (const auto *VD = llvm::dyn_cast<clang::VarDecl>(DRE->getDecl())) {
            if (VD->getType()->isReferenceType()) {
              auto It = CurCfgState->PtrVars.find(VD->getCanonicalDecl());
              if (It != CurCfgState->PtrVars.end() && It->second.Valid)
                return It->second;
            }
          }
        }
        return std::nullopt;
      }
    };

    OffsetUseVisitor OUV(*this, FD, ExitSt);
    OUV.TraverseStmt(FD->getBody());
  }

  void runAll() {
    std::vector<const clang::FunctionDecl *> Functions;
    collectTablesAndFunctions(Functions);
    for (const clang::FunctionDecl *FD : Functions)
      analyzeFunctionLoops(FD);
    for (const clang::FunctionDecl *FD : Functions)
      runFunctionCfgDataflow(FD);
    extractAllHooksAndTables(Functions);
    collectSdkUsagesAndHandwrittenOffsets();
    collectRawOffsetAccesses(Functions);
  }
};

// ============================================================================
// LibTooling DiagnosticConsumer, ASTConsumer & FrontendAction
// ============================================================================

#include "sdk_interface.inc"

class ExtractorDiagConsumer : public clang::DiagnosticConsumer {
public:
  TuResult &TuOut;
  std::string NormRepoRoot;
  std::string NormCdbRoot;

  ExtractorDiagConsumer(TuResult &Out, llvm::StringRef RepoRoot,
                        llvm::StringRef CdbRoot)
      : TuOut(Out), NormRepoRoot(RepoRoot.str()), NormCdbRoot(CdbRoot.str()) {}

  void HandleDiagnostic(clang::DiagnosticsEngine::Level Level,
                        const clang::Diagnostic &Info) override {
    clang::DiagnosticConsumer::HandleDiagnostic(Level, Info);
    if (Level != clang::DiagnosticsEngine::Error &&
        Level != clang::DiagnosticsEngine::Fatal)
      return;

    ++TuOut.ErrorCount;
    llvm::SmallString<256> Msg;
    Info.FormatDiagnostic(Msg);

    std::string LocPrefix = TuOut.File;
    if (Info.hasSourceManager() && Info.getLocation().isValid()) {
      const auto &SM = Info.getSourceManager();
      clang::SourceLocation Exp = SM.getExpansionLoc(Info.getLocation());
      std::string F =
          sanitizeToRepoRel(SM.getFilename(Exp), NormRepoRoot, NormCdbRoot);
      unsigned Ln = SM.getExpansionLineNumber(Exp);
      unsigned Col = SM.getExpansionColumnNumber(Exp);
      LocPrefix = llvm::formatv("{0}:{1}:{2}", F, Ln, Col).str();
    }
    TuOut.Diagnostics.push_back(
        llvm::formatv("{0}: error: {1}", LocPrefix, Msg).str());
  }
};

class ExtractorASTConsumer : public clang::ASTConsumer {
public:
  std::string TargetId;
  std::string ModuleName;
  std::string Role;
  std::string NormRepoRoot;
  std::string NormCdbRoot;
  TuResult &TuOut;
  GlobalReport &Report;

  ExtractorASTConsumer(llvm::StringRef TargetId, llvm::StringRef ModuleName,
                       llvm::StringRef Role, llvm::StringRef NormRepoRoot,
                       llvm::StringRef NormCdbRoot, TuResult &TuOut,
                       GlobalReport &Report)
      : TargetId(TargetId.str()), ModuleName(ModuleName.str()),
        Role(Role.str()), NormRepoRoot(NormRepoRoot.str()),
        NormCdbRoot(NormCdbRoot.str()), TuOut(TuOut), Report(Report) {}

  void HandleTranslationUnit(clang::ASTContext &Ctx) override {
    // Refine TargetId for non-mt/src synthetic fixtures on macOS/Darwin triples
    std::string EffTarget = TargetId;
    if (EffTarget == "auto") {
      const auto &T = Ctx.getTargetInfo().getTriple();
      EffTarget = (T.isOSDarwin() || T.isAArch64()) ? "macos_arm64_v462_9281"
                                                    : "win64_v462_9281";
      TuOut.TargetId = EffTarget;
    }

    TuSemanticAnalyzer Analyzer(Ctx, EffTarget, ModuleName, Role, NormRepoRoot,
                                NormCdbRoot, TuOut, Report);
    Analyzer.runAll();
    if (!Report.InterfaceModule.empty() && !TuOut.ErrorCount)
      SdkInterfaceVisitor(Analyzer).run();
  }
};

class ExtractorAction : public clang::ASTFrontendAction {
public:
  std::string TargetId;
  std::string ModuleName;
  std::string Role;
  std::string NormRepoRoot;
  std::string NormCdbRoot;
  TuResult &TuOut;
  GlobalReport &Report;

  ExtractorAction(llvm::StringRef TargetId, llvm::StringRef ModuleName,
                  llvm::StringRef Role, llvm::StringRef NormRepoRoot,
                  llvm::StringRef NormCdbRoot, TuResult &TuOut,
                  GlobalReport &Report)
      : TargetId(TargetId.str()), ModuleName(ModuleName.str()),
        Role(Role.str()), NormRepoRoot(NormRepoRoot.str()),
        NormCdbRoot(NormCdbRoot.str()), TuOut(TuOut), Report(Report) {}

  std::unique_ptr<clang::ASTConsumer>
  CreateASTConsumer(clang::CompilerInstance &, llvm::StringRef) override {
    return std::make_unique<ExtractorASTConsumer>(
        TargetId, ModuleName, Role, NormRepoRoot, NormCdbRoot, TuOut, Report);
  }
};

class ExtractorActionFactory : public clang::tooling::FrontendActionFactory {
public:
  std::string TargetId;
  std::string ModuleName;
  std::string Role;
  std::string NormRepoRoot;
  std::string NormCdbRoot;
  TuResult &TuOut;
  GlobalReport &Report;

  ExtractorActionFactory(llvm::StringRef TargetId, llvm::StringRef ModuleName,
                         llvm::StringRef Role, llvm::StringRef NormRepoRoot,
                         llvm::StringRef NormCdbRoot, TuResult &TuOut,
                         GlobalReport &Report)
      : TargetId(TargetId.str()), ModuleName(ModuleName.str()),
        Role(Role.str()), NormRepoRoot(NormRepoRoot.str()),
        NormCdbRoot(NormCdbRoot.str()), TuOut(TuOut), Report(Report) {}

  std::unique_ptr<clang::FrontendAction> create() override {
    return std::make_unique<ExtractorAction>(
        TargetId, ModuleName, Role, NormRepoRoot, NormCdbRoot, TuOut, Report);
  }
};

// ============================================================================
// Deterministic Deduplication, Sorting & UTF-8 LF JSON Serialization
// ============================================================================

void finalizeAndSortReport(GlobalReport &R) {
  // Deduplicate identical verified conditional-branch installs inside the SAME
  // top-level init_* function (e.g. opt_scheduler.cpp ShouldRenderMidTick),
  // while preserving distinct functions (P1-01) and any non-verified/conflicting sites!
  std::sort(R.HookPatchSites.begin(), R.HookPatchSites.end(),
            [](const HookPatchSiteRecord &A, const HookPatchSiteRecord &B) {
              return std::tie(A.TargetId, A.Module, A.File, A.Line, A.Col,
                              A.SiteName, A.Kind) <
                     std::tie(B.TargetId, B.Module, B.File, B.Line, B.Col,
                              B.SiteName, B.Kind);
            });

  std::vector<HookPatchSiteRecord> DedupSites;
  std::set<std::tuple<std::string, std::string, std::string, std::string,
                      std::string, uint64_t, std::string, int64_t>>
      SeenVerifiedInFn;

  for (auto &S : R.HookPatchSites) {
    if (S.Status == "verified" && S.Rva && S.ExpectedSigHex && S.PassedLen) {
      auto Key = std::make_tuple(S.TargetId, S.Module, S.TopLevelFunction,
                                 S.SiteName, S.Kind, *S.Rva, *S.ExpectedSigHex,
                                 *S.PassedLen);
      if (!SeenVerifiedInFn.insert(Key).second)
        continue;
    }
    DedupSites.push_back(std::move(S));
  }
  R.HookPatchSites = std::move(DedupSites);

  std::sort(R.TableDeclarations.begin(), R.TableDeclarations.end(),
            [](const TableDeclarationRecord &A,
               const TableDeclarationRecord &B) {
              return std::tie(A.TargetId, A.Module, A.File, A.Line,
                              A.TableName) <
                     std::tie(B.TargetId, B.Module, B.File, B.Line,
                              B.TableName);
            });

  std::sort(R.SdkLayoutUsages.begin(), R.SdkLayoutUsages.end(),
            [](const SdkLayoutUsageRecord &A, const SdkLayoutUsageRecord &B) {
              return std::tie(A.TargetId, A.Module, A.File, A.Line, A.Col,
                              A.LayoutStruct, A.MemberName) <
                     std::tie(B.TargetId, B.Module, B.File, B.Line, B.Col,
                              B.LayoutStruct, B.MemberName);
            });
  R.SdkLayoutUsages.erase(
      std::unique(R.SdkLayoutUsages.begin(), R.SdkLayoutUsages.end(),
                  [](const SdkLayoutUsageRecord &A,
                     const SdkLayoutUsageRecord &B) {
                    return std::tie(A.TargetId, A.Module, A.File, A.Line, A.Col,
                                    A.LayoutStruct, A.MemberName) ==
                           std::tie(B.TargetId, B.Module, B.File, B.Line, B.Col,
                                    B.LayoutStruct, B.MemberName);
                  }),
      R.SdkLayoutUsages.end());

  std::sort(R.HandwrittenSdkOffsets.begin(), R.HandwrittenSdkOffsets.end(),
            [](const HandwrittenSdkOffsetRecord &A,
               const HandwrittenSdkOffsetRecord &B) {
              return std::tie(A.TargetId, A.Module, A.File, A.Line, A.Col,
                              A.UnitType, A.Name, A.Form) <
                     std::tie(B.TargetId, B.Module, B.File, B.Line, B.Col,
                              B.UnitType, B.Name, B.Form);
            });

  // Sort and unique must agree: equal offsets can otherwise straddle an
  // unrelated value, leaving a different subset after deduplication.
  auto RawKey = [](const RawOffsetAccessRecord &A) {
    return std::tie(A.TargetId, A.Module, A.File, A.UseLine, A.Col,
                    A.ArgumentIndex, A.Access, A.OffsetSymbol, A.IntValue,
                    A.BaseExpr, A.Function, A.QualifiedSymbol, A.ViaPointerVar,
                    A.DeclLine, A.Status, A.Diagnostic);
  };
  std::sort(R.RawOffsetAccesses.begin(), R.RawOffsetAccesses.end(),
            [&](const RawOffsetAccessRecord &A, const RawOffsetAccessRecord &B) {
              return RawKey(A) < RawKey(B);
            });
  R.RawOffsetAccesses.erase(
      std::unique(R.RawOffsetAccesses.begin(), R.RawOffsetAccesses.end(),
                  [&](const RawOffsetAccessRecord &A,
                      const RawOffsetAccessRecord &B) {
                    return RawKey(A) == RawKey(B);
                  }),
      R.RawOffsetAccesses.end());

  std::sort(R.EmaMutationHints.begin(), R.EmaMutationHints.end(),
            [](const EmaMutationHintRecord &A, const EmaMutationHintRecord &B) {
              return std::tie(A.TargetId, A.Module, A.File, A.Function,
                              A.MutationLine, A.DeclLine, A.Kind, A.Symbol,
                              A.MutationStmtClass) <
                     std::tie(B.TargetId, B.Module, B.File, B.Function,
                              B.MutationLine, B.DeclLine, B.Kind, B.Symbol,
                              B.MutationStmtClass);
            });
  R.EmaMutationHints.erase(
      std::unique(
          R.EmaMutationHints.begin(), R.EmaMutationHints.end(),
          [](const EmaMutationHintRecord &A, const EmaMutationHintRecord &B) {
            return std::tie(A.TargetId, A.Module, A.File, A.Function,
                            A.MutationLine, A.DeclLine, A.Kind, A.Symbol,
                            A.MutationStmtClass) ==
                   std::tie(B.TargetId, B.Module, B.File, B.Function,
                            B.MutationLine, B.DeclLine, B.Kind, B.Symbol,
                            B.MutationStmtClass);
          }),
      R.EmaMutationHints.end());
}

bool writeJsonOutputFile(llvm::StringRef OutPath, const llvm::json::Value &Root,
                         std::string &OutErr) {
  if (OutPath.empty()) {
    OutErr = "--json-out path is empty";
    return false;
  }
  llvm::SmallString<256> Dir(OutPath);
  llvm::sys::path::remove_filename(Dir);
  if (!Dir.empty()) {
    if (std::error_code EC = llvm::sys::fs::create_directories(Dir)) {
      OutErr = EC.message();
      return false;
    }
  }
  std::error_code EC;
  // OF_None ensures strict LF ('\n') line endings on both Windows and macOS!
  llvm::raw_fd_ostream OS(OutPath, EC, llvm::sys::fs::OF_None);
  if (EC) {
    OutErr = EC.message();
    return false;
  }
  std::string Formatted = llvm::formatv("{0:2}\n", Root).str();
  Formatted.erase(std::remove(Formatted.begin(), Formatted.end(), '\r'),
                  Formatted.end());
  OS << Formatted;
  OS.flush();
  return !OS.has_error();
}

llvm::json::Value buildJsonReport(llvm::StringRef SanitizedCdbPath,
                                  int TotalEntries,
                                  const std::vector<ExcludedEntry> &Excluded,
                                  const std::vector<TuResult> &TuResults,
                                  const GlobalReport &Report) {
  int OkTus = 0;
  int FailedTus = 0;
  for (const auto &T : TuResults) {
    if (T.Status == "ok")
      ++OkTus;
    else
      ++FailedTus;
  }

  llvm::json::Array ExclArr;
  for (const auto &E : Excluded) {
    ExclArr.push_back(llvm::json::Object{
        {"file", E.File},
        {"reason", E.Reason},
    });
  }

  llvm::json::Array TuArr;
  for (const auto &T : TuResults) {
    llvm::json::Array Diags;
    for (const auto &D : T.Diagnostics)
      Diags.push_back(D);
    TuArr.push_back(llvm::json::Object{
        {"diagnostics", std::move(Diags)},
        {"error_count", T.ErrorCount},
        {"file", T.File},
        {"module", T.Module},
        {"recovery_expr_count", T.RecoveryExprCount},
        {"role", T.Role},
        {"status", T.Status},
        {"target_id", T.TargetId},
    });
  }

  llvm::json::Array SitesArr;
  for (const auto &S : Report.HookPatchSites) {
    llvm::json::Object Obj{
        {"binding_mode", S.BindingMode},
        {"call_line", S.CallLine},
        {"col", S.Col},
        {"diagnostic", S.Diagnostic},
        {"diagnostic_line", S.DiagnosticLine},
        {"evidence_basis", "clang_ast_cfg"},
        {"expected_sig_hex", S.ExpectedSigHex
                                 ? llvm::json::Value(*S.ExpectedSigHex)
                                 : llvm::json::Value(nullptr)},
        {"expected_sig_len", S.ExpectedSigLen
                                 ? llvm::json::Value(*S.ExpectedSigLen)
                                 : llvm::json::Value(nullptr)},
        {"file", S.File},
        {"function", S.Function},
        {"kind", S.Kind},
        {"line", S.Line},
        {"module", S.Module},
        {"passed_len", S.PassedLen ? llvm::json::Value(*S.PassedLen)
                                   : llvm::json::Value(nullptr)},
        {"patch_buf_len", S.PatchBufLen ? llvm::json::Value(*S.PatchBufLen)
                                        : llvm::json::Value(nullptr)},
        {"rva", S.Rva ? llvm::json::Value(static_cast<int64_t>(*S.Rva))
                      : llvm::json::Value(nullptr)},
        {"rva_hex", S.Rva ? llvm::json::Value(formatRvaHex(*S.Rva))
                          : llvm::json::Value(nullptr)},
        {"site_name", S.SiteName},
        {"status", S.Status},
        {"table_name", S.TableName ? llvm::json::Value(*S.TableName)
                                   : llvm::json::Value(nullptr)},
        {"table_row_index", S.TableRowIndex
                                ? llvm::json::Value(*S.TableRowIndex)
                                : llvm::json::Value(nullptr)},
        {"table_row_line", S.TableRowLine ? llvm::json::Value(*S.TableRowLine)
                                          : llvm::json::Value(nullptr)},
        {"target_id", S.TargetId},
    };
    SitesArr.push_back(std::move(Obj));
  }

  llvm::json::Array TablesArr;
  for (const auto &T : Report.TableDeclarations) {
    llvm::json::Array CovArr, UncovArr, RowsArr;
    for (int C : T.CoveredRows)
      CovArr.push_back(C);
    for (int U : T.UncoveredRows)
      UncovArr.push_back(U);
    for (const auto &Row : T.Rows) {
      RowsArr.push_back(llvm::json::Object{
          {"covered", Row.Covered},
          {"declared_len", Row.DeclaredLen ? llvm::json::Value(*Row.DeclaredLen)
                                           : llvm::json::Value(nullptr)},
          {"diagnostic", Row.Diagnostic},
          {"expected_sig_hex", Row.ExpectedSigHex
                                   ? llvm::json::Value(*Row.ExpectedSigHex)
                                   : llvm::json::Value(nullptr)},
          {"expected_sig_len", Row.ExpectedSigLen
                                   ? llvm::json::Value(*Row.ExpectedSigLen)
                                   : llvm::json::Value(nullptr)},
          {"file", Row.File},
          {"kind", Row.Kind},
          {"line", Row.Line},
          {"row_index", Row.RowIndex},
          {"rva", Row.Rva ? llvm::json::Value(static_cast<int64_t>(*Row.Rva))
                          : llvm::json::Value(nullptr)},
          {"rva_hex", Row.Rva ? llvm::json::Value(formatRvaHex(*Row.Rva))
                              : llvm::json::Value(nullptr)},
          {"site_name", Row.SiteName},
          {"status", Row.Status},
      });
    }
    TablesArr.push_back(llvm::json::Object{
        {"covered_rows", std::move(CovArr)},
        {"diagnostic", T.Diagnostic},
        {"file", T.File},
        {"is_const", T.IsConst},
        {"line", T.Line},
        {"module", T.Module},
        {"row_count", T.RowCount},
        {"rows", std::move(RowsArr)},
        {"status", T.Status},
        {"struct_type", T.StructType},
        {"table_name", T.TableName},
        {"target_id", T.TargetId},
        {"uncovered_rows", std::move(UncovArr)},
    });
  }

  llvm::json::Array LayoutArr;
  for (const auto &U : Report.SdkLayoutUsages) {
    LayoutArr.push_back(llvm::json::Object{
        {"col", U.Col},
        {"field_name", U.FieldName},
        {"file", U.File},
        {"function", U.Function},
        {"hex_value", U.IntValue ? llvm::json::Value(formatHex(*U.IntValue))
                                 : llvm::json::Value(nullptr)},
        {"int_value", U.IntValue ? llvm::json::Value(*U.IntValue)
                                 : llvm::json::Value(nullptr)},
        {"layout_cpp_name", U.LayoutCppName},
        {"layout_struct", U.LayoutStruct},
        {"layout_target_id", U.LayoutTargetId},
        {"line", U.Line},
        {"member_name", U.MemberName},
        {"module", U.Module},
        {"semantic_id", U.SemanticId},
        {"target_id", U.TargetId},
        {"via", U.Via},
    });
  }

  llvm::json::Array HandwrittenArr;
  for (const auto &H : Report.HandwrittenSdkOffsets) {
    HandwrittenArr.push_back(llvm::json::Object{
        {"col", H.Col},
        {"file", H.File},
        {"fingerprint", H.Fingerprint},
        {"form", H.Form},
        {"function", H.Function},
        {"hex_value", H.IntValue ? llvm::json::Value(formatHex(*H.IntValue))
                                 : llvm::json::Value(nullptr)},
        {"int_value", H.IntValue ? llvm::json::Value(*H.IntValue)
                                 : llvm::json::Value(nullptr)},
        {"line", H.Line},
        {"module", H.Module},
        {"name", H.Name},
        {"status", H.Status},
        {"target_id", H.TargetId},
        {"unit_type", H.UnitType},
    });
  }

  llvm::json::Array RawAccessArr;
  for (const auto &A : Report.RawOffsetAccesses) {
    RawAccessArr.push_back(llvm::json::Object{
        {"access", A.Access},
        {"base_expr", A.BaseExpr},
        {"col", A.Col},
        {"decl_line", A.DeclLine},
        {"diagnostic", A.Diagnostic},
        {"evidence_basis", "clang_ast_cfg"},
        {"file", A.File},
        {"function", A.Function},
        {"hex_value", A.IntValue ? llvm::json::Value(formatHex(*A.IntValue))
                                 : llvm::json::Value(nullptr)},
        {"int_value", A.IntValue ? llvm::json::Value(*A.IntValue)
                                 : llvm::json::Value(nullptr)},
        {"line", A.Line},
        {"module", A.Module},
        {"offset_symbol", A.OffsetSymbol},
        {"qualified_symbol", A.QualifiedSymbol},
        {"status", A.Status},
        {"target_id", A.TargetId},
        {"use_line", A.UseLine},
        {"via_pointer_var", A.ViaPointerVar},
    });
  }

  llvm::json::Object CdbObj{
      {"analyzed_ok_tus", OkTus},
      {"excluded_entries", std::move(ExclArr)},
      {"failed_tus", FailedTus},
      {"path", SanitizedCdbPath},
      {"selected_production_tus", static_cast<int>(TuResults.size())},
      {"total_entries", TotalEntries},
      {"tu_results", std::move(TuArr)},
  };

  llvm::json::Array EmaHintsArr;
  for (const auto &H : Report.EmaMutationHints) {
    EmaHintsArr.push_back(llvm::json::Object{
        {"decl_line", H.DeclLine},
        {"file", H.File},
        {"function", H.Function},
        {"kind", H.Kind},
        {"module", H.Module},
        {"mutation_line", H.MutationLine},
        {"mutation_stmt_class", H.MutationStmtClass},
        {"symbol", H.Symbol},
        {"target_id", H.TargetId},
    });
  }
  llvm::json::Object LlvmProbesObj{
      {"ema_analyzed_functions", Report.EmaAnalyzedFunctions},
      {"ema_mutation_hint_count",
       static_cast<int>(Report.EmaMutationHints.size())},
      {"ema_mutation_hints", std::move(EmaHintsArr)},
      {"gating", false},
      {"mode", "observational"},
  };

  llvm::json::Object ToolObj{
      {"clang_version", CLANG_VERSION_STRING},
      {"llvm_version", LLVM_VERSION_STRING},
      {"name", "mts_clang_extractor"},
  };

  return llvm::json::Object{
      {"compile_database", std::move(CdbObj)},
      {"handwritten_sdk_offsets", std::move(HandwrittenArr)},
      {"hook_patch_sites", std::move(SitesArr)},
      {"llvm_probes", std::move(LlvmProbesObj)},
      {"raw_offset_accesses", std::move(RawAccessArr)},
      {"schema_version", 1},
      {"sdk_layout_usages", std::move(LayoutArr)},
      {"table_declarations", std::move(TablesArr)},
      {"tool", std::move(ToolObj)},
  };
}

bool isCoreInfraStem(llvm::StringRef Stem) {
  return Stem == "config" || Stem == "hook" || Stem == "mem_diag" ||
         Stem == "topology" || Stem == "target_detect" || Stem == "probe" ||
         Stem == "dllmain" || Stem == "v314_dispatch" ||
         Stem == "mac_config" || Stem == "mac_entry" || Stem == "mac_hook" ||
         Stem == "mac_topology";
}

std::string classifyTargetIdFromPathAndArgs(
    llvm::StringRef RelPath, const std::vector<std::string> &Args) {
  std::string Low = toLowerAscii(RelPath);
  if (Low.rfind("mt/src/macos/", 0) == 0 ||
      Low.find("/macos/") != std::string::npos)
    return "macos_arm64_v462_9281";
  if (Low.rfind("mt/src/v314/", 0) == 0 ||
      Low.find("/v314/") != std::string::npos)
    return "win64_v314_b9c5";

  for (size_t I = 0; I < Args.size(); ++I) {
    std::string A = toLowerAscii(Args[I]);
    if ((A == "-target" || A == "--target") && I + 1 < Args.size()) {
      std::string T = toLowerAscii(Args[I + 1]);
      if (T.find("apple") != std::string::npos ||
          T.find("arm64") != std::string::npos ||
          T.find("aarch64") != std::string::npos)
        return "macos_arm64_v462_9281";
    } else if (llvm::StringRef(A).starts_with("--target=")) {
      if (A.find("apple") != std::string::npos ||
          A.find("arm64") != std::string::npos ||
          A.find("aarch64") != std::string::npos)
        return "macos_arm64_v462_9281";
    }
  }

  if (Low.rfind("mt/src/", 0) == 0)
    return "win64_v462_9281";

  return "auto";
}

bool parseCliArgs(int Argc, const char **Argv, CliOptions &Out,
                  std::string &OutErr) {
  for (int I = 1; I < Argc; ++I) {
    llvm::StringRef A(Argv[I]);
    if (A == "--print-version") {
      Out.PrintVersion = true;
    } else if (A == "--compile-commands" && I + 1 < Argc) {
      Out.CompileCommandsPath = Argv[++I];
    } else if (A == "--repo-root" && I + 1 < Argc) {
      Out.RepoRoot = Argv[++I];
    } else if (A == "--json-out" && I + 1 < Argc) {
      Out.JsonOutPath = Argv[++I];
    } else if (A == "--resource-dir" && I + 1 < Argc) {
      Out.ResourceDir = Argv[++I];
    } else if (A == "--source" && I + 1 < Argc) {
      Out.SourceFilters.emplace_back(Argv[++I]);
    } else if (A == "--target-filter" && I + 1 < Argc) {
      Out.TargetFilter = canonicalizeTargetFilter(Argv[++I]);
    } else if (A == "--sdk-interface" && I + 1 < Argc) {
      Out.InterfaceModule = Argv[++I];
      llvm::StringRef Module(Out.InterfaceModule);
      if (Module.empty() || Module.find_first_not_of(
              "abcdefghijklmnopqrstuvwxyz0123456789_") != llvm::StringRef::npos) {
        OutErr = "invalid --sdk-interface module";
        return false;
      }
    } else if (A == "--help" || A == "-h") {
      llvm::outs()
          << "Usage: mts_clang_extractor --compile-commands <file> "
             "--repo-root <dir> --json-out <file> [--resource-dir <dir>] "
             "[--source <path> ...] [--target-filter <id>] "
             "[--sdk-interface <module>] [--print-version]\n";
      std::exit(0);
    } else {
      OutErr = std::string("unknown or incomplete CLI flag: ") + A.str();
      return false;
    }
  }
  return true;
}

} // namespace

int main(int argc, const char **argv) {
  CliOptions Opts;
  std::string CliErr;
  if (!parseCliArgs(argc, argv, Opts, CliErr)) {
    llvm::errs() << "mts_clang_extractor: " << CliErr << "\n";
    return 2;
  }

  if (Opts.PrintVersion) {
    llvm::outs() << "{\"schema_version\":1,\"tool\":\"mts_clang_extractor\","
                    "\"clang_version\":\""
                 << CLANG_VERSION_STRING << "\",\"llvm_version\":\""
                 << LLVM_VERSION_STRING << "\"}\n";
    return 0;
  }

  if (Opts.CompileCommandsPath.empty() || Opts.RepoRoot.empty() ||
      Opts.JsonOutPath.empty()) {
    llvm::errs() << "mts_clang_extractor: --compile-commands, --repo-root, and "
                    "--json-out are required\n";
    return 2;
  }

  const std::string NormRepoRoot = makeAbsNormalized(Opts.RepoRoot);
  const std::string AbsCdbPath = makeAbsNormalized(Opts.CompileCommandsPath);

  auto BufOrErr = llvm::MemoryBuffer::getFile(AbsCdbPath);
  if (!BufOrErr) {
    llvm::errs() << "mts_clang_extractor: cannot read compile_commands.json: "
                 << BufOrErr.getError().message() << "\n";
    return 2;
  }

  llvm::Expected<llvm::json::Value> ParsedJson =
      llvm::json::parse((*BufOrErr)->getBuffer());
  if (!ParsedJson) {
    llvm::consumeError(ParsedJson.takeError());
    llvm::errs()
        << "mts_clang_extractor: invalid JSON in compile_commands.json\n";
    return 2;
  }
  const llvm::json::Array *RootArr = ParsedJson->getAsArray();
  if (!RootArr || RootArr->empty()) {
    llvm::errs()
        << "mts_clang_extractor: compile_commands.json must be a non-empty JSON array\n";
    return 2;
  }

  std::vector<RawCdbEntry> RawEntries;
  RawEntries.reserve(RootArr->size());
  for (const llvm::json::Value &Item : *RootArr) {
    const llvm::json::Object *Obj = Item.getAsObject();
    if (!Obj) {
      llvm::errs() << "mts_clang_extractor: malformed entry in compile_commands.json\n";
      return 2;
    }
    auto Dir = Obj->getString("directory");
    auto File = Obj->getString("file");
    if (!Dir || !File || File->empty()) {
      llvm::errs() << "mts_clang_extractor: entry missing 'directory' or 'file'\n";
      return 2;
    }
    RawCdbEntry E;
    E.Directory = makeAbsNormalized(*Dir);
    E.File = makeAbsNormalized(*File, E.Directory);
    if (auto OutS = Obj->getString("output"))
      E.Output = OutS->str();

    if (const llvm::json::Array *ArgArr = Obj->getArray("arguments")) {
      for (const llvm::json::Value &AV : *ArgArr)
        if (auto AS = AV.getAsString())
          E.Args.push_back(AS->str());
    } else if (auto CmdStr = Obj->getString("command")) {
      bool WinSyntax = CmdStr->contains('\\') || CmdStr->contains("cl.exe") ||
                       CmdStr->contains("/Fo");
      tokenizeCommandString(*CmdStr, WinSyntax, E.Args);
    }
    if (E.Args.empty()) {
      llvm::errs() << "mts_clang_extractor: entry has empty command/arguments\n";
      return 2;
    }
    RawEntries.push_back(std::move(E));
  }

  // Detect CDB's own repo root if CDB was generated in a sibling checkout/worktree
  std::string NormCdbRoot;
  for (const auto &E : RawEntries) {
    size_t Pos = toLowerAscii(E.File).find("/mt/src/");
    if (Pos != std::string::npos) {
      NormCdbRoot = E.File.substr(0, Pos);
      break;
    }
  }

  // Pre-scan which files have a primary non-test-object entry (e.g. stellaris_mt.dir)
  // so macOS mts_mac_test_objs.dir duplicates are excluded cleanly.
  auto isMacTestVisibilityDuplicate = [](const RawCdbEntry &E) -> bool {
    if (E.Output.find("mts_mac_test_objs.dir") != std::string::npos)
      return true;
    for (const auto &A : E.Args)
      if (A.find("mts_mac_test_objs.dir") != std::string::npos)
        return true;
    return false;
  };

  std::set<std::string> FilesWithPrimaryObj;
  for (const auto &E : RawEntries) {
    if (!isMacTestVisibilityDuplicate(E)) {
      std::string Rel = sanitizeToRepoRel(E.File, NormRepoRoot, NormCdbRoot);
      FilesWithPrimaryObj.insert(toLowerAscii(Rel));
    }
  }

  // Normalize optional `--source` filters
  std::vector<std::string> NormSourceFilters;
  for (const auto &SF : Opts.SourceFilters) {
    std::string Rel = sanitizeToRepoRel(
        makeAbsNormalized(SF, NormRepoRoot), NormRepoRoot, NormCdbRoot);
    NormSourceFilters.push_back(toLowerAscii(Rel));
    NormSourceFilters.push_back(
        toLowerAscii(llvm::sys::path::filename(SF, llvm::sys::path::Style::posix)));
  }

  struct SelectedTu {
    RawCdbEntry Entry;
    std::string RelPath;
    std::string ActualSourcePath;
    std::string Module;
    std::string TargetId;
    std::string Role;
  };

  std::vector<ExcludedEntry> Excluded;
  std::vector<SelectedTu> Selected;
  std::set<std::string> SeenSelectedRelPaths;

  for (const auto &E : RawEntries) {
    std::string Rel = sanitizeToRepoRel(E.File, NormRepoRoot, NormCdbRoot);
    std::string LowRel = toLowerAscii(Rel);
    std::string Ext = toLowerAscii(
        llvm::sys::path::extension(Rel, llvm::sys::path::Style::posix));

    if (LowRel.find("third_party/") != std::string::npos) {
      Excluded.push_back({Rel, "third_party_locked_c"});
      continue;
    }
    if (Ext == ".asm" || Ext == ".s" || Ext == ".masm" ||
        isAssemblerExe(E.Args[0])) {
      Excluded.push_back({Rel, "assembly_tu"});
      continue;
    }
    if (LowRel.rfind("mt/tools/", 0) == 0 || LowRel.rfind("tools/", 0) == 0) {
      Excluded.push_back({Rel, "standalone_tool_tu"});
      continue;
    }
    if (LowRel.rfind("mt/test/", 0) == 0 || LowRel.rfind("test/", 0) == 0 ||
        LowRel.rfind("tests/", 0) == 0) {
      Excluded.push_back({Rel, "unit_test_tu"});
      continue;
    }
    if (isMacTestVisibilityDuplicate(E) &&
        FilesWithPrimaryObj.count(LowRel)) {
      Excluded.push_back({Rel, "duplicate_test_visibility_object"});
      continue;
    }
    if (!SeenSelectedRelPaths.insert(LowRel).second) {
      Excluded.push_back({Rel, "duplicate_compile_command"});
      continue;
    }

    std::string TargetId = classifyTargetIdFromPathAndArgs(Rel, E.Args);
    if (!Opts.TargetFilter.empty() && TargetId != "auto" &&
        TargetId != Opts.TargetFilter) {
      continue;
    }
    if (!NormSourceFilters.empty()) {
      std::string BaseLow = toLowerAscii(
          llvm::sys::path::filename(Rel, llvm::sys::path::Style::posix));
      bool Matched = false;
      for (const auto &F : NormSourceFilters) {
        if (LowRel == F || BaseLow == F) {
          Matched = true;
          break;
        }
      }
      if (!Matched)
        continue;
    }

    std::string Stem =
        llvm::sys::path::stem(Rel, llvm::sys::path::Style::posix).str();
    std::string Role = isCoreInfraStem(Stem) ? "core_infra" : "opt_module";

    // Prefer source file inside `--repo-root` when running across git worktrees
    std::string ActualSrc = E.File;
    if (!NormCdbRoot.empty() && NormCdbRoot != NormRepoRoot &&
        pathStartsWithPrefix(E.File, NormCdbRoot)) {
      std::string Candidate =
          NormRepoRoot + E.File.substr(NormCdbRoot.size());
      if (llvm::sys::fs::exists(Candidate))
        ActualSrc = Candidate;
    }

    Selected.push_back(
        {E, Rel, ActualSrc, Stem, TargetId, Role});
  }

  const std::string ResourceDir = discoverResourceDir(Opts, argv[0]);
  std::vector<TuResult> TuResults;
  TuResults.reserve(Selected.size());
  GlobalReport Report;
  Report.InterfaceModule = Opts.InterfaceModule;
  if (!Report.InterfaceModule.empty() && Selected.size() != 1) {
    llvm::errs() << "--sdk-interface requires exactly one selected TU, got "
                 << Selected.size() << "\n";
    return 2;
  }
  bool AnyTuFailed = false;

  for (const auto &ST : Selected) {
    TuResult TR;
    TR.File = ST.RelPath;
    TR.Module = ST.Module;
    TR.TargetId = ST.TargetId == "auto" ? "win64_v462_9281" : ST.TargetId;
    TR.Role = ST.Role;

    std::vector<std::string> AdaptedArgs = adaptCompileArgs(
        ST.Entry.Args, ResourceDir, NormCdbRoot, NormRepoRoot,
        ST.ActualSourcePath);
    clang::tooling::CompileCommand Cmd(ST.Entry.Directory, ST.ActualSourcePath,
                                       std::move(AdaptedArgs), ST.Entry.Output);
    SingleTuCompDb SingleDb(std::move(Cmd));

    std::vector<std::string> SourceList = {ST.ActualSourcePath};
    clang::tooling::ClangTool Tool(SingleDb, SourceList);
    if (isClDriverExe(ST.Entry.Args[0])) {
      llvm::SmallString<256> VirtHdr(ST.Entry.Directory);
      llvm::sys::path::append(VirtHdr, "__mts_clang_msvc_compat.h");
      Tool.mapVirtualFile(
          VirtHdr,
          "#pragma once\n"
          "#if defined(_MSC_VER) && (defined(_M_X64) || defined(__x86_64__))\n"
          "extern \"C\" __int64 __cdecl _div128(__int64, __int64, __int64, __int64*);\n"
          "extern \"C\" unsigned __int64 __cdecl _udiv128(unsigned __int64, unsigned __int64, unsigned __int64, unsigned __int64*);\n"
          "#endif\n");
    }
    ExtractorDiagConsumer DiagConsumer(TR, NormRepoRoot, NormCdbRoot);
    Tool.setDiagnosticConsumer(&DiagConsumer);

    ExtractorActionFactory Factory(ST.TargetId, ST.Module, ST.Role,
                                   NormRepoRoot, NormCdbRoot, TR, Report);
    int ToolRc = Tool.run(&Factory);

    // Filter out TUs if TargetFilter was set and TargetId was "auto" resolved by ASTContext
    if (!Opts.TargetFilter.empty() && TR.TargetId != Opts.TargetFilter)
      continue;

    if (ToolRc != 0 || TR.ErrorCount > 0 || TR.RecoveryExprCount > 0) {
      TR.Status = "failed";
      AnyTuFailed = true;
    } else {
      TR.Status = "ok";
    }
    TuResults.push_back(std::move(TR));
  }

  finalizeAndSortReport(Report);

  std::string SanitizedCdbPath =
      sanitizeToRepoRel(AbsCdbPath, NormRepoRoot, NormCdbRoot);
  llvm::json::Value JsonRoot = buildJsonReport(
      SanitizedCdbPath, static_cast<int>(RawEntries.size()), Excluded,
      TuResults, Report);
  if (!Report.InterfaceModule.empty()) {
    auto &Root = *JsonRoot.getAsObject();
    AnyTuFailed |= TuResults.empty() || Report.InterfaceFacts.empty() ||
                   !Report.InterfaceErrors.empty();
    Root["sdk_interface_facts"] = std::move(Report.InterfaceFacts);
    Root["sdk_interface_errors"] = std::move(Report.InterfaceErrors);
  }

  std::string WriteErr;
  if (!writeJsonOutputFile(Opts.JsonOutPath, JsonRoot, WriteErr)) {
    llvm::errs() << "mts_clang_extractor: failed to write --json-out: "
                 << WriteErr << "\n";
    return 2;
  }

  return AnyTuFailed ? 2 : 0;
}
