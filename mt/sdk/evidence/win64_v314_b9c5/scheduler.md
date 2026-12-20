# GetCpuCount on win64_v314_b9c5

Reviewed offline on 2026-12-20. The AMD64 PE32+ image matched the timestamp,
image size, image base and AdvanceTick anchor in this target's `target.json`.
Its SHA-256 was `596d17ae75fa7a187a07a3cfa83c38515814e144405afc307656e0c440bb11c3`.

The direct call at image offset `0x01774484` follows only a stack reservation.
It targets a function entry in `.pdata`. The caller tests EAX for zero and
uses unsigned comparisons against 4 and 32 before subtracting one. The call
at `0x01781feb` also yields an EAX value subject to unsigned bounds. Calls
at `0x008460f1` and `0x018f24b6` use a 32-bit zero test and DWORD stores.
All four calls resolve to the same entry.

The callee reserves stack space and passes a local SYSTEM_INFO at RSP+0x20
in RCX to KERNEL32!GetNativeSystemInfo, resolved through the import table.
It loads the DWORD at RSP+0x40 (dwNumberOfProcessors) into EAX, restores
the stack and returns. No incoming register or stack argument is consumed
and no caller return buffer is written.

These observations support a no-argument Win64 call returning an unsigned
32-bit scalar. They establish the machine interface on this image only.
They do not establish the original source spelling, all indirect callers
or runtime execution of a detour.
