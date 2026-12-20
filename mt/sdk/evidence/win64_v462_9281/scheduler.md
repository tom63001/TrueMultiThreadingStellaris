# GetCpuCount on win64_v462_9281

Reviewed offline on 2026-12-20. The AMD64 PE32+ image matched the timestamp,
image size, image base and AdvanceTick anchor in this target's `target.json`.
Its SHA-256 was `acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`.

The direct call at image offset `0x01d02ae6` leads to a function entry in
`.pdata`. The caller saves its own thread setting in EBX. A setting of -1
selects a 32-bit count minus one. Otherwise the upper clamp at `0x01d02b01`
compares EBX with EAX. Two more calls at `0x00fdb7d9` and `0x00fdb7de` reach
the same entry back to back without setting up fresh arguments.

The callee passes its own stack object in RCX to its first two helpers.
It consumes no incoming register or stack argument and writes no caller
return buffer. It compares a local DWORD with half the processor count
from a helper that calls KERNEL32!GetNativeSystemInfo. A logical right shift
and unsigned conditional moves select the count and enforce a floor of four.
The final result moves from EBX to EAX before the epilogue.

These observations support a no-argument Win64 call returning an unsigned
32-bit scalar. They establish the machine interface on this image only.
They do not establish the original source spelling, all indirect callers
or runtime execution of a detour.
