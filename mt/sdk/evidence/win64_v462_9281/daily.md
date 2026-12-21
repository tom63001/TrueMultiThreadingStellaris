# Daily system-access validity calls on win64_v462_9281

Reviewed offline on 2026-12-21. The AMD64 PE32+ image matched this target's
timestamp (`0x6b12a621`), image size (`0x3a68000`), preferred base
(`0x140000000`) and AdvanceTick anchor (`0x2ee290`). Its SHA-256 was
`acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`. All
locations below are image-relative RVAs. The [only consumer](../../../src/opt_daily.cpp)
uses the [daily validity interface](../../include/mts_sdk/win64_v462_9281/daily.h)
inside `detour_country_sys_access` (hooking `CCountry::UpdateSystemAccessCache`
at `0x823bc0`, `.pdata` `0x823bc0..0x8241fa`, size `0x63a`, 12-byte prologue
`405355565741544155415641`).

## Galactic object primary validity (slot 1)

At `0x823c60..0x823ca9`, the system loop loads the galactic-object pool at
`0x335a398`, masks the low 24-bit index against capacity (`[rdx + 0x20]`),
reads the slot entry from `[rdx + 0x18] + rcx*8 + 8`, compares the full 32-bit
handle at `[r12 + 0x08]`, and falls back to sentinel `0x3359b80` on failure.
At `0x823c9d..0x823ca9` it loads the primary address point from `[r12]`, passes
`r12` unchanged in `RCX` (byte offset `0x00`), calls slot 1 (`[rax + 0x08]`),
and skips the system on `test al, al; je 0x8241c7`.

On this image, the pooled primary address point `0x2595e28` is written at
`0x961a46..0x961a4d` (`mov qword ptr [rcx], rax`), and the sentinel primary
address point `0x2527af8` is written at `0x1fd70c..0x1fd713` (`mov qword ptr
[rbx], rax`). Their slot 1 entries in `.rdata` are `0x2595e30 -> 0x1c9600`
(`b0 01 c3`: `mov al, 1; ret`) and `0x2527b00 -> 0x16e4b0` (`32 c0 c3`:
`xor al, al; ret`). Provenance of pool `0x335a398` and sentinel `0x3359b80`
matches [distmatrix.md](distmatrix.md).

The vanilla function repeats the same primary slot 1 call at `0x823cf2..0x823cfe`
after `vis >= 3` and before `0xc01e70`. Because `opt_daily.cpp` already checks
`galobj_is_valid(sys)` at loop entry (and both leaf targets are pure `AL=0/1`
constants with no side effects), `detour_country_sys_access` invokes it once
per system iteration.

## Fleet secondary validity (slot 4)

Both fleet loops inside `0x823bc0` resolve fleet handles through pool
`0x3357ba0` (checking low 24-bit index against `[pool + 0x20]` and full 32-bit
handle at `[fleet + 0x30]`) with fallback to sentinel `0x3358130`:

- **Call site 1 (`vis >= 3`)**: loop at `0x823d35..0x823e98`; hostile break
  (`call 0x8246d0; test al, al; jne 0x823e9f`) and exhausted sentinel fallback
  (`0x823e98`) converge at `0x823e9f`: `lea rcx, [rbx + 0x18]; mov rax,
  [rcx]; call [rax + 0x20]; jmp 0x8240bb`.
- **Call site 2 (`1 <= vis < 3`, non-hostile owner, `!(has_players && !ai_obs_flag)`)**:
  loop at `0x823f3f..0x8240ae`; relation-type-3 break (`call 0x7d4400; cmp eax,
  3; je 0x8240b1`) and empty/exhausted sentinel fallback (`0x8240ae`) converge
  at `0x8240b1`: `lea rcx, [rbx + 0x18]; mov rax, [rcx]; call [rax + 0x20];
  test al, al; je 0x8240c4; or r15w, 2`.

Both call sites pass `fleet + 0x18` in `RCX`, read the address point from
`[RCX]`, and call slot 4 (`[rax + 0x20]`). On this image, the pooled `+0x18`
address point `0x25c4290` is written at `0xd7a911..0xd7a918` (`mov qword ptr
[rcx + 0x18], rax`), and the sentinel `+0x18` address point `0x252a080` is
written at `0x1fa0f1..0x1fa0f8` (`mov qword ptr [rbx + 0x18], rax`). Their
slot 4 entries in `.rdata` are `0x25c42b0 -> 0x1c9600` (`b0 01 c3`) and
`0x252a0a0 -> 0x16e4b0` (`32 c0 c3`). Provenance of pool `0x3357ba0` and
sentinel `0x3358130` matches [s4_micro.md](s4_micro.md).

## Callers, short-circuits, and limits

In `opt_daily.cpp`, `galobj_is_valid` is called only by
`detour_country_sys_access` (inside the system loop), and `fleet_is_valid` is
called only by `detour_country_sys_access` at the end of the `vis >= 3` and
`1 <= vis < 3` fleet loops (including when `found_fleet == null_fleet`).
`fleet_is_valid` is skipped whenever `!galobj_is_valid(sys)`, `sys_idx` is out
of `[0, dim)`, `!has_sensors`, `vis < 1`, `1 <= vis < 3` with a hostile system
owner, or `1 <= vis < 3` with `has_players && !ai_obs_flag`.

Existing null behavior is preserved verbatim without adding new null checks.
Neither leaf adjusts `RCX`, reads extra arguments, or writes memory; only `AL`
is defined (`0x00` or `0x01`) and consumed. These observations apply solely to
this `win64_v462_9281` binary and do not recover original C++ class names,
enumerate unknown dynamic types, authorize constant folding, or establish live
runtime coverage.
