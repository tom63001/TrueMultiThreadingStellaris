# win64_v314_b9c5 galactic distance coordinates

The reviewed Stellaris executable has SHA-256 `596d17ae75fa7a187a07a3cfa83c38515814e144405afc307656e0c440bb11c3`. The [only consumer](../../../src/v314/opt_v314_distmatrix.cpp) uses the [coordinate interface](../../include/mts_sdk/win64_v314_b9c5/distmatrix.h) while building the validated graph on the calling thread.

The original heuristic sets RCX to the star's secondary interface at byte offset 40 at RVA 0x84760a. Both indirect getter calls at 0x847613 and 0x847620 load slot 0 (byte displacement 0) of that interface. The first result is saved from RAX to RBX. Instructions at 0x84762d through 0x847658 convert the signed 64-bit Y and X fields at byte offsets 16 and 8 from the returned pointers. There is one pointer argument and no return buffer. The const-qualified byte pointer describes only the read access used here. The caller retains no game pointer for its parallel workers.

Single precision constants loaded at 0x847622 and 0x84766b are 100000 and 90000. The preflight bounds the heuristic for all targets, without using an in-memory copy of the engine's heuristic table. This review covers this binary and this getter only. Recheck the slot, receiver, returned layout and coefficients on other builds.

## Primary object validity check (467-471)

Independently reproduced on the same `win64_v314_b9c5` executable (SHA-256 `596d17ae75fa7a187a07a3cfa83c38515814e144405afc307656e0c440bb11c3`, `TimeDateStamp 0x67e6baf7`, `SizeOfImage 0x03011000`, `ImageBase 0x140000000`, anchor `0x165e10: 48895c241055565741544155`) via `local_docs/phase4/4c/win64_v314_b9c5/inspect_b9c5.py`.

At call site `0x846020..0x846087`, pool global `0x2c11860` is indexed by `handle & 0xffffff` against capacity `[rdx+0x20]`, reading `*(slots + idx*16 + 8)` and comparing full handle `[rbx+8]`. Lookup failure selects sentinel global `0x2af1f30` at `0x84605a`. The dispatch at `0x846061..0x84606c` loads the primary vptr at `[rbx+0x00]`, sets `RCX = rbx` (receiver byte offset `0x00`), calls slot 1 (`[rax+0x08]`) at `0x846067`, and branches to `0x84607f` on `test al, al; je`.

Both dynamic-type provenance chains trace to final primary vptr writes:

- **Pooled objects (`0x2c11860`)**: Global `0x2c11860` is initialized at `0x6b9940..0x6b9a82` (`lea rbx, [rdi+0x118]`, pool vtable `0x1edf968`, whose slot 3 at `0x1edf980` is `0x6ce050`). Scanning all direct `E8` calls and `E9` jumps to base constructor `0x592bb0` (`.pdata 0x592bb0..0x5934a6`) finds exactly three calls (`0x10aa40`, `0x17ccc1`, `0x6ce281`) and zero jumps. Pool insertion path 1 (`0x17cbb0`, 5 callers `0x678a11`, `0x74a913`, `0x7595c2`, `0xc063e9`, `0x145cc0d`; none overwrite `[rax]`) and path 2 (`0x6ce050`, pool vtable slot 3, immediately followed by lookup and slot-1 call at `0x6ce2cd`) both call `0x592bb0`, which writes primary vptr `0x1ed3578` at `0x592bee` and secondary `+0x28` vptr `0x1ed34e8` at `0x592c0e` (the later `mov [rcx], rax` at `0x592ec5` targets member subobject `[rdi+0x310]`). The only `.text` `LEA` references to `0x1ed3578` are constructor `0x592be7` and destructor `0x59353a`.
- **Sentinel object (`0x2af1f30`)**: Startup registration at `0xeda49`/`0xeda57` wires allocator `0x10aab0` (stores box global `0x2af1f38` and object pointer `0x2af1f30`) and initializer `0x10a9e0`. Initializer `0x10a9e0` calls base constructor `0x592bb0` at `0x10aa40` (transitional base primary vptr `0x1ed3578` explicitly excluded) and overwrites the final primary vptr at `0x10aa53` with `0x1e85288` (and secondary `+0x28` vptr at `0x10aa73` with `0x1e85260`). The only `.text` `LEA` references to `0x1e85288` are `0x10aa4c` and destructor `0x11f676`.

Both slot-1 entries are 8-byte pointers in `.rdata` targeting direct `.text` functions with no thunk adjustment:

- Pooled primary `0x1ed3578`, slot 1 (`+0x08`, entry `0x1ed3580`, raw `f0540e4001000000`) -> `0x1400e54f0` (RVA `0xe54f0`): `b0 01 c3` (`mov al, 1; ret`).
- Sentinel primary `0x1e85288`, slot 1 (`+0x08`, entry `0x1e85290`, raw `a0540e4001000000`) -> `0x1400e54a0` (RVA `0xe54a0`): `32 c0 c3` (`xor al, al; ret`).

Neither callee reads any extra parameter or memory, neither writes memory, and each has a single return path. Only `AL` is defined (`RAX[63:8]` is untouched) and `AL` is strictly canonical (`0x01` / `0x00`), so the Win64 `bool (__fastcall*)(const void*)` prototype is sound for both reviewed implementations (and matches the `test al, al` check at `0x84606a`). Contrast with the coordinate getter documented above: coordinate reads use the secondary interface at byte offset `0x28`, slot `0` (pooled `0x1ed34e8` and sentinel `0x1e85260`, both raw `007f144001000000` -> `0x147f00: lea rax, [rcx+0x1a8]; ret`), whereas validity uses the primary interface at byte offset `0x00`, slot `1`. This review covers only `win64_v314_b9c5` and these two implementations.
