# win64_v314_b9c5 galactic distance coordinates

The reviewed Stellaris executable has SHA-256 `596d17ae75fa7a187a07a3cfa83c38515814e144405afc307656e0c440bb11c3`. The [only consumer](../../../src/v314/opt_v314_distmatrix.cpp) uses the [coordinate interface](../../include/mts_sdk/win64_v314_b9c5/distmatrix.h) while building the validated graph on the calling thread.

The original heuristic sets RCX to the star's secondary interface at byte offset 40 at RVA 0x84760a. Both indirect getter calls at 0x847613 and 0x847620 load slot 0 (byte displacement 0) of that interface. The first result is saved from RAX to RBX. Instructions at 0x84762d through 0x847658 convert the signed 64-bit Y and X fields at byte offsets 16 and 8 from the returned pointers. There is one pointer argument and no return buffer. The const-qualified byte pointer describes only the read access used here. The caller retains no game pointer for its parallel workers.

Single precision constants loaded at 0x847622 and 0x84766b are 100000 and 90000. The preflight bounds the heuristic for all targets, without using an in-memory copy of the engine's heuristic table. This review covers this binary and this getter only. Recheck the slot, receiver, returned layout and coefficients on other builds.
