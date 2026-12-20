# win64_v462_9281 galactic distance coordinates

The reviewed Stellaris executable has SHA-256 `acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`. The [only consumer](../../../src/opt_distmatrix.cpp) uses the [coordinate interface](../../include/mts_sdk/win64_v462_9281/distmatrix.h) while building the validated graph on the calling thread.

The original heuristic sets RCX to the star's secondary interface at byte offset 40 at RVA 0xb5179a. Both indirect getter calls at 0xb517a3 and 0xb517b1 load slot 1 (byte displacement 8) of that interface. The first result is saved from RAX to RBX. Instructions at 0xb517bf through 0xb517ea convert the signed 64-bit Y and X fields at byte offsets 16 and 8 from the returned pointers. There is one pointer argument and no return buffer. The const-qualified byte pointer describes only the read access used here. The caller retains no game pointer for its parallel workers.

Single precision constants loaded at 0xb517b4 and 0xb517fd are 100000 and 90000. The preflight bounds the heuristic for all targets, without using an in-memory copy of the engine's heuristic table. This review covers this binary and this getter only. Recheck the slot, receiver, returned layout and coefficients on other builds.
