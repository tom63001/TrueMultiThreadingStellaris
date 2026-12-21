# Micro validity calls on win64_v462_9281

Reviewed offline on 2026-12-21. The AMD64 PE32+ image matched `target.json`
(`time_date_stamp=0x6b12a621`, `size_of_image=0x03a68000`, `image_base=0x140000000`,
and AdvanceTick anchor at `0x002ee290`). Its SHA-256 was
`acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`.
All locations below are image-relative RVAs. Independent read-only PE64
verification traced each `opt_micro.cpp` hooked function's actual call site in
this binary rather than relying on plugin aliases or other modules.

## Fleet validity (`kFleetValidReceiver` = +0x18, `kFleetValidSlot` = 4 / +0x20)

- **M1 ShipMicroSerial (`0x002f00eb..0x002f0137`, parent `.pdata` `0x002ef750..0x002f0929`)**:
  Resolves handle `[ship + 0xa58]` in pool `0x03357ba0` (checking low 24-bit index
  against capacity `[pool + 0x20]` and full 32-bit handle at `[fleet + 0x30]`),
  falling back to sentinel `0x03358130`. Loads `RCX = fleet + 0x18`, reads vptr
  from `[RCX]`, calls `qword ptr [rax + 0x20]` (slot 4), and skips on `test al, al; je 0x2f017f`.
- **M4 Phase 4 (`0x002efbf2..0x002efc42`, parent `.pdata` `0x002ef750..0x002f0929`)**:
  Resolves fleet handle from `kStaticFleetHandleArr` using the same pool
  `0x03357ba0`, handle `+0x30`, and sentinel `0x03358130`. Loads
  `RCX = fleet + 0x18`, calls `qword ptr [rax + 0x20]` (slot 4), and skips on
  `test al, al; je 0x2efe97`.
- **Vtable provenance**: Pool global `0x03357ba0` has only two RIP writes in
  `.text` (`0x002dd3d7`, `0x0033409d`); sentinel global `0x03358130` has only one
  plain `mov [rip], r64` write in `.text` (`0x001fa1a6`, clearing it). Constructor `0x00d7a8d0` (`.pdata`
  `0x00d7a8d0..0x00d7af3d`, sole callers `0x001fa0d0`, `0x003068ca`, `0x003338a1`)
  is the sole `lea` reference to `0x025c4290` (`0x00d7a911`, stored to `[rcx + 0x18]`).
  Sentinel init `0x001fa0d0` calls `0x00d7a8d0` then overrides `[rbx + 0x18]`
  with `0x0252a080` at `0x001fa0f1`. Slot 4 of `0x025c4290` points to `0x001c9600`
  (`b0 01 c3`, `mov al, 1; ret`); slot 4 of `0x0252a080` points to `0x0016e4b0`
  (`32 c0 c3`, `xor al, al; ret`). Consistent with `s4_micro.md`.

## Ship validity (`kShipValidReceiver` = +0x00, `kShipValidSlot` = 4 / +0x20)

- **M5 ShipAura_Phase1_Body (`0x00eb4eeb..0x00eb4f30`, `.pdata` `0x00eb4910..0x00eb522c`)**:
  Resolves handle from `[sys + 0x1280]` in pool `0x0335a1c8` (full handle at
  `[ship + 0x18]`), falling back to sentinel `0x033587a8`. Loads primary vptr
  from `[r12]`, passes `RCX = r12` (offset `0x00`), calls `qword ptr [rax + 0x20]`
  (slot 4), and skips on `test al, al; je 0xeb519b`.
- **Static ship array builder (`0x002f0054..0x002f0098`)**: Uses the same pool
  `0x0335a1c8`, sentinel `0x033587a8`, offset `0x00`, and slot 4 (`+0x20`) before
  pushing ships into `kStaticShipPtrArr` (`0x02a357f8`).
- **Vtable provenance**: Pool global `0x0335a1c8` has only two RIP writes in
  `.text` (`0x002deac5`, `0x003249e1`); sentinel `0x033587a8` has only one
  plain `mov [rip], r64` write in `.text` (`0x001f1c96`, clearing it). Constructor `0x00db5110` (`.pdata`
  `0x00db5110..0x00db5782`, sole callers `0x001f1bd0`, `0x003241e1`, `0x0034d0de`)
  is the sole `lea` reference to `0x025c51b8` (`0x00db516d`, stored to `[rdi]`).
  Sentinel init `0x001f1bd0` calls `0x00db5110`, overrides `[rbx]` with
  `0x0252c2e8` at `0x001f1bdc`, and protects the page read-only (`r8d = 2`).
  Slot 4 of `0x025c51b8` points to `0x001c9600` (`mov al, 1; ret`); slot 4 of
  `0x0252c2e8` points to `0x0016e4b0` (`xor al, al; ret`). Consistent with `s4_micro.md`.

## Galactic object validity (`kGalObjValidReceiver` = +0x00, `kGalObjValidSlot` = 1 / +0x08)

- **M5 FleetMove_SerialPost (`0x00f581e6..0x00f581fa`, `.pdata` `0x00f58190..0x00f5837d`)**:
  Calls `0x003e1d40` (`CoordGetGalacticObject`), which resolves `[coord + 0x20]`
  in pool `0x0335a398` (full handle at `[gal + 0x08]`) or returns sentinel
  `0x03359b80`. Loads primary vptr from `[rax]`, passes `RCX = rax` (offset `0x00`),
  calls `qword ptr [rdx + 0x08]` (slot 1), and branches on `test al, al; jne 0xf58275`.
- **M5 ShipAura_Phase1_Body (`0x00eb4e22..0x00eb4e6c`, `.pdata` `0x00eb4910..0x00eb522c`)**:
  Resolves `[coord + 0x20]` in pool `0x0335a398` (handle `+0x08`) or sentinel
  `0x03359b80`. Loads primary vptr from `[rbx]`, passes `RCX = rbx` (offset `0x00`),
  calls `qword ptr [rax + 0x08]` (slot 1), and returns early on `test al, al; je 0xeb51b6`.
- **Vtable provenance**: Scanning `.rdata` for shared slot 2 target `0x00964b20`
  yields exactly `{0x02527af8, 0x02595e28}`. Slot 1 of `0x02595e28` points to
  `0x001c9600` (`mov al, 1; ret`); slot 1 of `0x02527af8` points to `0x0016e4b0`
  (`xor al, al; ret`). Consistent with `distmatrix.md`.

## Machine contract, concurrency, and exclusions

- All three migrated calls pass a single subobject pointer in `RCX`, read an
  8-byte entry from that subobject's address point, and invoke a 3-byte leaf
  that neither reads extra arguments nor writes memory and defines canonical
  `0x00` / `0x01` in `AL`. The plugin preserves existing null behavior (no added
  null checks) and compares the returned byte with `!= 0`.
- `call_fleet_is_valid` executes on worker threads in M1 (`m1_worker_scan`,
  read-only leaf call) and on the main thread in M4 Phase 4. `call_ship_is_valid`
  and `call_gal_obj_is_valid` execute in `detour_ship_aura_phase1` (and
  `call_gal_obj_is_valid` in `detour_fleet_move_serial_post`).
- **Excluded / not migrated**:
  - `call_ship_is_alive` (`ship + 0x20`, slot 14 / `+0x70`, `0x00dc9b50` with nested
    indirect call `[ship + 0x40]` slot 97 / `+0x308` -> `0x00dd1bc0`) remains on
    `VtableBoolFn` in `opt_micro.cpp` pending separate review of the nested
    indirect dispatch and concurrent `ship + 0x510` / `ship + 0xb00` access invariants.
  - `fleet + 0x38` slot 1 (`VtablePtrFn`, `opt_micro.cpp:1519`) is outside this domain.
- This offline review does not prove live-game coverage or authorize reuse on
  other builds.
