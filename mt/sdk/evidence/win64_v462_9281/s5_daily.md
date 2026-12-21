# S5 Daily validity calls on win64_v462_9281

Reviewed offline on 2026-12-21. The AMD64 PE32+ image matched this target's
timestamp, image size, preferred base and AdvanceTick anchor. Its SHA-256 was
`acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`.
All locations below are image-relative. The [only consumer](../../../src/opt_s5_daily.cpp)
uses the [s5_daily interface](../../include/mts_sdk/win64_v462_9281/s5_daily.h).
Historical ledger mapping: `uses_record=11702` / `4a_record=294` (`galobj_is_valid`),
`uses_record=11706` / `4a_record=295` (`fleet_is_valid`), and
`uses_record=11710` / `4a_record=296` (`country_is_valid`).

## Galactic object (+0x00, slot 1)

This module reuses the primary galactic-object validity contract already proven
for this exact binary in [distmatrix.md](distmatrix.md): pool `0x0335a398`
constructs objects via `0x00961a10` with primary table `0x02595e28` (slot 1 at
`0x02595e30` -> `0x001c9600`, `b0 01 c3`: `mov al, 1; ret`); sentinel `0x03359b80`
is overwritten in `0x001fd690` with `0x02527af8` (slot 1 at `0x02527b00` ->
`0x0016e4b0`, `32 c0 c3`: `xor al, al; ret`).

Within `opt_s5_daily`'s hooked functions, the matching call sites load the
primary vptr at `+0x00`, pass the object pointer unchanged in `RCX`, invoke
`call qword ptr [rax + 0x08]`, and branch on `test al, al`:

- `0x00dd434d..0x00dd4358` inside `0x00dd3e80` (called three times by
  `CShip::CalcRegenAll` at `0x00dd8ee0`).
- `0x007e6f2c..0x007e6f37` inside `CountryGetSysVis` (`0x007e6ef0`).
- `0x007e7422..0x007e742d` inside `0x007e7400` (tail of
  `CountryCanSeeFleetSys` at `0x007e7390`).
- `0x00823c9d..0x00823ca9` and `0x00823cf2..0x00823cfe` inside
  `CountrySysAccess` (`0x00823bc0`, Pass 4).

## Fleet (+0x18, slot 4)

This module reuses the fleet validity contract already proven for this exact
binary in [s4_micro.md](s4_micro.md): pool `0x03357ba0` installs `0x025c4290` at
object `+0x18` (`0x00d7a918`, slot 4 at `0x025c42b0` -> `0x001c9600`, `mov al, 1; ret`);
sentinel `0x03358130` overrides `+0x18` with `0x0252a080` (`0x001fa0f8`, slot 4
at `0x0252a0a0` -> `0x0016e4b0`, `xor al, al; ret`).

Within `opt_s5_daily`'s hooked functions, the matching call sites load `RCX = fleet + 0x18`,
read `[RCX]`, invoke `call qword ptr [rax + 0x20]`, and branch on `test al, al`:

- `CalcMaxHull` (`0x00bbc77e..0x00bbc78a`), `CalcMaxShield`
  (`0x00bbcfbd..0x00bbcfc9`), and `CalcMaxArmor` (`0x00bbd9ef..0x00bbd9fb`),
  all called from `CShip::CalcPower` (`0x00bb4aa0`).
- `0x002fe116..0x002fe128`, the caller guarding `CFleet::DailyUpdateParallel`
  (`0x00d7ee40`).
- `UpdateVisibleFleets` (`0x007e5d90`) at `0x007e5f84..0x007e5f90` and
  `0x007e60c0..0x007e60cc`, plus its callee `0x007e71c0` at
  `0x007e71d4..0x007e71e7`.
- `CountrySysAccess` (`0x00823bc0`, Pass 4) at `0x00823e9f..0x00823ea6`
  (jumping to `test al, al` at `0x008240bb`) and `0x008240b1..0x008240bd`.

## Country (+0x18, slot 1)

This is a separate receiver chain newly verified on `win64_v462_9281`:

- **Pooled construction chain (`0x0335a1e8`)**: Global `0x0335a1e8` has exactly
  two writes in `.text`: `0x002dd157` (init) and `0x0033552d` (teardown). The
  pool is embedded at `gal_mgr + 0x0fd8` (`0x002dd011: lea rbx, [rdi + 0xfd8]`)
  with pool vtable `0x02536ef0` (only `lea` references: `0x002dd021` init and
  `0x00335421` teardown; slot 3 is `0x00334b00`). Chunk allocator `0x00343bb0`
  is the sole user of chunk size `0x00f22000` (`1024 * 0x3c88`) at `0x00343c21`
  and `0x00343c36`. Object constructor `0x007aa0a0` (`.pdata`
  `0x007aa0a0..0x007ab567`) has exactly four callers in `.text` (`0x001fa260`
  sentinel init, `0x003060ba` pool insert path 1, `0x00334d31` pool slot 3,
  and `0x005633e4` a non-pooled embedded member at `[rdi + 0x620]`) and zero
  jumps. Path 1 starts at `0x00305fa8..0x00305fb7` (`gal_mgr + 0x0fd8`) and
  only writes the handle `[rbp + 0x20]` after construction. Path 2 (`0x00334d31`)
  writes `[rbp + 0x20]`, resolves via `0x0335a1e8` / `0x03358118`, and at
  `0x00334d77..0x00334d82` calls `[rdi + 0x18]` slot 1 (`call qword ptr [rax + 8]`)
  and tests `al, al`. Inside `0x007aa0a0`, `[rcx + 0x18]` is written exactly
  once at `0x007aa0eb` with `0x0258c168` (`0x007aa0e4`), with zero later writes
  to `+0x18` and zero unadjusted base-constructor calls on `r14`. The only
  `.text` `lea` references to `0x0258c168` are `0x007aa0e4` (constructor) and
  `0x007aca04` (destructor `0x007ac9e0`). Slot 1 at `0x0258c170` (`.rdata`)
  holds raw `0x1401c9600` (RVA `0x001c9600`, `.text`), bytes `b0 01 c3`
  (`mov al, 1; ret`).
- **Sentinel initialization chain (`0x03358118`)**: Global `0x03358118` has
  exactly one write in `.text`: `0x001fa306`. The CRT initializer pair at
  `.rdata` `0x025317d0` invokes `0x001fa2d0` (allocates guarded `0x3c88` buffer
  and stores `0x03358118`) followed by `0x001fa1f0`. Inside `0x001fa1f0`,
  `0x001fa260` calls `0x007aa0a0` (transiently storing `0x0258c168`), then
  `0x001fa281..0x001fa288` overwrites `[rbx + 0x18]` with `0x02529f00` (while
  also writing `[rbx + 0x00] = 0x02529f38` and `[rbx + 0x08] = 0x02529ef8`),
  and protects the page `PAGE_READONLY` (`r8d = 2`). The only `.text` `lea`
  references to `0x02529f00` are `0x001fa281` (initializer) and `0x0021a6fb`
  (destructor `0x0021a6d0`). Slot 1 at `0x02529f08` (`.rdata`) holds raw
  `0x14016e4b0` (RVA `0x0016e4b0`, `.text`), bytes `32 c0 c3`
  (`xor al, al; ret`).
- **Exhaustive `.rdata` check & subobject offset**: Scanning `.rdata` for the
  shared slot 2 target `0x007b5080` yields exactly `{0x02529f00, 0x0258c168}`.
  Both slot 0 entries (`0x008588c4` and `0x002a00cc`) begin with `sub rcx, 0x18`,
  independently confirming the `+0x18` subobject offset.
- **Short-circuiting fog-of-war caller**: `CountryGetSysVis` (`0x007e6ef0`,
  called by `CountrySysAccess` `0x00823bc0` at `0x00823ce5`, `0x00823ebb`, and
  `0x008240d3`) tests `kGlobalFowOffFlag` (`0x02a431fc`) at
  `0x007e6ef8..0x007e6f05` and jumps past `country + 0x18` slot 1 when non-zero.
  Otherwise it executes `mov rax, [rcx + 0x18]; add rcx, 0x18; call [rax + 8];
  test al, al; je 0x7e6f5e` (`0x007e6f07..0x007e6f14`). `detour_update_visible_fleets`
  and `compute_country_sys_access_from_snap` preserve this exact short-circuit
  order `(fow_off != 0u) || !country_is_valid(country) || ...`.

## Machine contract and limits

All six verified slot entries across the three receiver chains are 8-byte
`.rdata` pointers targeting two `.text` leaves: `0x001c9600` (`mov al, 1; ret`)
and `0x0016e4b0` (`xor al, al; ret`). Neither leaf adjusts `RCX`, reads another
argument, or accesses memory. Only `AL` is defined with canonical `0/1` values.
All other virtual calls in `opt_s5_daily.cpp` (including `BoolVfn0Fn` uses for
ship slot 4 and ship `+0x20` slot 14) remain unchanged outside this domain.
These observations do not recover original C++ class names or source-level
qualifiers, enumerate other dynamic types outside the traced pools/sentinels,
authorize replacing virtual calls with constants, or prove live runtime coverage.
