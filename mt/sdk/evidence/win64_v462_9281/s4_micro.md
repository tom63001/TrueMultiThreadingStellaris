# S4 Micro validity calls on win64_v462_9281

Reviewed offline on 2026-12-20. The AMD64 PE32+ image matched this target's
timestamp, image size, preferred base and AdvanceTick anchor. Its SHA-256 was
`acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`.
All locations below are image-relative. The call paths and constructor stores
identify the concrete table variants independently of the plugin's aliases.

## Fleet

At `0x00eb38a3` the game loads the pool at `0x03357ba0`, checks the low
24-bit index against capacity and compares the full handle at object +0x30.
An invalid lookup selects the sentinel at `0x03358130`. The caller loads RCX
with R14 +0x18, reads the address point from [RCX] and at `0x00eb38e4`
calls the qword at address point +0x20. Zero AL skips this fleet.

The insertion path stores the object in the pool, calls the constructor at
`0x003338a1`, writes the handle and repeats this virtual check at `0x003338ef`.
The constructor installs `0x025c4290` at object +0x18 at `0x00d7a918`.
The sentinel initializer calls the same constructor at `0x001fa0d0` and
overrides this address point with `0x0252a080` at `0x001fa0f8`.

## Ship

At `0x002f0054` the game uses pool `0x0335a1c8`, checks the low 24-bit
index, compares the full handle at object +0x18 and falls back to the sentinel
at `0x033587a8`. It loads the address point from [RBX], passes RBX unchanged
in RCX and calls through address point +0x20 at `0x002f0093`. Zero AL skips
insertion in the ship pointer array.

After the constructor call at `0x003241e1`, the insertion path writes the
handle and repeats this check at `0x0032422d`. The final primary table store
at `0x00db5174` selects `0x025c51b8`. The sentinel initializer calls that
constructor at `0x001f1bd0` and replaces the primary address point with
`0x0252c2e8` at `0x001f1be3`. A separate call at `0x002f0140` uses ship
+0x20 and table displacement +0x70. That call remains outside this change.

## Machine contract and limits

Each reviewed address point has an eight-byte pointer at zero-based slot 4.
Both ordinary entries point directly to `0x001c9600` (set AL to one and
return). Both sentinel entries point to `0x0016e4b0` (clear AL and return).
Neither leaf adjusts RCX, uses another argument or writes memory. Only AL is
defined and consumed. These observations support the existing single-receiver
Win64 calls returning a byte. They do not recover original C++ class names or
source-level qualifiers, enumerate other dynamic types, authorize replacement
of the virtual calls by constants, or demonstrate runtime coverage.
