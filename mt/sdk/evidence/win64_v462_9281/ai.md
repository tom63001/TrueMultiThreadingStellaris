# AI thread state on win64_v462_9281

On 2026-12-20 the read-only inspection matched the PE32+ AMD64 image to
`mt/abi/win64/v462_9281/target.json` by timestamp, image size, preferred
base and anchor bytes. The file SHA-256 was
`acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38`.
Instruction addresses below are image-relative.

The TLS directory at `0x027a4a00` has an AddressOfIndex pointing to the
index variable at `0x0334f560` and a raw template of `0x106b8` bytes with
no zero-fill. Both fields below fit within that template.

* `mts::sdk::win64_v462_9281::ai::kTlsMainThreadInitFlag` in
  `mt/sdk/include/mts_sdk/win64_v462_9281/ai.h` is the offset of a 32-bit
  word. At `0x01cefb10..0x01cefb2c` the game reads GS:[0x58], loads the
  first block pointer, reads the dword at block + 0x10630 and tests bit 0.
* `mts::sdk::win64_v462_9281::ai::kTlsIsMainThreadByte` in the same header
  is the offset of one byte. Both return paths at `0x01cefb3a` and
  `0x01cefb5a` compute block + 0x10638. The caller at `0x00c9a97f` calls
  this helper and compares the byte at RAX + 0x10 to zero at `0x00c9a984`,
  giving block + 0x10648. A zero byte skips this rendering branch.

These observations support only the relative field locations and read
widths used by `mts::is_interactive_midtick_main_thread` in
`mt/src/opt_ai.cpp`. In this game helper slot zero is accessed directly.
The plugin reads the runtime index, checks the array and block, and returns
false if bit 0 is clear. The game helper initializes on demand and clears
the status byte at `0x01cefb46`. The plugin does no such initialization.
The on-disk index address cannot establish the runtime slot value, thread
ownership, or live branch coverage. This evidence does not authorize
changing the index lookup, initialization, opinion cache writes or call ABI.
