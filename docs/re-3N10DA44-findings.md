# PowerPC MPC5565 Reverse Engineering Notes (`MM8GMFHW503` / `3N10DA44`)

Static PowerPC Book-E (32-bit big-endian) analysis of a 2.0 MB `MM8GMFHW503` (`51886076` / `3N10DA44`, `8GMFA5`) application + calibration image.

## 1. Memory Map & Small-Data Anchors

| Region | Address Range | Contents |
|---|---|---|
| Bootloader (`28_53`) | `0x000000..0x01FFFF` (128 KB) | MPC5565 RCHW + UDS `10 02` / `27 01` / `34` bootloader *(zeroed in OBD/virtual reads; present in Bench/Boot/JTAG full reads)* |
| Application Code | `0x020000..0x12FFFF` (~1.08 MB) | PowerPC 32-bit BE engine control, UDS stack (`10 03`, `22`, `27 05`), monitoring code (`0x1208D0..0x128103`) |
| Unused Flash | `0x130000..0x1AD7FF` | Erased `0xFF` |
| Secondary Code / Tables | `0x1AD800..0x1DFFFF` | Additional code & tables |
| Calibration / Maps | `0x1E0000..0x1FFFFF` (128 KB) | Header + ID block (`0x1F0000`) + 1D/2D calibration maps |
| Internal SRAM | `0x40000000..0x4001FFFF` | Live variables & diagnostic buffers |

- **Boot anchor setup (`0x0220E0`):**
  - `r13 = 0x400095E8` (SDA / RAM base pointer)
  - `r2  = 0x00130108` (SDA2 / constant pool pointer)
- **Map interpolation helpers:**
  - `0x10072C(table_ptr, x, y, width)` — 2D map interpolation
  - `0x08B444(table_ptr, x, y, width)` — 2D map interpolation
  - `0x08B574(axis_ptr, val, len)` — 1D axis lookup
  - `0x08B418(table_ptr, idx)` — 1D curve lookup

## 2. UDS `0x27 05` Extended Session SecurityAccess (CRACKED)

Located in the UDS `0x27` handler (`0x043BA0..0x043F80`) calling `0x04323C` → `0x043198`:
- Sub-functions: `0x05` (RequestSeed) / `0x06` (SendKey), 4-byte seed & 4-byte key.
- Lockout behavior: 2 failed attempts (`0x35 invalidKey`), 3rd attempt sets `0x36 exceededNumberOfAttempts` + delay flag (`0x37 requiredTimeDelayNotExpired`).
- Exact algorithm (implemented in [security.py](../src/open8gmf/security.py)):
  1. `t0 = seed[0] ^ 0xDC`
  2. `t1 = permute_byte(seed[1])` (`0x0430EC`: bit mapping `0→6, 1→4, 2→1, 3→7, 4→2, 5→0, 6→5, 7→3`)
  3. `t2 = ((((seed[2] << 8) | seed[2]) ^ 0xFFFF) >> 2) & 0xFF`
  4. `t3 = seed[3] ^ 0x7A`
  5. `hi16 = crc16_marelli([0xC2, t2, t0])` (`0x043138`: LSB-first CRC16, `init=0xA5A5`, `poly=0x1929`)
  6. `lo16 = crc16_marelli([0x92, t1, t3])`
  7. `key = (hi16 << 16) | lo16`

> **Next target:** Extract the `0x27 01` Programming Session seed/key algorithm from the `28_53` bootloader (`0x000000..0x01FFFF`) once a Bench/Boot/JTAG full read is available.

## 3. Runtime Checksums (Header @ `0x1F0000`)

All header checksums are stored as complementary 16-bit big-endian pairs `(cs, cs ^ 0xFFFF)`:

| Offset | Value (`3N10DA44`) | Algorithm | Code Location |
|---|---|---|---|
| `0x1F0046` / `0x1F0048` | `0x6FAA` / `0x9055` | 16-bit unsigned byte sum of `0x1208D0..0x128103` (`len = 0x7834`) | `0x120B44` / `0x120BF4` → `0x0CB1E0` |
| `0x1F0042` / `0x1F0044` | `0x1EEA` / `0xE115` | 16-bit big-endian word sum of `0x020000..0x1DFFFF` | `0x0863AC` → `0x0CB1F0` |
| `0x1F0016` / `0x1F0018` | `0x2E81` / `0xD17E` | Bootloader integrity checksum (exact range in `28_53` bootloader) | `0x000000..0x01FFFF` |

## 4. UDS `0x22` DID Dispatch Table (`0x04F860..0x0508C0`)

262 entries of 16 bytes each:
```
struct did_entry {
    uint16_t did;          // e.g. 0x1937, 0x18BA, 0xF194
    uint16_t kwp_id_flags; // upper byte = legacy KWP2000 0x21 local ID
    uint32_t access_len;   // top nibble = byte length (1, 2, 4, ...)
    uint32_t ram_or_ptr;   // MPC5565 RAM address (0x4000xxxx) or ROM ptr
    uint32_t handler_fn;   // reader function (0x04B24C for standard RAM reads)
};
```
83 out of 83 live DIDs scanned on our real `3S21DC54` Giulietta matched this exact DID table 100%.
