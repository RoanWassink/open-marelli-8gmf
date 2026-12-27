# Bootloader `28_53` Calibration-Only UDS Flash Protocol (`0x1E0000..0x1FFFFF`)

Reverse-engineered directly from the full 128 KB `28_53` bootloader (`MM8GMFHW503` / `51896767` / `3S21DC54`).

## 1. MPC5565 Flash Block Layout (`0x00FA90..0x00FB60`)

| Block | Address Range | Size | Contents | Touched by Calib Flash? |
|---|---|---|---|---|
| Bootloader | `0x000000..0x01FFFF` | 128 KB (16+48+48+16 KB) | `28_53` bootloader | **NO (never erased)** |
| Application | `0x020000..0x1DFFFF` | 1,792 KB | `3S21DC54` PPC code | **NO (never erased)** |
| **Calibration** | **`0x1E0000..0x1FFFFF`** | **128 KB (single block, mask `0x00000400`)** | **Maps + ID header (`0x1F0000`)** | **YES (standalone block!)** |

Because `0x1E0000..0x1FFFFF` is a single standalone flash block and the bootloader + application are never erased, recovery via `10 02` remains intact even if a calibration write is interrupted.

## 2. UDS 29-bit Calibration-Only Flash Sequence (`18DA10F1` → `18DAF110`)

1. **Enter Programming Session (`10 02`)**:
   - TX: `10 02` → RX: `50 02 00 32 01 F4`
2. **Unlock Programming SecurityAccess (`27 01` / `27 02`)**:
   - TX: `27 01` → RX: `67 01 <4-byte seed>`
   - Compute `key = seed_to_key_2701(seed)` (`0x005278`, Schrage LCG mod `30323`/`30269`)
   - TX: `27 02 <4-byte key>` → RX: `67 02` (sets `0xea = 1`, state `0xb9 = 5`)
3. **Erase Calibration Block (`31 01 FF 00`, 10 bytes — `0x01521C..0x0152CC`)**:
   - TX: `31 01 FF 00 1E 00 00 1F FF FF`
   - Bootloader verifies start == `0x1E0000` (`*(0x280(r31))`) and end == `0x1FFFFF`, erases block `0x00000400`, and transitions state `0xb9 = 0x0A`.
4. **RequestDownload Uncompressed (`34`, `0x01496C..0x014AC0`)**:
   - TX: `34 00 33 1E 00 00 02 00 00` (dataFormatIdentifier=`0x00` uncompressed, ALFID=`0x33` = 3-byte addr + 3-byte len; `0x44` 4+4 is also accepted)
   - Unlike `0x020000` (application), **`0x1E0000` explicitly permits `dataFormatIdentifier = 0x00` (raw uncompressed binary)** (`0x0146DC`).
   - RX: `74 20 0F FF` (`0x014B80..0x014B8C`: 2-byte length format, `maxNumberOfBlockLength = 0x0FFF` = 4,095 bytes total UDS PDU; max payload per `36` call is `0x0FFD` = 4,093 bytes per `0x015FA4..0x015FB0`).
5. **TransferData (`36`, `0x015F68..0x0160DC`) & RequestTransferExit (`37`, `0x0158B8..0x015A2C`)**:
   - Stream the 131,072 bytes (`0x1E0000..0x1FFFFF`) in sequential `36 <seq> <payload>` blocks (`seq = 0x01..0xFF, 0x00..`; e.g., `2048`- or `1024`-byte chunks align cleanly with the internal `0x1000` (4 KB) double-buffered flash writer at `0x014BC0..0x014CF4`).
   - RX: `76 <seq>` (may send `7F 36 78` ResponsePending while programming a 4 KB flash page; supports idempotent retry of `seq - 1`; returns NRC `0x73` on wrong sequence counter).
   - After all 131,072 bytes are sent, send `37` → RX: `77` (flushes any final buffered flash page).
6. **Verify Calibration Integrity & HW/SW Match (`31 01 FF 01`, 12 bytes — `0x01543C..0x01551C`)**:
   - Bootloader cross-checks HW string (`MM8GMFHW503` @ `0x1F004A`, `0x004C40`) and SW string (`3S21DC54` @ `0x1F0026`, `0x004D30`) against EEPROM.
   - TX: `31 01 FF 01 1E 00 00 1F FF FF <cs_hi> <cs_lo>`
   - In 29-bit UDS mode, `0x01D5E8` sets `0x154(r31) = 0xF1` (not `0x01`), so `0x0028C4` computes `sum_u8_16` over the **full inclusive range `0x1E0000..0x1FFFFF`** (`sum(calib_bytes) & 0xFFFF`), compares against `<cs_hi><cs_lo>` stored in `0x104(r31)`, and commits the calibration if equal.
7. **ECU Reset (`11 01`)**:
   - TX: `11 01` → RX: `51 01` (reboots into normal application).

## 3. Header Checksum Verification Proof

Comparing a real running aftermarket-tuned `3S21DC54` 128 KB calibration dump (2,317 modified bytes) against clean factory stock `3S21DC54` confirmed **0 changed bytes in `0x1F0000..0x1F0060`**:
- `0x1F0016 = 0x6054` (unchanged)
- `0x1F0042 = 0x2B19` (covers `0x020000..0x1DFFFF` app code only — unchanged)
- `0x1F0046 = 0x8848` (covers `0x124C7C..0x12C608` monitor code only — unchanged)

## 4. Safety Requirements Before Ever Flashing

- **Battery maintainer connected (`> 12.5 V`)** — never flash at `11.5–11.8 V`.
- **Verified full 128 KB read-only backup** of current calibration saved locally & hashed before erasing.
- **Engine OFF, ignition MAR**, doors closed, headlights/climate OFF.
- **Verify `27 01` → `67 02` unlock read-only first** before attempting any `31 01 FF 00` erase.
