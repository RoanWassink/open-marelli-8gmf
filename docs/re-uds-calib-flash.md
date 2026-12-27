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
3. **Write Calibration Fingerprint (`2E F1 85`, 16 bytes — `0x014234..0x0142FC`, table `0x01EAE0`)**:
   - **Mandatory before Erase (`0x01531C` checks `0x229 != 0`, otherwise NRC `0x24`!)**
   - TX: `2E F1 85 <13-byte fingerprint>` (factory format: `01` + 9-byte ASCII shop ID + 3-byte BCD `YY MM DD`, e.g. `01 4F 50 45 4E 38 47 4D 46 20 26 12 27`)
   - RX: `6E F1 85` (sets `0x229 = 1`, state `0xb9 = 5`)
4. **Erase Calibration Block (`31 01 FF 00`, 10 bytes — `0x01521C..0x01540C`, states `0x06 -> 0x07 -> 0x09 -> 0x0A`)**:
   - TX: `31 01 FF 00 1E 00 00 1F FF FF`
   - Bootloader verifies `0xea == 1`, `0x229 == 1`, `0xb6 != 0`, start == `0x1E0000`, end == `0x1FFFFF`. Saves fingerprint to EEPROM (`state 0x06`), erases MPC5565 block `0x13` (`0x1E0000..0x1FFFFF`, `state 0x09`), emits `7F 31 78` ResponsePending while busy, then returns `71 01 FF 00` (`0xb9 = 0x0A`).
5. **RequestDownload Uncompressed (`34`, `0x01496C..0x014BB0`)**:
   - TX: `34 00 33 1E 00 00 02 00 00` (dataFormatIdentifier=`0x00` uncompressed, ALFID=`0x33` = 3-byte addr + 3-byte len; `0x44` 4+4 is also accepted)
   - Unlike `0x020000` (application), **`0x1E0000` explicitly permits `dataFormatIdentifier = 0x00` (raw uncompressed binary)** (`0x0146DC`).
   - RX: `74 20 0F FF` (`0x014B80..0x014B8C`: 2-byte length format, `maxNumberOfBlockLength = 0x0FFF` = 4,095 bytes total UDS PDU; max payload per `36` call is `0x0FFD` = 4,093 bytes per `0x015FA4..0x015FB0`).
6. **TransferData (`36`, `0x015F68..0x0160DC`) & RequestTransferExit (`37`, `0x0158B8..0x015A2C`)**:
   - Stream the 131,072 bytes (`0x1E0000..0x1FFFFF`) in sequential `36 <seq> <payload>` blocks (`seq = 0x01..0xFF, 0x00..`; e.g., `256`-byte chunks fit cleanly inside STN1130's 2 KB UART buffer and align `16 × 256 = 4096` with the internal `0x1000` double-buffered flash writer at `0x014BC0..0x014CF4`).
   - RX: `76 <seq>` (may send `7F 36 78` ResponsePending while programming a 4 KB flash page; supports idempotent retry of `seq - 1`; returns NRC `0x73` on wrong sequence counter).
   - After all 131,072 bytes are sent, send `37` → RX: `77` (`0xb9 = 0x10`, flushes any final buffered flash page).
7. **Start & Commit Calibration Checksum (`31 01 FF 01` + `31 03 FF 01` — `0x01543C..0x015680`, state `0x12 @ 0x002BA4`)**:
   - TX: `31 01 FF 01 1E 00 00 1F FF FF <cs_hi> <cs_lo>` (12 bytes)
   - Bootloader cross-checks HW string (`MM8GMFHW503` @ `0x1F004A`, `0x004C40`) and SW string (`3S21DC54` @ `0x1F0026`, `0x004D30`) against EEPROM, stores `<cs_hi><cs_lo>` in `0x104(r31)`, sets `0xb9 = 0x11`, and returns `71 01 FF 01`.
   - **Mandatory commit step**: TX: `31 03 FF 01` (4 bytes: RequestRoutineResults). Bootloader transitions `0xb9 = 0x11 -> 0x12`, sends `7F 31 78`, runs `0x0028C4` (`sum_u8_16` over the full inclusive range `0x1E0000..0x1FFFFF` since `0x154 = 0xF1`), verifies `computed == expected` and `remaining == 0`, marks calibration valid in EEPROM (`0x4a38(2, 1)`, `+0x89 = 0xFF`), transitions `0xb9 = 0x14`, and returns **`71 03 FF 01`** (or NRC `0x72` on mismatch).
8. **ECU Reset (`11 01`)**:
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
