# Bootloader `28_53` Reverse Engineering Notes (`MM8GMFHW503` / `3S21DC54`)

Static PowerPC Book-E (32-bit big-endian) analysis of the full 128 KB Magneti Marelli `28_53` bootloader (`0x000000..0x01FFFF`) from a full OBD-II flash + 95640 EEPROM dump of `MM8GMFHW503` / `51896767` / `3S21DC54` (`8GMFA9`).

## 1. Bootloader Layout & Anchors

- **Bootloader ID (`0x01FF02`)**: `28_53`
- **Microcontroller tag (`0x004020`)**: `Microp.:MPC5565F`
- **Shadow Flash (`+0x2001D8..+0x2001E3` in 2098176-byte dump)**: `FE ED FA CE CA FE BE EF 55 AA 55 AA` (default uncensored MPC5565 shadow block)
- **Small-data anchors (`0x0021A0`)**: `r13 = 0x4000E1C0`, `r2 = 0x00007FF0`
- **EEPROM config pointer**: `*(0x40000CB4)` (`0x74(0x40000C40)`) maps the 95640 EEPROM header structure (`0x00D0` in EEPROM):
  - `+0x3E`: Hardware string (`MM8GMFHW503`)
  - `+0x4A`: Software string (`3S21DC54   `)
  - `+0x9D`: Protocol/security selector byte = `0x82` on `3S21DC54` (**low nibble = `2`**)
  - `+0x9E`: Option flags = `0x10`

## 2. Bootloader SecurityAccess Algorithms (All 3 Cracked)

### A. UDS `10 02` → `27 01` Programming Session (`0x013660` → `0x005278`)
When entering Programming Session (`10 02`) over 29-bit UDS CAN (`18DA10F1` → `18DAF110`):
- `0x013660` generates a 4-byte seed (`0x0051EC`) and inspects `(*(0x40000CB4) + 0x9D) & 0x0F`:
  - **Low nibble != 0 (`2` on `3S21DC54`)** → calls **`0x005278`** (Fiat/Marelli 16-bit Schrage LCG using `0x0050BC` mod `30323` and `0x0050F0` mod `30269` with constants `0x1759` and `0x1215`).
  - **Low nibble == 0** → calls **`0x005318`** (6-round add/xor/rotate with constants `0x281D4AA3`, `0x10478565`, `0x5AA11AA1`, `0x0512DC1A`; also used by `27 62`/`27 63`).
- Implemented in [`seed_to_key_2701`](../src/open8gmf/security.py) and [`seed_to_key_2701_alt`](../src/open8gmf/security.py).

### B. Magneti Marelli CAN Factory Service Mode (`0x017654` / `0x017E38` / `0x017F6C` → `0x0055EC`)
Right after ECU reset/power-on, `28_53` opens a dedicated 29-bit CAN service channel (this is how OBD-II tools read the **full 2 MB MPC5565 flash + 8 KB 95640 EEPROM** without opening the ECU):
- **CAN IDs** (for EEPROM `+0x9D` low nibble `2`):
  - Tester → ECU: **`0x1E394001`**
  - ECU → Tester: **`0x1E3D4001`**
- **Handshake**:
  1. Tester → `0x1E394001`: `8F 54 62 98 AC DF E2 00`
  2. ECU → `0x1E3D4001`: `F8 EF D5 12 <4-byte seed>`
  3. Tester computes `key = seed_to_key_can_boot(seed)` (`0x0055EC`: 5 rounds with constants `0xA74D2C29`, `0x43370346`, `0x0985C345`, `0xB2C3D4E5`)
  4. Tester → `0x1E394001`: `8E 65 73 BB <4-byte key>`
  5. ECU → `0x1E3D4001`: `E8 11 32 AB <cfg_9d> <cfg_9e> 00 00`

### C. UDS `10 03` → `27 05` Extended Session (`0x005498` in bootloader & `0x043198` in app)
Identical algorithm in both bootloader and application (`seed_to_key_2705`).

## 3. Verified `3S21DC54` Runtime Checksums (100% Bit-Exact)

Verified directly on the clean stock `3S21DC54` (`51896767`) full flash dump:

| Header Offset | Stored Pair | Algorithm & Range (`3S21DC54`) | Result |
|---|---|---|---|
| `0x1F0042` / `0x1F0044` | `0x2B19` / `0xD4E6` | 16-bit BE word sum of `0x020000..0x1E0000` (`0x118160` → `0x05CA08`) | **EXACT MATCH (`0x2B19`)** |
| `0x1F0046` / `0x1F0048` | `0x8848` / `0x77B7` | 16-bit unsigned byte sum of `0x124C7C..0x12C608` (`0x124EF0` → `0x05C9F8`) | **EXACT MATCH (`0x8848`)** |
| `0x1F0016` / `0x1F0018` | `0x6054` / `0x9FAB` | Header complementary pair (range TBD) | Complement valid |

Bootloader `0x004C40` / `0x004D30` also cross-checks HW ID (`MM8GMFHW503` @ `0x1F004A`) and SW ID (`3S21DC54` @ `0x1F0026`) against EEPROM during programming validation.
