# Hardware-Verified Recon: Magneti Marelli IAW 8GMF (`MM8GMFHW503` / `3S21DC54`)

Captured over OBD-II (29-bit 500 kbps CAN, OBDLink SX STN1130) on an **Alfa Romeo Giulietta 1.4 MultiAir 170 hp (Euro 5, engine `940A2000`)**, ignition MAR, engine OFF.

## 1. ECU Identification

| Field | UDS DID / Mode | Value |
|---|---|---|
| Hardware Number | `0x22 F192` | `MM8GMFHW503` (HW rev `00`) |
| MCU | — | Freescale PowerPC **MPC5565** (2.0 MB internal flash) |
| Fiat/Alfa Spare Part | `0x22 F187` | `51896767` |
| Software / Cal ID | `0x22 F194` / `09 04` | `3S21DC54` (`SD_3S21` app, `_DC854` calib) |
| Bootloader SW ID | `0x22 F180` | `28_53` (`01 01 32 38 5F 35 33 20 20 20 82 10 00 02`, date `2010-07-20`) |
| Type / Homologation | `0x22 F196` | `8GMFA9` |
| ISO Code | `0x22 F1A5` | `7A 07 1F 8A 7F` |
| Physical CAN TX / RX | ISO 15765-4 29-bit | TX `18DA10F1` → RX `18DAF110` |

## 2. UDS Sessions, SecurityAccess & Flash Capabilities

| Service / Session | Request | Response | Meaning |
|---|---|---|---|
| Default Session | `10 01` | `50 01 00 32 01 F4` | Supported (`P2=50ms`, `P2*=5000ms`) |
| Extended Diagnostic | `10 03` | `50 03 00 32 01 F4` | Supported |
| Programming Session (Bootloader) | `10 02` | `50 02 00 32 01 F4` | **OPEN over OBD-II!** |
| ECU Hard Reset (exit bootloader) | `11 01` | `51 01` | **Cleanly exits `10 02` back to app** |
| SecurityAccess (Extended) | `27 05` | `67 05 <4-byte seed>` | **Supported** (4-byte seed; repeat request returns `0x24` until key/reset) |
| SecurityAccess (Programming) | `27 01` | `67 01 <4-byte seed>` | **Supported** (4-byte seed, e.g. `17 82 E8 88`) |
| `0x31` RoutineControl (Extended) | `31` | `7F 31 13` | Supported |
| `0x34` RequestDownload (Extended) | `34` | `7F 34 7F` | Supported in Programming Session only |
| `0x34` RequestDownload (Programming) | `34` | `7F 34 13` | **OPEN in `10 02`!** |
| `0x23` ReadMemoryByAddress | `23 ...` | `7F 23 11` | Not supported in stock app or bootloader |
| `0x35` RequestUpload | `35` | `7F 35 11` | Not supported in stock app or bootloader |
| `0x3D` WriteMemoryByAddress | `3D` | `7F 3D 11` | Not supported |
| `0x1A` KWP Identification | `1A 80` | `7F 1A 11` | Not supported |

### Key Takeaway for Open-Source OBD-II Read/Write
The stock `28_53` bootloader **natively accepts OBD-II Programming Session (`10 02`), `27 01` 4-byte SecurityAccess, and `34` RequestDownload** (and cleanly exits via `11 01`), while `0x23`/`0x35` are disabled. Just like **Nisprog** (Nissan) and commercial 8GMF OBD flashers:
1. Reverse-engineering a full 2.0 MB `MM8GMFHW503` / `51896767` / `3S21DC54` binary (MPC5565 PowerPC) gives us:
   - The exact **`27 01`** (and `27 05`) 4-byte seed-to-key algorithm from the `28_53` bootloader,
   - The exact **flash checksum algorithm**,
   - The exact **flash/RAM download sequence** (`34`/`36`/`37`/`31`) — including whether a small PowerPC RAM reader applet can be uploaded via `34` to dump the ECU's current flash over OBD-II,
   - The complete **UDS `0x22` live DID table** (mapping all 83+ live DIDs discovered below) and **calibration maps** (`r2` pointer).

## 3. Discovered Live UDS `0x22` DIDs (83 hits in `1000..1060`, `1880..1970`, `2000..2040`)

Captured at ignition MAR, engine OFF (0 RPM, 14 °C coolant, 101 kPa baro, 11.5 V):

- **Core / Status (`0x10xx`)**: `0x1000` (2B), `0x1002` (2B), `0x1003` (2B: `0x0036` = 54 → 14 °C coolant!), `0x1004` (2B: `0x0B82`), `0x1008` (4B: odometer), `0x1009` (2B)
- **4-cylinder banks (`0x1891..0x1894`, `0x18A2..0x18A6`, `0x1966..0x196B`)**: all `0x0000` at 0 RPM — prime candidates for per-cylinder knock retard / ignition correction / misfire counters!
- **Engine / Turbo / MultiAir (`0x18xx..0x19xx`)**: `0x189A`, `0x18A0`, `0x18A7` (`0x8000`), `0x18A8`, `0x18AB` (`0x8000`), `0x18AC..0x18AE`, `0x18B1`, `0x18BA` (EGT), `0x18BC`, `0x18E0`, `0x18ED`, `0x18EF` (`971`), `0x1909`, `0x1910`, `0x1911`, `0x191D..0x1921`, `0x1923..0x192B`, `0x192D..0x192F`, `0x1931`, `0x1934..0x1938` (`0x1937 = 1009` mbar ≈ baro/MAP!), `0x1942`, `0x194C`, `0x194D`, `0x194F`, `0x1956` (`1014` mbar ≈ pressure!), `0x1957` (`967`), `0x195E`, `0x1965`
- **Counters / Service (`0x20xx`)**: `0x2000..0x200C`, `0x200F`, `0x2010`
