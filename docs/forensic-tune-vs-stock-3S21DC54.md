# Forensic Tune Analysis (`MM8GMFHW503` / `3S21DC54` — Stock vs. Aftermarket)

Byte-for-byte comparison of a real 128 KB OBD-II CCP calibration dump (`0x1E0000..0x1FFFFF`, 131,072 bytes, 0 retries) against factory stock `3S21DC54` (`51896767`), cross-referenced with PowerPC `3S21DC54` map callers and live 79 Hz telemetry logs.

> **Updated:** the functions below now follow the decompiled code, see [re-boost-torque-ignition-3S21DC54.md](re-boost-torque-ignition-3S21DC54.md). Several earlier labels were wrong.

## Summary of All 14 Modified Zones (2,317 / 131,072 bytes)

| Zone | Address Range | Map / Function | Stock `3S21DC54` | Aftermarket Tune | Impact |
|---|---|---|---|---|---|
| 1 | `0x1E4FB4..0x1E4FD3` | Substitute boost pressure by air flow (`0x082DF4`, sensor fault) | `17203..27476` | `17203..28881` (`+165..+1749`) | Used when the boost sensor has a fault |
| 2 | `0x1E50CC..0x1E50F3` | **20-pt RPM axis**, shared by boost limits, lambda and ignition | `500..2200, 2700, 3000, 3300..6600` | `500..2250, 2500, 3000, 3500..6500` | Also shifts the untouched ignition and lambda maps |
| 3–5 | `0x1E62FE`, `0x1E652E`, `0x1E6B66`, `0x1E6DA8` | **4× Target Lambda (14×20, `X/1024`)**, petrol | Smooth `0.93 → 0.88 → 0.83 → 0.79` | Cliff **`0.93 → 0.76 → 0.76 → 0.76`** | Causes `-25%..-31%` STFT plunge on spool-up |
| 6 | `0x1EAACA`, `0x1EACCA` | **2× Dynamic pedal map (16×16, `X/16` Nm)** | Top 4 cols `333..346` | `+10..+20` (`343..366`) | Little or none: at 70-100 % pedal the boost limit already decides |
| 7 | `0x1F29BA`, `0x1F2B7A` | **2× Manifold pressure setpoint per filling (16×14, mbar)**, petrol / CNG | Low-load rows `300 / 480 / 700` | Blanket **+25%** even at low load (`375 / 600 / 875`) | More boost at part load without more torque |
| 8 | `0x1F33C8` | **Cruise control**: acceleration per gear (7×8) and maximum torque (8) | `1638..2458` / `3200` | Flattened to **`4049`** (`+147%`) / **`5760`** | Affects cruise control only |
| 9a | `0x1F6168` | **14×16 reference pressure (mbar)** | `1596..2448 mbar` | `1691..2594 mbar` | No direct effect on boost |
| 9b | `0x1F6360..0x1F65DF` | **ALL 16 boost limit curves (16×20, mbar)** | Petrol Normal (`2250–2400`) and Dynamic (`2300–2500`), each with a second curve for early-closing valves; the rest is CNG or unused | **All 16 overwritten with identical `2550–2650 mbar` wall from 2000 rpm!** | **Same pressure in both valve modes, so torque steps 6-13 % at a mode change; likely cause of the throttle closures** |
| 10 | `0x1F6808..0x1F685F` | **Compressor map**: surge flow, flow axis, maximum flow (44 words) | `735..4800` | Blanket **`×1.15` (+15%)** (`845..5520`) | Tells the ECU the turbo is 15 % larger than it is |
| 11 | `0x1F6B62..0x1F6B65` | **Maximum compressor speed** (2 words, ×8 rpm) | `27500 / 28750` | **`37500 / 37500`** | **Turbo overspeed protection effectively off** (220,000 → 300,000 rpm) |
| 12 | `0x1F7BF6..0x1F7C1D` | Diagnostic / Recovery State Table (`0x0EFF98`) | Active recovery indices | Zeroed (`0x00`) | Limp/recovery paths suppressed |
| 13–14 | `0x1F92FA`, `0x1F93C1`, `0x1F96B2` | **DTC Enable / Mask / MIL Tables (199 entries, 1-to-1 with `0x10B73C`)** | Active safety DTCs | **114 DTCs zeroed (`1 → 0`)** | Silenced knock sensor (`P0325`/`P1325`), MAP (`P0105`), coolant (`P0115`), IAT (`P0110`), oil over-temp (`P0298`), boost/wastegate (`P0235`/`P0236`/`P0243`/`P0244`), cam/crank (`P0016`), ROM checksum (`P0601`/`P0605`), all 24 MultiAir actuator DTCs (`P1011..P1064`)! |

**Unchanged critical regions:**
- **Ignition Advance (`0x1E71DC..0x1E93E0`):** `0` bytes changed — stock timing, which is already negative at high filling by design
- **Header & Checksums (`0x1F0000..0x1F0060`):** `0` bytes changed (`0x6054` / `0x2B19` / `0x8848`).
