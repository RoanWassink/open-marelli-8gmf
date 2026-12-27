# Forensic Tune Analysis (`MM8GMFHW503` / `3S21DC54` — Stock vs. Aftermarket)

Byte-for-byte comparison of a real 128 KB OBD-II CCP calibration dump (`0x1E0000..0x1FFFFF`, 131,072 bytes, 0 retries) against factory stock `3S21DC54` (`51896767`), cross-referenced with PowerPC `3S21DC54` map callers and live 79 Hz telemetry logs.

## Summary of All 14 Modified Zones (2,317 / 131,072 bytes)

| Zone | Address Range | Map / Function | Stock `3S21DC54` | Aftermarket Tune | Impact |
|---|---|---|---|---|---|
| 1 | `0x1E4FB4..0x1E4FD3` | 16-pt load/air curve | `17203..27476` | `17203..28881` (`+165..+1749`) | Raised upper air/torque envelope |
| 2 | `0x1E50CC..0x1E50F3` | **20-pt Boost RPM Axis** | `500..2200, 2700, 3000, 3300..6600` | `500..2250, 2500, 3000, 3500..6500` | Shifted breakpoints for boost curves |
| 3–5 | `0x1E62FE`, `0x1E652E`, `0x1E6B66`, `0x1E6DA8` | **4× Target Lambda (14×16, `X/1024`)** | Smooth `0.93 → 0.88 → 0.83 → 0.79` | Cliff **`0.93 → 0.76 → 0.76 → 0.76`** | Causes `-25%..-31%` STFT plunge on spool-up |
| 6 | `0x1EAACA`, `0x1EACCA` | **2× High-Load Torque Ceiling (16×16, `X/16`)** | Top 4 cols `333..346` | `+10..+20` (`343..366`) | Allows extra torque at high load |
| 7 | `0x1F29BA`, `0x1F2B7A` | **2× Boost/Load Request (16×14)** | Low-load rows `300 / 480 / 700` | Blanket **+25%** even at low load (`375 / 600 / 875`) | Twitchy part-throttle spool at 50% pedal |
| 8 | `0x1F33C8` | **8×8 Torque/Boost Limiter** | `1638..2458` / `3200` | Flattened to **`4049`** (`+147%`) / **`5760`** | Limiter disabled |
| 9a | `0x1F6168` | **14×16 Boost Target Map (mbar)** | `1596..2448 mbar` | `1691..2594 mbar` | Raised high-load boost |
| 9b | `0x1F6360..0x1F65DF` | **ALL 16 Boost Target Curves (16×20, mbar)** | Distinct Normal (`2260–2400`), Dynamic (`2460–2634`), All-Weather (`2003–2073`), Cold/Safe (`1900–1988`) | **All 16 overwritten with identical `2550–2650 mbar` wall from 2000 rpm!** | **Primary cause of <3500 rpm knock, `<0°` ATDC collapse & throttle closure on 95 RON** |
| 10 | `0x1F6808..0x1F685F` | Torque/Air Scaling Curves (44 words) | `735..4800` | Blanket **`×1.15` (+15%)** (`845..5520`) | Generic percentage scaling |
| 11 | `0x1F6B62..0x1F6B65` | Overboost Fault Thresholds (2 words) | `27500 / 28750` | **`37500 / 37500`** | Overboost protection raised drastically |
| 12 | `0x1F7BF6..0x1F7C1D` | Diagnostic / Recovery State Table (`0x0EFF98`) | Active recovery indices | Zeroed (`0x00`) | Limp/recovery paths suppressed |
| 13–14 | `0x1F92FA`, `0x1F93C1`, `0x1F96B2` | **DTC Enable / Mask / MIL Tables (199 entries, 1-to-1 with `0x10B73C`)** | Active safety DTCs | **114 DTCs zeroed (`1 → 0`)** | Silenced knock sensor (`P0325`/`P1325`), MAP (`P0105`), coolant (`P0115`), IAT (`P0110`), oil over-temp (`P0298`), boost/wastegate (`P0235`/`P0236`/`P0243`/`P0244`), cam/crank (`P0016`), ROM checksum (`P0601`/`P0605`), all 24 MultiAir actuator DTCs (`P1011..P1064`)! |

**Unchanged critical regions:**
- **Ignition Advance (`0x1E71DC..0x1E93E0`):** `0` bytes changed — 100% stock timing running against `+446 mbar` extra low-end boost!
- **Header & Checksums (`0x1F0000..0x1F0060`):** `0` bytes changed (`0x6054` / `0x2B19` / `0x8848`).
