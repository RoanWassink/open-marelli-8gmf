"""Superseded Stage 1 calibration builder for Giulietta 1.4 MultiAir 170hp (3S21DC54). NOT RECOMMENDED.

Written before the 3S21DC54 code was decompiled. Known problems, see docs/re-boost-torque-ignition-3S21DC54.md:
  - step 8 raises the maximum turbo speed (220,000 -> 236,000 rpm) and step 7 stretches the compressor map by 8 %;
  - the boost curves give 7-14 % torque difference between the two valve modes in Dynamic (factory: 0-5 %);
  - step 5 raises manifold pressure without adding torque, step 6 changes the cruise control, and curves 2 and 5
    are only used on natural gas.
Kept so that existing files can be reproduced and recognised. The text below is the original description.


Target hardware & fuel:
  - Euro 95 (95 RON / E10)
  - Front-Mount Intercooler (FMIC)
  - 200-cell sportcat downpipe
  - Upgraded Blow-Off Valve (BOV)
  - Stock GT1446 turbo & engine internals

Design philosophy (fixing all issues found in the forensic diff of the aftermarket tune):
  1. Start from 100% clean factory stock 3S21DC54 128 KB calibration (0x1E0000..0x1FFFFF):
     - Automatically restores ALL 114 safety DTCs (knock sensor P0325/P1325, oil over-temp P0298,
       coolant P0115, MAP P0105, boost/wastegate P0235/P0236/P0243/P0244, cam/crank P0016,
       all 24 MultiAir actuator codes P1011..P1064, ECU checksum P0601/P0605).
     - Automatically restores All-Weather, Cold-Engine, High-IAT, and Limp-Safe boost curves
       (Curves 3, 4, 8, 11, 14, 15) back to factory protection.
  2. Smooth, knock-free Euro 95 boost targets (0x1F6360..0x1F65DF on factory RPM axis 0x1E50CC):
     - Normal Mode (Curves 0 & 6): crisp stock-like spool <2500 rpm, ~1.35 bar (2350 mbar) mid,
       clean taper to 2250 mbar @ 5500 rpm (zero low-end knock!).
     - Dynamic Mode (Curves 1, 2, 5, 7, 9, 10, 12, 13): civilized <3000 rpm spool (no 2550 mbar
       wall at 2000 rpm!), building cleanly to 1.45-1.48 bar (2450-2480 mbar) at 3000-4700 rpm
       and tapering with GT1446 efficiency (2400 @ 5000, 2300 @ 5500, 2150 @ 6000, 1950 @ 6600).
  3. Smooth Lambda enrichment (0x1E62FE, 0x1E652E, 0x1E6B66, 0x1E6DA8):
     - Replaces the tuner's harsh 0.93 -> 0.76 cliff with progressive Euro 95 enrichment
       (0.93 -> 0.87 -> 0.82 -> 0.79) so STFT stays clean while WOT remains safe (~11.6 AFR).
  4. Proportional headroom on high-load boost/torque limiters only (zero +25% on light throttle!),
     and a sane overboost fault ceiling (29500 / 30500 vs stock 27500 / 28750 vs tuner 37500).
"""

from __future__ import annotations

import struct
import warnings
from dataclasses import dataclass

from open8gmf.checksum import sum_u8_16

CALIB_BASE = 0x1E0000
CALIB_SIZE = 0x020000  # 128 KB

# Factory 20-point RPM axis at 0x1E50CC:
# (500, 750, 850, 1000, 1200, 1400, 1600, 1800, 2000, 2200, 2700, 3000, 3300, 4000, 4700, 5000, 5500, 5700, 6000, 6600)
STOCK_RPM_AXIS = (
    500, 750, 850, 1000, 1200, 1400, 1600, 1800, 2000, 2200,
    2700, 3000, 3300, 4000, 4700, 5000, 5500, 5700, 6000, 6600,
)

# Euro 95 smooth boost targets (mbar absolute) aligned to STOCK_RPM_AXIS:
# Normal mode (Curves 0, 6): calm spool, strong mid, smooth taper
EURO95_NORMAL_BOOST = (
    1150, 1150, 1150, 1150, 1150, 1290, 1450, 1720, 2120, 2320,
    2350, 2350, 2350, 2350, 2350, 2300, 2220, 2150, 2050, 1800,
)

# Dynamic standard (Curves 1, 10): smooth <3000 rpm, strong 3000..5500 rpm
EURO95_DYNAMIC_STD_BOOST = (
    1150, 1150, 1150, 1150, 1150, 1290, 1460, 1750, 2150, 2350,
    2440, 2460, 2460, 2460, 2440, 2380, 2280, 2220, 2120, 1900,
)

# Dynamic overboost / high-gear (Curves 2, 5, 7, 9, 12, 13): peak 2480 mbar (1.48 bar) @ 3000-4700 rpm
# Much gentler than tuner's 2550 @ 2000 / 2650 @ 2250 wall -> eliminates <3500 rpm Euro 95 knock!
EURO95_DYNAMIC_OB_BOOST = (
    1150, 1150, 1150, 1150, 1150, 1290, 1460, 1760, 2180, 2380,
    2460, 2480, 2480, 2480, 2460, 2400, 2300, 2240, 2150, 1950,
)

# Protection curves kept 100% FACTORY STOCK: 3 (All-Weather), 4, 8, 11 (Cold/1st gear), 14, 15 (Limp/Altitude)
NORMAL_CURVES = (0, 6)
DYNAMIC_STD_CURVES = (1, 10)
DYNAMIC_OB_CURVES = (2, 5, 7, 9, 12, 13)

LAMBDA_MAP_ADDRS = (0x1E62FE, 0x1E652E, 0x1E6B66, 0x1E6DA8)
TORQUE_CEILING_ADDRS = (0x1EAACA, 0x1EACCA)
BOOST_LOAD_ADDRS = (0x1F29BA, 0x1F2B7A)


@dataclass(frozen=True, slots=True)
class CalibBuildSummary:
    changed_bytes: int
    header_bytes_changed: int
    dtc_bytes_changed: int
    uds_ff01_cs_full: int
    uds_ff01_cs_trim4: int


def build_stage1_euro95_calib(stock_calib_128k: bytes) -> tuple[bytes, CalibBuildSummary]:
    """Build clean Euro 95 + FMIC + 200-cell Stage 1 calibration from stock 128 KB 3S21DC54."""
    warnings.warn(
        "build_stage1_euro95_calib raises the turbo speed limit and is not recommended; "
        "see docs/re-boost-torque-ignition-3S21DC54.md",
        DeprecationWarning,
        stacklevel=2,
    )
    if len(stock_calib_128k) != CALIB_SIZE:
        raise ValueError(f"Expected 128 KB (0x20000) calibration, got 0x{len(stock_calib_128k):X} bytes")

    sw_id = stock_calib_128k[0x10026:0x10032].decode("ascii", errors="ignore").strip()
    if sw_id != "3S21DC54":
        raise ValueError(f"Expected stock SW ID '3S21DC54', got {sw_id!r}")

    out = bytearray(stock_calib_128k)

    # 1. Boost target curves (0x1F6360..0x1F65DF): ONLY update Normal & Dynamic, keep all safety curves stock!
    for idx in NORMAL_CURVES:
        struct.pack_into(">20H", out, (0x1F6360 - CALIB_BASE) + idx * 40, *EURO95_NORMAL_BOOST)
    for idx in DYNAMIC_STD_CURVES:
        struct.pack_into(">20H", out, (0x1F6360 - CALIB_BASE) + idx * 40, *EURO95_DYNAMIC_STD_BOOST)
    for idx in DYNAMIC_OB_CURVES:
        # Preserve original col 0 (1140 vs 1150) where factory uses 1140
        orig0 = struct.unpack_from(">H", stock_calib_128k, (0x1F6360 - CALIB_BASE) + idx * 40)[0]
        curve = (orig0,) + EURO95_DYNAMIC_OB_BOOST[1:]
        struct.pack_into(">20H", out, (0x1F6360 - CALIB_BASE) + idx * 40, *curve)

    # 2. 2D Boost target map (0x1F6168, 14x16): gentle +5% on top 4 load columns only, capped at 2480 mbar
    b2d_off = 0x1F6168 - CALIB_BASE
    for r in range(16):
        row = list(struct.unpack_from(">14H", out, b2d_off + r * 28))
        for c in range(10, 14):
            if row[c] >= 1800:
                row[c] = min(2480, int(round(row[c] * 1.04)))
        struct.pack_into(">14H", out, b2d_off + r * 28, *row)

    # 3. 4x Lambda maps (14x16, X/1024): smooth Euro 95 enrichment without any 0.93 -> 0.76 cliff!
    # Only nudge the top 2 WOT columns (12 & 13) gently richer by ~0.01-0.02 lambda (min 0.785 = 804 raw)
    for addr in LAMBDA_MAP_ADDRS:
        off = addr - CALIB_BASE
        for r in range(4, 16):
            row = list(struct.unpack_from(">14H", out, off + r * 28))
            if row[12] > 835:  # ~0.815 lambda
                row[12] = max(835, row[12] - 12)
            if row[13] > 804:  # ~0.785 lambda
                row[13] = max(804, row[13] - 10)
            struct.pack_into(">14H", out, off + r * 28, *row)

    # 4. Torque ceiling maps (0x1EAACA, 0x1EACCA, 16x16 s16, X/16): smooth +8..+14 Nm in top 4 cols only
    for addr in TORQUE_CEILING_ADDRS:
        off = addr - CALIB_BASE
        for r in range(16):
            row = list(struct.unpack_from(">16h", out, off + r * 32))
            for idx_c, add_raw in ((12, 96), (13, 144), (14, 192), (15, 224)):  # +6, +9, +12, +14 Nm
                row[idx_c] += add_raw
            struct.pack_into(">16h", out, off + r * 32, *row)

    # 5. Boost/Airload request maps (0x1F29BA, 0x1F2B7A, 16x14): keep low-load rows 0..5 100% STOCK!
    # Apply gentle +6% only on upper load rows 8..13 so part-throttle stays clean & linear.
    for addr in BOOST_LOAD_ADDRS:
        off = addr - CALIB_BASE
        for r in range(8, 14):
            row = list(struct.unpack_from(">16H", out, off + r * 32))
            for c in range(16):
                if row[c] >= 1200:
                    row[c] = int(round(row[c] * 1.06))
            struct.pack_into(">16H", out, off + r * 32, *row)

    # 6. Limiter 8x8 (0x1F33C8): clean proportional +20% headroom (instead of flat 4049/5760)
    lim_off = 0x1F33C8 - CALIB_BASE
    for r in range(2, 8):
        row = [int(round(v * 1.20)) for v in struct.unpack_from(">8H", out, lim_off + r * 16)]
        struct.pack_into(">8H", out, lim_off + r * 16, *row)

    # 7. Torque/Air scaling curve (0x1F6808, 44 words): proportional +8% on mid/upper points (>= 1100)
    sc_off = 0x1F6808 - CALIB_BASE
    sc_vals = list(struct.unpack_from(">44H", out, sc_off))
    for i, v in enumerate(sc_vals):
        if v >= 1100:
            sc_vals[i] = int(round(v * 1.08))
    struct.pack_into(">44H", out, sc_off, *sc_vals)

    # 8. Overboost fault thresholds (0x1F6B62): sane 29500 / 30500 (2.95 / 3.05 bar abs) instead of 37500
    struct.pack_into(">2H", out, 0x1F6B62 - CALIB_BASE, 29500, 30500)

    # Note: Header (0x1F0000..0x1F0060), Ignition Advance (0x1E71DC..0x1E93E0), and ALL 199 DTC switches
    # (0x1F92FA / 0x1F93C1 / 0x1F96B2) remain 100% FACTORY STOCK!

    res = bytes(out)
    changed = sum(1 for a, b in zip(stock_calib_128k, res) if a != b)
    hdr_changed = sum(1 for i in range(0x10000, 0x10060) if stock_calib_128k[i] != res[i])
    dtc_changed = sum(1 for i in range(0x192FA, 0x19770) if stock_calib_128k[i] != res[i])
    summary = CalibBuildSummary(
        changed_bytes=changed,
        header_bytes_changed=hdr_changed,
        dtc_bytes_changed=dtc_changed,
        uds_ff01_cs_full=sum_u8_16(res, 0, CALIB_SIZE),
        uds_ff01_cs_trim4=sum_u8_16(res, 0, CALIB_SIZE - 4),
    )
    return res, summary
