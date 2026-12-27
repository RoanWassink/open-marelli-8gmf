"""Unit tests for the Euro 95 + FMIC + 200-cell Stage 1 calibration builder (3S21DC54)."""

from __future__ import annotations

import struct

from open8gmf.stage1_euro95 import (
    CALIB_BASE,
    CALIB_SIZE,
    EURO95_DYNAMIC_OB_BOOST,
    EURO95_NORMAL_BOOST,
    build_stage1_euro95_calib,
)


def _make_synthetic_stock_calib() -> bytes:
    buf = bytearray(b"\xFF" * CALIB_SIZE)
    buf[0x10026:0x10032] = b"3S21DC54    "
    # Populate stock-like protection curve 3 (All-Weather) and curve 11 (Cold/1st gear)
    for idx in range(16):
        val = 1950 if idx in (3, 11) else 2300
        struct.pack_into(">20H", buf, (0x1F6360 - CALIB_BASE) + idx * 40, *([val] * 20))
    # Populate lambda maps with stock-like 950..820 values
    for addr in (0x1E62FE, 0x1E652E, 0x1E6B66, 0x1E6DA8):
        off = addr - CALIB_BASE
        for r in range(16):
            struct.pack_into(">14H", buf, off + r * 28, *([1024] * 10 + [950, 900, 850, 810]))
    # Populate torque ceiling & boost/load & limiter & overboost
    for addr in (0x1EAACA, 0x1EACCA):
        off = addr - CALIB_BASE
        for r in range(16):
            struct.pack_into(">16h", buf, off + r * 32, *([3000] * 16))
    for addr in (0x1F29BA, 0x1F2B7A):
        off = addr - CALIB_BASE
        for r in range(14):
            struct.pack_into(">16H", buf, off + r * 32, *([1500] * 16))
    for r in range(8):
        struct.pack_into(">8H", buf, (0x1F33C8 - CALIB_BASE) + r * 16, *([2000] * 8))
    struct.pack_into(">44H", buf, 0x1F6808 - CALIB_BASE, *([2000] * 44))
    struct.pack_into(">2H", buf, 0x1F6B62 - CALIB_BASE, 27500, 28750)
    # Populate DTC switch tables with 1 (enabled)
    for i in range(0x192FA, 0x19770):
        buf[i] = 1
    return bytes(buf)


def test_stage1_euro95_preserves_header_dtcs_and_safety_curves() -> None:
    stock = _make_synthetic_stock_calib()
    tuned, summary = build_stage1_euro95_calib(stock)

    assert len(tuned) == CALIB_SIZE
    assert summary.changed_bytes > 0
    assert summary.header_bytes_changed == 0
    assert summary.dtc_bytes_changed == 0

    # Normal curve 0 and Dynamic overboost curve 2 updated cleanly
    c0 = struct.unpack_from(">20H", tuned, 0x1F6360 - CALIB_BASE)
    c2 = struct.unpack_from(">20H", tuned, (0x1F6360 - CALIB_BASE) + 2 * 40)
    assert c0 == EURO95_NORMAL_BOOST
    assert c2[1:] == EURO95_DYNAMIC_OB_BOOST[1:]

    # Safety curves 3 (All-Weather) & 11 (Cold/1st gear) remain 100% stock!
    c3 = struct.unpack_from(">20H", tuned, (0x1F6360 - CALIB_BASE) + 3 * 40)
    c11 = struct.unpack_from(">20H", tuned, (0x1F6360 - CALIB_BASE) + 11 * 40)
    assert c3 == (1950,) * 20
    assert c11 == (1950,) * 20

    # Overboost thresholds set to sane 29500 / 30500
    assert struct.unpack_from(">2H", tuned, 0x1F6B62 - CALIB_BASE) == (29500, 30500)
