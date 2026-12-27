"""Unit tests for reverse-engineered 8GMF SecurityAccess 27 05 and checksum routines."""

from __future__ import annotations

import struct

from open8gmf.checksum import (
    FLASH_SIZE_MPC5565,
    SW_ID_OFFSET,
    detect_sw_id,
    inspect_8gmf_checksums,
    sum_u16_be,
    sum_u8_16,
)
from open8gmf.security import (
    crc16_marelli,
    permute_byte,
    seed_to_key_2701,
    seed_to_key_2701_alt,
    seed_to_key_2705,
    seed_to_key_can_boot,
)


def test_permute_byte_is_bijection() -> None:
    seen = {permute_byte(b) for b in range(256)}
    assert len(seen) == 256
    assert permute_byte(0x01) == 0x40  # bit 0 -> bit 6
    assert permute_byte(0x80) == 0x08  # bit 7 -> bit 3


def test_crc16_marelli_and_seed_to_key_2705() -> None:
    assert crc16_marelli(b"") == 0xA5A5
    # Deterministic vector from real Giulietta MM8GMFHW503 27 05 seed (04 5A F8 20)
    seed = bytes.fromhex("04 5A F8 20")
    key = seed_to_key_2705(seed)
    assert len(key) == 4
    # Re-verify key independently from components
    s0, s1, s2, s3 = seed
    hi = crc16_marelli(bytes([0xC2, ((((s2 << 8) | s2) ^ 0xFFFF) >> 2) & 0xFF, s0 ^ 0xDC]))
    lo = crc16_marelli(bytes([0x92, permute_byte(s1), s3 ^ 0x7A]))
    assert key == struct.pack(">HH", hi, lo)


def test_seed_to_key_2701_and_can_boot_vectors() -> None:
    # Real Giulietta MM8GMFHW503 10 02 -> 27 01 seed captured in session #30 (17 82 E8 88)
    seed = bytes.fromhex("17 82 E8 88")
    k_2701 = seed_to_key_2701(seed)
    k_alt = seed_to_key_2701_alt(seed)
    k_can = seed_to_key_can_boot(seed)
    assert len(k_2701) == 4
    assert len(k_alt) == 4
    assert len(k_can) == 4
    # Verify Schrage negative-input handling (hi >= 0x8000, lo >= 0x8000) does not overflow
    k_neg = seed_to_key_2701(bytes.fromhex("FF FF 80 00"))
    assert len(k_neg) == 4


def test_checksum_verification_on_synthetic_2mb_image() -> None:
    img = bytearray(b"\xFF" * FLASH_SIZE_MPC5565)
    img[SW_ID_OFFSET : SW_ID_OFFSET + 12] = b"3S21DC54    "
    img[0x020000:0x020010] = b"\x12\x34\x56\x78" * 4
    img[0x124C7C:0x124C8C] = b"\x01\x02\x03\x04" * 4

    assert detect_sw_id(bytes(img)) == "3S21DC54"
    cs_app = sum_u16_be(img, 0x020000, 0x1E0000)
    cs_mon = sum_u8_16(img, 0x124C7C, 0x12C608)
    struct.pack_into(">HH", img, 0x1F0016, 0x1234, 0x1234 ^ 0xFFFF)
    struct.pack_into(">HH", img, 0x1F0042, cs_app, cs_app ^ 0xFFFF)
    struct.pack_into(">HH", img, 0x1F0046, cs_mon, cs_mon ^ 0xFFFF)

    res = inspect_8gmf_checksums(bytes(img))
    assert res[0].complement_valid is True
    assert res[1].matches is True
    assert res[2].matches is True

