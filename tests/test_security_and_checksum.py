"""Unit tests for reverse-engineered 8GMF SecurityAccess 27 05 and checksum routines."""

from __future__ import annotations

import struct

from open8gmf.checksum import FLASH_SIZE_MPC5565, inspect_8gmf_checksums, sum_u16_be, sum_u8_16
from open8gmf.security import crc16_marelli, permute_byte, seed_to_key_2705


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


def test_checksum_verification_on_synthetic_2mb_image() -> None:
    img = bytearray(b"\xFF" * FLASH_SIZE_MPC5565)
    img[0x020000:0x020010] = b"\x12\x34\x56\x78" * 4
    img[0x1208D0:0x1208E0] = b"\x01\x02\x03\x04" * 4

    cs_app = sum_u16_be(img, 0x020000, 0x1E0000)
    cs_mon = sum_u8_16(img, 0x1208D0, 0x128104)
    struct.pack_into(">HH", img, 0x1F0016, 0x1234, 0x1234 ^ 0xFFFF)
    struct.pack_into(">HH", img, 0x1F0042, cs_app, cs_app ^ 0xFFFF)
    struct.pack_into(">HH", img, 0x1F0046, cs_mon, cs_mon ^ 0xFFFF)

    res = inspect_8gmf_checksums(bytes(img))
    assert res[0].complement_valid is True
    assert res[1].matches is True
    assert res[2].matches is True
