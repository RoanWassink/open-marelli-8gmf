"""Magneti Marelli IAW 8GMF (MPC5565, 2.0 MB) runtime checksum verification & calculation.

Reverse-engineered from PowerPC firmware MM8GMFHW503:
- Header @ 0x1F0000 contains complementary 16-bit checksum pairs (cs, cs ^ 0xFFFF):
  - 0x1F0046 / 0x1F0048: 16-bit unsigned byte sum of safety/monitor code region (0x1208D0..0x128104 on 3N10DA44)
  - 0x1F0042 / 0x1F0044: 16-bit big-endian word sum of application+calib1 region (0x020000..0x1E0000)
  - 0x1F0016 / 0x1F0018: Bootloader-verified complementary checksum pair (exact range TBD from 28_53 bootloader dump)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

FLASH_SIZE_MPC5565 = 0x200000  # 2.0 MB

HEADER_MAGIC_OFFSET = 0x1F0008
HEADER_MAGIC = b"\xAA\x55\xCC\x33"

CS_BOOT_OFFSET = 0x1F0016
CS_APP_WORD16_OFFSET = 0x1F0042
CS_MON_BYTE8_OFFSET = 0x1F0046
SW_ID_OFFSET = 0x1F0026

# Verified (start, end) ranges for the 0x1F0046 safety/monitor byte-sum region per SW ID.
KNOWN_MON_RANGES: dict[str, tuple[int, int]] = {
    "3N10DA44": (0x1208D0, 0x128104),
    "3S21DC54": (0x124C7C, 0x12C608),
}


@dataclass(frozen=True, slots=True)
class ChecksumStatus:
    name: str
    offset: int
    stored: int
    stored_inv: int
    complement_valid: bool
    computed: int | None
    matches: bool | None


def sum_u8_16(data: bytes, start: int, end: int) -> int:
    """16-bit unsigned sum of bytes in data[start:end]."""
    return sum(data[start:end]) & 0xFFFF


def sum_u16_be(data: bytes, start: int, end: int) -> int:
    """16-bit unsigned sum of big-endian 16-bit words in data[start:end]."""
    length = end - start
    if length < 0 or length % 2 != 0:
        raise ValueError(f"Range 0x{start:X}..0x{end:X} must be even-sized")
    words = struct.unpack_from(f">{length // 2}H", data, start)
    return sum(words) & 0xFFFF


def detect_sw_id(data: bytes) -> str:
    """Extract the ASCII software ID string at 0x1F0026 (e.g. '3S21DC54')."""
    if len(data) < SW_ID_OFFSET + 12:
        return ""
    return data[SW_ID_OFFSET : SW_ID_OFFSET + 12].decode("ascii", errors="ignore").strip()


def inspect_8gmf_checksums(
    data: bytes,
    mon_start: int | None = None,
    mon_end: int | None = None,
) -> list[ChecksumStatus]:
    """Inspect stored complementary checksums in a 2.0 MB MM8GMFHW503 binary."""
    if len(data) < FLASH_SIZE_MPC5565:
        raise ValueError(f"Expected >= 2.0 MB (0x200000) MPC5565 image, got 0x{len(data):X} bytes")
    if mon_start is None or mon_end is None:
        sw_id = detect_sw_id(data)
        mon_start, mon_end = KNOWN_MON_RANGES.get(sw_id, KNOWN_MON_RANGES["3S21DC54"])

    results: list[ChecksumStatus] = []

    b_val, b_inv = struct.unpack_from(">HH", data, CS_BOOT_OFFSET)
    results.append(
        ChecksumStatus(
            name="header_0x1F0016_bootloader",
            offset=CS_BOOT_OFFSET,
            stored=b_val,
            stored_inv=b_inv,
            complement_valid=((b_val ^ b_inv) == 0xFFFF),
            computed=None,
            matches=None,
        )
    )

    a_val, a_inv = struct.unpack_from(">HH", data, CS_APP_WORD16_OFFSET)
    a_calc = sum_u16_be(data, 0x020000, 0x1E0000)
    results.append(
        ChecksumStatus(
            name="app_0x1F0042_word16_0x020000_0x1E0000",
            offset=CS_APP_WORD16_OFFSET,
            stored=a_val,
            stored_inv=a_inv,
            complement_valid=((a_val ^ a_inv) == 0xFFFF),
            computed=a_calc,
            matches=(a_calc == a_val and (a_val ^ a_inv) == 0xFFFF),
        )
    )

    m_val, m_inv = struct.unpack_from(">HH", data, CS_MON_BYTE8_OFFSET)
    m_calc = sum_u8_16(data, mon_start, mon_end)
    results.append(
        ChecksumStatus(
            name=f"mon_0x1F0046_byte8_0x{mon_start:06X}_0x{mon_end:06X}",
            offset=CS_MON_BYTE8_OFFSET,
            stored=m_val,
            stored_inv=m_inv,
            complement_valid=((m_val ^ m_inv) == 0xFFFF),
            computed=m_calc,
            matches=(m_calc == m_val and (m_val ^ m_inv) == 0xFFFF),
        )
    )

    return results
