"""UDS SecurityAccess (0x27) seed-to-key algorithms for Magneti Marelli IAW 8GMF (MPC5565).

Reverse-engineered directly from PowerPC application firmware (MM8GMFHW503, 0x0430EC / 0x043138 / 0x043198).
"""

from __future__ import annotations

import struct

# Bit permutation table from 0x0430EC: src_bit -> dst_bit
_BIT_PERM_MAP: dict[int, int] = {
    0: 6,
    1: 4,
    2: 1,
    3: 7,
    4: 2,
    5: 0,
    6: 5,
    7: 3,
}


def permute_byte(b: int) -> int:
    """8-bit bijective bit permutation extracted from 8GMF function 0x0430EC."""
    out = 0
    for src, dst in _BIT_PERM_MAP.items():
        if (b >> src) & 1:
            out |= 1 << dst
    return out


def crc16_marelli(data: bytes, init: int = 0xA5A5, poly: int = 0x1929) -> int:
    """LSB-first 16-bit CRC extracted from 8GMF function 0x043138."""
    crc = init & 0xFFFF
    for byte in data:
        cur = byte
        for _ in range(8):
            xor_flag = (crc ^ cur) & 1
            crc = (crc >> 1) & 0x7FFF
            if xor_flag:
                crc ^= poly
            cur >>= 1
    return crc & 0xFFFF


def seed_to_key_2705(seed: bytes) -> bytes:
    """Compute the 4-byte UDS 0x27 06 unlock key for an Extended Session 0x27 05 seed.

    Extracted bit-for-bit from 8GMF function 0x043198:
      t0 = seed[0] ^ 0xDC
      t1 = permute_byte(seed[1])
      t2 = ((((seed[2] << 8) | seed[2]) ^ 0xFFFF) >> 2) & 0xFF
      t3 = seed[3] ^ 0x7A
      hi16 = crc16_marelli([0xC2, t2, t0])
      lo16 = crc16_marelli([0x92, t1, t3])
      key  = (hi16 << 16) | lo16
    """
    if len(seed) != 4:
        raise ValueError(f"Expected 4-byte seed, got {len(seed)} bytes")
    s0, s1, s2, s3 = seed
    t0 = s0 ^ 0xDC
    t1 = permute_byte(s1)
    t2 = ((((s2 << 8) | s2) ^ 0xFFFF) >> 2) & 0xFF
    t3 = s3 ^ 0x7A
    hi16 = crc16_marelli(bytes([0xC2, t2, t0]))
    lo16 = crc16_marelli(bytes([0x92, t1, t3]))
    return struct.pack(">HH", hi16, lo16)
