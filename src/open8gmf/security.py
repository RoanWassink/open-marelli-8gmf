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


def _trunc_div(a: int, b: int) -> int:
    """C / PowerPC `divw` signed integer division truncated toward zero."""
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _to_s16(val: int) -> int:
    v = val & 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


def _schrage_50bc(x: int) -> int:
    """16-bit Schrage step extracted from 28_53 bootloader 0x0050BC (mod 0x7673 = 30323)."""
    s = _to_s16(x)
    q = _trunc_div(s, 0xB2)
    r = (x - q * 0xB2) & 0xFFFFFFFF
    res = _to_s16(r * 0xAA - q * 0x3F)
    if res < 0:
        res = _to_s16(res + 0x7673)
    return res


def _schrage_50f0(x: int) -> int:
    """16-bit Schrage step extracted from 28_53 bootloader 0x0050F0 (mod 0x763D = 30269)."""
    s = _to_s16(x)
    q = _trunc_div(s, 0xB1)
    r = (x - q * 0xB1) & 0xFFFFFFFF
    res = _to_s16(r * 0xAB - q * 2)
    if res < 0:
        res = _to_s16(res + 0x763D)
    return res


def seed_to_key_2701(seed: bytes) -> bytes:
    """Compute the 4-byte UDS 0x27 02 unlock key for a Programming Session 0x27 01 seed.

    Extracted bit-for-bit from 28_53 bootloader function 0x005278 (used on MM8GMFHW503 /
    3S21DC54 where EEPROM config byte +0x9D low nibble != 0, e.g. 0x82 -> 2).
    """
    if len(seed) != 4:
        raise ValueError(f"Expected 4-byte seed, got {len(seed)} bytes")
    hi, lo = struct.unpack(">HH", seed)
    k_hi = (_schrage_50f0((_schrage_50bc(0x1759) + _schrage_50f0(hi)) & 0xFFFF) + _schrage_50bc(hi)) & 0xFFFF
    k_lo = (_schrage_50f0((_schrage_50bc(0x1215) + _schrage_50f0(lo)) & 0xFFFF) + _schrage_50bc(lo)) & 0xFFFF
    return struct.pack(">HH", k_hi, k_lo)


def seed_to_key_2701_alt(seed: bytes) -> bytes:
    """Alternate 4-byte bootloader seed-to-key extracted from 28_53 function 0x005318.

    Used by UDS 0x27 62/63 and by 0x27 01 when EEPROM config byte +0x9D low nibble == 0.
    """
    if len(seed) != 4:
        raise ValueError(f"Expected 4-byte seed, got {len(seed)} bytes")
    (x,) = struct.unpack(">I", seed)
    for _ in range(6):
        x = ((x + 0x281D4AA3) & 0xFFFFFFFF) ^ 0x10478565
        flag = (x >> 30) & 1
        x = ((x << 2) | (x >> 30)) & 0xFFFFFFFF
        if flag:
            x ^= 0x5AA11AA1
            x = ((x >> 4) | (x << 28)) & 0xFFFFFFFF
        x = (x + 0x0512DC1A) & 0xFFFFFFFF
    return struct.pack(">I", x)


def seed_to_key_can_boot(seed: bytes) -> bytes:
    """Compute the 4-byte key for Magneti Marelli 28_53 CAN Factory Service Mode (0x0055EC).

    Handshake on 29-bit CAN 0x1E394001 -> 0x1E3D4001 (for EEPROM +0x9D low nibble 2):
      TX: 8F 54 62 98 AC DF E2 00
      RX: F8 EF D5 12 <4-byte seed>
      TX: 8E 65 73 BB <4-byte key>
      RX: E8 11 32 AB <cfg_9d> <cfg_9e> 00 00
    """
    if len(seed) != 4:
        raise ValueError(f"Expected 4-byte seed, got {len(seed)} bytes")
    (x,) = struct.unpack(">I", seed)
    for _ in range(5):
        x = ((x + 0xA74D2C29) & 0xFFFFFFFF) ^ 0x43370346
        if (x >> 31) & 1:
            x = ((x << 1) | 1) & 0xFFFFFFFF
            if x & 1:
                x = (x >> 1) | 0x80000000
            x ^= 0x0985C345
        else:
            x = (x << 1) & 0xFFFFFFFF
        x ^= 0xB2C3D4E5
    return struct.pack(">I", x)


def seed_to_key_ccp_10c1(seed: bytes) -> bytes:
    """Compute the 4-byte CCP UNLOCK (0x13) key for privilege ID 0x10C1 (0x0197C4..0x019830).

    Grants full CCP privileges (0x53 = CAL | DAQ/UPLOAD | DIAG | PGM) in bootloader 28_53.
    """
    if len(seed) != 4:
        raise ValueError(f"Expected 4-byte seed, got {len(seed)} bytes")
    (x,) = struct.unpack(">I", seed)
    for _ in range(8):
        t = ((x + 0x23378993) & 0xFFFFFFFF) ^ 0x11E1AA44
        msb = (t >> 31) & 1
        y = ((t << 1) | (t >> 31)) & 0xFFFFFFFF
        if msb:
            y ^= 0x72324435
            y = ((y >> 4) | (y << 28)) & 0xFFFFFFFF
        x = ((y + 0x211AAA88) & 0xFFFFFFFF) ^ 0xAD773011
    return struct.pack(">I", x)


