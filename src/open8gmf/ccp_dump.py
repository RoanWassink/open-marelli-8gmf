"""100% read-only OBD-II flash reader for Magneti Marelli IAW 8GMF (28_53 bootloader) via CCP.

Protocol sequence reverse-engineered directly from 28_53 bootloader (`MM8GMFHW503` / `3S21DC54`):
  1. UDS on 18DA10F1 -> 18DAF110:
     - `10 02` (enter Programming Session / bootloader 28_53)
     - `10 62` (arm CCP bridge: sets 0x40000BB0 = 1)
     - `27 62` -> `67 62 <4-byte seed>`
     - `27 63 <seed_to_key_2701_alt(seed)>` -> `67 63` (enables CCP engine: 0x40000BB0 = 3)
  2. Raw 29-bit CAN CCP on 0x1E394001 -> 0x1E3D4001 (`ATCAF0`, `ATCP 1E`, `ATSH 394001`):
     - `01 00 00 00 00 00 00 00` (CCP CONNECT)
     - `17 01 50 C2 00 00 00 00` (CCP EXCHANGE_ID 0x50C2 -> immediate UPLOAD privilege 0x03;
       falls back to `10 C1` + `GET_SEED 0x02` + `UNLOCK` if status 0x33 is returned)
     - `02 <ctr> 00 00 <addr32 BE>` (CCP SET_MTA)
     - Loop `04 <ctr> <len<=5> 00 00 00 00 00` (CCP UPLOAD, auto-incrementing MTA)
  3. Restore UDS framing and send `11 01` (ECU Reset back to normal application).

No flash erase or write commands are ever issued by this module.
"""

from __future__ import annotations

import re
import struct
import time
from dataclasses import dataclass
from typing import Callable

from open8gmf.isotp import extract_isotp_messages
from open8gmf.security import seed_to_key_2701_alt, seed_to_key_ccp_10c1
from open8gmf.transport import Transport

HEX_BYTE_RE = re.compile(r"^[0-9A-Fa-f]{2}$")

REGION_PRESETS: dict[str, tuple[int, int]] = {
    "calib": (0x1E0000, 0x020000),  # 128 KB calibration maps + header (0x1E0000..0x1FFFFF)
    "boot": (0x000000, 0x020000),   # 128 KB bootloader (0x000000..0x01FFFF)
    "full": (0x000000, 0x200000),   # Full 2.0 MB MPC5565 internal flash
}


@dataclass(frozen=True, slots=True)
class DumpResult:
    start_addr: int
    length: int
    data: bytes
    duration_s: float
    ccp_mode: str


def _parse_raw_can_frame(raw: str) -> bytes:
    """Extract an 8-byte raw CAN payload from an ELM327/STN `ATCAF0` response."""
    for line in raw.replace("\r", "\n").splitlines():
        tokens = line.strip().split()
        if not tokens:
            continue
        # Strip optional 29-bit CAN ID header if ATH1 is enabled
        if len(tokens[0]) == 8 and all(c in "0123456789ABCDEFabcdef" for c in tokens[0]):
            tokens = tokens[1:]
        if len(tokens) >= 3 and all(HEX_BYTE_RE.match(t) for t in tokens):
            return bytes(int(t, 16) for t in tokens[:8])
    raise RuntimeError(f"Geen geldig CAN-frame ontvangen: {raw!r}")


class CcpFlashDumper:
    """Read-only MPC5565 flash dumper using 28_53 bootloader CCP UPLOAD over OBDLink SX."""

    def __init__(self, transport: Transport) -> None:
        self._tx = transport
        self._ctr = 0

    def _next_ctr(self) -> int:
        c = self._ctr & 0xFF
        self._ctr = (self._ctr + 1) & 0xFF
        return c

    def _uds(self, req_hex: str, timeout_s: float = 3.0) -> bytes:
        raw = self._tx.exchange(req_hex, timeout_s=timeout_s)
        msgs = extract_isotp_messages(raw)
        for msg in msgs:
            if len(msg) >= 3 and msg[0] == 0x7F and msg[2] == 0x78:
                continue
            return msg
        raise RuntimeError(f"UDS '{req_hex}' mislukt (raw={raw!r})")

    def _ccp(self, payload: bytes, timeout_s: float = 1.5) -> bytes:
        if len(payload) != 8:
            raise ValueError(f"CCP CRO moet exact 8 bytes zijn, kreeg {len(payload)}")
        cmd = " ".join(f"{b:02X}" for b in payload) + " 1"
        raw = self._tx.exchange(cmd, timeout_s=timeout_s)
        frame = _parse_raw_can_frame(raw)
        if len(frame) < 3 or frame[0] != 0xFF:
            raise RuntimeError(f"Onverwachte CCP DTO voor {cmd}: {frame.hex(' ')}")
        return frame

    def _setup_uds_29bit(self) -> None:
        for cmd in ("ATZ", "ATE0", "ATL0", "ATS1", "ATH0", "ATSP7", "ATCAF1", "ATCP 18", "ATSH DA10F1", "ATCRA 18DAF110"):
            self._tx.exchange(cmd, timeout_s=2.0)

    def _switch_to_ccp_can(self) -> None:
        for cmd in ("ATCAF0", "ATH0", "ATCP 1E", "ATSH 394001", "ATCRA 1E3D4001", "ATST 10"):
            self._tx.exchange(cmd, timeout_s=1.5)

    def _restore_uds_and_reset(self) -> None:
        try:
            for cmd in ("ATCAF1", "ATCP 18", "ATSH DA10F1", "ATCRA 18DAF110", "ATST 32"):
                self._tx.exchange(cmd, timeout_s=1.5)
            self._tx.exchange("11 01", timeout_s=2.0)
        except Exception:
            pass

    def dump(
        self,
        start_addr: int,
        length: int,
        progress_cb: Callable[[int, int], None] | None = None,
    ) -> DumpResult:
        """Read `length` bytes starting at `start_addr` strictly read-only via CCP UPLOAD."""
        if length <= 0:
            raise ValueError("length moet > 0 zijn")
        if start_addr < 0 or start_addr + length > 0x200000:
            raise ValueError(f"Bereik 0x{start_addr:06X}..0x{start_addr + length:06X} buiten 2 MB MPC5565 flash")

        t0 = time.monotonic()
        self._setup_uds_29bit()
        try:
            # 1. Enter Programming Session (28_53 bootloader) + arm CCP bridge (10 62 -> 27 62/63)
            resp = self._uds("10 02", timeout_s=4.0)
            if not resp.startswith(b"\x50\x02"):
                raise RuntimeError(f"10 02 geweigerd: {resp.hex(' ')}")

            resp = self._uds("10 62", timeout_s=3.0)
            if not resp.startswith(b"\x50\x62"):
                raise RuntimeError(f"10 62 (CCP bridge arm) geweigerd: {resp.hex(' ')}")

            resp = self._uds("27 62", timeout_s=3.0)
            if len(resp) < 6 or not resp.startswith(b"\x67\x62"):
                raise RuntimeError(f"27 62 seed geweigerd: {resp.hex(' ')}")
            seed = resp[2:6]
            key = seed_to_key_2701_alt(seed)

            resp = self._uds("27 63 " + " ".join(f"{b:02X}" for b in key), timeout_s=3.0)
            if not resp.startswith(b"\x67\x63"):
                raise RuntimeError(f"27 63 unlock geweigerd: {resp.hex(' ')}")

            # 2. Switch to raw 29-bit CAN CCP (0x1E394001 -> 0x1E3D4001)
            self._switch_to_ccp_can()
            self._ctr = 0

            # CCP CONNECT (station 0x0000 wildcard accepted by 0x018AA4)
            dto = self._ccp(bytes([0x01, self._next_ctr(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
            if dto[1] != 0x00:
                raise RuntimeError(f"CCP CONNECT foutstatus: {dto.hex(' ')}")

            # Try EXCHANGE_ID 0x50C2 first (immediate CAL+UPLOAD privilege 0x03 without extra seed)
            ccp_mode = "EXCHANGE_ID_50C2"
            dto = self._ccp(bytes([0x17, self._next_ctr(), 0x50, 0xC2, 0x00, 0x00, 0x00, 0x00]))
            if dto[1] != 0x00:
                raise RuntimeError(f"CCP EXCHANGE_ID 50C2 fout: {dto.hex(' ')}")

            # Set MTA0 to start_addr
            mta_req = struct.pack(">BBBBI", 0x02, self._next_ctr(), 0x00, 0x00, start_addr)
            dto = self._ccp(mta_req)
            if dto[1] != 0x00:
                raise RuntimeError(f"CCP SET_MTA fout: {dto.hex(' ')}")

            # Probe first UPLOAD chunk; if 0x33 (access denied), unlock via 10 C1 + GET_SEED/UNLOCK
            first_n = min(5, length)
            dto = self._ccp(bytes([0x04, self._next_ctr(), first_n, 0x00, 0x00, 0x00, 0x00, 0x00]))
            if dto[1] == 0x33:
                ccp_mode = "EXCHANGE_ID_10C1_UNLOCK"
                dto = self._ccp(bytes([0x17, self._next_ctr(), 0x10, 0xC1, 0x00, 0x00, 0x00, 0x00]))
                if dto[1] != 0x00:
                    raise RuntimeError(f"CCP EXCHANGE_ID 10C1 fout: {dto.hex(' ')}")
                dto = self._ccp(bytes([0x12, self._next_ctr(), 0x02, 0x00, 0x00, 0x00, 0x00, 0x00]))
                if dto[1] != 0x00 or len(dto) < 8:
                    raise RuntimeError(f"CCP GET_SEED fout: {dto.hex(' ')}")
                ccp_key = seed_to_key_ccp_10c1(dto[4:8])
                dto = self._ccp(bytes([0x13, self._next_ctr()]) + ccp_key + b"\x00\x00")
                if dto[1] != 0x00:
                    raise RuntimeError(f"CCP UNLOCK fout: {dto.hex(' ')}")
                # Re-set MTA0 and retry first UPLOAD
                dto = self._ccp(struct.pack(">BBBBI", 0x02, self._next_ctr(), 0x00, 0x00, start_addr))
                if dto[1] != 0x00:
                    raise RuntimeError(f"CCP SET_MTA (retry) fout: {dto.hex(' ')}")
                dto = self._ccp(bytes([0x04, self._next_ctr(), first_n, 0x00, 0x00, 0x00, 0x00, 0x00]))

            if dto[1] != 0x00 or len(dto) < 3 + first_n:
                raise RuntimeError(f"CCP UPLOAD mislukt bij 0x{start_addr:06X}: {dto.hex(' ')}")

            out = bytearray(dto[3 : 3 + first_n])
            if progress_cb:
                progress_cb(len(out), length)

            while len(out) < length:
                n = min(5, length - len(out))
                dto = self._ccp(bytes([0x04, self._next_ctr(), n, 0x00, 0x00, 0x00, 0x00, 0x00]))
                if dto[1] != 0x00 or len(dto) < 3 + n:
                    raise RuntimeError(f"CCP UPLOAD fout bij +0x{len(out):06X}: {dto.hex(' ')}")
                out.extend(dto[3 : 3 + n])
                if progress_cb and (len(out) % 1024 < 5 or len(out) == length):
                    progress_cb(len(out), length)

            # Clean CCP DISCONNECT
            try:
                self._ccp(bytes([0x07, self._next_ctr(), 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]))
            except Exception:
                pass

            return DumpResult(
                start_addr=start_addr,
                length=length,
                data=bytes(out),
                duration_s=round(time.monotonic() - t0, 2),
                ccp_mode=ccp_mode,
            )
        finally:
            self._restore_uds_and_reset()
