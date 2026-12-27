"""Serial transport (OBDLink SX / STN11xx / ELM327) and realistic 8GMF simulator."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PortInfo:
    device: str
    description: str
    hwid: str
    score: int


class Transport(ABC):
    """Abstract AT/OBD command transport."""

    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    def open(self) -> None: ...

    @abstractmethod
    def close(self) -> None: ...

    @abstractmethod
    def exchange(self, cmd: str, timeout_s: float = 2.0) -> str: ...


def list_serial_ports() -> list[PortInfo]:
    """List available serial ports, scored so OBDLink SX / FTDI / STN adapters come first."""
    from serial.tools import list_ports

    ports: list[PortInfo] = []
    for p in list_ports.comports():
        desc = p.description or ""
        hwid = p.hwid or ""
        blob = f"{desc} {hwid} {p.manufacturer or ''}".upper()
        score = 0
        if "OBDLINK" in blob or "STN" in blob:
            score += 100
        if "0403:6015" in blob or "0403:6001" in blob or "FTDI" in blob:
            score += 50
        if "USB" in blob:
            score += 10
        if "BLUETOOTH" in blob:
            score -= 20
        ports.append(PortInfo(device=p.device, description=desc, hwid=hwid, score=score))

    ports.sort(key=lambda x: (-x.score, x.device))
    return ports


class SerialTransport(Transport):
    """pyserial transport for OBDLink SX (STN1110/1130) & ELM327 USB adapters."""

    def __init__(
        self,
        port: str | None = None,
        baud_candidates: tuple[int, ...] = (115200, 38400, 500000),
    ) -> None:
        self._requested_port = port
        self._baud_candidates = baud_candidates
        self._ser: Any = None
        self._active_port = port or ""
        self._active_baud = 0

    @property
    def name(self) -> str:
        if self._active_port and self._active_baud:
            return f"{self._active_port}@{self._active_baud}"
        return self._requested_port or "auto"

    def open(self) -> None:
        import serial

        port = self._requested_port
        if not port:
            found = list_serial_ports()
            if not found:
                raise RuntimeError(
                    "Geen seriële COM-poort gevonden. Sluit de OBDLink SX USB-kabel aan en probeer opnieuw."
                )
            port = found[0].device

        last_err: Exception | None = None
        for baud in self._baud_candidates:
            ser = None
            try:
                ser = serial.Serial(port=port, baudrate=baud, timeout=0.25, write_timeout=1.0)
                time.sleep(0.15)
                ser.reset_input_buffer()
                ser.reset_output_buffer()
                ser.write(b"\rATZ\r")
                ser.flush()
                reply = self._read_until_prompt(ser, timeout_s=2.0)
                if "ELM" in reply.upper() or "STN" in reply.upper() or ">" in reply:
                    self._ser = ser
                    self._active_port = port
                    self._active_baud = baud
                    return
                # Try simple ATI without full reset
                ser.write(b"ATI\r")
                ser.flush()
                reply = self._read_until_prompt(ser, timeout_s=1.2)
                if "ELM" in reply.upper() or "STN" in reply.upper():
                    self._ser = ser
                    self._active_port = port
                    self._active_baud = baud
                    return
                ser.close()
            except Exception as exc:
                last_err = exc
                if ser is not None:
                    try:
                        ser.close()
                    except Exception:
                        pass

        raise RuntimeError(
            f"Kon geen ELM327/STN-adapter bereiken op {port} (geprobeerde bauds: {self._baud_candidates}): {last_err}"
        )

    def close(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            except Exception:
                pass
            self._ser = None

    def exchange(self, cmd: str, timeout_s: float = 2.0) -> str:
        if self._ser is None:
            raise RuntimeError("SerialTransport is not open")
        self._ser.reset_input_buffer()
        self._ser.write((cmd.strip() + "\r").encode("ascii"))
        self._ser.flush()
        return self._read_until_prompt(self._ser, timeout_s=timeout_s)

    @staticmethod
    def _read_until_prompt(ser: Any, timeout_s: float) -> str:
        deadline = time.monotonic() + timeout_s
        buf = bytearray()
        while time.monotonic() < deadline:
            waiting = ser.in_waiting
            chunk = ser.read(waiting or 1)
            if chunk:
                buf.extend(chunk)
                if b">" in chunk:
                    break
        text = buf.decode("ascii", errors="ignore")
        # Strip trailing prompt
        if ">" in text:
            text = text.split(">", 1)[0]
        return text.strip()


class Mock8GMFTransport(Transport):
    """Realistic Magneti Marelli IAW 8GMF HW503 (29-bit CAN) simulator for offline testing."""

    def __init__(self) -> None:
        self._opened = False
        self._protocol = "7"
        self._header = "DB33F1"
        self._rx_filter = ""
        self._session = 0x01
        self._seed_counter = 0

    @property
    def name(self) -> str:
        return "SIMULATED_8GMF_HW503"

    def open(self) -> None:
        self._opened = True

    def close(self) -> None:
        self._opened = False

    def exchange(self, cmd: str, timeout_s: float = 2.0) -> str:
        c = cmd.strip().upper().replace(" ", "")
        if c in ("ATZ", "ATWS"):
            self._session = 0x01
            return "ELM327 v1.4b"
        if c == "ATI":
            return "ELM327 v1.4b"
        if c == "STDI":
            return "OBDLink SX r4.2"
        if c == "STI":
            return "STN1130 v5.10.1"
        if c == "ATRV":
            return "12.5V"
        if c == "ATDP":
            return "ISO 15765-4 (CAN 29/500)" if self._protocol == "7" else "ISO 15765-4 (CAN 11/500)"
        if c == "ATDPN":
            return self._protocol
        if c.startswith("ATSP"):
            self._protocol = c[4:]
            return "OK"
        if c.startswith("ATSH"):
            self._header = c[4:]
            return "OK"
        if c.startswith("ATCRA"):
            self._rx_filter = c[5:]
            return "OK"
        if c.startswith(("AT", "ST")):
            return "OK"

        # Mode 01 supported PIDs
        if c == "0100":
            return "41 00 BE 3F A8 13"
        if c == "0120":
            return "41 20 80 01 80 01"
        if c == "0140":
            return "41 40 44 00 00 00"
        if c == "0160":
            return "NO DATA"

        # Mode 09 CalID / CVN
        if c == "0902":
            return "NO DATA"
        if c == "0904":
            # Simulated Calibration ID
            cal = b"MM8GMFHW503_1842"
            return self._fmt_multiframe(b"\x49\x04\x01" + cal)
        if c == "0906":
            return "49 06 01 DE AD BE EF"

        # CCP check on raw CAN header -> silent by default on OBD
        if self._header not in ("DA10F1", "DB33F1", "7E0"):
            return "NO DATA"

        # UDS DiagnosticSessionControl (0x10)
        if c.startswith("10") and len(c) == 4:
            sub = int(c[2:4], 16)
            if sub in (0x01, 0x03):
                self._session = sub
                return f"50 {sub:02X} 00 32 01 F4"
            if sub == 0x02:
                self._session = 0x02
                return "7F 10 78\r50 02 00 32 01 F4"
            return "7F 10 12"

        # TesterPresent (0x3E)
        if c in ("3E00", "3E80"):
            return "7E 00" if c == "3E00" else "NO DATA"

        # ECUReset (0x11)
        if c == "1101":
            self._session = 0x01
            return "51 01"

        # UDS ReadDataByIdentifier (0x22)
        if c.startswith("22") and len(c) == 6:
            did = int(c[2:6], 16)
            dids: dict[int, bytes] = {
                0xF180: b"8GMF_BOOT_V01",
                0xF187: b"51896770   ",
                0xF190: b"ZAR94000007012345",
                0xF191: b"MM8GMFHW503",
                0xF192: b"MM8GMFHW503",
                0xF194: b"1842A823   ",
                0xF195: b"0102",
                0xF18C: b"000012345678",
                0x1302: bytes([0x00, 0x55]),  # oil temp
                0x18BA: bytes([0x12, 0x34]),  # EGT
                0x1924: bytes([0x04, 0xB0]),  # desired boost
                0x1935: bytes([0x00, 0x10]),  # knock retard cyl 1
                0x1936: bytes([0x00, 0x08]),  # knock retard cyl 2
                0x1937: bytes([0x00, 0x00]),  # knock retard cyl 3
                0x1938: bytes([0x00, 0x18]),  # knock retard cyl 4
                0x1940: bytes([0x4B]),        # wastegate duty
            }
            if did in dids:
                payload = bytes([0x62, (did >> 8) & 0xFF, did & 0xFF]) + dids[did]
                return self._fmt_multiframe(payload)
            return "7F 22 31"

        # KWP-style 0x1A ECU ID blocks
        if c.startswith("1A") and len(c) == 4:
            blk = int(c[2:4], 16)
            if blk == 0x80:
                return self._fmt_multiframe(b"\x5A\x80MM8GMFHW503_51896770")
            return "7F 1A 11"

        # SecurityAccess RequestSeed (0x27)
        if c.startswith("27") and len(c) == 4:
            lvl = int(c[2:4], 16)
            if self._session == 0x01:
                return "7F 27 7F"
            if lvl in (0x01, 0x03) or (self._session == 0x02 and lvl == 0x01):
                self._seed_counter += 1
                s = (0xA1B2C300 + self._seed_counter) & 0xFFFFFFFF
                b = s.to_bytes(4, "big")
                return f"67 {lvl:02X} {b[0]:02X} {b[1]:02X} {b[2]:02X} {b[3]:02X}"
            return "7F 27 12"

        # ReadMemoryByAddress (0x23)
        if c.startswith("23"):
            if self._session == 0x01:
                return "7F 23 7F"
            return "7F 23 33"  # securityAccessDenied (supported once unlocked!)

        # RequestDownload (0x34) / RequestUpload (0x35) / WriteMemory (0x3D) / RoutineControl (0x31) / DDDI (0x2C)
        if c.startswith("34"):
            return "7F 34 33" if self._session != 0x01 else "7F 34 7F"
        if c.startswith("35"):
            return "7F 35 11"
        if c.startswith("3D"):
            return "7F 3D 33" if self._session != 0x01 else "7F 3D 7F"
        if c.startswith("31"):
            return "7F 31 13"
        if c.startswith("2C"):
            return "7F 2C 13"

        return "NO DATA"

    @staticmethod
    def _fmt_multiframe(data: bytes) -> str:
        if len(data) <= 7:
            return " ".join(f"{b:02X}" for b in data)
        lines = [f"{len(data):03X}"]
        idx = 0
        pos = 0
        # First chunk: 6 bytes, subsequent: 7 bytes (mimics ELM327 CAF1 output)
        first = data[:6]
        lines.append(f"{idx}: " + " ".join(f"{b:02X}" for b in first))
        pos = 6
        idx = 1
        while pos < len(data):
            chunk = data[pos : pos + 7]
            lines.append(f"{idx & 0xF}: " + " ".join(f"{b:02X}" for b in chunk))
            pos += 7
            idx += 1
        return "\r".join(lines)
