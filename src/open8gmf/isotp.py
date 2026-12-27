"""ISO-TP / UDS (ISO 14229) response parsing and NRC decoding for ELM327 / STN11xx adapters."""

from __future__ import annotations

import re
from dataclasses import dataclass

# ISO 14229-1 Negative Response Codes (relevant to ECU discovery & flashing)
UDS_NRC: dict[int, str] = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x14: "responseTooLong",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x25: "noResponseFromSubnetComponent",
    0x26: "failurePreventsExecutionOfRequestedAction",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x71: "transferDataSuspended",
    0x72: "generalProgrammingFailure",
    0x73: "wrongBlockSequenceCounter",
    0x78: "requestCorrectlyReceived_ResponsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
    0x81: "rpmTooHigh",
    0x82: "rpmTooLow",
    0x83: "engineIsRunning",
    0x84: "engineIsNotRunning",
    0x88: "vehicleSpeedTooHigh",
    0x92: "voltageTooHigh",
    0x93: "voltageTooLow",
}

_ERROR_TOKENS = (
    "NO DATA",
    "UNABLE TO CONNECT",
    "CAN ERROR",
    "BUS INIT",
    "STOPPED",
    "BUFFER FULL",
    "?",
)

_HEX_PAIR_RE = re.compile(r"^[0-9A-F]{2}$")
_LINE_INDEX_RE = re.compile(r"^[0-9A-F]:\s*(.*)$")
_CAN29_HDR_RE = re.compile(r"^18[0-9A-F]{6}\s+(.*)$")
_CAN11_HDR_RE = re.compile(r"^7[0-9A-F]{2}\s+(.*)$")


def nrc_name(code: int) -> str:
    """Return human-readable UDS NRC name."""
    return UDS_NRC.get(code, f"unknown_0x{code:02X}")


@dataclass(frozen=True, slots=True)
class UdsReply:
    """Parsed UDS response message."""

    raw: str
    ok: bool
    service_id: int | None = None
    positive: bool = False
    payload: bytes = b""
    nrc: int | None = None
    nrc_text: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "ok": self.ok,
            "positive": self.positive,
            "raw": self.raw,
        }
        if self.service_id is not None:
            out["service_id"] = f"0x{self.service_id:02X}"
        if self.payload:
            out["payload_hex"] = self.payload.hex(" ").upper()
            out["payload_len"] = len(self.payload)
            ascii_val = bytes_to_clean_ascii(self.payload)
            if ascii_val:
                out["ascii"] = ascii_val
        if self.nrc is not None:
            out["nrc_hex"] = f"0x{self.nrc:02X}"
            out["nrc_name"] = self.nrc_text
        if self.error:
            out["error"] = self.error
        return out


def bytes_to_clean_ascii(data: bytes) -> str:
    """Extract printable ASCII if the payload looks like human-readable text."""
    if not data:
        return ""
    printable = sum(1 for b in data if 32 <= b <= 126)
    if printable == 0 or printable / len(data) < 0.6:
        return ""
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in data).strip(".")


def extract_isotp_messages(raw: str) -> list[bytes]:
    """Extract one or more ISO-TP/UDS payloads from an ELM327 / STN11xx raw reply.

    Supports:
    - CAF1 / ATH0 single-line hex (`62 F1 91 35 35 ...`)
    - CAF1 / ATH0 multi-frame with ELM length header + `0:` / `1:` line indices
    - ATH1 CAN frames (29-bit `18DAF110 ...` or 11-bit `7E8 ...`) with PCI bytes
    - Mixed `7F <sid> 78` (responsePending) followed by the final positive/negative reply
    """
    if not raw:
        return []

    lines = [ln.strip().upper() for ln in raw.replace("\r", "\n").splitlines() if ln.strip()]
    lines = [ln for ln in lines if ln != "SEARCHING..." and not ln.startswith("BUS INIT")]
    if not lines:
        return []

    # Check if the adapter returned a pure error
    if all(any(tok in ln for tok in _ERROR_TOKENS) for ln in lines):
        return []

    # Case 1: ATH1 CAN frames (each line starts with 29-bit or 11-bit CAN ID)
    can_frames: list[list[int]] = []
    saw_can_header = False
    for ln in lines:
        m = _CAN29_HDR_RE.match(ln) or _CAN11_HDR_RE.match(ln)
        if m:
            saw_can_header = True
            tokens = m.group(1).split()
            if tokens and all(_HEX_PAIR_RE.match(t) for t in tokens):
                can_frames.append([int(t, 16) for t in tokens])
    if saw_can_header and can_frames:
        return _reassemble_can_frames(can_frames)

    # Case 2: CAF1 / ATH0 multi-frame with `0:`, `1:`, `2:` line prefixes
    indexed_chunks: list[tuple[int, list[int]]] = []
    expected_len: int | None = None
    standalone_msgs: list[bytes] = []

    for ln in lines:
        if any(tok in ln for tok in _ERROR_TOKENS):
            continue
        m_idx = _LINE_INDEX_RE.match(ln)
        if m_idx:
            seq = int(ln[0], 16)
            tokens = m_idx.group(1).split()
            vals = [int(t, 16) for t in tokens if _HEX_PAIR_RE.match(t)]
            indexed_chunks.append((seq, vals))
            continue

        # Pure 3-hex-digit length line emitted by ELM327 before `0:` frames (e.g. `014`)
        if re.fullmatch(r"[0-9A-F]{3}", ln):
            expected_len = int(ln, 16)
            continue

        # Standard single-line hex bytes (with spaces or compact)
        tokens = ln.split()
        if tokens and all(_HEX_PAIR_RE.match(t) for t in tokens):
            standalone_msgs.append(bytes(int(t, 16) for t in tokens))
        elif len(ln) >= 2 and len(ln) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", ln):
            standalone_msgs.append(bytes.fromhex(ln))

    messages: list[bytes] = list(standalone_msgs)
    if indexed_chunks:
        buf = bytearray()
        for _, chunk in indexed_chunks:
            buf.extend(chunk)
        if expected_len is not None and len(buf) > expected_len:
            buf = buf[:expected_len]
        if buf:
            messages.append(bytes(buf))
    return messages


def _reassemble_can_frames(frames: list[list[int]]) -> list[bytes]:
    """Reassemble ISO 15765-2 Single/First/Consecutive frames from raw CAN data bytes."""
    messages: list[bytes] = []
    cur_buf: bytearray | None = None
    cur_expected = 0

    for frame in frames:
        if not frame:
            continue
        pci_type = (frame[0] >> 4) & 0x0F
        if pci_type == 0x0:  # Single Frame
            sf_len = frame[0] & 0x0F
            payload = bytes(frame[1 : 1 + sf_len])
            if payload:
                messages.append(payload)
        elif pci_type == 0x1 and len(frame) >= 2:  # First Frame
            if cur_buf is not None:
                messages.append(bytes(cur_buf[:cur_expected]))
            cur_expected = ((frame[0] & 0x0F) << 8) | frame[1]
            cur_buf = bytearray(frame[2:])
        elif pci_type == 0x2 and cur_buf is not None:  # Consecutive Frame
            cur_buf.extend(frame[1:])
            if len(cur_buf) >= cur_expected:
                messages.append(bytes(cur_buf[:cur_expected]))
                cur_buf = None
                cur_expected = 0

    if cur_buf is not None and cur_buf:
        messages.append(bytes(cur_buf[:cur_expected] if cur_expected else cur_buf))
    return messages


def parse_uds_reply(raw: str, request_sid: int) -> UdsReply:
    """Parse a UDS reply for *request_sid*, ignoring intermediate 0x78 responsePending."""
    msgs = extract_isotp_messages(raw)
    if not msgs:
        clean = " | ".join(ln.strip() for ln in raw.replace("\r", "\n").splitlines() if ln.strip())
        return UdsReply(raw=clean, ok=False, error=clean or "EMPTY_RESPONSE")

    pos_sid = (request_sid + 0x40) & 0xFF
    final_nrc: tuple[int, bytes] | None = None

    for msg in msgs:
        if not msg:
            continue
        if msg[0] == pos_sid:
            return UdsReply(
                raw=raw.strip(),
                ok=True,
                service_id=request_sid,
                positive=True,
                payload=msg[1:],
            )
        if len(msg) >= 3 and msg[0] == 0x7F and msg[1] == request_sid:
            if msg[2] == 0x78:
                # Pending — keep looking for the real reply later in the buffer
                continue
            final_nrc = (msg[2], msg)

    if final_nrc is not None:
        code = final_nrc[0]
        return UdsReply(
            raw=raw.strip(),
            ok=True,
            service_id=request_sid,
            positive=False,
            nrc=code,
            nrc_text=nrc_name(code),
        )

    # Only responsePending arrived before timeout, or unexpected service ID
    for msg in msgs:
        if len(msg) >= 3 and msg[0] == 0x7F and msg[1] == request_sid and msg[2] == 0x78:
            return UdsReply(
                raw=raw.strip(),
                ok=True,
                service_id=request_sid,
                positive=False,
                nrc=0x78,
                nrc_text=nrc_name(0x78),
            )

    return UdsReply(
        raw=raw.strip(),
        ok=False,
        service_id=request_sid,
        error=f"UNEXPECTED_RESPONSE: {msgs[0].hex(' ').upper()}",
    )


def decode_supported_pids(raw: str, base_pid: int) -> list[int]:
    """Decode SAE J1979 Mode 01 supported PID bitmask (0100, 0120, 0140, 0160)."""
    msgs = extract_isotp_messages(raw)
    supported: list[int] = []
    for msg in msgs:
        if len(msg) >= 6 and msg[0] == 0x41 and msg[1] == base_pid:
            mask = int.from_bytes(msg[2:6], "big")
            for bit in range(32):
                if mask & (1 << (31 - bit)):
                    supported.append(base_pid + bit + 1)
            break
    return supported
