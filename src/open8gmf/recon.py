"""Read-only OBD-II reconnaissance for Magneti Marelli IAW 8GMF / 8GMK ECUs.

Designed for OBDLink SX (STN1110/STN1130) & ELM327 USB adapters over 29-bit/11-bit 500k CAN.
Strictly read-only by default: never writes flash, never sends SecurityAccess keys (zero lockout risk),
and restores default diagnostic session (0x10 01) before exiting.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from open8gmf.isotp import (
    UdsReply,
    bytes_to_clean_ascii,
    decode_supported_pids,
    extract_isotp_messages,
    parse_uds_reply,
)
from open8gmf.transport import Transport

# Standard UDS Identification DIDs + FCA/Marelli fingerprint DIDs
ID_DIDS: list[tuple[int, str]] = [
    (0xF100, "FCA_ID_F100"),
    (0xF101, "FCA_ID_F101"),
    (0xF110, "FCA_ID_F110"),
    (0xF111, "FCA_ID_F111"),
    (0xF120, "FCA_ID_F120"),
    (0xF15A, "FINGERPRINT_WRITE"),
    (0xF15B, "FINGERPRINT_READ"),
    (0xF15C, "CONFIG_FINGERPRINT"),
    (0xF180, "BOOT_SW_ID"),
    (0xF181, "APP_SW_ID"),
    (0xF182, "APP_DATA_ID"),
    (0xF183, "BOOT_SW_FINGERPRINT"),
    (0xF184, "APP_SW_FINGERPRINT"),
    (0xF185, "APP_DATA_FINGERPRINT"),
    (0xF186, "ACTIVE_DIAG_SESSION"),
    (0xF187, "SPARE_PART_NUMBER"),
    (0xF188, "ECU_SW_NUMBER"),
    (0xF189, "ECU_SW_VERSION"),
    (0xF18A, "SYSTEM_SUPPLIER_ID"),
    (0xF18B, "ECU_MFG_DATE"),
    (0xF18C, "ECU_SERIAL_NUMBER"),
    (0xF190, "VIN"),
    (0xF191, "HW_NUMBER"),
    (0xF192, "SUPPLIER_HW_NUMBER"),
    (0xF193, "SUPPLIER_HW_VERSION"),
    (0xF194, "SUPPLIER_SW_NUMBER"),
    (0xF195, "SUPPLIER_SW_VERSION"),
    (0xF196, "EXHAUST_REG_NUMBER"),
    (0xF197, "SYSTEM_NAME"),
    (0xF198, "REPAIR_SHOP_CODE"),
    (0xF199, "PROGRAMMING_DATE"),
    (0xF19A, "CALIB_REPAIR_SHOP"),
    (0xF19B, "CALIB_DATE"),
    (0xF19C, "CALIB_EQUIP_SW"),
    (0xF19D, "ECU_INSTALL_DATE"),
    (0xF19E, "ODX_FILE_ID"),
    (0xF1A0, "FCA_ID_F1A0"),
    (0xF1A1, "FCA_ID_F1A1"),
    (0xF1A2, "FCA_ID_F1A2"),
    (0xF1A4, "FCA_ID_F1A4"),
    (0xF1A5, "FCA_ID_F1A5"),
]

# High-value Magneti Marelli 8GMF / FCA live sensor DID ranges (knock, boost, wastegate, MultiAir, torque)
DEFAULT_LIVE_DID_RANGES: list[tuple[int, int]] = [
    (0x1000, 0x1060),  # Core engine / torque / pedal / throttle DIDs
    (0x1300, 0x1340),  # Temperatures (oil temp 0x1302, coolant, IAT)
    (0x1880, 0x1970),  # EGT (0x18BA), boost target/actual, wastegate, knock retard, MultiAir
    (0x2000, 0x2040),  # FCA / Marelli misc live counters & status
]

# Physical CAN addressing candidates to try in order (29-bit FCA 8GMF first, then 11-bit fallback)
ADDRESSING_CANDIDATES: list[dict[str, str]] = [
    {
        "label": "CAN_29bit_FCA_Engine_18DA10F1",
        "protocol": "7",
        "priority": "18",
        "tx_header": "DA10F1",
        "rx_filter": "18DAF110",
        "fc_header": "18DA10F1",
    },
    {
        "label": "CAN_29bit_FCA_Alt_18DA11F1",
        "protocol": "7",
        "priority": "18",
        "tx_header": "DA11F1",
        "rx_filter": "18DAF111",
        "fc_header": "18DA11F1",
    },
    {
        "label": "CAN_11bit_OBD_7E0",
        "protocol": "6",
        "priority": "",
        "tx_header": "7E0",
        "rx_filter": "7E8",
        "fc_header": "7E0",
    },
]

# Common Magneti Marelli CCP (CAN Calibration Protocol) CRO/DTO pairs to check passively/read-only
CCP_CANDIDATES: list[dict[str, str]] = [
    {"label": "CCP_11bit_7E0_7E8", "protocol": "6", "tx": "7E0", "rx": "7E8", "station": "0000"},
    {"label": "CCP_11bit_600_601", "protocol": "6", "tx": "600", "rx": "601", "station": "0000"},
    {"label": "CCP_11bit_6F1_6F2", "protocol": "6", "tx": "6F1", "rx": "6F2", "station": "0000"},
    {"label": "CCP_11bit_7D0_7D1", "protocol": "6", "tx": "7D0", "rx": "7D1", "station": "0000"},
]


@dataclass
class ReconOptions:
    did_ranges: list[tuple[int, int]] = field(default_factory=lambda: list(DEFAULT_LIVE_DID_RANGES))
    skip_did_scan: bool = False
    probe_programming: bool = False
    skip_ccp: bool = False
    seed_samples_per_level: int = 3
    log_cb: Callable[[str], None] = print


class Marelli8GMFRecon:
    """Executes a structured, read-only OBD-II reconnaissance pass on a Magneti Marelli 8GMF/8GMK."""

    def __init__(self, transport: Transport, options: ReconOptions | None = None) -> None:
        self.tx = transport
        self.opt = options or ReconOptions()
        self._active_addr: dict[str, str] | None = None
        self._last_keepalive = 0.0

    def _log(self, msg: str) -> None:
        self.opt.log_cb(msg)

    def _cmd(self, cmd: str, timeout_s: float = 2.0) -> str:
        return self.tx.exchange(cmd, timeout_s=timeout_s)

    def _uds(self, hex_req: str, timeout_s: float = 2.5) -> UdsReply:
        sid = int(hex_req[:2], 16)
        raw = self._cmd(hex_req, timeout_s=timeout_s)
        reply = parse_uds_reply(raw, sid)
        # If ECU replied 0x78 (responsePending) and nothing followed yet, wait briefly for follow-up
        if reply.nrc == 0x78:
            time.sleep(0.35)
            extra = self._cmd("", timeout_s=2.0)
            if extra:
                reply = parse_uds_reply(raw + "\n" + extra, sid)
        return reply

    def _init_adapter(self) -> dict[str, Any]:
        info: dict[str, Any] = {"port": self.tx.name}
        info["atz"] = self._cmd("ATZ", timeout_s=2.5)
        self._cmd("ATE0")
        self._cmd("ATL0")
        self._cmd("ATS1")
        self._cmd("ATH0")
        self._cmd("ATCAF1")
        self._cmd("ATAL")
        self._cmd("ATAT1")
        self._cmd("ATST 32")  # 200 ms timeout for reliable multi-frame UDS
        info["ati"] = self._cmd("ATI")
        info["sti"] = self._cmd("STI")
        info["stdi"] = self._cmd("STDI")
        info["battery_v"] = self._cmd("ATRV")
        return info

    def _select_obd_protocol(self) -> dict[str, Any]:
        for proto in ("7", "6", "0"):
            self._cmd(f"ATSP{proto}")
            r0100 = self._cmd("0100", timeout_s=3.0)
            pids00 = decode_supported_pids(r0100, 0x00)
            if pids00:
                dp = self._cmd("ATDP")
                dpn = self._cmd("ATDPN")
                all_pids = list(pids00)
                for base in (0x20, 0x40, 0x60):
                    if base in all_pids:
                        raw = self._cmd(f"01{base:02X}", timeout_s=2.5)
                        all_pids.extend(decode_supported_pids(raw, base))
                return {
                    "connected": True,
                    "protocol_code": dpn,
                    "protocol_name": dp,
                    "supported_mode01_pids": [f"0x{p:02X}" for p in sorted(set(all_pids))],
                }
        return {"connected": False, "error": "Geen antwoord op Mode 01 0100 (contact op MAR?)"}

    def _read_mode09(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for pid, label in ((0x02, "VIN"), (0x04, "CALID"), (0x06, "CVN")):
            raw = self._cmd(f"09{pid:02X}", timeout_s=3.0)
            msgs = extract_isotp_messages(raw)
            parsed: dict[str, Any] = {"raw": raw}
            for m in msgs:
                if len(m) >= 3 and m[0] == 0x49 and m[1] == pid:
                    data = m[3:] if len(m) > 3 else m[2:]
                    parsed["hex"] = data.hex(" ").upper()
                    ascii_val = bytes_to_clean_ascii(data)
                    if ascii_val:
                        parsed["ascii"] = ascii_val
                    break
            out[f"09{pid:02X}_{label}"] = parsed
        return out

    def _apply_uds_addressing(self, cand: dict[str, str]) -> None:
        self._cmd(f"ATSP{cand['protocol']}")
        self._cmd("ATH0")
        self._cmd("ATCAF1")
        self._cmd("ATAL")
        if cand["priority"]:
            self._cmd(f"ATCP {cand['priority']}")
        self._cmd(f"ATSH {cand['tx_header']}")
        self._cmd(f"ATCRA {cand['rx_filter']}")
        self._cmd(f"ATFCSH {cand['fc_header']}")
        self._cmd("ATFCSD 300000")
        self._cmd("ATFCSM 1")
        self._cmd("ATST 32")

    def _discover_uds_addressing(self) -> dict[str, str] | None:
        for cand in ADDRESSING_CANDIDATES:
            self._apply_uds_addressing(cand)
            # Test non-invasive TesterPresent (0x3E 00) or ReadDID F191
            tp = self._uds("3E00", timeout_s=1.5)
            if tp.ok:
                self._active_addr = cand
                return cand
            r_hw = self._uds("22F191", timeout_s=1.5)
            if r_hw.ok:
                self._active_addr = cand
                return cand
        return None

    def _scan_identification(self) -> dict[str, Any]:
        uds_ids: dict[str, Any] = {}
        for did, label in ID_DIDS:
            rep = self._uds(f"22{did:04X}", timeout_s=2.0)
            if rep.positive and len(rep.payload) >= 2:
                data = rep.payload[2:]
                entry: dict[str, Any] = {
                    "hex": data.hex(" ").upper(),
                    "length": len(data),
                }
                asc = bytes_to_clean_ascii(data)
                if asc:
                    entry["ascii"] = asc
                uds_ids[f"0x{did:04X}_{label}"] = entry

        # Also check KWP-over-CAN 0x1A ECU identification blocks (common on Magneti Marelli)
        kwp1a_ids: dict[str, Any] = {}
        for blk in (0x80, 0x81, 0x87, 0x90, 0x91, 0x92, 0x94, 0x95, 0x97, 0x98, 0x99, 0x9B):
            rep = self._uds(f"1A{blk:02X}", timeout_s=1.5)
            if rep.positive and len(rep.payload) >= 1:
                data = rep.payload[1:]
                entry = {"hex": data.hex(" ").upper(), "length": len(data)}
                asc = bytes_to_clean_ascii(data)
                if asc:
                    entry["ascii"] = asc
                kwp1a_ids[f"0x{blk:02X}"] = entry
            elif rep.nrc == 0x11:
                # 0x1A serviceNotSupported globally -> no need to try remaining blocks
                kwp1a_ids["_service_status"] = "0x11 serviceNotSupported"
                break

        return {"uds_0x22": uds_ids, "kwp_0x1A": kwp1a_ids}

    def _probe_sessions_and_services(self) -> dict[str, Any]:
        sessions: dict[str, Any] = {}
        for sub, label in (
            (0x01, "default"),
            (0x03, "extended_diagnostic"),
            (0x04, "safety_system"),
            (0x40, "oem_0x40"),
            (0x60, "oem_0x60"),
        ):
            rep = self._uds(f"10{sub:02X}", timeout_s=2.0)
            sessions[f"0x{sub:02X}_{label}"] = rep.to_dict()

        # Enter Extended Diagnostic Session (0x10 03) for service & seed discovery
        ext_rep = self._uds("1003", timeout_s=2.0)
        self._last_keepalive = time.monotonic()

        # SecurityAccess 0x27 RequestSeed ONLY (never send a key -> zero lockout risk!)
        security_levels: dict[str, Any] = {}
        for lvl in (0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x11, 0x61, 0x71):
            self._maybe_keepalive()
            rep = self._uds(f"27{lvl:02X}", timeout_s=2.0)
            if rep.positive:
                seeds = [rep.payload[1:].hex(" ").upper()]
                # Request additional consecutive seeds to inspect length & PRNG behavior
                for _ in range(max(0, self.opt.seed_samples_per_level - 1)):
                    time.sleep(0.1)
                    r2 = self._uds(f"27{lvl:02X}", timeout_s=2.0)
                    if r2.positive:
                        seeds.append(r2.payload[1:].hex(" ").upper())
                    else:
                        seeds.append(f"NRC_0x{r2.nrc:02X}_{r2.nrc_text}" if r2.nrc else str(r2.error))
                security_levels[f"0x{lvl:02X}"] = {
                    "supported": True,
                    "seed_length_bytes": max(0, len(rep.payload) - 1),
                    "seeds": seeds,
                }
            elif rep.nrc not in (0x11, 0x12, None):
                security_levels[f"0x{lvl:02X}"] = {
                    "supported": "maybe",
                    "nrc_hex": f"0x{rep.nrc:02X}",
                    "nrc_name": rep.nrc_text,
                }
            elif rep.nrc == 0x11:
                security_levels["_service_status"] = "0x11 serviceNotSupported"
                break

        # ReadMemoryByAddress (0x23) probes — 1-byte reads at MPC5553 flash / calib / SRAM
        rmba_probes: dict[str, Any] = {}
        for label, req in (
            ("flash_0x00000000_alfid14", "23140000000001"),
            ("flash_0x00000000_alfid24", "2324000000000001"),
            ("calib_0x00130000_alfid14", "23140013000001"),
            ("sram_0x40000000_alfid14", "23144000000001"),
        ):
            self._maybe_keepalive()
            rmba_probes[label] = self._uds(req, timeout_s=2.0).to_dict()

        # Safe minimal-length NRC fingerprinting for flash/memory UDS services (NEVER writes anything)
        service_fingerprints: dict[str, Any] = {}
        for label, req in (
            ("0x2C_DynamicallyDefineDID", "2C"),
            ("0x31_RoutineControl", "31"),
            ("0x34_RequestDownload", "34"),
            ("0x35_RequestUpload", "35"),
            ("0x3D_WriteMemoryByAddress", "3D"),
        ):
            self._maybe_keepalive()
            rep = self._uds(req, timeout_s=2.0)
            service_fingerprints[label] = {
                "supported_in_extended": rep.nrc not in (0x11, 0x7F, None),
                "reply": rep.to_dict(),
            }

        # Optional Programming Session probe (0x10 02) — ONLY if explicitly enabled (engine OFF!)
        prog_probe: dict[str, Any] | None = None
        if self.opt.probe_programming:
            self._log("  [optioneel] Testen Programming Session (0x10 02)...")
            p_rep = self._uds("1002", timeout_s=3.0)
            prog_probe = {"enter_1002": p_rep.to_dict()}
            if p_rep.positive:
                prog_probe["seed_2701"] = self._uds("2701", timeout_s=2.0).to_dict()
                prog_probe["seed_2703"] = self._uds("2703", timeout_s=2.0).to_dict()
                prog_probe["probe_23_rmba"] = self._uds("23140000000001", timeout_s=2.0).to_dict()
                prog_probe["probe_34_reqdl"] = self._uds("34", timeout_s=2.0).to_dict()
                prog_probe["probe_35_requl"] = self._uds("35", timeout_s=2.0).to_dict()
                # Cleanly exit bootloader via Hard Reset (0x11 01)
                prog_probe["exit_1101"] = self._uds("1101", timeout_s=3.0).to_dict()
                time.sleep(0.5)

        return {
            "sessions": sessions,
            "extended_session_active": ext_rep.positive,
            "security_access_0x27": security_levels,
            "read_memory_0x23": rmba_probes,
            "service_fingerprints": service_fingerprints,
            "programming_session_probe": prog_probe,
        }

    def _maybe_keepalive(self) -> None:
        now = time.monotonic()
        if now - self._last_keepalive >= 1.8:
            self._cmd("3E80", timeout_s=0.3)
            self._last_keepalive = now

    def _scan_live_dids(self) -> dict[str, Any]:
        # Re-enter extended session cleanly before live DID scan
        self._uds("1003", timeout_s=1.5)
        self._last_keepalive = time.monotonic()
        # Use tighter timeout for fast DID sweep (80 ms per non-existent DID)
        self._cmd("ATST 14")

        found: list[dict[str, Any]] = []
        nrc_stats: dict[str, int] = {}
        total_probed = 0
        t_start = time.monotonic()

        total_count = sum((hi - lo + 1) for lo, hi in self.opt.did_ranges)
        self._log(f"  Scannen van {total_count} UDS 0x22 live-DIDs over {len(self.opt.did_ranges)} bereiken...")

        for lo, hi in self.opt.did_ranges:
            for did in range(lo, hi + 1):
                self._maybe_keepalive()
                total_probed += 1
                rep = self._uds(f"22{did:04X}", timeout_s=1.2)
                if rep.positive and len(rep.payload) >= 2:
                    data = rep.payload[2:]
                    entry: dict[str, Any] = {
                        "did": f"0x{did:04X}",
                        "length": len(data),
                        "hex": data.hex(" ").upper(),
                    }
                    if len(data) == 1:
                        entry["u8"] = data[0]
                    elif len(data) == 2:
                        entry["u16_be"] = int.from_bytes(data, "big")
                        entry["s16_be"] = int.from_bytes(data, "big", signed=True)
                    elif len(data) == 4:
                        entry["u32_be"] = int.from_bytes(data, "big")
                    asc = bytes_to_clean_ascii(data)
                    if asc:
                        entry["ascii"] = asc
                    found.append(entry)
                elif rep.nrc is not None:
                    k = f"0x{rep.nrc:02X}_{rep.nrc_text}"
                    nrc_stats[k] = nrc_stats.get(k, 0) + 1
                if total_probed % 100 == 0 or total_probed == total_count:
                    elapsed = time.monotonic() - t_start
                    self._log(
                        f"    voortgang: {total_probed}/{total_count} DIDs ({len(found)} gevonden, {elapsed:.1f}s)"
                    )

        self._cmd("ATST 32")
        return {
            "ranges_scanned": [f"0x{lo:04X}-0x{hi:04X}" for lo, hi in self.opt.did_ranges],
            "total_probed": total_probed,
            "found_count": len(found),
            "duration_s": round(time.monotonic() - t_start, 2),
            "nrc_summary": nrc_stats,
            "dids": found,
        }

    def _probe_ccp(self) -> dict[str, Any]:
        """Read-only CAN Calibration Protocol (CCP) CONNECT check on common Marelli CAN IDs."""
        results: dict[str, Any] = {}
        self._cmd("ATCAF0")
        self._cmd("ATH1")
        self._cmd("ATST 19")
        try:
            for cand in CCP_CANDIDATES:
                self._cmd(f"ATSP{cand['protocol']}")
                self._cmd(f"ATSH {cand['tx']}")
                self._cmd(f"ATCRA {cand['rx']}")
                # CCP CONNECT (0x01), CTR=0x01, station addr (little-endian 2 bytes)
                raw = self._cmd(f"01 01 {cand['station'][:2]} {cand['station'][2:]} 00 00 00 00", timeout_s=1.0)
                responded = bool(raw) and "NO DATA" not in raw.upper() and "ERROR" not in raw.upper()
                results[cand["label"]] = {"responded": responded, "raw": raw}
        finally:
            self._cmd("ATH0")
            self._cmd("ATCAF1")
            if self._active_addr:
                self._apply_uds_addressing(self._active_addr)
        return results

    def _restore_default_state(self) -> None:
        try:
            if self._active_addr:
                self._apply_uds_addressing(self._active_addr)
                self._cmd("1001", timeout_s=1.0)
            self._cmd("ATD", timeout_s=1.0)
        except Exception:
            pass

    def run(self) -> dict[str, Any]:
        """Run the full read-only reconnaissance sequence and return a structured report."""
        started = datetime.now(timezone.utc).isoformat()
        report: dict[str, Any] = {
            "tool": "open8gmf",
            "version": "0.1.0",
            "started_at_utc": started,
            "read_only": True,
        }

        self._log("[1/6] Adapter initialiseren...")
        report["adapter"] = self._init_adapter()
        self._log(
            f"  Adapter: {report['adapter'].get('ati')} | {report['adapter'].get('stdi')} | Accu: {report['adapter'].get('battery_v')}"
        )

        try:
            self._log("[2/6] OBD-II verbinding testen (29-bit / 11-bit CAN)...")
            report["obd"] = self._select_obd_protocol()
            if not report["obd"].get("connected"):
                self._log("  [!] Geen OBD-verbinding. Staat het contact op MAR?")
                return report
            self._log(
                f"  Verbonden via: {report['obd'].get('protocol_name')} ({len(report['obd'].get('supported_mode01_pids', []))} Mode 01 PIDs)"
            )

            self._log("[3/6] Mode 09 (VIN, Calibration ID, CVN) lezen...")
            report["mode09"] = self._read_mode09()

            self._log("[4/6] Fysieke UDS-adressering & ECU-identificatie uitlezen...")
            addr = self._discover_uds_addressing()
            report["uds_addressing"] = addr
            if not addr:
                self._log("  [!] Geen antwoord op bekende UDS-adressen (18DA10F1 / 7E0).")
                return report
            self._log(f"  UDS actief op: {addr['label']} (TX={addr['tx_header']}, RX={addr['rx_filter']})")

            report["identification"] = self._scan_identification()
            for k, v in report["identification"]["uds_0x22"].items():
                val_disp = v.get("ascii") or v.get("hex")
                self._log(f"    {k}: {val_disp}")

            self._log("[5/6] UDS sessies, SecurityAccess seeds (alleen RequestSeed) & services testen...")
            report["uds_capabilities"] = self._probe_sessions_and_services()

            if not self.opt.skip_did_scan:
                self._log("[6/6] Live sensor DIDs scannen (knock, boost, wastegate, MultiAir)...")
                report["live_dids"] = self._scan_live_dids()
            else:
                self._log("[6/6] Live DID scan overgeslagen (--skip-did-scan).")

            if not self.opt.skip_ccp:
                self._log("[extra] CCP (CAN Calibration Protocol) check...")
                report["ccp_probe"] = self._probe_ccp()
        finally:
            self._restore_default_state()

        report["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        return report
