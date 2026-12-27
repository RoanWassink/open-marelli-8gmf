"""Tests for open8gmf ISO-TP parsing and Marelli 8GMF reconnaissance."""

from __future__ import annotations

import json
from pathlib import Path

from open8gmf.cli import main
from open8gmf.isotp import decode_supported_pids, extract_isotp_messages, parse_uds_reply
from open8gmf.recon import Marelli8GMFRecon, ReconOptions
from open8gmf.transport import Mock8GMFTransport


def test_isotp_single_and_multiframe_caf1() -> None:
    single = extract_isotp_messages("62 13 02 00 55")
    assert single == [bytes([0x62, 0x13, 0x02, 0x00, 0x55])]

    multi = extract_isotp_messages("00E\r0: 62 F1 91 4D 4D 38\r1: 47 4D 46 48 57 35 30\r2: 33 00 00 00 00 00 00")
    assert len(multi) == 1
    assert multi[0][:3] == b"\x62\xF1\x91"
    assert multi[0][3:] == b"MM8GMFHW503"


def test_isotp_ath1_29bit_multiframe() -> None:
    raw = (
        "18DAF110 10 0E 62 F1 91 4D 4D 38\r"
        "18DAF110 21 47 4D 46 48 57 35 30\r"
        "18DAF110 22 33 00 00 00 00 00 00"
    )
    msgs = extract_isotp_messages(raw)
    assert len(msgs) == 1
    assert msgs[0] == b"\x62\xF1\x91MM8GMFHW503"


def test_uds_response_pending_ignored_when_final_arrives() -> None:
    rep = parse_uds_reply("7F 10 78\r50 02 00 32 01 F4", 0x10)
    assert rep.ok is True
    assert rep.positive is True
    assert rep.payload == bytes([0x02, 0x00, 0x32, 0x01, 0xF4])


def test_uds_nrc_decoding() -> None:
    rep = parse_uds_reply("7F 23 33", 0x23)
    assert rep.ok is True
    assert rep.positive is False
    assert rep.nrc == 0x33
    assert rep.nrc_text == "securityAccessDenied"


def test_supported_pid_decoding() -> None:
    pids = decode_supported_pids("41 00 BE 3F A8 13", 0x00)
    assert 0x0C in pids  # RPM
    assert 0x0E in pids  # Timing advance
    assert 0x20 in pids  # Next PID block


def test_full_simulated_recon_with_programming_probe() -> None:
    tx = Mock8GMFTransport()
    tx.open()
    try:
        opts = ReconOptions(
            did_ranges=[(0x1300, 0x1305), (0x18B8, 0x18BC), (0x1920, 0x1942)],
            probe_programming=True,
            log_cb=lambda _: None,
        )
        report = Marelli8GMFRecon(tx, opts).run()
    finally:
        tx.close()

    assert report["obd"]["connected"] is True
    assert report["uds_addressing"]["tx_header"] == "DA10F1"
    ids = report["identification"]["uds_0x22"]
    assert ids["0xF191_HW_NUMBER"]["ascii"] == "MM8GMFHW503"
    assert ids["0xF194_SUPPLIER_SW_NUMBER"]["ascii"].startswith("1842A823")
    assert report["mode09"]["0906_CVN"]["hex"] == "DE AD BE EF"

    sec = report["uds_capabilities"]["security_access_0x27"]
    assert sec["0x01"]["supported"] is True
    assert sec["0x01"]["seed_length_bytes"] == 4
    assert len(sec["0x01"]["seeds"]) == 3

    rmba = report["uds_capabilities"]["read_memory_0x23"]["flash_0x00000000_alfid14"]
    assert rmba["nrc_hex"] == "0x33"

    prog = report["uds_capabilities"]["programming_session_probe"]
    assert prog["enter_1002"]["positive"] is True
    assert prog["seed_2701"]["positive"] is True
    assert prog["exit_1101"]["positive"] is True

    found_dids = {d["did"] for d in report["live_dids"]["dids"]}
    assert {"0x1302", "0x18BA", "0x1924", "0x1935", "0x1940"}.issubset(found_dids)


def test_cli_simulate_writes_valid_json(tmp_path: Path) -> None:
    out_file = tmp_path / "out.json"
    rc = main(["recon", "--simulate", "--did-range", "1300-1305", "--out", str(out_file)])
    assert rc == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["identification"]["uds_0x22"]["0xF191_HW_NUMBER"]["ascii"] == "MM8GMFHW503"
