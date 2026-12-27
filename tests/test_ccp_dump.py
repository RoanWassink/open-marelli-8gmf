"""Unit tests for read-only 28_53 bootloader CCP flash dumping (both 50 C2 and 10 C1 unlock paths)."""

from __future__ import annotations

from pathlib import Path

from open8gmf.ccp_dump import CcpFlashDumper
from open8gmf.cli import main as cli_main
from open8gmf.security import seed_to_key_ccp_10c1
from open8gmf.transport import Mock8GMFTransport


def test_ccp_dump_direct_50c2_path() -> None:
    tx = Mock8GMFTransport(require_10c1_unlock=False)
    tx.open()
    try:
        res = CcpFlashDumper(tx).dump(0x1F0000, 64)
        assert res.ccp_mode == "EXCHANGE_ID_50C2"
        assert res.length == 64
        assert res.data == tx._flash[0x1F0000 : 0x1F0040]
    finally:
        tx.close()


def test_ccp_dump_fallback_10c1_unlock_path() -> None:
    tx = Mock8GMFTransport(require_10c1_unlock=True)
    tx.open()
    try:
        res = CcpFlashDumper(tx).dump(0x1E0000, 37)
        assert res.ccp_mode == "EXCHANGE_ID_10C1_UNLOCK"
        assert res.length == 37
        assert res.data == tx._flash[0x1E0000 : 0x1E0025]
    finally:
        tx.close()


def test_ccp_10c1_keygen_deterministic() -> None:
    k1 = seed_to_key_ccp_10c1(bytes.fromhex("11 22 33 44"))
    k2 = seed_to_key_ccp_10c1(bytes.fromhex("11 22 33 44"))
    assert len(k1) == 4
    assert k1 == k2


def test_cli_dump_simulate_writes_binary(tmp_path: Path) -> None:
    out_file = tmp_path / "sim_header.bin"
    rc = cli_main(["dump", "--simulate", "--start", "0x1F0000", "--length", "0x40", "--out", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    assert len(out_file.read_bytes()) == 0x40
