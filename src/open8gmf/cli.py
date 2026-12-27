"""Command-line interface for open8gmf."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from open8gmf.ccp_dump import REGION_PRESETS, CcpFlashDumper
from open8gmf.recon import DEFAULT_LIVE_DID_RANGES, Marelli8GMFRecon, ReconOptions
from open8gmf.transport import Mock8GMFTransport, SerialTransport, list_serial_ports


def _parse_hex_int(val: str) -> int:
    return int(val, 0)


def _parse_did_range(spec: str) -> tuple[int, int]:
    parts = spec.strip().split("-")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(f"Ongeldig DID-bereik '{spec}', gebruik bijv. 1800-19FF")
    lo = int(parts[0], 16)
    hi = int(parts[1], 16)
    if not (0 <= lo <= hi <= 0xFFFF):
        raise argparse.ArgumentTypeError(f"DID-bereik buiten 0000-FFFF: '{spec}'")
    return lo, hi


def _print_summary(report: dict) -> None:
    print("\n" + "=" * 62)
    print("  SAMENVATTING 8GMF OBD-II RECON")
    print("=" * 62)
    ids = report.get("identification", {}).get("uds_0x22", {})
    for key in ("0xF191_HW_NUMBER", "0xF194_SUPPLIER_SW_NUMBER", "0xF195_SUPPLIER_SW_VERSION", "0xF187_SPARE_PART_NUMBER", "0xF180_BOOT_SW_ID"):
        if key in ids:
            print(f"  {key:26s}: {ids[key].get('ascii') or ids[key].get('hex')}")
    m09 = report.get("mode09", {})
    for key in ("0904_CALID", "0906_CVN"):
        if key in m09 and (m09[key].get("ascii") or m09[key].get("hex")):
            print(f"  {key:26s}: {m09[key].get('ascii') or m09[key].get('hex')}")

    caps = report.get("uds_capabilities", {})
    sec = caps.get("security_access_0x27", {})
    active_sec = {k: v for k, v in sec.items() if isinstance(v, dict) and v.get("supported") is True}
    print(f"  SecurityAccess 0x27 levels: {list(active_sec.keys()) or 'geen in extended session'}")
    for lvl, info in active_sec.items():
        print(f"    level {lvl}: {info['seed_length_bytes']} bytes, seeds={info['seeds']}")

    rmba = caps.get("read_memory_0x23", {})
    for k, v in rmba.items():
        status = "POSITIVE!" if v.get("positive") else f"{v.get('nrc_hex')} {v.get('nrc_name') or v.get('error')}"
        print(f"  ReadMemory 0x23 ({k}): {status}")

    fps = caps.get("service_fingerprints", {})
    supported_svcs = [k for k, v in fps.items() if v.get("supported_in_extended")]
    print(f"  Actieve flash/mem services: {supported_svcs or 'geen in extended session'}")

    live = report.get("live_dids")
    if live:
        print(f"  Live UDS 0x22 DIDs        : {live.get('found_count')} gevonden (van {live.get('total_probed')} gescand in {live.get('duration_s')}s)")
    print("=" * 62)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="open8gmf",
        description="Open-source OBD-II recon & tuning toolkit voor Magneti Marelli 8GMF / 8GMK",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("ports", help="Toon beschikbare COM/USB seriële poorten")

    p_recon = sub.add_parser("recon", help="Voer read-only 8GMF OBD-II verkenning uit en sla JSON op")
    p_recon.add_argument("--port", help="COM-poort (bijv. COM4 of /dev/ttyUSB0). Leeg = auto-detectie.")
    p_recon.add_argument("--simulate", action="store_true", help="Gebruik ingebouwde 8GMF simulator (zonder auto)")
    p_recon.add_argument("--out", help="Pad voor JSON-rapport (standaard: recon_8gmf_<datum>.json)")
    p_recon.add_argument("--skip-did-scan", action="store_true", help="Sla live 0x22 DID-scan over (alleen ID & security)")
    p_recon.add_argument("--skip-ccp", action="store_true", help="Sla CCP check over")
    p_recon.add_argument(
        "--did-range",
        action="append",
        type=_parse_did_range,
        help="Eigen hex DID-bereik (bijv. --did-range 1800-19FF), mag meerdere keren",
    )
    p_recon.add_argument(
        "--probe-programming",
        action="store_true",
        help="Optioneel: test ook Programming Session (0x10 02 + 0x27 01 seed + 0x11 01 reset). Alleen met motor UIT!",
    )

    p_dump = sub.add_parser(
        "dump",
        help="100% read-only OBD-II MPC5565 flash dump via 28_53 bootloader CCP UPLOAD (motor UIT, contact AAN)",
    )
    p_dump.add_argument("--port", help="COM-poort (bijv. COM4 of /dev/ttyUSB0). Leeg = auto-detectie.")
    p_dump.add_argument("--simulate", action="store_true", help="Gebruik ingebouwde 8GMF simulator (zonder auto)")
    p_dump.add_argument(
        "--region",
        choices=sorted(REGION_PRESETS.keys()),
        default="calib",
        help="Standaard bereik: calib (128 KB 0x1E0000..0x1FFFFF), boot (128 KB), of full (2 MB)",
    )
    p_dump.add_argument("--start", type=_parse_hex_int, help="Optioneel aangepast startadres (bijv. 0x1F0000)")
    p_dump.add_argument("--length", type=_parse_hex_int, help="Optionele aangepaste lengte in bytes (bijv. 0x100)")
    p_dump.add_argument("--out", help="Uitvoerbestand (standaard: dump_8gmf_<region>_<datum>.bin)")

    args = parser.parse_args(argv)

    if args.command == "ports":
        ports = list_serial_ports()
        if not ports:
            print("Geen seriële poorten gevonden.")
            return 0
        for p in ports:
            print(f"{p.device:12s} | score={p.score:3d} | {p.description} ({p.hwid})")
        return 0

    if args.command == "recon":
        tx = Mock8GMFTransport() if args.simulate else SerialTransport(port=args.port)
        opts = ReconOptions(
            did_ranges=args.did_range if args.did_range else list(DEFAULT_LIVE_DID_RANGES),
            skip_did_scan=bool(args.skip_did_scan),
            probe_programming=bool(args.probe_programming),
            skip_ccp=bool(args.skip_ccp),
        )
        try:
            tx.open()
            recon = Marelli8GMFRecon(tx, opts)
            report = recon.run()
        except Exception as exc:
            print(f"[FOUT] {exc}", file=sys.stderr)
            return 1
        finally:
            tx.close()

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = Path(args.out) if args.out else Path.cwd() / f"recon_8gmf_{stamp}.json"
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        _print_summary(report)
        print(f"\nVolledig rapport opgeslagen in: {out_path.resolve()}")
        return 0

    if args.command == "dump":
        start, length = REGION_PRESETS[args.region]
        if args.start is not None:
            start = args.start
        if args.length is not None:
            length = args.length

        tx = Mock8GMFTransport() if args.simulate else SerialTransport(port=args.port)
        try:
            tx.open()
            dumper = CcpFlashDumper(tx)

            def _progress(done: int, total: int) -> None:
                pct = (done * 100.0) / total
                print(f"\r  Lezen 0x{start:06X}..0x{start + total:06X}: {done}/{total} bytes ({pct:5.1f}%)", end="", flush=True)

            res = dumper.dump(start, length, progress_cb=_progress)
            print()
        except Exception as exc:
            print(f"\n[FOUT] {exc}", file=sys.stderr)
            return 1
        finally:
            tx.close()

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = Path(args.out) if args.out else Path.cwd() / f"dump_8gmf_{args.region}_{stamp}.bin"
        out_path.write_bytes(res.data)
        print(f"OK! {res.length} bytes gelezen via {res.ccp_mode} in {res.duration_s}s -> {out_path.resolve()}")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
