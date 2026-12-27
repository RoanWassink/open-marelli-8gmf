"""The XDF must agree with the table index, which comes from the interpolation calls in the decompiled code."""

from __future__ import annotations

import csv
import xml.etree.ElementTree as ET
from pathlib import Path

DEFS = Path(__file__).resolve().parent.parent / "defs"
ROOT = ET.parse(DEFS / "MM8GMFHW503-3S21DC54.xdf").getroot()
with open(DEFS / "3S21DC54-table-index.csv", newline="") as _fh:
    INDEX = {int(r["address"], 16): r for r in csv.DictReader(_fh)}


def _axis(table: ET.Element, name: str) -> ET.Element:
    return next(a for a in table.findall("XDFAXIS") if a.get("id") == name)


def _address(axis: ET.Element) -> str:
    return axis.find("EMBEDDEDDATA").get("mmedaddress", "")


def test_tables_are_unique_and_inside_the_calibration_block() -> None:
    tables = ROOT.findall("XDFTABLE")
    assert len({t.get("uniqueid") for t in tables}) == len(tables)
    assert len({t.findtext("title") for t in tables}) == len(tables)
    categories = len(ROOT.findall("XDFHEADER/CATEGORY"))
    for t in tables:
        z = _axis(t, "z").find("EMBEDDEDDATA")
        size = int(z.get("mmedrowcount")) * int(z.get("mmedcolcount")) * int(z.get("mmedelementsizebits")) // 8
        assert 0x1E0000 <= int(z.get("mmedaddress"), 16) <= 0x200000 - size
        assert 1 <= int(t.find("CATEGORYMEM").get("category")) <= categories


def test_two_dimensional_tables_match_the_code() -> None:
    checked = 0
    for t in ROOT.findall("XDFTABLE"):
        z = _axis(t, "z").find("EMBEDDEDDATA")
        row = INDEX.get(int(z.get("mmedaddress"), 16))
        if row is None or not row["y_axis"]:
            continue
        assert (z.get("mmedrowcount"), z.get("mmedcolcount")) == (row["rows"], row["cols"]), t.findtext("title")
        assert int(z.get("mmedtypeflags"), 16) & 1 == int(row["signed"])
        for name in ("x", "y"):
            assert _address(_axis(t, name)) in ("", row[f"{name}_axis"]), t.findtext("title")
        checked += 1
    assert checked >= 20


def test_turbo_speed_limit_carries_a_warning() -> None:
    t = next(t for t in ROOT.findall("XDFTABLE") if _address(_axis(t, "z")) == "0x1F6B62")
    assert "DO NOT RAISE" in t.findtext("description")
