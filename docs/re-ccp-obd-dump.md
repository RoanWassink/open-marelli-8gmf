# Pure OBD-II Read-Only Flash Dump via `28_53` Bootloader CCP

Reverse-engineered directly from the `28_53` bootloader (`0x000000..0x01FFFF`) of `MM8GMFHW503` / `51896767` / `3S21DC54`.

## How It Works (100% Read-Only — Zero Flash Writes, No ECU Disassembly)

Commercial tools like IO Terminal dump the full 2.0 MB MPC5565 flash + 8 KB 95640 EEPROM over the OBD-II connector using the hidden CCP engine built straight into bootloader `28_53` (`0x017B50` → `0x018A5C`).

Even better: **no RAM applet is required to read the entire 2.0 MB MPC5565 internal flash (`0x000000..0x1FFFFF`)**, because CCP `SET_MTA` (`0x02`) + `UPLOAD` (`0x04`) has zero address restrictions on flash or SRAM!

### Exact Protocol Sequence

1. **Enter Bootloader & Arm CCP Bridge (29-bit UDS `18DA10F1` → `18DAF110`)**:
   - `10 02` → `50 02 00 32 01 F4` (enters `28_53` bootloader)
   - `10 62` → `50 62` (`0x016CF4`: sets RAM state `0x40000BB0 = 1`)
   - `27 62` → `67 62 <4-byte seed>` (`0x013820`: generates seed via `0x0051EC`, expected key via `0x005318`)
   - `27 63 <seed_to_key_2701_alt(seed)>` → `67 63` (`0x0138B0`: sets `0x40000BB0 = 3`, unlocking the bootloader CCP task at `0x017B74`)

2. **Native Bootloader CCP Memory Read (raw 29-bit CAN `0x1E394001` → `0x1E3D4001`)**:
   - `CONNECT` (`01 <ctr> 00 00 00 00 00 00`) → `FF 00 <ctr> FE <station_id> 00 00`
   - `EXCHANGE_ID` (`17 <ctr> 50 C2 00 00 00 00`) → table entry at `0x01FF14` (`50 C2 03 00`) sets `0xB85 = avail & ~protect = 0x03` (`CAL | DAQ/UPLOAD`) with no extra seed/key!
   - *(Fallback if `UPLOAD` returns `0x33`)*: `EXCHANGE_ID 10 C1` + `GET_SEED 02` + `UNLOCK` using [`seed_to_key_ccp_10c1`](../src/open8gmf/security.py) (`0x0197C4..0x019830`) unlocks full `0x53` privileges (`CAL | DAQ | DIAG | PGM`).
   - `SET_MTA` (`02 <ctr> 00 00 <addr32 BE>`) → sets pointer `0x4000000C` directly (`0x018E58`).
   - Loop `UPLOAD` (`04 <ctr> 05 00 00 00 00 00`) → returns `FF 00 <ctr> <5 bytes>` and auto-increments MTA (`0x018F20`).

3. **Clean Exit**:
   - CCP `DISCONNECT` (`07 <ctr> 01 00 00 00 00 00`), restore UDS `18DA10F1` / `18DAF110`, and send `11 01` (ECUReset).

## Usage

```bash
# Fast 128 KB calibration dump (0x1E0000..0x1FFFFF, ~25 seconds on OBDLink SX):
open8gmf dump --region calib --out my_giulietta_calib.bin

# Full 2.0 MB MPC5565 flash dump (0x000000..0x1FFFFF, ~3-5 minutes):
open8gmf dump --region full --out my_giulietta_full.bin

# Offline self-test without a car:
open8gmf dump --simulate --region calib --out /tmp/test_calib.bin
```
