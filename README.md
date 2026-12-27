# Open Marelli 8GMF / 8GMK

**Open-source OBD-II reconnaissance, protocol discovery, checksum tools, and calibration definitions** for **Magneti Marelli IAW 8GMF / 8GMK** ECUs (Freescale PowerPC MPC5553 / MPC5565) found in Alfa Romeo Giulietta, MiTo, Fiat Punto Evo / Bravo, and Abarth 1.4 MultiAir vehicles.

Inspired by community open-source projects like **Nisprog + RomRaider** (Nissan) and **NefMoto** (Bosch ME7): everything discovered here is documented and shared openly.

---

## Roadmap

1. **Phase 1 — OBD-II Recon & Live DID Discovery** *(current)*
   - Read exact ECU HW/SW/Boot ID, Calibration ID (`09 04`), and CVN (`09 06`) via standard OBDLink SX / ELM327 over 29-bit 500k CAN.
   - Discover supported UDS services (`0x10`, `0x22`, `0x23`, `0x27` SecurityAccess seed format, `0x34`, `0x35`, `0x3D`) and check CCP availability.
   - Map internal UDS `0x22` live sensor DIDs (per-cylinder knock retard, desired vs. actual boost, wastegate duty cycle, requested torque, MultiAir phase, EGT).
2. **Phase 2 — Firmware & Bootloader Reverse Engineering**
   - Reverse-engineer PowerPC MPC5553 firmware (`r2` calibration pointer, `r13` RAM pointer).
   - Document & implement open-source UDS `0x27` seed/key algorithm and flash checksum calculator.
3. **Phase 3 — Open-Source OBD-II Reader & Flasher**
   - Safe, verified backup, checksum verification, and flashing over standard CAN interfaces.
4. **Phase 4 — Community Map Definitions**
   - Done for `3S21DC54`: [XDF](defs/MM8GMFHW503-3S21DC54.xdf), [index of all 629 tables](defs/3S21DC54-table-index.csv) and [how boost, torque and ignition work](docs/re-boost-torque-ignition-3S21DC54.md).
   - Open TunerPro `.xdf` and RomRaider `.xml` definitions (driver wish / pedal-to-torque, boost target, wastegate duty, ignition advance, knock control, MultiAir intake valve timing, fueling).

---

## Quick Start (Windows — 1-Klik met OBDLink SX)

1. Download of clone deze repository op je Windows-laptop (Python 3.10+ vereist).
2. Sluit je **OBDLink SX USB** aan op de OBD-II poort van de Giulietta en op je laptop.
3. Zet het contact aan (**MAR**, **motor UIT**!).
4. Dubbelklik op **`Run_8GMF_Recon.bat`**.
   - De eerste keer maakt hij automatisch `.venv` aan en installeert `pyserial`.
   - Daarna voert hij in ~20–30 seconden de volledig **read-only** verkenning uit en slaat alles op in `recon_8gmf_<datum>.json`.

### Extra opties (via PowerShell / terminal)

```powershell
# Offline testen zonder auto (ingebouwde 8GMF simulator):
.\.venv\Scripts\open8gmf.exe recon --simulate

# Alleen ECU ID + SecurityAccess seeds (supersnel, 3 seconden):
.\.venv\Scripts\open8gmf.exe recon --skip-did-scan

# Inclusief Programming Session (0x10 02) & bootloader seed check (ALLEEN motor UIT!):
.\.venv\Scripts\open8gmf.exe recon --probe-programming

# Eigen UDS 0x22 DID-bereik scannen:
.\.venv\Scripts\open8gmf.exe recon --did-range 1000-1FFF
```

---

## Safety & Read-Only Guarantees

- The default `open8gmf recon` command is **100% read-only**:
  - It **never** sends SecurityAccess keys (only `RequestSeed`, so it will never trigger ECU key lockout).
  - It **never** writes flash, EEPROM, or calibration data.
  - It restores Default Diagnostic Session (`0x10 01`) and resets adapter framing (`ATD`) on exit.
- The optional `--probe-programming` flag enters Programming Session (`0x10 02`) to check bootloader seeds and services, then immediately issues `0x11 01` ECU Reset to return cleanly to normal operation. Only use it with **ignition ON, engine OFF**, and healthy battery voltage (`> 12.0 V`).

---

## Tuning: read this first

- **Do not raise `0x1F6B62`.** Earlier versions of this repository called it an overboost threshold. It is the maximum turbo speed; raising it, or scaling `0x1F6808..0x1F685F`, switches off overspeed protection.
- `src/open8gmf/stage1_euro95.py` still does both, and is **not recommended**. It is kept only so that existing files can be reproduced and recognised.
- Ignition below 0° under boost is no proof of knock on this ECU.

## Known 8GMF Quirks Documented

- **Mode 01 PID `0x0E` (Timing Advance):** The 8GMF encodes positive BTDC timing as `A / 2` (`0x00` = `0.0°`, `0x10` = `+8.0°`) instead of standard SAE J1979 (`A / 2 - 64`). When internal timing drops below `0.0°` (**ATDC**, e.g. at idle torque control, or under boost, where the factory base map itself is negative at high filling), the ECU saturates PID `0x0E` to **`0x7F` (`127`)** instead of sending a negative signed byte.
- **Mode 01 PIDs `0x06` / `0x07` (STFT / LTFT):** Sent as signed 8-bit (`0x00` = `0%`) instead of standard `0x80` = `0%`.
