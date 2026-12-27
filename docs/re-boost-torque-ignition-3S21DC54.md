# Boost, torque and ignition in `3S21DC54`: what the code does

From a full 2.0 MB dump of a stock ECU (`MM8GMFHW503` / `51896767` / `3S21DC54`), decompiled with Ghidra. Its calibration block is byte for byte equal to the stock 128 KB file used elsewhere in this repository.

This page **corrects** several earlier labels. They were guessed from table shapes and from comparing tuned files; the code shows otherwise.

| Address | Earlier label | What the code does with it |
|---|---|---|
| `0x1F6B62` | Overboost fault thresholds | **Maximum compressor speed** (×8 = 220,000 / 230,000 / 300,000 rpm). Raising it switches off turbo overspeed protection |
| `0x1F6808`, `0x1F681C`, `0x1F684C` | Torque / air scaling curves | Surge flow, flow axis and maximum flow of the **compressor map** `0x1F6860` |
| `0x1F6360` rows 2, 3, 5, 11 | Overboost, All-Weather, Cold | **Natural gas** (CNG). A petrol car never reads them |
| `0x1F29BA` / `0x1F2B7A` | Boost / airload request A / B | Manifold pressure setpoint per cylinder filling, petrol / CNG. Not a torque request |
| `0x1F6168` | Boost target 2D map | Reference pressure, only subtracted from the measured one |
| `0x1F33C8` | Torque / boost limiter | **Cruise control**: maximum acceleration per gear (X/2048 m/s²), `TBMAXACC` |
| `0x1F3438` | Last row of `0x1F33C8` | **Cruise control**: maximum torque by rpm (X/16 Nm, 145-200 Nm), `TBMAXTRQ` |
| `0x1EAACA` / `0x1EACCA` | High-load torque ceiling | **Pedal maps for Dynamic** (pedal % × rpm → Nm) |
| `0x1EB08A` / `0x1EB28A` | Driver wish torque, X/64 Nm | Pedal → **power** (X/128 kW) by vehicle speed |
| `0x1E740C` | Ignition base | Ignition base for **CNG**. Petrol uses `0x1E71DC` |

## 1. How to read the tables

- Small-data anchors: `r13 = 0x400095E8`, `r2 = 0x0013460C`.
- `0x11DF04(axis_end, value, n)`: unsigned axis lookup. **The pointer is the end of the axis**, so the axis starts at `axis_end - 2*n`. `0x11DE94` is the signed version.
- `0x11DFA0` / `0x11DF74`: 1-D table, unsigned / signed. `0x11E038` / `0x11DFCC(table, x, y, width)`: 2-D table, unsigned / signed.
- [`defs/3S21DC54-table-index.csv`](../defs/3S21DC54-table-index.csv) lists the 644 calibration tables found through these calls, with size, axes, inputs and call sites. It comes from register tracking on the machine code and was compared with the decompiler output. In all 243 2-D tables the width equals the length of the x axis, and no two of them overlap.

| RAM | Meaning | RAM | Meaning |
|---|---|---|---|
| `0x40002668` | Engine speed | `0x40003F68` | Desired boost (DID `0x1828`) |
| `0x40003A84` | Relative cylinder filling | `0x40004F02` | Measured boost (DID `0x1827`) |
| `0x400028FA` | Requested filling | `0x40003A8C` | Air flow (DID `0x181D`, ×0.125 kg/h) |
| `0x40003B62` | MultiAir valve mode, 3 = full lift | `0x400020AB` | 2 = Dynamic |
| `0x4000216A` | 1 = running on natural gas | `0x40003784` / `0x40003026` | Actual / desired torque (1/16 Nm) |

**Natural gas.** The torque model (`0x0B0D98`) divides by an air-fuel ratio of 14.6 when `0x4000216A` is 0 and by 17.0 when it is 1, and `0x065864` / `0x065E34` switch over cylinder by cylinder. Nearly every table therefore exists twice.

## 2. Boost limit = torque limit

`0x0C87C0` picks one of eight curves and calculates

```
limit = curve(rpm) * air_temp_factor(IAT, rpm) * warm-up factor * altitude factor
```

| Row (0-based) | Petrol / CNG | Mode | Valves | Marelli name (8GMK) |
|---|---|---|---|---|
| 0 | Petrol | Normal | full lift | *(first of the set)* |
| 1 | Petrol | Dynamic | full lift | `TBMAXPNOMFLBNZSP` |
| 4 | Petrol | Normal | early closing | `TBMAXPNOMVVABNZ` |
| 12 | Petrol | Dynamic | early closing | `TBMXPNOMVVBNZSP` |
| 2, 3, 5, 11 | CNG | | | `TBMAXPNOMFLCNG`, `…FLCNGSP`, `…VVACNG`, `TBMXPNOMVVACNGSP` |
| 6-10, 13-15 | | overboost | | `…OVBST…`; not read by this software |

`0x0B7A7C` turns the limit into the largest possible filling, and `0x0B003C` turns that into the largest possible torque. The pedal maps ask for more than that at full pedal, so **these curves decide full-throttle torque**.

The pedal request itself is limited by `0x1E98AA` (Nm) and `0x1E96AA` (kW) plus margins (`0x096220`). In the stock file these are never below the Dynamic pedal maps. The aftermarket tune raises the pedal maps by up to 20 Nm but not these limits.

The air temperature factor (`0x1F5B78`) is 0.93 at 20 °C. A curve value of 2650 mbar gives 2464 mbar at the throttle.

## 3. Two valve modes, and why some tunes hesitate

The code switches between full lift (mode 3) and early closing by filling and rpm (`0x1F31F4`). Wanted manifold pressure (`0x07B8A4`) is then:

- **full lift:** the pressure needed for the requested filling;
- **early closing:** the larger of that pressure and the setpoint table `0x1F29BA`.

The factory gives the two modes different limit curves, so that both allow nearly the same torque. Calculated difference in Dynamic from 2700 rpm: stock 0-5 %, the aftermarket tune 6-13 %, `stage1_euro95` 7-14 %. Both tuned files put the same pressure in both modes. The tune also raises `0x1F29BA` by 25 % or more at part load, which widens the pressure step at a mode change.

In rides on that tune the throttle closed from 88 % to 33-52 % 37 times while the pedal was steady or rising. The mode change is the **likely** cause; it has not been measured yet. Logging DIDs `0x1827`, `0x1828` and `0x198C` together would show it.

## 4. Turbo protection

`0x0C87C0` divides the maximum compressor speed by √(air temperature) and reads the highest allowed pressure ratio from `0x1F6860` at the current corrected air flow. The aftermarket tune raises the speed limit to 300,000 rpm and stretches the flow axis by 15 %. By the factory model it asks for more than the stock turbo may deliver above about 4800 rpm. Leave these tables stock unless the turbo is changed.

## 5. Ignition

The petrol base map `0x1E71DC` (% filling × rpm, X/16 deg) is negative by design at high filling:

| rpm | 100 % | 140 % | 180 % | 200 % | 240 % |
|---|---|---|---|---|---|
| 2000 | 10.8 | -3.5 | -6.8 | -8.0 | -9.0 |
| 3000 | 16.5 | 5.0 | -1.3 | -1.5 | -3.3 |
| 4000 | 18.5 | 10.0 | 5.5 | 3.0 | 0.0 |

So **timing after TDC under boost is normal and does not prove knock**. Use the knock retard per cylinder (DIDs `0x186C`-`0x186F`).

The 8GMK has separate boost limits for low-octane fuel. This software multiplies the limit by a variable (`0x400039B8`) that the code only ever sets to 1.0, so no such reduction was found here.

## 6. How this was checked

- The original `0x0C87C0` was run in a CPU emulator (Unicorn) on three calibrations, two modes, three air temperatures and ten speeds. A separate reimplementation gave the same limit in all 360 comparisons.
- The ECU's own maximum torque for Normal and Dynamic at 3000 rpm has a ratio of 0.916. The factory figures, 230 and 250 Nm, give 0.920. The absolute value needs one scale factor (0.865).
- On the aftermarket tune the limit is 2464 mbar at 20 °C. Logged manifold pressure at steady high load was 241-248 kPa.
- A second, independent static analysis of the same dump found 239 2-D maps. All 239 are in the index with the same signedness, and 229 have the same size. For the other ten, three had no size there and seven were inferred; the code gives the sizes used here.
- The order of the 16 curves, the spacing of the compressor tables and the table names match a community XDF for the closely related 8GMK (`K540MC63`, by MPa). Addresses differ between the two.

**Not confirmed:** calculated torque above about 4000 rpm (the model is too optimistic there), the exact role of ignition maps other than the base map, and anything on a car running a new calibration.
