@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Open Marelli 8GMF — OBD-II Recon Tool (Read-Only)
echo   Alfa Romeo Giulietta / MiTo / Fiat / Abarth 1.4 MultiAir
echo ============================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [FOUT] Python 3.10+ niet gevonden in PATH.
    echo Installeer Python via https://www.python.org/downloads/ (vink "Add Python to PATH" aan).
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/2] Virtuele omgeving (.venv) aanmaken en dependencies installeren...
    python -m venv .venv
    if errorlevel 1 (
        echo [FOUT] Kon .venv niet aanmaken.
        pause
        exit /b 1
    )
    .\.venv\Scripts\python.exe -m pip install --upgrade pip >nul
    .\.venv\Scripts\python.exe -m pip install -e .
    if errorlevel 1 (
        echo [FOUT] Installatie mislukt.
        pause
        exit /b 1
    )
)

echo [2/2] Start 8GMF OBD-II Recon (contact op MAR, motor UIT)...
echo.
.\.venv\Scripts\open8gmf.exe recon %*

echo.
echo Klaar! Stuur het aangemaakte recon_8gmf_*.json bestand terug voor analyse.
pause
