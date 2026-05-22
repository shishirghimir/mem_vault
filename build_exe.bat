@echo off
REM MemVault standalone .exe builder (Windows)
REM Produces dist\MemVault.exe — single-file executable bundling Python,
REM Tkinter, and Volatility 3. No install required on the target machine.

setlocal
cd /d "%~dp0"

echo Installing/refreshing build dependencies...
python -m pip install -q --upgrade pyinstaller volatility3 || goto :err

echo.
echo Building MemVault.exe (this can take 2-4 minutes - vol3 has ~190 plugins to bundle)...
python -m PyInstaller ^
    --noconfirm ^
    --onefile ^
    --windowed ^
    --name MemVault ^
    --collect-all volatility3 ^
    --hidden-import yara ^
    --hidden-import capstone ^
    --hidden-import pefile ^
    mem_vault.py || goto :err

echo.
echo ============================================================
echo  BUILD OK
echo  Output: %CD%\dist\MemVault.exe
echo  Note: this .exe is Windows-only. For Linux see build_linux.sh.
echo ============================================================
goto :eof

:err
echo.
echo BUILD FAILED. See output above.
exit /b 1
