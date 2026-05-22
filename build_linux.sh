#!/usr/bin/env bash
# MemVault standalone binary builder (Linux)
# Produces dist/MemVault — a single-file ELF executable for Linux x86_64.
# This MUST be run on Linux (native or WSL); PyInstaller cannot cross-compile
# from Windows to Linux. A Windows .exe and a Linux binary are different
# executable formats (PE vs ELF) — you build each on its own platform.

set -e
cd "$(dirname "$0")"

echo "Installing/refreshing build dependencies..."
python3 -m pip install --quiet --upgrade pyinstaller volatility3

echo
echo "Building MemVault (single-file, no console)..."
python3 -m PyInstaller \
    --noconfirm \
    --onefile \
    --windowed \
    --name MemVault \
    --collect-all volatility3 \
    --hidden-import yara \
    --hidden-import capstone \
    --hidden-import pefile \
    mem_vault.py

echo
echo "============================================================"
echo "  BUILD OK"
echo "  Output: $(pwd)/dist/MemVault"
echo "  Make sure the target Linux machine has glibc compatible"
echo "  with the build host. For maximum compatibility, build"
echo "  inside an old distro (Ubuntu 20.04 / CentOS 7) or a Docker"
echo "  container based on python:3.11-slim."
echo "============================================================"
