# MemVault

**Memory Forensics GUI for Volatility 3** · Netanix Labs · Developer: Shishir Ghimire

A single tool that takes a memory dump from "I have a dump" to "I see what happened" — without typing `vol.py -f dump.mem windows.pslist.PsList` for every plugin.

![banner](screenshots/banner.png)

---

## What it does

- Loads `.raw` / `.mem` / `.dmp` / `.vmem` / `.lime` / `.crash` / `.hpak` dumps
- Auto-detects Windows / Linux / macOS
- Exposes **~190 Volatility 3 plugins** in nine purpose-built tabs:
  *Dump · Processes · Process Tree · Network · Auto Analyze · Timeline · Files · Plugin Runner · Symbols*
- **Auto Analyze** runs heuristic triage and flags:
  - rootkit-hidden processes (`psscan` vs `pslist` diff)
  - offensive-tool names (mimikatz, xmrig, msfvenom, linpeas, …)
  - **random / dropper-style names** (entropy + vowel-ratio heuristic — catches `aBcDe.elf`, UUID-named binaries, etc.)
  - processes running from `/tmp/`, `/var/tmp/`, `/dev/shm/`, `/home/…`
  - SSH-key persistence (`>> authorized_keys`)
  - cron / systemd persistence
  - attacker C2 ports (4444, 5555, 31337, 1337, …)
  - syscall-table hooks (handler far from kernel `.text` OR `UNKNOWN`)
  - hidden kernel modules, IDT hooks, TTY-operation hooks
  - malfind hits (RWX with no file mapping)
- **Files** tab can extract:
  - `linux.proc.Maps` — every VMA of a process (vol2 `linux_dump_map` equivalent)
  - `linux.pagecache.InodePages` — any cached file by path
  - `linux.pagecache.RecoverFs` — entire recoverable filesystem (tar)
  - `linux.elfs` / `windows.dumpfiles`
  - …then **search across every dumped file** inside the GUI, with byte-accurate hits + a snippet popup
- Standalone single-file builds for both **Windows (.exe)** and **Linux (ELF)** — no Python, no `pip install volatility3`, no install needed on the target machine

## Screenshots

| Dump tab | Auto Analyze tab |
|---|---|
| ![](screenshots/dump_tab.png) | ![](screenshots/auto_analyze_tab.png) |

## Get the binary

Prebuilt **Windows .exe** and **Linux ELF** (single-file, ~40 MB each) are distributed via Discord:

➡️ **https://discord.gg/MAn9RWM3ZU**

Drop a message and I'll send the zip.

## What's in this repo

This is a partial / public release. It contains:

- `src/mem_vault_lite.py` — a stripped reference build: the Vol3Runner engine + Dump + Plugin Runner tabs only. Use it to inspect the architecture or build your own on top.
- `build_exe.bat` / `build_linux.sh` — PyInstaller wrappers I use to produce the standalone binaries.
- `requirements.txt`
- `LICENSE` (MIT — covers everything in this repo)
- `screenshots/`

The full app (Auto Analyze heuristic engine, Files-tab search, Process Tree, Symbols cache management with auto-fetch from the leludo84 community repo, Timeline, paged file viewer with Find/Next/Prev) is not in this repository. Grab the prebuilt binary via Discord.

## Run from source (lite)

```bash
pip install -r requirements.txt
python src/mem_vault_lite.py
```

## Build standalone binaries

**Windows** (run on Windows):
```
build_exe.bat
```

**Linux** (run on Linux or WSL):
```
chmod +x build_linux.sh
./build_linux.sh
```

PyInstaller cannot cross-compile — Windows produces a PE `.exe`, Linux produces an ELF. You need to build each on its own platform.

## Tested against

- sharkyCTF "ezdump" (CentOS 7.7.1908, kernel 3.10.0-1062.el7.x86_64) — full triage end-to-end including hidden `sysemptyrect.ko` rootkit, syscall #88 hook, the `rc.local` tampering chain, and the bash-history-extracted attacker SSH-key injection
- Windows 10/11 .dmp + .raw images
- Custom LiME captures

## License

MIT — see [LICENSE](LICENSE). MemVault wraps and bundles
[Volatility 3](https://github.com/volatilityfoundation/volatility3), which is
licensed under the Volatility Software License v1.0.
