"""MemVault — Memory Forensics GUI for Volatility 3 (LITE)

PUBLIC / LITE BUILD.
This file is a stripped reference build of the framework: it shows the
runner architecture, the GUI scaffolding, and the Dump + Plugin Runner
tabs only. The full version (Auto Analyze heuristic engine, Files-tab
flag-search, Process Tree, Symbols cache management, Timeline, recovered
file viewer with paged Find/Next/Prev) is not included in this repository.

For the complete app + the prebuilt Windows .exe / Linux ELF, message me
on Discord:   https://discord.gg/MAn9RWM3ZU

  Netanix Labs · Developer Shishir Ghimire
  https://github.com/shishirghimir/mem_vault
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import threading
import warnings
from pathlib import Path

warnings.filterwarnings('ignore', category=FutureWarning, module=r'volatility3.*')
warnings.filterwarnings('ignore', category=DeprecationWarning, module=r'volatility3.*')

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, scrolledtext
    HAS_TK = True
except ImportError:
    HAS_TK = False

HAS_VOL3 = False
_VOL3_ERR = None
try:
    from volatility3 import framework
    from volatility3.framework import automagic, contexts, plugins
    from volatility3.cli import MuteProgress
    import volatility3.plugins
    HAS_VOL3 = True
except Exception as e:
    _VOL3_ERR = e


# ---------------------------------------------------------------------------
# Vol3 runner — the engine.  Wraps framework.import_files + construct_plugin
# and adds an on-disk FileHandler (so plugins that emit files actually write
# to disk; the default open_method=None silently discards writes).
# ---------------------------------------------------------------------------
class Vol3Runner:
    def __init__(self):
        self.dump_path = None
        self._ctx = None
        self._cache = {}
        self.plugins = {}
        if HAS_VOL3:
            framework.require_interface_version(2, 0, 0)
            framework.import_files(volatility3.plugins, True)
            self.plugins = dict(framework.list_plugins())

    def set_dump(self, path):
        self.dump_path = path
        self._cache = {}
        self._ctx = None

    def _new_context(self):
        ctx = contexts.Context()
        ctx.config['automagic.LayerStacker.single_location'] = (
            f'file:///{self.dump_path.replace(os.sep, "/")}'
        )
        return ctx

    @staticmethod
    def _make_file_handler(output_dir):
        """The published lite version omits the production FileHandler that
        supports seek/truncate (required by linux.pagecache.InodePages). See
        the full build."""
        os.makedirs(output_dir, exist_ok=True)
        try:
            from volatility3.framework.interfaces.plugins import FileHandlerInterface
        except ImportError:
            return None

        class _OnDiskFileHandler(FileHandlerInterface):
            def __init__(self, filename):
                FileHandlerInterface.__init__(self, filename)
                safe = re.sub(r'[^\w.\-]+', '_', filename) or 'dumped'
                self._final_path = os.path.join(output_dir, safe)
                self._buf = io.BytesIO()

            def writable(self): return True
            def readable(self): return False
            def write(self, data): return self._buf.write(data)
            def close(self):
                try:
                    with open(self._final_path, 'wb') as f:
                        f.write(self._buf.getvalue())
                finally:
                    self._buf.close()

        return _OnDiskFileHandler

    def run_plugin(self, name, custom_args=None, dump_dir=None):
        if not self.dump_path:
            return [], [], 'No dump loaded.'
        cls = self.plugins.get(name)
        if cls is None:
            return [], [], f'Plugin not found: {name}'
        key = (self.dump_path, name,
               json.dumps(custom_args or {}, sort_keys=True, default=str))
        if key in self._cache:
            h, r = self._cache[key]
            return h, r, None
        try:
            if self._ctx is None:
                self._ctx = self._new_context()
            ctx = self._ctx
            base_path = f'plugins.run_{id(self)}'
            if custom_args:
                for k, v in custom_args.items():
                    if v in (None, ''):
                        continue
                    ctx.config[f'{base_path}.{cls.__name__}.{k}'] = v
            available = automagic.available(ctx)
            chosen = automagic.choose_automagic(available, cls)
            open_method = self._make_file_handler(dump_dir) if dump_dir else None
            constructed = plugins.construct_plugin(
                ctx, chosen, cls,
                base_config_path=base_path,
                progress_callback=MuteProgress(),
                open_method=open_method,
            )
            grid = constructed.run()
            headers = [(c.name, type(c.type).__name__) for c in grid.columns]
            rows = []
            def visit(node, _accumulator):
                rows.append([node.values[i] for i in range(len(grid.columns))])
            grid.populate(visit, None)
            self._cache[key] = (headers, rows)
            return headers, rows, None
        except Exception as e:
            return [], [], f'{type(e).__name__}: {e}'


# ---------------------------------------------------------------------------
# GUI scaffolding (Dump + Plugin Runner tabs only).
# Full app has 9 tabs — Processes, Process Tree, Network, Auto Analyze,
# Timeline, Files, Symbols — and is available via Discord DM.
# ---------------------------------------------------------------------------
if HAS_TK:
    class MemVaultLiteApp:
        BG     = '#0a0e1a'
        CARD   = '#121828'
        FG     = '#dce2f0'
        MUTED  = '#8c9cbc'
        ACCENT = '#00dcff'
        GREEN  = '#6ef096'

        def __init__(self):
            self.root = tk.Tk()
            self.root.title('MemVault Lite — Memory Forensics GUI · Netanix Labs')
            self.root.geometry('1400x880')
            self.root.configure(bg=self.BG)
            self.runner = Vol3Runner() if HAS_VOL3 else None
            self._build_ui()

        def _build_ui(self):
            top = tk.Frame(self.root, bg=self.BG)
            top.pack(fill='x', padx=20, pady=10)
            tk.Label(top, text='MemVault Lite', font=('Segoe UI', 24, 'bold'),
                     bg=self.BG, fg=self.ACCENT).pack(side='left')
            tk.Label(top, text='  v0.2 lite  ·  Netanix Labs  ·  '
                              'Discord: https://discord.gg/MAn9RWM3ZU',
                     font=('Segoe UI', 10), bg=self.BG,
                     fg=self.MUTED).pack(side='left', pady=(10, 0))

            nb = ttk.Notebook(self.root)
            nb.pack(fill='both', expand=True, padx=12, pady=(4, 12))
            self._build_dump_tab(nb)
            self._build_runner_tab(nb)

        def _build_dump_tab(self, nb):
            tab = tk.Frame(nb, bg=self.BG)
            nb.add(tab, text='  Dump  ')
            tk.Label(tab, text='Memory dump:',
                     bg=self.BG, fg=self.FG).pack(anchor='w', padx=14, pady=(14, 4))
            row = tk.Frame(tab, bg=self.BG); row.pack(fill='x', padx=14)
            self.path_var = tk.StringVar()
            tk.Entry(row, textvariable=self.path_var, bg='#1a2238',
                     fg=self.FG, insertbackground=self.FG).pack(
                side='left', fill='x', expand=True)
            tk.Button(row, text='Browse', command=self._browse,
                      bg=self.CARD, fg=self.ACCENT, relief='flat').pack(
                side='left', padx=4)
            tk.Button(row, text='LOAD', command=self._load,
                      bg=self.ACCENT, fg=self.BG, relief='flat',
                      font=('Segoe UI', 10, 'bold')).pack(side='left')

            self.out = scrolledtext.ScrolledText(
                tab, bg='#06091a', fg=self.GREEN, font=('Consolas', 10),
                relief='flat', height=20, wrap='word')
            self.out.pack(fill='both', expand=True, padx=14, pady=(12, 14))

        def _build_runner_tab(self, nb):
            tab = tk.Frame(nb, bg=self.BG)
            nb.add(tab, text='  Plugin Runner  ')
            top = tk.Frame(tab, bg=self.BG); top.pack(fill='x', padx=14, pady=8)
            tk.Label(top, text='Plugin:', bg=self.BG, fg=self.FG).pack(side='left')
            self.plugin_var = tk.StringVar(
                value='linux.pslist.PsList' if HAS_VOL3 else '')
            cb_values = sorted(self.runner.plugins.keys()) if self.runner else []
            ttk.Combobox(top, textvariable=self.plugin_var,
                         values=cb_values, width=42).pack(
                side='left', padx=6)
            tk.Button(top, text='RUN', command=self._run_plugin,
                      bg=self.ACCENT, fg=self.BG, relief='flat',
                      font=('Segoe UI', 10, 'bold')).pack(side='left', padx=4)
            self.runner_out = scrolledtext.ScrolledText(
                tab, bg='#06091a', fg=self.FG, font=('Consolas', 10),
                relief='flat', wrap='none')
            self.runner_out.pack(fill='both', expand=True, padx=14, pady=(0, 14))

        def _browse(self):
            p = filedialog.askopenfilename(
                title='Pick memory dump',
                filetypes=[('Memory dumps',
                            '*.mem *.raw *.dmp *.vmem *.lime *.crash *.hpak'),
                           ('All', '*.*')])
            if p:
                self.path_var.set(p)

        def _load(self):
            p = self.path_var.get().strip()
            if not p or not os.path.isfile(p):
                messagebox.showerror('MemVault', 'Pick a valid dump file.')
                return
            self.runner.set_dump(p)
            self._log(self.out, f'Loaded: {p}\n')
            self._log(self.out, f'Plugins available: {len(self.runner.plugins)}\n')
            self._log(self.out, 'Try the Plugin Runner tab.\n')

        def _run_plugin(self):
            name = self.plugin_var.get().strip()
            if not name:
                return
            self._log(self.runner_out, f'\n>>> {name}\n', clear=True)
            def work():
                headers, rows, err = self.runner.run_plugin(name)
                if err:
                    self.root.after(0, lambda: self._log(
                        self.runner_out, f'ERROR: {err}\n'))
                    return
                head_line = ' | '.join(h for h, _ in headers)
                self.root.after(0, lambda: self._log(
                    self.runner_out, head_line + '\n'))
                for r in rows[:200]:
                    line = ' | '.join(str(x) for x in r)
                    self.root.after(0, lambda l=line: self._log(
                        self.runner_out, l + '\n'))
                self.root.after(0, lambda n=len(rows): self._log(
                    self.runner_out, f'\n[{n} row(s)]\n'))
            threading.Thread(target=work, daemon=True).start()

        @staticmethod
        def _log(widget, text, clear=False):
            widget.configure(state='normal')
            if clear:
                widget.delete('1.0', 'end')
            widget.insert('end', text)
            widget.see('end')
            widget.configure(state='disabled')

        def run(self):
            self.root.mainloop()


if __name__ == '__main__':
    if not HAS_VOL3:
        print(f'Volatility 3 not installed. pip install volatility3\n'
              f'Import error: {_VOL3_ERR}')
        sys.exit(1)
    if not HAS_TK:
        print('Tkinter is required.')
        sys.exit(1)
    MemVaultLiteApp().run()
