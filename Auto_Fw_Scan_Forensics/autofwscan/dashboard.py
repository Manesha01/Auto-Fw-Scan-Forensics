# dashboard.py  —  AutoFwScan-Forensics Integrated Dashboard  v2.1
# Run with:  python dashboard.py
#
# Folder structure expected:
#   project/
#   ├── dashboard.py
#   ├── reports/          (auto-created)
#   ├── uploads/          (auto-created)
#   └── modules/
#       ├── entropy/      entropy_analysis.py
#       ├── static/       gui.py  module_static.py
#       ├── integrity/    core.py  gui_report.py  (+ all supporting files)
#       └── dynamic/      sandbox.py  gui.py

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import os, sys, json, shutil, sqlite3, threading, datetime
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────────
_ROOT       = Path(__file__).parent.resolve()
REPORTS_DIR = str(_ROOT / "reports")
UPLOADS_DIR = str(_ROOT / "uploads")
DB_PATH     = str(_ROOT / "dashboard.db")
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(UPLOADS_DIR, exist_ok=True)

# ── Palette ────────────────────────────────────────────────────────────────────
C = dict(
    bg       = "#0D1117",
    surface  = "#161B22",
    surface2 = "#21262D",
    border   = "#30363D",
    txt      = "#E6EDF3",
    txt2     = "#8B949E",
    txt3     = "#3D444D",
    green    = "#3FB950",
    green_bg = "#0D2B1A",
    red      = "#F85149",
    red_bg   = "#2B0D0D",
    orange   = "#D29922",
    blue     = "#1F6FEB",
    purple   = "#8957E5",
    teal     = "#238636",
)

# Module definitions — order matters (display order)
MOD = dict(
    entropy   = dict(color="#1F6FEB", icon="📊", name="Entropy Analysis",      accepts={"bin"}),
    static    = dict(color="#8957E5", icon="🔎", name="Static Signature",       accepts={"bin"}),
    integrity = dict(color="#238636", icon="🛡",  name="Integrity & Tampering",  accepts={"bin"}),
    dynamic   = dict(color="#E8543A", icon="⚙",  name="Dynamic Sandbox",        accepts={"hex"}),
)

# File-type groups
BIN_EXTS = {".bin", ".img", ".trx", ".fw", ".zip"}
HEX_EXTS = {".hex"}

F_TITLE = ("Helvetica Neue", 20, "bold")
F_HEAD  = ("Helvetica Neue", 13, "bold")
F_BODY  = ("Helvetica Neue", 12)
F_SMALL = ("Helvetica Neue", 11)
F_MONO  = ("Courier New",    10)
F_BADGE = ("Helvetica Neue", 10, "bold")


# ── Database ───────────────────────────────────────────────────────────────────

def _db():
    con = sqlite3.connect(DB_PATH)
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT, module TEXT,
        timestamp TEXT, status TEXT, report_path TEXT)""")
    con.commit()
    return con

def _log_scan(filename, module, status, report_path=""):
    con = _db()
    con.execute(
        "INSERT INTO scans(filename,module,timestamp,status,report_path) VALUES(?,?,?,?,?)",
        (filename, module, datetime.datetime.now().isoformat(), status, report_path))
    con.commit(); con.close()

def _get_scans():
    con = _db()
    rows = con.execute(
        "SELECT id,filename,module,timestamp,status FROM scans ORDER BY id DESC LIMIT 200"
    ).fetchall()
    con.close(); return rows


# ══════════════════════════════════════════════════════════════════════════════
#  Module Status Card
# ══════════════════════════════════════════════════════════════════════════════

class ModuleCard(ctk.CTkFrame):

    _STATE_META = {
        "idle":     ("#3D444D", "—",        "Idle"),
        "queued":   ("#8B949E", "QUEUED",   "In queue…"),
        "running":  ("#D29922", "RUNNING",  "Analyzing…"),
        "done":     ("#3FB950", "DONE",     "Complete ✔"),
        "error":    ("#F85149", "ERROR",    "Failed"),
        "skipped":  ("#3D444D", "SKIPPED",  "Not applicable for this file type"),
    }

    def __init__(self, parent, mid: str):
        super().__init__(parent, corner_radius=16, fg_color=C["surface"],
                         border_color=C["border"], border_width=1)
        self._mid         = mid
        self._meta        = MOD[mid]
        self._report_path = None
        self._state       = "idle"
        self._build()

    def _build(self):
        color = self._meta["color"]
        ctk.CTkFrame(self, height=4, fg_color=color, corner_radius=0).pack(fill="x")

        body = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        body.pack(fill="both", expand=True, padx=18, pady=14)

        # Title row
        tr = ctk.CTkFrame(body, fg_color="transparent", corner_radius=0)
        tr.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(tr, text=self._meta["icon"],
                     font=("Helvetica Neue", 20)).pack(side="left")
        ctk.CTkLabel(tr, text=f"  {self._meta['name']}", font=F_HEAD,
                     text_color=C["txt"], anchor="w").pack(side="left")
        self._badge = ctk.CTkLabel(tr, text="  —  ", font=F_BADGE,
                                    fg_color=C["surface2"], text_color=C["txt3"],
                                    corner_radius=6)
        self._badge.pack(side="right")

        # File-type hint
        accepts = self._meta["accepts"]
        hint    = "  accepts: " + " / ".join(f".{e}" for e in sorted(accepts))
        ctk.CTkLabel(body, text=hint, font=("Helvetica Neue", 9),
                     text_color=C["txt3"], anchor="w").pack(anchor="w", pady=(0, 4))

        # Progress bar
        self._bar = ctk.CTkProgressBar(body, mode="indeterminate",
                                        progress_color=color, fg_color=C["surface2"],
                                        corner_radius=3, height=4)
        self._bar.pack(fill="x", pady=(0, 6))

        # Status label
        self._lbl = ctk.CTkLabel(body, text="Idle — waiting for firmware",
                                  font=F_SMALL, text_color=C["txt3"], anchor="w")
        self._lbl.pack(anchor="w")

        # View report button
        self._btn = ctk.CTkButton(
            body, text="View Report →",
            fg_color="transparent", hover_color=C["surface2"],
            border_color=C["border"], border_width=1,
            text_color=C["txt3"], corner_radius=8, height=28,
            font=F_SMALL, state="disabled",
            command=self._open_report)
        self._btn.pack(anchor="w", pady=(8, 0))

    # ── Public API ──────────────────────────────────────────────────────────

    def set_state(self, state: str, msg: str = ""):
        self._state = state
        col, label, default = self._STATE_META.get(state, self._STATE_META["idle"])
        self._badge.configure(text=f"  {label}  ", text_color=col)
        self._lbl.configure(text=msg or default,
                             text_color=col if state not in ("idle", "skipped") else C["txt3"])
        if state == "running":
            self._bar.configure(mode="indeterminate"); self._bar.start()
        else:
            self._bar.stop()
            self._bar.configure(mode="determinate")
            self._bar.set(1.0 if state == "done" else 0.0)

    def set_report(self, path: str):
        self._report_path = path
        self._btn.configure(state="normal",
                             text_color=self._meta["color"],
                             border_color=self._meta["color"])

    def reset(self):
        self._report_path = None
        self._btn.configure(state="disabled", text_color=C["txt3"],
                             border_color=C["border"])
        self._bar.configure(mode="indeterminate")
        self.set_state("idle")

    # ── Report viewers ───────────────────────────────────────────────────────

    def _open_report(self):
        if not self._report_path or not os.path.exists(self._report_path):
            messagebox.showwarning("Report", "Report file not found on disk.")
            return
        if self._mid == "integrity":
            self._open_integrity_viewer()
        else:
            self._open_text_viewer()

    def _open_text_viewer(self):
        color = self._meta["color"]
        win = ctk.CTkToplevel()
        win.title(f"{self._meta['name']} — Report")
        win.geometry("920x660")
        win.configure(fg_color=C["bg"])
        hdr = ctk.CTkFrame(win, fg_color=color, corner_radius=0, height=48)
        hdr.pack(fill="x"); hdr.pack_propagate(False)
        ctk.CTkLabel(hdr,
                     text=f"  {self._meta['icon']}  {self._meta['name']} Report",
                     font=F_HEAD, text_color="#FFFFFF").pack(side="left", padx=16, pady=12)
        tb = ctk.CTkTextbox(win, font=F_MONO, fg_color=C["surface"],
                             text_color=C["txt"], corner_radius=0)
        tb.pack(fill="both", expand=True)
        with open(self._report_path, "r", encoding="utf-8", errors="replace") as f:
            tb.insert("0.0", f.read())
        tb.configure(state="disabled")

    def _open_integrity_viewer(self):
        try:
            from modules.integrity.gui_report import IntegrityReportWindow
            with open(self._report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            IntegrityReportWindow(None, data, self._report_path).lift()
        except Exception as e:
            messagebox.showerror("Integrity Report", f"Could not open viewer:\n{e}")


# ══════════════════════════════════════════════════════════════════════════════
#  Dashboard
# ══════════════════════════════════════════════════════════════════════════════

class Dashboard(ctk.CTk):

    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("AutoFwScan-Forensics  —  Integrated Dashboard")
        self.geometry("1500x880")
        self.minsize(1200, 700)
        self.configure(fg_color=C["bg"])

        self._fw_path  = None
        self._fw_type  = None   # "bin" or "hex"
        self._running  = False
        self._done     = 0
        self._total    = 0
        self._t0       = None
        self._selected = []
        self._reports  = {k: None for k in MOD}

        self._build()

    # ── Layout ────────────────────────────────────────────────────────────────

    def _build(self):
        self._titlebar()
        content = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        content.pack(fill="both", expand=True, padx=24, pady=(16, 20))
        self._sidebar(content)
        self._main_area(content)

    # ── Title bar ─────────────────────────────────────────────────────────────

    def _titlebar(self):
        bar = ctk.CTkFrame(self, fg_color=C["surface"], corner_radius=0, height=58)
        bar.pack(fill="x"); bar.pack_propagate(False)
        ctk.CTkFrame(bar, width=4, fg_color=C["blue"],
                     corner_radius=0).pack(side="left", fill="y")
        ctk.CTkLabel(bar, text="  🔬  AutoFwScan-Forensics",
                     font=F_HEAD, text_color=C["txt"]).pack(side="left", padx=12)
        ctk.CTkLabel(bar, text="Integrated Firmware Analysis Dashboard",
                     font=F_SMALL, text_color=C["txt2"]).pack(side="left", padx=4)
        right = ctk.CTkFrame(bar, fg_color="transparent", corner_radius=0)
        right.pack(side="right", padx=16)
        ctk.CTkButton(right, text="📋  History", font=F_SMALL, height=32,
                      fg_color="transparent", hover_color=C["surface2"],
                      border_color=C["border"], border_width=1, text_color=C["txt2"],
                      corner_radius=8, command=self._show_history).pack(side="right")
        ctk.CTkFrame(self, height=1, fg_color=C["border"], corner_radius=0).pack(fill="x")

    # ── Sidebar ───────────────────────────────────────────────────────────────

    def _sidebar(self, parent):
        sb = ctk.CTkFrame(parent, fg_color=C["surface"], corner_radius=16,
                           border_color=C["border"], border_width=1, width=310)
        sb.pack(side="left", fill="y", padx=(0, 18))
        sb.pack_propagate(False)

        # ── Firmware section ──
        ctk.CTkLabel(sb, text="Firmware Target", font=F_HEAD,
                     text_color=C["txt"], anchor="w").pack(anchor="w", padx=20, pady=(20, 6))
        ctk.CTkFrame(sb, height=1, fg_color=C["border"]).pack(fill="x", padx=20)

        # Drop zone
        dz = ctk.CTkFrame(sb, corner_radius=12, fg_color=C["surface2"],
                           border_color=C["border"], border_width=1)
        dz.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(dz, text="📦", font=("Helvetica Neue", 32)).pack(pady=(14, 4))
        self._lbl_fname = ctk.CTkLabel(dz, text="No file selected",
                                        font=F_BODY, text_color=C["txt3"],
                                        wraplength=240, justify="center")
        self._lbl_fname.pack(padx=12)
        self._lbl_fsize = ctk.CTkLabel(dz, text="", font=F_SMALL, text_color=C["txt3"])
        self._lbl_fsize.pack()

        # File-type badge (shown after file is loaded)
        self._lbl_ftype = ctk.CTkLabel(dz, text="", font=F_BADGE,
                                        text_color=C["bg"], corner_radius=6)
        self._lbl_ftype.pack(pady=(4, 12))

        ctk.CTkButton(sb, text="Browse Firmware…", height=36,
                      fg_color=C["surface2"], hover_color=C["border"],
                      border_color=C["border"], border_width=1, text_color=C["txt"],
                      corner_radius=10, command=self._browse).pack(fill="x", padx=20)

        # Accepted formats note
        ctk.CTkLabel(sb, text="Accepts: .bin .img .trx .fw .zip .hex",
                     font=("Helvetica Neue", 9), text_color=C["txt3"],
                     anchor="w").pack(anchor="w", padx=20, pady=(4, 0))

        ctk.CTkFrame(sb, height=1, fg_color=C["border"]).pack(fill="x", padx=20, pady=14)

        # ── Module toggles ──
        ctk.CTkLabel(sb, text="Select Modules", font=F_SMALL,
                     text_color=C["txt2"], anchor="w").pack(anchor="w", padx=20, pady=(0, 4))

        # Auto-select hint
        self._lbl_auto = ctk.CTkLabel(
            sb,
            text="Load a firmware file to auto-select\ncompatible modules",
            font=("Helvetica Neue", 9), text_color=C["txt3"],
            justify="left", anchor="w")
        self._lbl_auto.pack(anchor="w", padx=20, pady=(0, 8))

        self._mod_vars   = {}
        self._mod_checks = {}
        for mid, meta in MOD.items():
            v = tk.BooleanVar(value=False)
            self._mod_vars[mid] = v
            row = ctk.CTkFrame(sb, fg_color="transparent", corner_radius=0)
            row.pack(fill="x", padx=20, pady=3)
            cb = ctk.CTkCheckBox(
                row,
                text=f"{meta['icon']}  {meta['name']}",
                variable=v, font=F_SMALL, text_color=C["txt2"],
                checkmark_color=meta["color"], fg_color=meta["color"],
                hover_color=meta["color"],
            )
            cb.pack(side="left")
            self._mod_checks[mid] = cb

        ctk.CTkFrame(sb, height=1, fg_color=C["border"]).pack(fill="x", padx=20, pady=14)

        # ── Run button ──
        self._btn_run = ctk.CTkButton(
            sb, text="▶   Run Selected Modules",
            fg_color=C["teal"], hover_color="#2EA043",
            text_color="#FFFFFF", corner_radius=12,
            height=50, font=("Helvetica Neue", 14, "bold"),
            command=self._run)
        self._btn_run.pack(fill="x", padx=20, pady=(0, 8))

        # Overall progress
        self._overall_bar = ctk.CTkProgressBar(
            sb, progress_color=C["teal"], fg_color=C["surface2"],
            corner_radius=4, height=6)
        self._overall_bar.pack(fill="x", padx=20, pady=(0, 4))
        self._overall_bar.set(0)

        self._lbl_progress = ctk.CTkLabel(sb, text="", font=F_SMALL,
                                           text_color=C["txt3"], anchor="w")
        self._lbl_progress.pack(anchor="w", padx=20)

    # ── Main area: 2×2 card grid ──────────────────────────────────────────────

    def _main_area(self, parent):
        area = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        area.pack(side="right", fill="both", expand=True)
        ctk.CTkLabel(area, text="Module Status", font=F_HEAD,
                     text_color=C["txt"], anchor="w").pack(anchor="w", pady=(0, 14))

        grid = ctk.CTkFrame(area, fg_color="transparent", corner_radius=0)
        grid.pack(fill="both", expand=True)
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)
        grid.rowconfigure(0, weight=1)
        grid.rowconfigure(1, weight=1)

        self._cards: dict[str, ModuleCard] = {}
        positions = {"entropy": (0,0), "static": (0,1), "integrity": (1,0), "dynamic": (1,1)}
        for mid in MOD:
            card = ModuleCard(grid, mid)
            r, c = positions[mid]
            card.grid(row=r, column=c, padx=8, pady=8, sticky="nsew")
            self._cards[mid] = card

        # Summary bar at very bottom
        self._build_summary(area)

    def _build_summary(self, parent):
        card = ctk.CTkFrame(parent, corner_radius=14, fg_color=C["surface"],
                             border_color=C["border"], border_width=1, height=72)
        card.pack(fill="x", pady=(8, 0))
        card.pack_propagate(False)

        body = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        body.pack(fill="both", expand=True, padx=20, pady=10)

        self._sum_lines = []
        for _ in range(3):
            lbl = ctk.CTkLabel(body, text="", font=F_SMALL,
                               text_color=C["txt2"], anchor="w")
            lbl.pack(side="left", padx=(0, 40))
            self._sum_lines.append(lbl)

        self._lbl_elapsed = ctk.CTkLabel(body, text="",
                                          font=("Helvetica Neue", 22, "bold"),
                                          text_color=C["txt3"])
        self._lbl_elapsed.pack(side="right")
        ctk.CTkLabel(body, text="total time  ",
                     font=F_SMALL, text_color=C["txt3"]).pack(side="right")

    # ── File browse ───────────────────────────────────────────────────────────

    def _browse(self):
        path = filedialog.askopenfilename(
            title="Select Firmware File",
            filetypes=[
                ("All supported firmware",
                 "*.bin *.img *.trx *.fw *.zip *.hex"),
                ("Binary firmware",
                 "*.bin *.img *.trx *.fw *.zip"),
                ("Intel HEX firmware",
                 "*.hex"),
                ("All files", "*.*"),
            ])
        if not path:
            return

        self._fw_path = path
        ext  = Path(path).suffix.lower()
        name = os.path.basename(path)
        size = os.path.getsize(path) / (1024 * 1024)

        self._lbl_fname.configure(text=name, text_color=C["txt"])
        self._lbl_fsize.configure(text=f"{size:.2f} MB", text_color=C["txt2"])

        # Determine file type and auto-select compatible modules
        if ext in HEX_EXTS:
            self._fw_type = "hex"
            self._lbl_ftype.configure(
                text="  .HEX — Intel HEX  ",
                fg_color=MOD["dynamic"]["color"],
                text_color="#FFFFFF")
            self._auto_select("hex")
        else:
            self._fw_type = "bin"
            self._lbl_ftype.configure(
                text="  .BIN — Binary firmware  ",
                fg_color=C["teal"],
                text_color="#FFFFFF")
            self._auto_select("bin")

        for card in self._cards.values():
            card.reset()
        self._overall_bar.set(0)
        self._lbl_progress.configure(text="")
        self._lbl_elapsed.configure(text="")
        for lbl in self._sum_lines:
            lbl.configure(text="")

    def _auto_select(self, fw_type: str):
        """
        Automatically tick modules that accept this file type,
        untick those that don't. User can still override manually.
        """
        for mid, meta in MOD.items():
            compatible = fw_type in meta["accepts"]
            self._mod_vars[mid].set(compatible)
            # Visually dim incompatible checkboxes (still clickable if user wants)
            self._mod_checks[mid].configure(
                text_color=C["txt2"] if compatible else C["txt3"])

        type_label = "Intel HEX (.hex)" if fw_type == "hex" else "Binary firmware (.bin)"
        self._lbl_auto.configure(
            text=f"Auto-selected for {type_label}\n(you can still adjust manually)",
            text_color=C["txt2"])

    # ── Run ───────────────────────────────────────────────────────────────────

    def _run(self):
        if self._running:
            return
        if not self._fw_path:
            messagebox.showwarning("No Firmware", "Please select a firmware file first.")
            return

        selected = [m for m, v in self._mod_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("No Modules", "Select at least one module to run.")
            return

        # Warn if user tries to run a .hex-only module against a .bin (or vice versa)
        bad = []
        for mid in selected:
            fw_type = self._fw_type or "bin"
            if fw_type not in MOD[mid]["accepts"]:
                bad.append(f"{MOD[mid]['name']} (needs .{list(MOD[mid]['accepts'])[0]})")
        if bad:
            names = "\n  • ".join(bad)
            if not messagebox.askyesno(
                "File type mismatch",
                f"The following modules may not work with this file type:\n  • {names}\n\nContinue anyway?",
            ):
                return

        shutil.copy(self._fw_path, os.path.join(UPLOADS_DIR, os.path.basename(self._fw_path)))

        self._running  = True
        self._done     = 0
        self._total    = len(selected)
        self._selected = selected
        self._t0       = datetime.datetime.now()
        self._reports  = {k: None for k in MOD}

        self._btn_run.configure(state="disabled", text="⏳  Running…")
        self._overall_bar.set(0)

        for mid in MOD:
            if mid in selected:
                self._cards[mid].set_state("queued")
            else:
                self._cards[mid].set_state("skipped")

        for mid in selected:
            threading.Thread(target=self._run_module, args=(mid,), daemon=True).start()

    def _run_module(self, mid: str):
        self.after(0, lambda: self._cards[mid].set_state("running"))
        try:
            dispatch = {
                "entropy":   self._run_entropy,
                "static":    self._run_static,
                "integrity": self._run_integrity,
                "dynamic":   self._run_dynamic,
            }
            report_path = dispatch[mid]()
            self.after(0, lambda rp=report_path: self._module_done(mid, rp))
        except Exception as e:
            err = str(e)
            self.after(0, lambda: self._module_error(mid, err))

    # ── Per-module runners ────────────────────────────────────────────────────

    def _run_entropy(self) -> str:
        from modules.entropy.entropy_analysis import run_entropy_analysis
        return run_entropy_analysis(self._fw_path, REPORTS_DIR)

    def _run_static(self) -> str:
        def _cb(msg):
            self.after(0, lambda m=msg: self._cards["static"].set_state("running", m))
        from modules.static.module_static import analyze
        return analyze(self._fw_path, REPORTS_DIR, progress_callback=_cb)

    def _run_integrity(self) -> str:
        def _cb(msg):
            self.after(0, lambda m=msg: self._cards["integrity"].set_state("running", m))
        integrity_dir = str(_ROOT / "modules" / "integrity")
        if integrity_dir not in sys.path:
            sys.path.insert(0, integrity_dir)
        from modules.integrity.core import run_integrity_analysis
        return run_integrity_analysis(self._fw_path, REPORTS_DIR, progress_callback=_cb)

    def _run_dynamic(self) -> str:
        """
        Dynamic module is special: it opens its own live GUI window
        and runs the emulator inside it. The background thread here
        just signals the main thread to open that window and then
        waits for it to finish via an Event.
        """
        done_event  = threading.Event()
        result_box  = [None]   # mutable container to pass report path back

        def _on_complete(report_path):
            result_box[0] = report_path
            done_event.set()

        # Open the GUI window from the main thread
        self.after(0, lambda: self._open_dynamic_gui(_on_complete))

        # Wait for the window to finish (timeout 5 minutes)
        done_event.wait(timeout=300)
        return result_box[0]

    def _open_dynamic_gui(self, callback):
        try:
            from modules.dynamic.gui import launch_dynamic_gui
            launch_dynamic_gui(self._fw_path, REPORTS_DIR, parent=self,
                               callback=callback)
        except Exception as e:
            messagebox.showerror("Dynamic Module", f"Could not open sandbox window:\n{e}")
            callback(None)

    # ── Completion callbacks ──────────────────────────────────────────────────

    def _module_done(self, mid: str, report_path):
        self._reports[mid] = report_path
        self._cards[mid].set_state("done", "Analysis complete ✔")
        if report_path:
            self._cards[mid].set_report(report_path)
        _log_scan(os.path.basename(self._fw_path), mid, "COMPLETE", report_path or "")
        self._tick()

        # Post-run GUI pop-ups for modules that have rich viewers
        if mid == "entropy":
            self.after(200, self._popup_entropy)
        elif mid == "integrity" and report_path:
            self.after(200, lambda: self._popup_integrity(report_path))

    def _module_error(self, mid: str, err: str):
        self._cards[mid].set_state("error", f"Error: {err[:80]}")
        _log_scan(os.path.basename(self._fw_path), mid, "ERROR", "")
        self._tick()

    def _tick(self):
        self._done += 1
        self._overall_bar.set(self._done / self._total)
        self._lbl_progress.configure(
            text=f"{self._done}/{self._total} modules complete",
            text_color=C["green"] if self._done == self._total else C["txt2"])
        if self._done == self._total:
            self._all_done()

    def _all_done(self):
        elapsed = (datetime.datetime.now() - self._t0).total_seconds()
        self._running = False
        self._btn_run.configure(state="normal", text="▶   Run Selected Modules")
        self._lbl_elapsed.configure(text=f"{elapsed:.1f}s", text_color=C["green"])
        self._refresh_summary()

    # ── Post-run pop-up viewers ───────────────────────────────────────────────

    def _popup_entropy(self):
        try:
            from modules.entropy.entropy_analysis import launch_entropy_gui
            launch_entropy_gui(self._fw_path, REPORTS_DIR, parent=self)
        except Exception as e:
            print(f"[!] Entropy GUI error: {e}")

    def _popup_integrity(self, report_path: str):
        try:
            from modules.integrity.gui_report import IntegrityReportWindow
            with open(report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            win = IntegrityReportWindow(self, data, report_path)
            win.lift(); win.focus_force()
        except Exception as e:
            print(f"[!] Integrity report GUI error: {e}")

    # ── Summary bar ───────────────────────────────────────────────────────────

    def _refresh_summary(self):
        state_icons  = {"done": "✔", "error": "✖", "running": "●",
                        "queued": "○", "skipped": "—"}
        state_colors = {"done": C["green"], "error": C["red"],
                        "running": C["orange"]}

        parts = []
        for mid in self._selected:
            st    = self._cards[mid]._state
            icon  = state_icons.get(st, "—")
            parts.append(f"{icon}  {MOD[mid]['name']}: {st.upper()}")

        fw_label = f"📦  {os.path.basename(self._fw_path)}"
        time_str = datetime.datetime.now().strftime("%H:%M:%S")

        for i, lbl in enumerate(self._sum_lines):
            if i == 0:
                lbl.configure(text=fw_label, text_color=C["txt2"])
            elif i == 1:
                lbl.configure(text=f"🕒  {time_str}", text_color=C["txt2"])
            elif i - 2 < len(parts):
                txt = parts[i - 2]
                col = (C["green"] if "✔" in txt else
                       C["red"]   if "✖" in txt else C["txt2"])
                lbl.configure(text=txt, text_color=col)
            else:
                lbl.configure(text="")

    # ── History window ────────────────────────────────────────────────────────

    def _show_history(self):
        win = ctk.CTkToplevel(self)
        win.title("Scan History")
        win.geometry("980x540")
        win.configure(fg_color=C["bg"])

        hdr = ctk.CTkFrame(win, fg_color=C["surface"], corner_radius=0, height=48)
        hdr.pack(fill="x"); hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="  📋  Scan History", font=F_HEAD,
                     text_color=C["txt"]).pack(side="left", padx=16, pady=12)

        import tkinter.ttk as ttk
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("H.Treeview",
                        background=C["surface"], foreground=C["txt"],
                        fieldbackground=C["surface"], bordercolor=C["border"],
                        rowheight=28, font=("Helvetica Neue", 10))
        style.configure("H.Treeview.Heading",
                        background=C["surface2"], foreground=C["txt2"],
                        font=("Helvetica Neue", 10, "bold"))

        cols = ("id", "file", "module", "timestamp", "status")
        tree = ttk.Treeview(win, columns=cols, show="headings",
                             style="H.Treeview", height=16)
        for col, w in zip(cols, [50, 300, 140, 200, 90]):
            tree.heading(col, text=col.upper())
            tree.column(col, width=w, anchor="w")
        tree.pack(fill="both", expand=True, padx=16, pady=12)
        for row in _get_scans():
            tree.insert("", "end", values=row)

        ctk.CTkButton(win, text="Close", command=win.destroy,
                      height=32, width=90, fg_color=C["surface2"],
                      hover_color=C["border"], border_color=C["border"],
                      border_width=1, text_color=C["txt2"],
                      corner_radius=8).pack(side="right", padx=16, pady=(0, 12))


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = Dashboard()
    app.mainloop()
