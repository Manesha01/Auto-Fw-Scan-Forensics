# modules/integrity/gui_launcher.py
# ─────────────────────────────────────────────────────────────────────────────
# ORIGINAL LauncherWindow is 100 % preserved.
# When called from the dashboard with a firmware_path argument the browse
# step is automatically skipped and the scan starts immediately.
# ONE function added at the bottom: launch_integrity_gui() for the dashboard.
# ─────────────────────────────────────────────────────────────────────────────

import json
import os
import threading
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

# Local imports — these files live alongside this one in modules/integrity/
from modules.integrity.core        import run_integrity_analysis, infer_device_model, infer_component_name
from modules.integrity.gui_report  import IntegrityReportWindow

# ── Theme ──────────────────────────────────────────────────────────────────
DARK_BG = "#0F1117"
CARD_BG = "#1A1D27"
BORDER  = "#2A2D3E"
ACCENT  = "#4A90D9"
TXT     = "#E8EAF0"
TXT2    = "#8B91A8"
TXT3    = "#555B72"

STEPS = [
    "Initializing baseline database",
    "Identifying device model",
    "Layer 1 — Cryptographic verification",
    "Layer 2 — Heuristic analysis",
    "Layer 3 — Baseline comparison",
    "Generating report",
]

_HERE       = Path(__file__).parent.resolve()
REPORTS_DIR = str(_HERE.parent.parent / "reports")   # project/reports/


class LauncherWindow(ctk.CTkToplevel):
    """
    Original LauncherWindow — unchanged UI and logic.

    ONLY CHANGE: inherits CTkToplevel (was CTk) so it works as a child window.
    If firmware_path is passed the browse card is pre-filled and
    the scan starts immediately.
    """

    def __init__(self, parent=None, firmware_path: str = None, report_dir: str = None,
                 completion_callback=None):
        if parent is None:
            # Standalone mode: need a real CTk root
            import customtkinter as _ctk
            self._root = _ctk.CTk()
            self._root.withdraw()
            super().__init__(self._root)
        else:
            super().__init__(parent)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Firmware Integrity Analyser")
        self.geometry("560x620")
        self.resizable(False, False)
        self.configure(fg_color=DARK_BG)

        self._fw_path            = firmware_path
        self._report_dir         = report_dir or REPORTS_DIR
        self._cancel             = threading.Event()
        self._step_labels        = []
        self._completion_callback = completion_callback

        self._build()

        # If a path was supplied skip the browse step and auto-start
        if firmware_path and os.path.exists(firmware_path):
            self.after(200, self._prefill_and_start)

    # ── UI construction (original) ────────────────────────────────────────

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="#0C0E17", corner_radius=0, height=64)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="🛡  Firmware Integrity Analyser",
                     font=("Helvetica Neue", 16, "bold"),
                     text_color=TXT).pack(side="left", padx=20)

        body = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        body.pack(fill="both", expand=True, padx=20, pady=16)

        # File selector card
        fc = ctk.CTkFrame(body, corner_radius=14, fg_color=CARD_BG,
                           border_color=BORDER, border_width=1)
        fc.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(fc, text="Firmware File",
                     font=("Helvetica Neue", 12, "bold"),
                     text_color=TXT, anchor="w").pack(anchor="w", padx=16, pady=(14, 4))
        ctk.CTkFrame(fc, height=1, fg_color=BORDER).pack(fill="x", padx=16, pady=4)
        self._lbl_file = ctk.CTkLabel(fc, text="No file selected",
                                       font=("Courier New", 11), text_color=TXT3,
                                       anchor="w", wraplength=460)
        self._lbl_file.pack(anchor="w", padx=16, pady=(4, 2))
        self._lbl_model = ctk.CTkLabel(fc, text="", font=("Helvetica Neue", 11),
                                        text_color=TXT2, anchor="w")
        self._lbl_model.pack(anchor="w", padx=16, pady=(0, 2))
        ctk.CTkButton(fc, text="Browse…", fg_color=ACCENT, hover_color="#3a7bc8",
                      corner_radius=10, height=36, command=self._browse
                      ).pack(anchor="w", padx=16, pady=(6, 14))

        # Step checklist card
        sc = ctk.CTkFrame(body, corner_radius=14, fg_color=CARD_BG,
                           border_color=BORDER, border_width=1)
        sc.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(sc, text="Analysis Steps",
                     font=("Helvetica Neue", 11, "bold"),
                     text_color=TXT3, anchor="w").pack(anchor="w", padx=16, pady=(12, 4))
        ctk.CTkFrame(sc, height=1, fg_color=BORDER).pack(fill="x", padx=16, pady=4)
        self._step_labels = []
        for step in STEPS:
            row = ctk.CTkFrame(sc, fg_color="transparent", corner_radius=0)
            row.pack(fill="x", padx=16, pady=3)
            icon = ctk.CTkLabel(row, text="○", font=("Helvetica Neue", 12),
                                 text_color=TXT3, width=20, anchor="w")
            icon.pack(side="left")
            ctk.CTkLabel(row, text=step, font=("Helvetica Neue", 11),
                         text_color=TXT3, anchor="w").pack(side="left", padx=(6, 0))
            self._step_labels.append(icon)
        ctk.CTkFrame(sc, height=8, fg_color="transparent").pack()

        # Progress bar & status
        self._progress = ctk.CTkProgressBar(body, mode="indeterminate",
                                             progress_color=ACCENT, fg_color=BORDER,
                                             corner_radius=4, height=6)
        self._progress.pack(fill="x", pady=(0, 4))
        self._lbl_status = ctk.CTkLabel(body, text="Select a firmware file to begin",
                                         font=("Helvetica Neue", 11), text_color=TXT2,
                                         anchor="w")
        self._lbl_status.pack(fill="x", pady=(0, 12))

        # Action buttons
        btn_row = ctk.CTkFrame(body, fg_color="transparent", corner_radius=0)
        btn_row.pack(fill="x")
        self._btn_scan = ctk.CTkButton(btn_row, text="▶  Run Analysis",
                                        fg_color="#1B5E20", hover_color="#2E7D32",
                                        corner_radius=10, height=42,
                                        font=("Helvetica Neue", 13, "bold"),
                                        state="disabled", command=self._start)
        self._btn_scan.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self._btn_cancel = ctk.CTkButton(btn_row, text="Cancel",
                                          fg_color="#2A1A1A", hover_color="#3D1A1A",
                                          border_color="#B71C1C", border_width=1,
                                          text_color="#EF5350",
                                          corner_radius=10, height=42, width=90,
                                          state="disabled", command=self._cancel_scan)
        self._btn_cancel.pack(side="right")

    # ── Browse (original) ─────────────────────────────────────────────────

    def _browse(self):
        path = filedialog.askopenfilename(
            title="Select Firmware Image",
            filetypes=[("Firmware files", "*.bin *.img *.trx *.fw *.zip"),
                       ("All files", "*.*")])
        if not path:
            return
        self._set_path(path)

    def _set_path(self, path: str):
        self._fw_path = path
        self._lbl_file.configure(text=Path(path).name, text_color=TXT)
        model = infer_device_model(path)
        comp  = infer_component_name(path)
        self._lbl_model.configure(text=f"Model: {model}   |   Component: {comp}",
                                   text_color=ACCENT)
        self._reset_steps()
        self._lbl_status.configure(text="Ready — click Run Analysis", text_color=TXT2)
        self._btn_scan.configure(state="normal")

    # ── Pre-fill and auto-start (NEW — dashboard path) ────────────────────

    def _prefill_and_start(self):
        self._set_path(self._fw_path)
        self._start()

    # ── Step tracker (original) ───────────────────────────────────────────

    def _reset_steps(self):
        for lbl in self._step_labels:
            lbl.configure(text="○", text_color=TXT3)

    def _activate_step(self, idx: int):
        def _do():
            for i, lbl in enumerate(self._step_labels):
                if i < idx:
                    lbl.configure(text="✔", text_color="#4CAF50")
                elif i == idx:
                    lbl.configure(text="●", text_color=ACCENT)
        self.after(0, _do)

    def _complete_all_steps(self):
        def _do():
            for lbl in self._step_labels:
                lbl.configure(text="✔", text_color="#4CAF50")
        self.after(0, _do)

    # ── Progress callback (original) ──────────────────────────────────────

    def _on_progress(self, msg: str):
        self.after(0, lambda: self._lbl_status.configure(text=msg))
        keywords = ["baseline database", "device model", "layer 1",
                    "layer 2", "layer 3", "generating"]
        for i, kw in enumerate(keywords):
            if kw in msg.lower():
                self._activate_step(i)
                break

    # ── Scan control (original) ───────────────────────────────────────────

    def _start(self):
        self._cancel.clear()
        self._reset_steps()
        self._btn_scan.configure(state="disabled")
        self._btn_cancel.configure(state="normal")
        self._progress.start()
        threading.Thread(target=self._run_analysis, daemon=True).start()

    def _cancel_scan(self):
        self._cancel.set()
        self._lbl_status.configure(text="Cancelling…", text_color="#FF9800")
        self._btn_cancel.configure(state="disabled")

    def _run_analysis(self):
        try:
            report_path = run_integrity_analysis(
                firmware_path=self._fw_path,
                report_dir=self._report_dir,
                progress_callback=self._on_progress,
                cancel_event=self._cancel,
            )
            if self._cancel.is_set():
                self.after(0, self._on_cancelled)
                return
            self.after(0, lambda: self._on_success(report_path))
        except Exception as e:
            self.after(0, lambda: self._on_error(str(e)))

    def _on_success(self, report_path: str):
        self._progress.stop()
        self._progress.configure(mode="determinate", progress_color="#4CAF50")
        self._progress.set(1.0)
        self._complete_all_steps()
        self._lbl_status.configure(text="Analysis complete ✔", text_color="#4CAF50")
        self._btn_cancel.configure(state="disabled")
        self._btn_scan.configure(state="normal")

        # Notify dashboard
        if self._completion_callback:
            self._completion_callback(report_path)

        # Open report viewer
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            win = IntegrityReportWindow(self, data, report_path)
            win.lift()
            win.focus_force()
        except Exception as e:
            self._lbl_status.configure(text=f"Done — could not open viewer: {e}",
                                        text_color="#FF9800")

    def _on_error(self, msg: str):
        self._progress.stop()
        self._lbl_status.configure(text=f"Error: {msg}", text_color="#EF5350")
        self._btn_cancel.configure(state="disabled")
        self._btn_scan.configure(state="normal")
        if self._completion_callback:
            self._completion_callback(None)

    def _on_cancelled(self):
        self._progress.stop()
        self._progress.configure(mode="indeterminate")
        self._lbl_status.configure(text="Analysis cancelled", text_color="#FF9800")
        self._btn_cancel.configure(state="disabled")
        self._btn_scan.configure(state="normal")


# ── Dashboard integration helper (NEW) ───────────────────────────────────────

def launch_integrity_gui(firmware_path: str, report_dir: str, parent,
                         callback=None) -> LauncherWindow:
    """
    Open LauncherWindow pre-loaded with firmware_path.
    Browse step is skipped — analysis starts automatically.
    Must be called from the Tk main thread.
    """
    win = LauncherWindow(parent=parent, firmware_path=firmware_path,
                         report_dir=report_dir, completion_callback=callback)
    win.lift()
    win.focus_force()
    return win


# ── Standalone entry ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    import customtkinter as ctk
    root = ctk.CTk()
    root.withdraw()
    app = LauncherWindow(parent=root)
    app.protocol("WM_DELETE_WINDOW", root.quit)
    root.mainloop()
