# modules/dynamic/gui.py
# Live log window for the Dynamic Sandbox module.
# Mirrors the style of modules/static/gui.py.
# launch_dynamic_gui() is the single entry point called by the dashboard.

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk
import threading
import os
import datetime
import json
from pathlib import Path

# Colour palette — purple accent to distinguish from the other three modules
BG     = "#120D1E"
BG2    = "#1E1530"
BG3    = "#FFFFFF"
ACCENT = "#8957E5"
FG     = "#C9B8F5"
FG2    = "#7D6FA8"
MONO   = "Consolas"

# Log line colour tags
TAG_COLORS = {
    "critical": "#F85149",
    "alert":    "#FF8C42",
    "monitor":  "#8957E5",
    "info":     "#8B949E",
    "success":  "#3FB950",
    "system":   "#D29922",
    "header":   "#C9B8F5",
}


class DynamicAnalysisWindow(ctk.CTkToplevel):
    """
    Live emulation log window.
    Opens immediately when the dashboard kicks off the dynamic module,
    streams every line from the emulator in real time.
    """

    def __init__(self, parent, hex_path: str, report_dir: str,
                 completion_callback=None):
        super().__init__(parent)

        self.hex_path            = hex_path
        self.report_dir          = report_dir
        self.completion_callback = completion_callback
        self.report_path         = None

        self.title("Dynamic Sandbox — HDAPS Emulation")
        self.geometry("860x640")
        self.resizable(True, True)
        self.configure(fg_color=BG)

        x = (self.winfo_screenwidth()  // 2) - 430
        y = (self.winfo_screenheight() // 2) - 320
        self.geometry(f"860x640+{x}+{y}")

        self.transient(parent)
        self.grab_set()

        self._build_ui()
        self.after(400, self._start)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

    # ── UI ────────────────────────────────────────────────────────────────────

    def _build_ui(self):
        # Header
        hdr = ctk.CTkFrame(self, fg_color=ACCENT, corner_radius=10, height=60)
        hdr.pack(fill="x", padx=20, pady=(20, 0))
        hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="⚙  Dynamic Sandbox Analysis",
                     font=("Helvetica Neue", 16, "bold"),
                     text_color="#FFFFFF").pack(side="left", padx=16, pady=15)

        self._lbl_verdict = ctk.CTkLabel(
            hdr, text="", font=("Helvetica Neue", 12, "bold"),
            text_color="#FFFFFF")
        self._lbl_verdict.pack(side="right", padx=16)

        # File info
        info = ctk.CTkFrame(self, fg_color=BG2, corner_radius=8)
        info.pack(fill="x", padx=20, pady=(10, 0))
        ctk.CTkLabel(info, text="Target:", font=("Helvetica Neue", 9),
                     text_color=FG2, anchor="w").pack(anchor="w", padx=14, pady=(8, 2))
        ctk.CTkLabel(info, text=os.path.basename(self.hex_path),
                     font=("Helvetica Neue", 11, "bold"),
                     text_color=FG, anchor="w").pack(anchor="w", padx=14)
        ctk.CTkLabel(info, text=self.hex_path,
                     font=("Courier New", 8), text_color=FG2,
                     anchor="w", wraplength=780).pack(anchor="w", padx=14, pady=(0, 8))

        # Status + progress
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.pack(fill="x", padx=20, pady=8)
        self._lbl_status = ctk.CTkLabel(mid, text="Initializing emulator…",
                                         font=("Helvetica Neue", 10),
                                         text_color=FG, anchor="w")
        self._lbl_status.pack(anchor="w", pady=(0, 6))
        self._bar = ctk.CTkProgressBar(mid, mode="indeterminate",
                                        progress_color=ACCENT, fg_color=BG2,
                                        corner_radius=4, height=5)
        self._bar.pack(fill="x")
        self._bar.start()

        # Live log area
        log_frame = ctk.CTkFrame(self, fg_color=BG2, corner_radius=8)
        log_frame.pack(fill="both", expand=True, padx=20, pady=(8, 0))
        ctk.CTkLabel(log_frame, text="Emulation Log",
                     font=("Helvetica Neue", 9, "bold"),
                     text_color=FG2, anchor="w").pack(anchor="w", padx=12, pady=(8, 4))

        self._log = tk.Text(
            log_frame, bg=BG, fg=FG2,
            font=(MONO, 9), relief="flat",
            state="disabled", wrap="word",
            insertbackground=ACCENT,
        )
        sb = ttk.Scrollbar(log_frame, orient="vertical", command=self._log.yview)
        self._log.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._log.pack(fill="both", expand=True, padx=10, pady=(0, 8))

        for tag, color in TAG_COLORS.items():
            self._log.tag_configure(tag, foreground=color)

        # Alert counter badge
        self._lbl_alerts = ctk.CTkLabel(
            log_frame, text="", font=("Helvetica Neue", 10, "bold"),
            text_color=TAG_COLORS["critical"], anchor="w")
        self._lbl_alerts.pack(anchor="w", padx=12, pady=(0, 6))

        # Bottom buttons
        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=12)

        self._btn_close = ctk.CTkButton(
            btn_row, text="Close", command=self.destroy,
            state="disabled", width=100,
            fg_color=ACCENT, hover_color="#7040C8")
        self._btn_close.pack(side="right")

        self._btn_report = ctk.CTkButton(
            btn_row, text="View Report →",
            fg_color="transparent", hover_color=BG2,
            border_color=ACCENT, border_width=1,
            text_color=ACCENT, corner_radius=8, height=32,
            state="disabled", command=self._open_report)
        self._btn_report.pack(side="right", padx=(0, 8))

    # ── Logging helpers ───────────────────────────────────────────────────────

    def _append(self, line: str):
        """Append one line to the log — determines colour tag automatically."""
        self._log.configure(state="normal")
        ts  = datetime.datetime.now().strftime("%H:%M:%S")
        tag = "info"
        lo  = line.lower()
        if "critical" in lo or "security alert" in lo or "anomaly" in lo:
            tag = "critical"
        elif "threat" in lo or "action" in lo or "shellcode" in lo:
            tag = "alert"
        elif "[monitor]" in lo:
            tag = "monitor"
        elif "[+]" in lo or "success" in lo or "clean" in lo or "no ram" in lo:
            tag = "success"
        elif "[system]" in lo or "emulation stop" in lo:
            tag = "system"
        elif line.startswith("--") or line.startswith("╔") or line.startswith("║") or line.startswith("╚"):
            tag = "header"
        self._log.insert("end", f"[{ts}] {line}\n", tag)
        self._log.see("end")
        self._log.configure(state="disabled")

    def _set_status(self, msg: str):
        self._lbl_status.configure(text=msg)
        self.update_idletasks()

    # ── Analysis thread ───────────────────────────────────────────────────────

    def _start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            from modules.dynamic.sandbox import run_dynamic_analysis

            self.report_path = run_dynamic_analysis(
                hex_path=self.hex_path,
                report_dir=self.report_dir,
                progress_callback=lambda m: self.after(0, lambda msg=m: self._set_status(msg)),
                log_callback=lambda l: self.after(0, lambda line=l: self._append(line)),
            )
            self.after(0, self._done)
        except Exception as e:
            err = str(e)
            self.after(0, lambda msg=err: self._failed(msg))

    def _done(self):
        self._bar.stop()
        self._bar.configure(mode="determinate")
        self._bar.set(1.0)

        # Load report to display verdict
        verdict = "UNKNOWN"
        alert_count = 0
        if self.report_path and os.path.exists(self.report_path):
            try:
                with open(self.report_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                verdict     = data.get("verdict", "UNKNOWN")
                alert_count = data.get("alert_count", 0)
            except Exception:
                pass

        verdict_colors = {
            "CLEAN":      ("#3FB950", "✔  CLEAN"),
            "SUSPICIOUS": ("#D29922", "⚠  SUSPICIOUS"),
            "MALICIOUS":  ("#F85149", "✖  MALICIOUS"),
            "ERROR":      ("#8B949E", "—  ERROR"),
        }
        color, label = verdict_colors.get(verdict, ("#8B949E", f"—  {verdict}"))

        self._lbl_verdict.configure(text=label, text_color=color)
        self._lbl_status.configure(text=f"Emulation complete — verdict: {verdict}", text_color=color)

        if alert_count:
            self._lbl_alerts.configure(
                text=f"⚠  {alert_count} security alert{'s' if alert_count != 1 else ''} detected")
        else:
            self._lbl_alerts.configure(
                text="✔  No security alerts detected", text_color=TAG_COLORS["success"])

        self._btn_close.configure(state="normal")
        if self.report_path:
            self._btn_report.configure(state="normal")

        if self.completion_callback:
            self.completion_callback(self.report_path)

        self.after(1500, self.destroy)

    def _failed(self, err: str):
        self._bar.stop()
        self._set_status(f"Error: {err}")
        self._append(f"[-] Fatal error: {err}")
        self._btn_close.configure(state="normal")
        if self.completion_callback:
            self.completion_callback(None)
        self.after(3000, self.destroy)

    def _open_report(self):
        if not self.report_path or not os.path.exists(self.report_path):
            return
        win = ctk.CTkToplevel(self)
        win.title("Dynamic Report")
        win.geometry("860x580")
        win.configure(fg_color=BG)
        hdr = ctk.CTkFrame(win, fg_color=ACCENT, corner_radius=0, height=44)
        hdr.pack(fill="x"); hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="  ⚙  Dynamic Analysis Report",
                     font=("Helvetica Neue", 13, "bold"),
                     text_color="#FFFFFF").pack(side="left", padx=14, pady=10)
        tb = ctk.CTkTextbox(win, font=("Courier New", 9),
                             fg_color=BG2, text_color=FG, corner_radius=0)
        tb.pack(fill="both", expand=True)
        with open(self.report_path, "r", encoding="utf-8") as f:
            tb.insert("0.0", f.read())
        tb.configure(state="disabled")


# ── Dashboard integration helper ──────────────────────────────────────────────

def launch_dynamic_gui(hex_path: str, report_dir: str, parent,
                       callback=None) -> DynamicAnalysisWindow:
    """
    Open DynamicAnalysisWindow pre-loaded with hex_path.
    Analysis starts automatically — no file browse needed.
    Must be called from the Tk main thread.
    """
    win = DynamicAnalysisWindow(parent, hex_path, report_dir, callback)
    win.lift()
    return win