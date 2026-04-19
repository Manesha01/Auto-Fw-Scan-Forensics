# modules/static/gui.py
# ─────────────────────────────────────────────────────────────────────────────
# ORIGINAL StaticProgressWindow is 100 % preserved.
# ONE function added at the bottom: launch_static_gui() for the dashboard.
# ─────────────────────────────────────────────────────────────────────────────

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk
import threading
import os
import datetime
from pathlib import Path

# Color constants (matching original)
BG    = "#E0F7FA"
BG2   = "#B3E5FC"
BG3   = "#FFFFFF"
ACCENT = "#0277BD"
FG    = "#01579B"
FG2   = "#555555"
MONO  = "Consolas"


class StaticProgressWindow(ctk.CTkToplevel):
    """
    Progress window for Static Analysis Module.
    Receives firmware_path from dashboard — no browse needed.
    Original implementation fully preserved.
    """

    def __init__(self, parent, firmware_path: str, report_dir: str, completion_callback=None):
        super().__init__(parent)

        self.parent              = parent
        self.firmware_path       = firmware_path
        self.report_dir          = report_dir
        self.completion_callback = completion_callback
        self.report_path         = None

        self.title("Static Analysis - Firmware Backdoor Scanner")
        self.geometry("800x600")
        self.resizable(True, True)
        self.configure(fg_color=BG)

        x = (self.winfo_screenwidth()  // 2) - 400
        y = (self.winfo_screenheight() // 2) - 300
        self.geometry(f"800x600+{x}+{y}")

        self.transient(parent)
        self.grab_set()

        self._build_ui()
        self.after(500, self._start_analysis)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ── UI (original) ─────────────────────────────────────────────────────

    def _build_ui(self):
        header_frame = ctk.CTkFrame(self, fg_color=ACCENT, corner_radius=10, height=60)
        header_frame.pack(fill='x', padx=20, pady=20)
        header_frame.pack_propagate(False)
        ctk.CTkLabel(header_frame, text="🔍 Static Firmware Analysis",
                     font=("Arial", 16, "bold"), text_color="white"
                     ).pack(side='left', padx=15, pady=15)

        main_frame = ctk.CTkFrame(self, fg_color=BG3, corner_radius=10)
        main_frame.pack(fill='both', expand=True, padx=20, pady=10)

        info_frame = ctk.CTkFrame(main_frame, fg_color=BG2, corner_radius=8)
        info_frame.pack(fill='x', padx=15, pady=15)
        ctk.CTkLabel(info_frame, text="Analyzing:", font=("Arial", 9),
                     text_color=FG2, anchor="w").pack(anchor='w', padx=15, pady=(10, 5))
        ctk.CTkLabel(info_frame, text=os.path.basename(self.firmware_path),
                     font=("Arial", 11, "bold"), text_color=FG, anchor="w"
                     ).pack(anchor='w', padx=15, pady=(0, 5))
        ctk.CTkLabel(info_frame, text=self.firmware_path,
                     font=("Arial", 8), text_color=FG2, anchor="w", wraplength=700
                     ).pack(anchor='w', padx=15, pady=(0, 10))

        prog_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        prog_frame.pack(fill='x', padx=15, pady=15)
        self.lbl_status = ctk.CTkLabel(prog_frame, text="Initializing scanner...",
                                        font=("Arial", 10), text_color=FG, anchor="w")
        self.lbl_status.pack(anchor='w', pady=(0, 10))
        self.progress = ctk.CTkProgressBar(prog_frame, mode="indeterminate",
                                            progress_color=ACCENT)
        self.progress.pack(fill='x')
        self.progress.start()

        log_frame = ctk.CTkFrame(main_frame, fg_color=BG, corner_radius=8)
        log_frame.pack(fill='both', expand=True, padx=15, pady=15)
        ctk.CTkLabel(log_frame, text="Analysis Log:", font=("Arial", 9, "bold"),
                     text_color=FG2, anchor="w").pack(anchor='w', padx=10, pady=(10, 5))

        self.log_text = tk.Text(log_frame, bg=BG, fg=FG2, font=(MONO, 8),
                                 relief='flat', state='disabled', wrap='word')
        log_scroll = ttk.Scrollbar(log_frame, orient='vertical', command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side='right', fill='y')
        self.log_text.pack(fill='both', expand=True, padx=10, pady=5)

        self.log_text.tag_configure('info',    foreground=ACCENT)
        self.log_text.tag_configure('success', foreground='#2E7D32')
        self.log_text.tag_configure('warning', foreground='#F57C00')
        self.log_text.tag_configure('error',   foreground='#C62828')
        self.log_text.tag_configure('threat',  foreground='#E65100')

        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.pack(fill='x', padx=20, pady=20)
        self.btn_close = ctk.CTkButton(btn_frame, text="Close",
                                        command=self._close_window,
                                        state="disabled", width=100,
                                        fg_color=ACCENT, hover_color="#01579B")
        self.btn_close.pack(side='right')

    # ── Helpers (original) ────────────────────────────────────────────────

    def _log(self, message, tag='info'):
        self.log_text.configure(state='normal')
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        self.log_text.insert('end', f"[{ts}] {message}\n", tag)
        self.log_text.see('end')
        self.log_text.configure(state='disabled')

    def update_status(self, message):
        self.lbl_status.configure(text=message)
        self.update_idletasks()

    def _update_status(self, message):
        self.lbl_status.configure(text=message)
        self.update_idletasks()

    # ── Analysis thread (original) ────────────────────────────────────────

    def _start_analysis(self):
        self.progress.start()
        threading.Thread(target=self._run_analysis, daemon=True).start()

    def _run_analysis(self):
        try:
            self._update_status("Initializing scanner engine...")
            self._log("Starting Static Firmware Analysis", 'info')
            self._log(f"Target: {os.path.basename(self.firmware_path)}", 'info')
            self._log(f"Report directory: {self.report_dir}", 'info')
            self._update_status("Scanning firmware...")
            self._log("=" * 60, 'info')
            self._log("Extracting and scanning firmware image...", 'info')

            from modules.static.module_static import analyze
            report_path = analyze(
                firmware_path=self.firmware_path,
                report_dir=self.report_dir,
                progress_callback=self.update_status,
            )

            self.report_path = report_path
            self._log("=" * 60, 'success')
            self._log("Scan completed successfully!", 'success')
            if report_path and os.path.exists(report_path):
                self._log(f"Report saved: {report_path}", 'success')

            self.after(0, lambda: self._analysis_complete(report_path))

        except Exception as e:
            self._log(f"Error: {str(e)}", 'error')
            self.after(0, lambda: self._analysis_failed(str(e)))

    def _analysis_complete(self, report_path):
        self.progress.stop()
        self._update_status("Completed Successfully")
        self.btn_close.configure(state="normal")
        self.after(1000, self._close_window)
        if self.completion_callback and report_path:
            self.completion_callback(report_path)

    def _analysis_failed(self, error_msg):
        self.progress.stop()
        self._update_status(f"Error: {error_msg}")
        self.btn_close.configure(state="normal")
        self.after(2000, self._close_window)

    def _close_window(self):
        self.destroy()

    def on_close(self):
        self.destroy()


# ── Dashboard integration helper (NEW) ───────────────────────────────────────

def launch_static_gui(firmware_path: str, report_dir: str, parent, callback=None) -> StaticProgressWindow:
    """
    Open StaticProgressWindow pre-loaded with firmware_path.
    Analysis starts automatically — no browse step.
    Must be called from the Tk main thread.
    """
    win = StaticProgressWindow(parent, firmware_path, report_dir, callback)
    win.lift()
    return win
