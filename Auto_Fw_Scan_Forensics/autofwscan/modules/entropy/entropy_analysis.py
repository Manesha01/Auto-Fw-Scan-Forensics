# modules/entropy/entropy_analysis.py
# ─────────────────────────────────────────────────────────────────────────────
# ORIGINAL CODE IS FULLY PRESERVED.
# Two additions at the very bottom:
#   • ForensicApp now accepts optional (parent, firmware_path) args
#   • run_entropy_analysis()  — headless runner called by dashboard thread
#   • launch_entropy_gui()    — opens the GUI pre-filled & auto-starts
# ─────────────────────────────────────────────────────────────────────────────

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import os
import json
import numpy as np
import math
import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from collections import Counter
from typing import Generator, Tuple, List, Dict, Any
import datetime

# --- Configuration Parameters ---
MIN_WINDOW_SIZE = 256
MAX_WINDOW_SIZE = 4096
OVERLAP_RATIO = 0.5
SMALL_SEGMENT_THRESHOLD = 512
HISTOGRAM_PROXY_THRESHOLD = 7.0

# --- Bayesian Smoothing Parameter ---
LAPLACE_ALPHA = 1.0
ALPHABET_SIZE = 256


# ── Core functions (100 % UNCHANGED) ─────────────────────────────────────────

def calculate_shannon_entropy(probabilities: np.ndarray) -> float:
    p_non_zero = probabilities[probabilities > 0]
    if len(p_non_zero) == 0:
        return 0.0
    return -np.sum(p_non_zero * np.log2(p_non_zero))


def calculate_renyi_entropy(probabilities: np.ndarray, alpha: float = 0.5) -> float:
    if alpha <= 0 or alpha == 1.0:
        return 0.0
    power_sum = np.sum(probabilities ** alpha)
    if power_sum > 0:
        return (1.0 / (1.0 - alpha)) * np.log2(power_sum)
    return 0.0


def calculate_n_gram_entropy(data: np.ndarray, n: int = 3) -> float:
    if len(data) < n:
        return 0.0
    n_grams = [tuple(data[i:i + n]) for i in range(len(data) - n + 1)]
    if not n_grams:
        return 0.0
    counts = Counter(n_grams)
    probabilities = np.array(list(counts.values())) / len(n_grams)
    return round(calculate_shannon_entropy(probabilities), 4)


def analyze_block(data: np.ndarray) -> Dict[str, Any]:
    mode = "Standard" if len(data) >= SMALL_SEGMENT_THRESHOLD else "Smoothed"
    raw_counts = np.bincount(data, minlength=ALPHABET_SIZE)
    if mode == "Smoothed":
        smoothed_counts = raw_counts + LAPLACE_ALPHA
        smoothed_total = len(data) + LAPLACE_ALPHA * ALPHABET_SIZE
        probs = smoothed_counts / smoothed_total
    else:
        probs = raw_counts / len(data)
    shannon = calculate_shannon_entropy(probs)
    if shannon < HISTOGRAM_PROXY_THRESHOLD:
        return {"is_reported": False}
    return {
        "mode": mode,
        "size": len(data),
        "entropy_shannon": round(shannon, 4),
        "entropy_renyi": round(calculate_renyi_entropy(probs), 4),
        "entropy_3_gram": calculate_n_gram_entropy(data, n=3),
        "is_reported": True,
    }


def adaptive_sliding_window(data: bytes, window_sizes: List[int]) -> Generator[Tuple[int, int, np.ndarray], None, None]:
    data_len = len(data)
    for window_size in window_sizes:
        if window_size > data_len:
            continue
        stride = int(window_size * (1.0 - OVERLAP_RATIO))
        if stride < 1:
            stride = 1
        for start in range(0, data_len - window_size + 1, stride):
            yield (start, window_size, np.frombuffer(data[start:start + window_size], dtype=np.uint8))


def _build_entropy_figure(found_blocks: list, target_sizes: list):
    """
    Build and return a matplotlib Figure from entropy scan results.
    Shared by both the GUI renderer and the headless PNG saver so the
    chart is identical whether opened in the GUI or saved to disk.
    """
    fig, ax = plt.subplots(figsize=(10, 4), constrained_layout=True)
    for size in target_sizes:
        subset = [b for b in found_blocks if b['size'] == size]
        if subset:
            ax.scatter(
                [b['offset'] for b in subset],
                [b['entropy_shannon'] for b in subset],
                s=10, label=f"Size {size}", alpha=0.5,
            )
    ax.set_title("Entropy Variation by File Offset")
    ax.set_xlabel("File Offset (Bytes)")
    ax.set_ylabel("Shannon Entropy")
    ax.set_ylim(6.9, 8.1)
    ax.legend()
    ax.minorticks_on()
    ax.grid(True, which='major', linestyle='-', linewidth=0.6, color='#bdbdbd', alpha=0.7)
    ax.grid(True, which='minor', linestyle=':', linewidth=0.4, color='#e0e0e0', alpha=0.5)
    return fig


# ── GUI (UNCHANGED except __init__ signature) ─────────────────────────────────

class ForensicApp(tk.Toplevel):
    """
    Original ForensicApp — identical UI and logic.

    ONLY CHANGE: inherits tk.Toplevel so it can live inside the dashboard.
    Accepts optional (parent, firmware_path):
      • if parent is None  → creates its own hidden Tk root (standalone)
      • if firmware_path   → pre-fills the path and auto-runs analysis
    """

    def __init__(self, parent=None, firmware_path: str = None):
        if parent is None:
            self._hidden_root = tk.Tk()
            self._hidden_root.withdraw()
            super().__init__(self._hidden_root)
        else:
            super().__init__(parent)

        self.title("Hybrid Entropy Forensic Analyzer - Summary Mode")
        self.geometry("1200x850")
        self.file_path = tk.StringVar()
        self.status_text = tk.StringVar(value="Ready. Please select a firmware file.")
        self.create_widgets()

        if firmware_path and os.path.exists(firmware_path):
            self.file_path.set(firmware_path)
            self.after(300, self.run_analysis)   # slight delay so window renders first

    # ── All methods below are 100 % original ─────────────────────────────────

    def create_widgets(self):
        cfg = tk.Frame(self, padx=10, pady=10, bg="#f0f0f0")
        cfg.pack(fill='x')
        tk.Label(cfg, text="File:", bg="#f0f0f0").pack(side='left', padx=5)
        tk.Entry(cfg, textvariable=self.file_path, width=60).pack(side='left', padx=5)
        tk.Button(cfg, text="Browse", command=self.select_file).pack(side='left', padx=2)
        tk.Button(cfg, text="Analyze", command=self.run_analysis, bg="#2196F3", fg="white").pack(side='left', padx=10)

        paned = tk.PanedWindow(self, orient=tk.VERTICAL)
        paned.pack(fill='both', expand=True, padx=10, pady=5)

        self.plot_container = tk.Frame(paned, height=350, bg="white", relief=tk.SUNKEN, bd=1)
        paned.add(self.plot_container)

        tbl_frame = tk.Frame(paned)
        paned.add(tbl_frame)
        tk.Label(tbl_frame, text="Statistical Variation Summary", font=("Arial", 11, "bold")).pack(pady=5)

        cols = ("size", "count", "avg_s", "min_s", "max_s", "std_s", "avg_3g", "avg_r")
        self.tree = ttk.Treeview(tbl_frame, columns=cols, show='headings', height=5)
        headers = ["Block Size", "Blocks Found", "Avg Shannon", "Min Shannon", "Max Shannon", "Std Dev", "Avg 3-Gram", "Avg Rényi"]
        for col, head in zip(cols, headers):
            self.tree.heading(col, text=head)
            self.tree.column(col, width=120, anchor='center')
        self.tree.pack(fill='x', padx=5)

        self.log_text = tk.Text(tbl_frame, height=8, font=("Consolas", 9), state='disabled', bg="#f9f9f9")
        self.log_text.pack(fill='both', expand=True, pady=10)

        tk.Label(self, textvariable=self.status_text, bd=1, relief=tk.SUNKEN, anchor='w').pack(side='bottom', fill='x')

    def log(self, msg):
        self.log_text.config(state='normal')
        self.log_text.insert(tk.END, msg + "\n")
        self.log_text.see(tk.END)
        self.log_text.config(state='disabled')

    def select_file(self):
        f = filedialog.askopenfilename(filetypes=[("Binary Files", "*.bin *.img *.rom"), ("All Files", "*.*")])
        if f:
            self.file_path.set(f)

    def run_analysis(self):
        path = self.file_path.get()
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "Invalid file path.")
            return

        self.log_text.config(state='normal')
        self.log_text.delete(1.0, tk.END)
        self.log_text.config(state='disabled')
        for w in self.plot_container.winfo_children():
            w.destroy()
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.status_text.set("Analyzing... please wait.")
        self.update_idletasks()

        try:
            with open(path, 'rb') as f:
                data = f.read()
            self.log(f"Analyzing: {os.path.basename(path)} ({len(data):,} bytes)")

            target_sizes = [256, 1024, 4096]
            found_blocks = []

            with np.errstate(divide='ignore', invalid='ignore'):
                for offset, size, block in adaptive_sliding_window(data, target_sizes):
                    res = analyze_block(block)
                    if res["is_reported"]:
                        res['offset'] = offset
                        found_blocks.append(res)

            if not found_blocks:
                self.log("No high-entropy regions detected above 7.0.")
                self.status_text.set("Analysis complete — no high-entropy regions found.")
                return

            summary_data = {}
            for size in target_sizes:
                subset = [b for b in found_blocks if b['size'] == size]
                if subset:
                    s_vals = [b['entropy_shannon'] for b in subset]
                    g_vals = [b['entropy_3_gram'] for b in subset]
                    r_vals = [b['entropy_renyi'] for b in subset]
                    stats = {
                        "count": len(subset),
                        "avg_s": float(np.mean(s_vals)),
                        "min_s": float(np.min(s_vals)),
                        "max_s": float(np.max(s_vals)),
                        "std_s": float(np.std(s_vals)),
                        "avg_g": float(np.mean(g_vals)),
                        "avg_r": float(np.mean(r_vals)),
                    }
                    summary_data[size] = stats
                    self.tree.insert("", "end", values=(
                        size, stats["count"],
                        f"{stats['avg_s']:.4f}", f"{stats['min_s']:.4f}",
                        f"{stats['max_s']:.4f}", f"{stats['std_s']:.4f}",
                        f"{stats['avg_g']:.4f}", f"{stats['avg_r']:.4f}",
                    ))

            report_path = path + "_summary.json"
            with open(report_path, 'w') as f:
                json.dump({
                    "file": os.path.basename(path),
                    "file_size_bytes": len(data),
                    "variation_summary": summary_data,
                }, f, indent=4)
            self.log(f"\nStatistical summary (including Rényi) saved to: {os.path.basename(report_path)}")

            # Build chart — save PNG to disk, then render in the GUI window
            fig = _build_entropy_figure(found_blocks, target_sizes)

            image_path = path + "_entropy_chart.png"
            fig.savefig(image_path, dpi=150, bbox_inches="tight")
            self.log(f"Entropy chart saved to: {os.path.basename(image_path)}")

            canvas = FigureCanvasTkAgg(fig, master=self.plot_container)
            canvas.get_tk_widget().pack(fill='both', expand=True)
            canvas.draw()
            plt.close(fig)

            self.status_text.set("Analysis complete.")

        except Exception as e:
            messagebox.showerror("Error", f"Analysis failed: {str(e)}")
            self.status_text.set("Analysis failed.")


# ── Dashboard integration helpers (NEW — do not modify originals) ─────────────

def run_entropy_analysis(firmware_path: str, report_dir: str) -> str:
    """
    Headless entropy analysis for the dashboard background thread.
    Saves both a JSON report and a PNG chart to report_dir.
    Returns path to the saved JSON report.
    """
    os.makedirs(report_dir, exist_ok=True)
    with open(firmware_path, 'rb') as f:
        data = f.read()

    target_sizes = [256, 1024, 4096]
    found_blocks = []
    with np.errstate(divide='ignore', invalid='ignore'):
        for offset, size, block in adaptive_sliding_window(data, target_sizes):
            res = analyze_block(block)
            if res["is_reported"]:
                res['offset'] = offset
                found_blocks.append(res)

    summary_data = {}
    for size in target_sizes:
        subset = [b for b in found_blocks if b['size'] == size]
        if subset:
            s_vals = [b['entropy_shannon'] for b in subset]
            g_vals = [b['entropy_3_gram'] for b in subset]
            r_vals = [b['entropy_renyi'] for b in subset]
            summary_data[size] = {
                "count": len(subset),
                "avg_s": float(np.mean(s_vals)),
                "min_s": float(np.min(s_vals)),
                "max_s": float(np.max(s_vals)),
                "std_s": float(np.std(s_vals)),
                "avg_g": float(np.mean(g_vals)),
                "avg_r": float(np.mean(r_vals)),
            }

    ts   = datetime.datetime.now().strftime("%Y%m%dT%H%M%SZ")
    stem = os.path.splitext(os.path.basename(firmware_path))[0]

    # ── JSON report ───────────────────────────────────────────────────────────
    report_path = os.path.join(report_dir, f"entropy_{stem}_{ts}.json")
    with open(report_path, 'w') as f:
        json.dump({
            "file": os.path.basename(firmware_path),
            "file_size_bytes": len(data),
            "variation_summary": summary_data,
        }, f, indent=4)

    # ── PNG chart ─────────────────────────────────────────────────────────────
    if found_blocks:
        # Switch to Agg for headless rendering (no display required)
        prev_backend = matplotlib.get_backend()
        matplotlib.use("Agg")
        fig = _build_entropy_figure(found_blocks, target_sizes)
        image_path = os.path.join(report_dir, f"entropy_{stem}_{ts}.png")
        fig.savefig(image_path, dpi=150, bbox_inches="tight")
        plt.close(fig)
        # Restore the previous backend so the GUI windows still work
        matplotlib.use(prev_backend)

    return report_path


def launch_entropy_gui(firmware_path: str, report_dir: str, parent=None) -> ForensicApp:
    """
    Open the ForensicApp window pre-filled with firmware_path.
    Browse step is skipped — analysis starts automatically after 300 ms.
    Must be called from the Tk main thread.
    """
    win = ForensicApp(parent=parent, firmware_path=firmware_path)
    win.lift()
    win.focus_force()
    return win


# ── Standalone entry ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    root = tk.Tk()
    root.withdraw()
    app = ForensicApp(parent=root)
    app.protocol("WM_DELETE_WINDOW", root.quit)
    root.mainloop()