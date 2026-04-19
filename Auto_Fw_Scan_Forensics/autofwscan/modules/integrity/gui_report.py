import customtkinter as ctk
from datetime import datetime
from pathlib import Path

# ── Theme ──────────────────────────────────────────────────────────────────
DARK_BG   = "#0F1117"
CARD_BG   = "#1A1D27"
BORDER    = "#2A2D3E"
ACCENT    = "#4A90D9"
TXT       = "#E8EAF0"
TXT2      = "#8B91A8"
TXT3      = "#555B72"

SC = {
    "PASS":       {"bg": "#0D2B1A", "border": "#1B5E20", "txt": "#4CAF50", "icon": "✔"},
    "SUSPICIOUS": {"bg": "#2B1F0A", "border": "#E65100", "txt": "#FF9800", "icon": "⚠"},
    "FAIL":       {"bg": "#2B0D0D", "border": "#B71C1C", "txt": "#EF5350", "icon": "✖"},
    "UNKNOWN":    {"bg": "#1A1D27", "border": "#555B72", "txt": "#8B91A8", "icon": "?"},
}

SEV = {
    "critical": {"bg": "#3B0A0A", "txt": "#FF5252", "badge": "#B71C1C"},
    "high":     {"bg": "#2B1308", "txt": "#FF8C42", "badge": "#BF360C"},
    "medium":   {"bg": "#2B1F08", "txt": "#FFD54F", "badge": "#E65100"},
    "low":      {"bg": "#0A1A2B", "txt": "#64B5F6", "badge": "#1565C0"},
    "info":     {"bg": "#0D1E0D", "txt": "#81C784", "badge": "#1B5E20"},
}

FH  = ("Helvetica Neue", 22, "bold")
FHD = ("Helvetica Neue", 13, "bold")
FB  = ("Helvetica Neue", 12)
FS  = ("Helvetica Neue", 11)
FM  = ("Courier New",    11)
FBG = ("Helvetica Neue", 10, "bold")


def _card(parent, pad_y=6, **kw):
    f = ctk.CTkFrame(parent, corner_radius=14, fg_color=CARD_BG,
                     border_color=BORDER, border_width=1, **kw)
    f.pack(fill="x", pady=pad_y)
    return f


def _divider(parent):
    ctk.CTkFrame(parent, height=1, fg_color=BORDER, corner_radius=0).pack(
        fill="x", padx=16, pady=6)


def _pill(parent, text, bg, fg):
    return ctk.CTkLabel(parent, text=f"  {text.upper()}  ", font=FBG,
                        text_color=fg, fg_color=bg, corner_radius=8, width=0)


class IntegrityReportWindow(ctk.CTkToplevel):
    def __init__(self, parent, report_data: dict, report_path: str):
        super().__init__(parent)
        ctk.set_appearance_mode("dark")
        self.title(f"Integrity Report — {report_data.get('firmware','')}")
        self.geometry("860x760")
        self.minsize(720, 580)
        self.configure(fg_color=DARK_BG)
        self.report_data = report_data
        self.report_path = report_path
        self._build()

    # ── Layout ────────────────────────────────────────────────────────────

    def _build(self):
        self._header()
        scroll = ctk.CTkScrollableFrame(self, fg_color=DARK_BG,
                                         scrollbar_button_color=BORDER,
                                         scrollbar_button_hover_color=TXT3,
                                         corner_radius=0)
        scroll.pack(fill="both", expand=True)
        inner = ctk.CTkFrame(scroll, fg_color="transparent", corner_radius=0)
        inner.pack(fill="both", expand=True, padx=18, pady=(14, 18))

        self._status_banner(inner)
        self._meta_card(inner)
        self._crypto_card(inner)
        self._heuristic_card(inner)
        self._baseline_card(inner)
        self._footer(inner)

    # ── Header bar ────────────────────────────────────────────────────────

    def _header(self):
        hdr = ctk.CTkFrame(self, fg_color="#0C0E17", corner_radius=0, height=56)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        left = ctk.CTkFrame(hdr, fg_color="transparent", corner_radius=0)
        left.pack(side="left", padx=18)
        ctk.CTkLabel(left, text="🛡", font=("Helvetica Neue", 18),
                     text_color=ACCENT).pack(side="left")
        ctk.CTkLabel(left, text="  Integrity Report", font=FHD,
                     text_color=TXT).pack(side="left")
        ctk.CTkButton(hdr, text="⬇  Copy Path", font=FS,
                      fg_color="transparent", hover_color=CARD_BG,
                      border_color=BORDER, border_width=1, text_color=TXT2,
                      corner_radius=8, height=30, width=110,
                      command=self._copy_path).pack(side="right", padx=16, pady=12)
        ctk.CTkFrame(self, height=1, fg_color=BORDER, corner_radius=0).pack(fill="x")

    # ── Status banner ─────────────────────────────────────────────────────

    def _status_banner(self, p):
        status = self.report_data.get("status", "UNKNOWN")
        s = SC.get(status, SC["UNKNOWN"])
        banner = ctk.CTkFrame(p, corner_radius=16, fg_color=s["bg"],
                               border_color=s["border"], border_width=2)
        banner.pack(fill="x", pady=(0, 10))
        inner = ctk.CTkFrame(banner, fg_color="transparent", corner_radius=0)
        inner.pack(fill="x", padx=24, pady=16)

        ctk.CTkLabel(inner, text=f"{s['icon']}  {status}",
                     font=("Helvetica Neue", 24, "bold"),
                     text_color=s["txt"], anchor="w").pack(side="left")

        chips = ctk.CTkFrame(inner, fg_color="transparent", corner_radius=0)
        chips.pack(side="right")
        for label, key in [("Crypto", "crypto_verified"),
                            ("Heuristic", "heuristic_verified"),
                            ("Baseline", "baseline_match")]:
            ok = self.report_data.get(key, False)
            chip = ctk.CTkFrame(chips, corner_radius=10,
                                 fg_color="#0D2B1A" if ok else "#2B0D0D",
                                 border_color="#1B5E20" if ok else "#B71C1C",
                                 border_width=1)
            chip.pack(side="left", padx=4)
            ctk.CTkLabel(chip,
                         text=f"  {'✔' if ok else '✖'}  {label}  ",
                         font=FBG,
                         text_color="#4CAF50" if ok else "#EF5350").pack(padx=2, pady=5)

    # ── Firmware meta card ────────────────────────────────────────────────

    def _meta_card(self, p):
        ts_raw = self.report_data.get("timestamp", "")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).strftime(
                "%d %b %Y  %H:%M:%S UTC")
        except Exception:
            ts = ts_raw

        details = self.report_data.get("details", {})
        crypto  = details.get("crypto", {})
        sha     = crypto.get("actual_sha256") or "—"

        card = _card(p, pad_y=5)
        hdr = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        hdr.pack(fill="x", padx=16, pady=(14, 4))
        ctk.CTkLabel(hdr, text="Firmware Details", font=FHD,
                     text_color=TXT).pack(side="left")
        _divider(card)

        rows = [
            ("File",         self.report_data.get("firmware", "—"),    "text"),
            ("Device Model", self.report_data.get("device_model", "—"), "text"),
            ("Component",    self.report_data.get("component_name", "—"), "text"),
            ("Scanned",      ts,                                         "text"),
            ("SHA-256",      sha,                                        "hash"),
            ("Report File",  Path(self.report_path).name,               "text"),
        ]
        self._kv_rows(card, rows)
        ctk.CTkFrame(card, height=10, fg_color="transparent").pack()

    # ── Crypto card ───────────────────────────────────────────────────────

    def _crypto_card(self, p):
        details = self.report_data.get("details", {})
        crypto  = details.get("crypto", {})
        passed  = self.report_data.get("crypto_verified", False)

        card = self._layer_card(p, "🔐  Cryptographic Verification", passed,
                                 "RSA signature & SHA-256 sidecar hash check")
        _divider(card)

        self._kv_rows(card, [
            ("Hash Match",      crypto.get("hash_match", False),      "bool"),
            ("Signature Valid", crypto.get("signature_valid", False),  "bool"),
            ("Crypto Passed",   crypto.get("crypto_passed", False),    "bool"),
        ])
        if crypto.get("actual_sha256"):
            self._kv_rows(card, [("Computed SHA-256", crypto["actual_sha256"], "hash")])

        errors = crypto.get("errors", [])
        if errors:
            _divider(card)
            ctk.CTkLabel(card, text="Notices", font=FBG,
                         text_color=TXT3, anchor="w").pack(anchor="w", padx=16, pady=(4,2))
            for e in errors:
                self._notice(card, e)
        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

    # ── Heuristic card ────────────────────────────────────────────────────

    def _heuristic_card(self, p):
        details  = self.report_data.get("details", {})
        passed   = self.report_data.get("heuristic_verified", False)
        alerts   = details.get("heuristic_alerts", [])

        counts = {s: sum(1 for a in alerts if a.get("severity") == s)
                  for s in ("critical", "high", "medium", "low", "info")}
        subtitle = (
            f"{len(alerts)} alert{'s' if len(alerts) != 1 else ''} — "
            f"{counts['critical']} critical · {counts['high']} high · "
            f"{counts['medium']} medium · {counts['low']} low · {counts['info']} info"
        )

        card = self._layer_card(p, "🔍  Heuristic Analysis", passed, subtitle)

        if not alerts:
            _divider(card)
            ctk.CTkLabel(card, text="   No anomalies detected",
                         font=FS, text_color="#4CAF50", anchor="w").pack(
                anchor="w", padx=16, pady=(8, 12))
            return

        # Severity summary pills
        bar = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        bar.pack(fill="x", padx=16, pady=(10, 0))
        ctk.CTkLabel(bar, text="Severity  ", font=FBG, text_color=TXT3).pack(side="left")
        for sev, cnt in counts.items():
            if not cnt:
                continue
            ctk.CTkLabel(bar, text=f"  {sev[:3].upper()} {cnt}  ",
                         font=FBG, text_color=SEV[sev]["txt"],
                         fg_color=SEV[sev]["bg"], corner_radius=7).pack(side="left", padx=3)

        _divider(card)

        for sev in ("critical", "high", "medium", "low", "info"):
            grp = [a for a in alerts if a.get("severity") == sev]
            if not grp:
                continue
            ctk.CTkLabel(card,
                         text=f"  {sev.upper()}  ({len(grp)})",
                         font=FBG, text_color=SEV[sev]["txt"],
                         fg_color=SEV[sev]["bg"], corner_radius=6,
                         anchor="w").pack(anchor="w", padx=16, pady=(10, 4), fill="x")
            for a in grp:
                self._alert_card(card, a)

        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

    # ── Baseline card ─────────────────────────────────────────────────────

    def _baseline_card(self, p):
        details    = self.report_data.get("details", {})
        passed     = self.report_data.get("baseline_match", False)
        bl_results = details.get("baseline_results", [])

        card = self._layer_card(p, "📋  Baseline Comparison", passed,
                                 "SHA-256 comparison against trusted reference database")

        if not bl_results:
            _divider(card)
            ctk.CTkLabel(card, text="   No baseline results available",
                         font=FS, text_color=TXT3, anchor="w").pack(
                anchor="w", padx=16, pady=(8, 12))
            return

        for entry in bl_results:
            _divider(card)
            comp   = entry.get("component", "—")
            match  = entry.get("match", False)
            error  = entry.get("error")

            row = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
            row.pack(fill="x", padx=16, pady=(6, 0))
            ctk.CTkLabel(row, text=comp, font=FHD,
                         text_color=TXT, anchor="w").pack(side="left")

            label = "MATCH" if match else ("NO ENTRY" if error else "MISMATCH")
            bg    = "#0D2B1A" if match else ("#1A1D27" if error else "#2B0D0D")
            fg    = "#4CAF50" if match else (TXT2 if error else "#EF5350")
            _pill(row, label, bg, fg).pack(side="right")

            if error:
                ctk.CTkLabel(card, text=f"   ⚠  {error}",
                             font=FS, text_color="#FF9800", anchor="w").pack(
                    anchor="w", padx=16, pady=4)
            else:
                rows = [
                    ("Expected SHA-256",  entry.get("expected_sha256") or "—", "hash"),
                    ("Actual SHA-256",    entry.get("actual_sha256")   or "—", "hash"),
                ]
                dev = entry.get("deviation_percent")
                if dev is not None:
                    rows.append(("Size Deviation",
                                 f"{dev:.2f}%  {'⚠' if dev > 15 else '✔'}", "text"))
                self._kv_rows(card, rows)

        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

    # ── Footer ────────────────────────────────────────────────────────────

    def _footer(self, p):
        f = ctk.CTkFrame(p, fg_color="transparent", corner_radius=0)
        f.pack(fill="x", pady=(8, 4))
        ctk.CTkLabel(f, text=self.report_path, font=FS,
                     text_color=TXT3, anchor="w").pack(side="left")
        ctk.CTkButton(f, text="Close", fg_color=CARD_BG, hover_color=BORDER,
                      border_color=BORDER, border_width=1, text_color=TXT2,
                      corner_radius=10, height=32, width=80,
                      command=self.destroy).pack(side="right")

    # ── Shared builders ───────────────────────────────────────────────────

    def _layer_card(self, parent, title, passed, subtitle=""):
        color = "#4CAF50" if passed else "#EF5350"
        card  = ctk.CTkFrame(parent, corner_radius=14, fg_color=CARD_BG,
                              border_color=BORDER, border_width=1)
        card.pack(fill="x", pady=6)
        hdr = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        hdr.pack(fill="x", padx=16, pady=(14, 0))
        ctk.CTkLabel(hdr, text=title, font=FHD,
                     text_color=TXT, anchor="w").pack(side="left")
        ctk.CTkLabel(hdr, text=f"  {'✔' if passed else '✖'}  ",
                     font=FHD, text_color=color,
                     fg_color=("#0D2B1A" if passed else "#2B0D0D"),
                     corner_radius=8).pack(side="right")
        if subtitle:
            ctk.CTkLabel(card, text=subtitle, font=FS,
                         text_color=TXT3, anchor="w").pack(anchor="w", padx=16, pady=(2, 0))
        return card

    def _kv_rows(self, parent, fields, padx=16):
        for key, val, kind in fields:
            row = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
            row.pack(fill="x", padx=padx, pady=2)
            ctk.CTkLabel(row, text=key, font=FS, text_color=TXT2,
                         width=155, anchor="w").pack(side="left")
            if kind == "bool":
                ok = bool(val)
                ctk.CTkLabel(row,
                             text=f"  {'✔  Yes' if ok else '✖  No'}  ",
                             font=FS,
                             text_color="#4CAF50" if ok else "#EF5350",
                             fg_color="#0D2B1A" if ok else "#2B0D0D",
                             corner_radius=6).pack(side="left")
            elif kind == "hash":
                ctk.CTkLabel(row, text=str(val), font=FM,
                             text_color="#64B5F6", anchor="w",
                             wraplength=540).pack(side="left", fill="x", expand=True)
            else:
                ctk.CTkLabel(row, text=str(val), font=FS,
                             text_color=TXT, anchor="w",
                             wraplength=540).pack(side="left", fill="x", expand=True)

    def _alert_card(self, parent, alert):
        sev = alert.get("severity", "low")
        s   = SEV.get(sev, SEV["low"])
        ac  = ctk.CTkFrame(parent, corner_radius=10, fg_color=s["bg"],
                            border_color=s["badge"], border_width=1)
        ac.pack(fill="x", padx=16, pady=3)
        top = ctk.CTkFrame(ac, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=12, pady=(8, 2))
        ctk.CTkLabel(top,
                     text=alert.get("type", "unknown").replace("_", " ").title(),
                     font=("Helvetica Neue", 11, "bold"),
                     text_color=s["txt"], anchor="w").pack(side="left")
        _pill(top, sev, s["badge"], "#FFFFFF").pack(side="right")
        if alert.get("message"):
            ctk.CTkLabel(ac, text=alert["message"], font=FS,
                         text_color=TXT, anchor="w", wraplength=720).pack(
                anchor="w", padx=12, pady=(0, 2))
        if alert.get("evidence"):
            ctk.CTkLabel(ac, text=f"  {alert['evidence']}", font=FM,
                         text_color=TXT2, anchor="w", wraplength=720).pack(
                anchor="w", padx=12, pady=(0, 8))
        else:
            ctk.CTkFrame(ac, height=4, fg_color="transparent").pack()

    def _notice(self, parent, msg):
        row = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        row.pack(fill="x", padx=16, pady=2)
        ctk.CTkLabel(row, text="·", font=FS, text_color=TXT3,
                     width=16, anchor="w").pack(side="left")
        ctk.CTkLabel(row, text=msg, font=FS, text_color=TXT3,
                     anchor="w", wraplength=700).pack(side="left", fill="x", expand=True)

    def _copy_path(self):
        self.clipboard_clear()
        self.clipboard_append(self.report_path)
