"""
modules/static/module_static.py
================================
Static Signature Analysis — FirmwareGuard v3.0 adapter (Kali Linux)

The dashboard calls:
    from modules.static.module_static import analyze
    report_path = analyze(fw_path, reports_dir, progress_callback=cb)

Runs the full FirmwareGuard scan headlessly (no GUI) and returns the
path to the JSON report. The dashboard "View Report →" button opens it.
"""

import sys
from pathlib import Path

# ── Make firmware_scanner_gui_kali.py importable from this same folder ────────
_HERE = Path(__file__).parent.resolve()
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


def analyze(fw_path: str, reports_dir: str, progress_callback=None) -> str:
    """
    Run a full FirmwareGuard static scan and return the JSON report path.

    Parameters
    ----------
    fw_path           : path to firmware .bin file (or already-extracted dir)
    reports_dir       : folder where reports will be saved
    progress_callback : callable(str) — forwards status messages to the
                        dashboard card label in real time

    Returns
    -------
    str — absolute path to the written JSON report file

    Raises
    ------
    RuntimeError — surfaced by the dashboard as an ERROR card state
    """
    from firmware_scanner_gui_kali import SmartFirmwareScanner

    def log_cb(msg: str):
        if progress_callback:
            progress_callback(msg)

    def prog_cb(done: int, total: int):
        if progress_callback and total > 0:
            pct = int((done / total) * 100)
            progress_callback(f"Scanning… {pct}%  ({done}/{total} files)")

    scanner = SmartFirmwareScanner(
        output_dir=reports_dir,
        log_cb=log_cb,
        prog_cb=prog_cb,
    )

    fw = Path(fw_path)
    report = scanner.scan_directory(fw_path) if fw.is_dir() else scanner.scan_firmware(fw_path)

    if report.get('error'):
        raise RuntimeError(report['error'])

    json_path = report.get('_json_path', '')
    if not json_path:
        raise RuntimeError("Scan completed but no JSON report was produced.")

    return json_path
