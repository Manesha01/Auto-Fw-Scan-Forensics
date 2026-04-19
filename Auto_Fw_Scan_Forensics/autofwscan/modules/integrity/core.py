import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

from verify      import verify_signature_and_hash
from checks      import run_heuristic_checks
from baseline_db import init_baseline_db, get_trusted_entry   # ← added get_trusted_entry
from compare     import compare_with_baseline


# ── Device / component identification ─────────────────────────────────────

def infer_device_model(filename: str) -> str:
    """
    Map a firmware filename to the canonical device model string.
    The returned string MUST match the --model value used with populate_baseline.py.
    """
    name = Path(filename).name.lower()

    if any(x in name for x in ["wr940", "wr941"]):
        return "TP-Link_WR940N"
    if "archer" in name and "c5" in name:
        return "TP-Link_Archer_C5"
    if "mt7620" in name and "openwrt" in name:
        return "OpenWRT_MT7620"
    if "rt-ac88u" in name or "rtac88u" in name:
        return "ASUS_RT-AC88U"
    if "dd-wrt" in name or "ddwrt" in name or "factory-to-ddwrt" in name:
        return "DD-WRT_Misc"
    if "buffalo" in name:
        return "DD-WRT_Misc"
    if "linux" == Path(filename).stem.lower():
        return "DD-WRT_Misc"

    # Fallback: sanitised filename (<=30 chars) — user will need to populate
    # the baseline under this same name for a match to occur.
    clean = re.sub(r"[^a-z0-9]+", "_", name)
    return clean.strip("_")[:30]


def infer_component_name(filename: str) -> str:
    """
    Map a firmware filename to the canonical component name stored in the DB.
    MUST match what populate_baseline.py writes.
    """
    name = Path(filename).name.lower()

    if any(x in name for x in ["wr940", "wr941"]):
        return "tplink_wr940n_factory"
    if "archer" in name and "c5" in name:
        return "tplink_archer_c5_factory"

    return "full_image"


def get_pubkey_path() -> str | None:
    here = Path(__file__).parent
    p = here / "public.pem"
    return str(p) if p.exists() else None


# ── Main analysis function ─────────────────────────────────────────────────

def run_integrity_analysis(
    firmware_path:     str,
    report_dir:        str,
    pubkey_path:       str | None = None,
    progress_callback  = None,
    cancel_event:      threading.Event | None = None,
) -> str:
    """
    Run all three integrity layers and save a JSON report.
    Returns the path to the saved report file.
    """

    def _p(msg: str):
        if progress_callback:
            progress_callback(msg)

    def _cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    # ── Init DB ────────────────────────────────────────────────────────────
    _p("Initializing baseline database…")
    init_baseline_db()
    if _cancelled():
        raise RuntimeError("Cancelled.")

    # ── Identify firmware ──────────────────────────────────────────────────
    _p("Identifying device model…")
    fw = Path(firmware_path)
    device_model   = infer_device_model(str(fw))
    component_name = infer_component_name(str(fw))
    _p(f"Detected model: {device_model}  |  component: {component_name}")
    if _cancelled():
        raise RuntimeError("Cancelled.")

    # ── Layer 1: Cryptographic verification ────────────────────────────────
    _p("Layer 1 — Verifying cryptographic signature / hash…")
    if pubkey_path is None:
        pubkey_path = get_pubkey_path()
    crypto_result = verify_signature_and_hash(str(fw), pubkey_path)
    crypto_ok = crypto_result.get("crypto_passed", False)
    if _cancelled():
        raise RuntimeError("Cancelled.")

    # ── Fetch baseline entry BEFORE heuristics so we can pass expected_size ─
    # (baseline comparison result is still computed separately in Layer 3)
    baseline_entry = get_trusted_entry(device_model, component_name)
    expected_size  = baseline_entry.get("expected_size") if baseline_entry else None

    # ── Layer 2: Heuristic checks ──────────────────────────────────────────
    _p("Layer 2 — Running heuristic analysis…")
    heuristic_result = run_heuristic_checks(str(fw), expected_size=expected_size)
    heuristic_ok = heuristic_result.get("heuristic_passed", True)
    if _cancelled():
        raise RuntimeError("Cancelled.")

    # ── Layer 3: Baseline comparison ───────────────────────────────────────
    _p("Layer 3 — Comparing against baseline database…")
    bl_result  = compare_with_baseline(str(fw), device_model, component_name)
    baseline_ok = bl_result.get("match", False)
    if _cancelled():
        raise RuntimeError("Cancelled.")

    # ── Determine overall status ───────────────────────────────────────────
    if crypto_ok and heuristic_ok and baseline_ok:
        status = "PASS"
    elif not crypto_ok and not heuristic_ok:
        status = "FAIL"
    elif not crypto_ok and not baseline_ok:
        status = "FAIL"
    else:
        status = "SUSPICIOUS"

    # ── Build report ───────────────────────────────────────────────────────
    _p("Generating report…")
    now = datetime.now(timezone.utc)
    report = {
        "firmware":           fw.name,
        "firmware_path":      str(fw.resolve()),
        "timestamp":          now.isoformat().replace("+00:00", "Z"),
        "status":             status,
        "device_model":       device_model,
        "component_name":     component_name,
        "crypto_verified":    crypto_ok,
        "heuristic_verified": heuristic_ok,
        "baseline_match":     baseline_ok,
        "details": {
            "crypto":            crypto_result,
            "heuristic_alerts":  heuristic_result.get("heuristic_alerts", []),
            "baseline_results":  [bl_result],
        },
    }

    Path(report_dir).mkdir(parents=True, exist_ok=True)
    report_name = f"integrity_{fw.stem}_{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    report_path = Path(report_dir) / report_name

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)

    _p(f"Done — report saved to {report_path}")
    return str(report_path)
